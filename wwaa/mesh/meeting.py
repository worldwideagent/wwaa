"""Contacts: how a node proves others, asks them and remembers them (MSH-025 to MSH-029, MSH-032)."""
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from ..errors import NoReply, Unreachable
from ..standard.encoding import format_time, parse_time
from ..standard.errors import Refused
from ..standard.identity import Evidence
from ..standard.mesh import addresses, rules
from ..standard.mesh.bundled import require
from ..standard.mesh.contacts import Contact, Contacts, FormerContact, prove
from ..standard.mesh.finding import check_found
from ..standard.mesh.forms import check_get_reply, check_put_reply, check_report_reply
from ..standard.mesh.joining import Candidate, Candidates
from ..standard.mesh.lookup import Named, reference_bits
from ..standard.mesh.names import Region, key_of, region_or_none
from ..standard.records import Record, check_period
from .asking import NO_EVIDENCE, Attempts, Carried, Carrier, NotNow, first_of
from .base import Base, question
from .evidence import joined
from .joining import INTRODUCED, NAMED, OFFERED, Choice, Introduction, Patience, learn_of, next_candidate
from .memory import CONTACT, FORMER, PERSON

__all__ = ["Answer", "Meeting"]

_IDENTITY = ("wwap.delegation", "wwap.identity", "wwap.revocation")
_STORED_AGAIN = timedelta(minutes=5)     # How old the stored instant of an answer may get
_REMEMBERED = 16_384


def _times(**instants: datetime) -> Record:
    """Keep the old whole-second fields readable. Fractions stay in local memory."""
    row: Record = {name: format_time(at) for name, at in instants.items()}
    row.update({name + "_us": at.microsecond for name, at in instants.items() if at.microsecond})
    return row


def _time(row: Record, name: str) -> datetime:
    return parse_time(row[name]).replace(microsecond=row.get(name + "_us", 0))


@dataclass(frozen=True)
class Answer:
    """A checked answer and its verified records. A parcel still contains untrusted bytes."""
    node: str
    found: Record
    """The `wwap.found` record."""
    records: tuple[Record, ...]
    """Those of `with` that were verified. They are `as-of`, and never `current` (MSH-033)."""
    shown: int = 0
    """How many of the items came as records in `with`."""

    @property
    def names(self) -> list[str]:
        return [item["name"] for item in self.found["items"]]


@dataclass(frozen=True)
class _Proven:
    """A node that passed MSH-026, whether it has a place among the contacts or not."""
    record: Record
    address: str
    pinned: bool
    since: datetime


class _Reply(Refused):
    """A well-formed error from the peer, distinct from a failed check of its answer."""


class Meeting:
    """The other nodes, as this one knows them."""

    def __init__(self, base: Base, carrier: Carrier, own_region: Region | None = None):
        self.base, self.carrier = base, carrier
        self.attempts = Attempts(carrier, base.now, base.mesh)
        self.candidates = Candidates()
        self.patience = Patience(base.draw)
        self.people: dict[str, Introduction] = {}
        self.records: OrderedDict[str, Record] = OrderedDict()
        """Verified `wwap.node` records by node, the newest revision of each."""
        self.as_of: dict[str, tuple[datetime, float]] = {}
        """The clock of each contact in its newest answer, and when that came by the clock that runs forward."""
        self.answered: list[Callable[[str, Record | None, Record | None], Any]] = []
        """Tell of a contact's well-formed answer, including the question and result for a find."""
        self.met: list[Callable[[], Any]] = []
        """These are called when a candidate or a contact is there after there was none."""
        self.lost: list[Callable[[Contact], Any]] = []
        """These are called when a contact loses its place."""
        self._proven: OrderedDict[str, _Proven] = OrderedDict()
        self._stored: dict[str, Contact] = {}
        self.contacts = self._remembered(own_region)
        self._first = {item.node for item in self.contacts if not item.live(base.now())}

    # Memory, MSH-029

    def _remembered(self, own: Region | None) -> Contacts:
        there = []
        for node, row in self.base.memory.read(CONTACT):
            contact = Contact(node, row["group"], region_or_none(row["region"]), _time(row, "since"),
                              _time(row, "answered"), frozenset(row["sources"]), row["pinned"],
                              tuple(row["at"]))
            self.base.evidence.restore(row["evidence"])
            self.records[node] = row["record"]
            self._proven[node] = _Proven(row["record"], row["address"], row["pinned"], contact.answered)
            if row["at"]:  # The place that was proved comes first.
                self.attempts.hosts.proved(row["address"], row["at"][0]["address"], node, contact.answered)
            self._stored[node] = contact
            there.append(contact)
        former = []
        for node, row in self.base.memory.read(FORMER):
            former.append(FormerContact(node, row["address"], _time(row, "since"), _time(row, "answered"),
                                        frozenset(row["sources"])))
        for node, row in self.base.memory.read(PERSON):
            self.people[node] = Introduction(node, tuple(row["at"]), row["source"], _time(row, "accepted"))
            learn_of(INTRODUCED, self.candidates, node=node, source=row["source"], at=row["at"])
        self._former = {item.node: item for item in former}
        contacts = Contacts(own, there, former)
        for contact in contacts:
            self.candidates.remove(contact.node)
        return contacts

    def confirm_clock(self, at: datetime) -> None:
        self.contacts.confirm_clock(at)
        for item in self.people.values():
            if item.accepted > at:
                self._remember_person(replace(item, accepted=at))
        for node, proof in self._proven.items():
            if proof.since > at:
                self._proven[node] = replace(proof, since=at)
        self.remember(immediate=True)

    def remember(self, *, immediate: bool = False) -> None:
        """Batch answer times except on a clean stop or a clock correction."""
        base, there = self.base, {contact.node: contact for contact in self.contacts}
        for node, contact in there.items():
            before = self._stored.get(node)
            if before is not None and (not immediate or contact.answered == before.answered) \
                    and contact.answered - before.answered < _STORED_AGAIN \
                    and replace(before, answered=contact.answered, failures=contact.failures,
                                unanswered=contact.unanswered) == contact:
                continue
            proven, known = self._proven[node], base.evidence.of([node])
            self._stored[node] = contact
            base.keep(CONTACT, node, {
                "group": contact.group, "region": None if contact.region is None else str(contact.region),
                **_times(since=contact.since, answered=contact.answered),
                "sources": sorted(contact.sources), "pinned": contact.pinned, "at": list(contact.at),
                "address": proven.address, "record": proven.record,
                "evidence": [*known.identity_records, *known.delegations, *known.revocations]})
        for node in self._stored.keys() - there.keys():
            lost = self._stored.pop(node)
            for tell in self.lost:
                tell(lost)
            base.keep(CONTACT, node, None)
        former = {item.node: item for item in self.contacts.former}
        for node, item in former.items():
            if self._former.get(node) != item:
                base.keep(FORMER, node, {
                    "address": None if item.address is None else dict(item.address), "sources": sorted(item.sources),
                    **_times(since=item.since, answered=item.answered)})
        for node in self._former.keys() - former.keys():
            base.keep(FORMER, node, None)
        self._former = former

    # Whom this node knows

    @property
    def reference(self) -> int:
        """The reference bits of section 2."""
        return reference_bits(self.contacts.own, [contact.region for contact in self.contacts])

    @property
    def alone(self) -> bool:
        """Whether there is nobody whom this node could ask or try."""
        return not (len(self.contacts) or len(self.candidates) or self.contacts.former)

    def live(self) -> int:
        """The number of contacts that answered within 30 minutes (MSH-027)."""
        return len(self.contacts.live(self.base.now()))

    def sources(self, node: str) -> frozenset[str]:
        """The introductions that led to this node (MSH-025)."""
        contact = self.contacts.get(node)
        if contact is not None:
            return contact.sources
        return self.candidates.sources(node) if node in self.candidates else frozenset()

    def named(self, contact: Contact) -> Named:
        return Named(contact.node, contact.region, contact.group, contact.at)

    def read_near(self, near: Iterable[Mapping[str, Any]]) -> list[Named]:
        """The nodes of `near` that this one can use, with their address groups (MSH-033)."""
        there = []
        for item in near:
            contact = self.contacts.get(item["id"])
            group = contact.group if contact else addresses.group_of_named(item["at"], self.carrier.bindings)
            if group is not None:
                there.append(Named(item["id"], region_or_none(item["region"]), group, tuple(item["at"])))
        return there

    def region_changed(self, own: Region | None) -> None:
        self.contacts = self.contacts.with_region(own)

    # Introductions, MSH-025

    def _remember_person(self, item: Introduction) -> None:
        self.people[item.node] = item
        self.base.keep(PERSON, item.node, {
            "at": list(item.at), "source": item.source, **_times(accepted=item.accepted),
        })

    def introduce(self, node: str, at: Sequence[Mapping[str, Any]], source: str) -> None:
        """A person named this node with a card, a pack or an address. It is tried at once and again later."""
        if node == self.base.me:
            return
        item = Introduction(node, tuple(dict(place) for place in at), source, self.base.now())
        self._remember_person(item)
        contact = self.contacts.get(node)
        if contact is not None:
            self.contacts.offer(replace(contact, sources=contact.sources | {source}))
        else:
            self._take(INTRODUCED, node=node, source=source, at=item.at)
        self.patience.answered(node)

    def other_addresses(self, node: str, known: Sequence[Mapping[str, Any]]) -> tuple[Mapping[str, Any], ...]:
        """A fresh introduction is a place to try. It still needs proof there."""
        person = self.people.get(node)
        if person is None or not person.fresh(self.base.now()):
            return ()
        return tuple(place for place in person.at if not any(_same(place, old) for old in known))

    def forget_people(self) -> None:
        """Drop introductions that led to nobody for a month."""
        for node, item in list(self.people.items()):
            if self.base.now() - item.accepted > timedelta(days=30):
                del self.people[node]
                self.base.keep(PERSON, node, None)

    def _take(self, way: str, **what: Any) -> None:
        alone = self.alone
        if learn_of(way, self.candidates, **what) and alone:
            self._say_met()

    def _say_met(self) -> None:
        for tell in self.met:
            tell()

    def offered(self, record: Record, group: str) -> None:
        """A verified node record came with `put`, and this node keeps it or had it already."""
        if self._is_news(record["issuer"]):
            self._take(OFFERED, record=record, group=group)

    def _is_news(self, node: str) -> bool:
        """Whether a node is neither this one, nor a contact, nor one that proved itself a short time ago."""
        proven = self._proven.get(node)
        lately = proven is not None and self.base.now() - proven.since < timedelta(seconds=rules.NEAR_ANSWERED_WITHIN)
        return node != self.base.me and self.contacts.get(node) is None and not lately

    def _learn_near(self, node: str, near: Sequence[Mapping[str, Any]]) -> None:
        there = [item for item in near if self._is_news(item["id"])]
        if there:
            self._take(NAMED, sources=self.sources(node), near=there)

    # Records of nodes

    def learned(self, record: Record) -> None:
        """A `wwap.node` record was verified, wherever it came from. A contact goes on under its new address."""
        node = record["issuer"]
        before = self.records.get(node)
        if before is not None and int(before["revision"]) >= int(record["revision"]):
            return
        self.records[node] = record
        self.records.move_to_end(node)
        while len(self.records) > _REMEMBERED:
            oldest = next(iter(self.records))
            if self.contacts.get(oldest) is not None:
                self.records.move_to_end(oldest)
                continue
            del self.records[oldest]
        contact = self.contacts.get(node)
        if contact is None:
            return
        proven = self._proven[node]
        self._proven[node] = replace(proven, record=record)
        region = region_or_none(record["region"])
        at = _places(record)
        if record["withdrawn"]:
            self.contacts._leave(contact)
        elif region != contact.region or at != contact.at:
            self.contacts.offer(replace(contact, region=region, at=at or contact.at))

    def record_of(self, node: str) -> Record | None:
        """The newest verified record of a node, while it lasts."""
        record = self.records.get(node)
        if record is None or record["withdrawn"] or self.base.now() >= parse_time(record["expires_at"]):
            return None
        return record

    def proven_group(self, node: str) -> str | None:
        """The address group to which a proven connection to this node went, or None."""
        proven = self._proven.get(node)
        return None if proven is None else addresses.address_group("https", proven.address)

    # Asking

    def _given(self, node: str, place: Mapping[str, Any]) -> bool:
        """Whether a person gave this address of the node in the last 24 hours. Others in its record are not meant."""
        person = self.people.get(node)
        return person is not None and person.fresh(self.base.now()) and any(_same(item, place) for item in person.at)

    async def _send(self, node: str, places: Iterable[Mapping[str, Any]], operation: str, body: Mapping[str, Any],
                    seconds: float = 0, after: str | None = None) -> tuple[Mapping[str, Any], Carried]:
        self._first.discard(node)
        try:
            return await first_of(places, lambda place: self.attempts.send(
                node, {"binding": place["binding"], "address": place["address"]}, operation, body,
                pins=place.get("pins", ()), proven=node in self._proven, given=self._given(node, place), after=after,
                seconds=seconds))
        except Refused as error:
            raise _Reply(error.code, error.detail, **error.members) from error

    async def _stands(self, node: str, place: Mapping[str, Any], carried: Carried, signed: bool) -> None:
        """This node has answered at this address. Make sure that it was itself (MSH-026), and free it there (MSH-028).

        Its key matched a pin, it signed, or it did one of both here before. Otherwise it signs now.
        """
        hosts = self.attempts.hosts
        if not (place["pins"] or signed or hosts.is_proved(carried.address, place["address"], node)):
            await self._signs(node, place, carried)
        hosts.proved(carried.address, place["address"], node, self.base.now())

    def _usable(self, at: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
        return addresses.usable(at, self.carrier.bindings - {"mailbox"})

    async def talk(self, node: str, asked: Record, at: Sequence[Mapping[str, Any]] = (),
                   sources: frozenset[str] = frozenset()) -> Answer | None:
        """Ask a node, and prove it first when that is needed. None when no well-formed answer came.

        `at` and `sources` are for a node that was only named so far.
        """
        now = self.base.now()
        if self.patience.waits(node, now):
            return None
        record = self.record_of(node)
        contact = self.contacts.get(node)
        if (contact is not None and (contact.failures or not contact.live(now))
                and (other := self.other_addresses(node, contact.at))):
            # Prove the new route before sending the original question. Keep the old fallback.
            at, record = other + contact.at, None
        if record is None or not self._can_prove_by_pin(node, record):
            if not await self.meet(Choice(node, tuple(at), sources)):
                return None
            record = self.record_of(node)
            if record is None:
                return None
        return await self._ask(node, record, asked, sources)

    def _can_prove_by_pin(self, node: str, record: Record) -> bool:
        return node in self._proven or any(place["pins"] for place in self._usable(record["at"]))

    async def _ask(self, node: str, record: Record, asked: Record, sources: frozenset[str]) -> Answer | None:
        with self._noting(node) as result:
            at, evidence = self._usable(record["at"]), NO_EVIDENCE
            if asked["issuer"] is not None:
                at = [place for place in at if place["pins"]]
                evidence = self.base.evidence.of([self.base.me]).body()
            place, carried = await self._send(node, at, "find", {"record": asked, "evidence": evidence},
                                              asked["wait"])
            answer = self._check(node, asked, carried.body)
            await self._stands(node, place, carried, asked["sign"])
            if node not in self._proven:
                self._prove(node, record, place, carried, bool(place["pins"]), sources)
            self._answered(node, asked, answer.found)
            result.append(answer)
        return result[0] if result else None

    @contextmanager
    def _noting(self, node: str, candidate: Candidate | None = None) -> Iterator[list[Any]]:
        """Notes how a question to this node ended. Only what the block appends came back well."""
        result: list[Any] = []
        try:
            yield result
        except NotNow:
            pass
        except _Reply as error:
            self._answered(node)
            if error.code == "BUSY":
                self.patience.busy(node, self.base.now(), error.members.get("retry_after_seconds"))
                if candidate is not None:
                    self.candidates.stay(candidate)
            else:
                self.patience.answered(node)
        except (Refused, NoReply, Unreachable):
            self._failed(node)

    async def get(self, node: str, name: str) -> bytes | None:
        """One object by its name from a proven node, or None."""
        record = self.record_of(node)
        if record is None or node not in self._proven or self.patience.waits(node, self.base.now()):
            return None
        with self._noting(node) as result:
            place, carried = await self._send(node, self._usable(record["at"]), "get", {"name": name})
            found = check_get_reply(name, carried.body)
            await self._stands(node, place, carried, False)
            self.patience.answered(node)
            self._answered(node)
            result.append(found)
        return result[0] if result else None

    async def report(self, node: str, report: Record, proof: Record | None = None) -> Record:
        """Only to an address pinned by this node. Each send opens its own connection."""
        record = self.record_of(node)
        places = [] if not record else [p for p in self._usable(record["at"]) if p["pins"]]
        if not places:
            raise Unreachable("This node has no usable pinned address for private reports.")
        if proof is not None:
            _, reply = await self._send(node, places, "find", proof)
            self._check(node, proof["record"], reply.body)
        _, carried = await self._send(node, places, "report", report)
        return check_report_reply(report, carried.body)

    async def put(self, node: str, body: Record, *, private: bool = False) -> Record | None:
        """Offer objects to a node. Returns its answer, or None. A `private` one needs a matching pin."""
        record = self.record_of(node)
        if record is None or not self._can_prove_by_pin(node, record) or self.patience.waits(node, self.base.now()):
            return None
        # Only a well-formed answer to a `find` proves a node (MSH-026), so an unknown one is asked first.
        if node not in self._proven and await self._ask(node, record, question(self.base, None),
                                                        self.sources(node)) is None:
            return None
        at = [place for place in self._usable(record["at"]) if place["pins"] or not private]
        with self._noting(node) as result:
            place, carried = await self._send(node, at, "put", body)
            reply = check_put_reply(body, carried.body)
            await self._stands(node, place, carried, False)
            self.patience.answered(node)
            self._answered(node)
            result.append(reply)
        return result[0] if result else None

    def _check(self, node: str, asked: Record, body: Any) -> Answer:
        """Check an answer, learn the evidence in it, and leave out the records that do not verify."""
        base = self.base
        unexpired = set(check_found(asked, node, body, base.now()))
        there = [record for record in body["with"] if record["type"] in _IDENTITY]
        parts = [Evidence.from_body(body["evidence"])]
        if there:
            parts.append(Evidence(*(tuple(record for record in there if record["type"] == kind) for kind in
                                    ("wwap.identity", "wwap.delegation", "wwap.revocation"))))
        base.evidence.learn(joined(*parts) if len(parts) > 1 else parts[0])
        good = []
        for item, record in zip(body["record"]["items"], body["with"]):
            if item["name"] not in unexpired:
                continue
            if record["type"] == "wwap.parcel":
                # Only the signed, exact recipient query can return an unsigned parcel.
                if (asked["sign"] and asked["issuer"] == record["to"] == base.me and asked["audience"] == node
                        and asked["region"] == str(Region.of(key_of("to", base.me)))):
                    good.append(record)
                continue
            try:
                base.verify(record)
            except (Refused, ValueError):
                continue
            good.append(record)
            if record["type"] == "wwap.node":
                self.learned(record)
        if asked["sign"]:
            base.verify(body["record"])
        return Answer(node, body["record"], tuple(good), len(body["with"]))

    def _answered(self, node: str, asked: Record | None = None, found: Record | None = None) -> None:
        now = self.base.now()
        self.contacts.answered(node, now)
        if found is not None:
            self.patience.answered(node)
            contact = self.contacts.get(node)
            if contact is not None:
                region = region_or_none(found["region"])
                if region != contact.region:
                    self.contacts.offer(replace(contact, region=region))
                self.as_of[node] = parse_time(found["as_of"]), self.base.forward()
            proven = self._proven.get(node)
            if proven is not None:
                self._proven[node] = replace(proven, since=now)
                self._proven.move_to_end(node)
            self._learn_near(node, found["near"])
        if self.contacts.get(node) is not None:
            for tell in self.answered:
                tell(node, asked, found)

    def _failed(self, node: str) -> None:
        now = self.base.now()
        self.patience.failed(node, now)
        if self.contacts.failed(node, now):
            self.as_of.pop(node, None)
        person = self.people.get(node)
        if person is None or not person.stays:
            self.candidates.failed(node)

    # Proof, MSH-026

    async def meet(self, who: Choice) -> bool:
        """Try to prove a node at one of its addresses. The first question is anonymous and says nothing private."""
        node, base = who.node, self.base
        if self.patience.waits(node, base.now(), busy_only=who.former) or node == base.me:
            return False
        at = self.other_addresses(node, who.at) + who.at if who.former else who.at
        asked = question(base, Region.of(key_of("id", node)), ("wwap.node",), room=rules.ACTION_BYTES)
        with self._noting(node, who.candidate) as result:
            place, carried = await self._send(node, self._usable({**place, "pins": ()} for place in at), "find",
                                              {"record": asked, "evidence": NO_EVIDENCE})
            answer = self._check(node, asked, carried.body)
            record = self._introduced_by(answer, node, place)
            pins = next(item["pins"] for item in record["at"] if _same(item, place))
            signed = not pins and await self._signs(node, place, carried)
            proof = prove(pins, carried.key, records_verified=True, address_in_record=True,
                          signed_fresh_nonce=signed, answered=True)
            require(proof.contact, "BINDING_MISMATCH", "Another key answers at this address")
            await self._stands(node, place, carried, True)
            self._prove(node, record, place, carried, proof.private, who.sources | self.sources(node))
            self._answered(node, asked, answer.found)
            result.append(record)
        return bool(result)

    def _introduced_by(self, answer: Answer, node: str, place: Mapping[str, Any]) -> Record:
        """The current record of this node, when it names the address to which the connection went."""
        record = self.record_of(node)
        mine = [item for item in answer.records if item["type"] == "wwap.node" and item["issuer"] == node]
        if record is None or not mine:
            raise Refused("BINDING_MISMATCH", "There is no current record of the node that was expected")
        check_period(record, self.base.now())
        if record["mesh"] != self.base.mesh or not any(_same(item, place) for item in record["at"]):
            raise Refused("BINDING_MISMATCH", "The record of this node does not name the address that was used")
        return record

    async def _signs(self, node: str, place: Mapping[str, Any], before: Carried) -> bool:
        """Without a pin, the node signs an answer to a new nonce. This belongs to the attempt that brought `before`."""
        asked = question(self.base, None, sign=True)
        _, carried = await self._send(node, [place], "find", {"record": asked, "evidence": NO_EVIDENCE},
                                      after=before.address)
        require(addresses.same_host(before.address, carried.address), "BINDING_MISMATCH",
                "The name of this node leads to another host now")
        self._check(node, asked, carried.body)
        return True

    def _prove(self, node: str, record: Record, place: Mapping[str, Any], carried: Carried, pinned: bool,
               sources: frozenset[str]) -> None:
        now = self.base.now()
        first = not any(item.live(now) for item in self.contacts)
        self._proven[node] = _Proven(record, carried.address, pinned, now)
        self._proven.move_to_end(node)
        while len(self._proven) > _REMEMBERED:
            self._proven.popitem(last=False)
        self.candidates.remove(node)
        self.contacts.offer(Contact(node, addresses.address_group(place["binding"], carried.address),
                                    region_or_none(record["region"]), now, now, sources, pinned,
                                    _places(record, place)))
        if first:
            self._say_met()

    # The next one to try, MSH-028 and MSH-036

    def may_try(self, node: str, at: Sequence[Mapping[str, Any]]) -> bool:
        """Whether MSH-028 allows an attempt at this candidate now. A name is looked up later, and then checked again."""
        now = self.base.now()
        if self.patience.waits(node, now) or not self._is_news(node):
            return False
        for place in self._usable(at):
            where = addresses.host_port(place["binding"], place["address"])
            literal = None if where is None else where.literal
            if literal is None or self._given(node, place):
                return True
            if addresses.allowed(str(literal), self.base.mesh) and self.attempts.hosts.wait(
                    str(literal), now, place=place["address"], node=node) == 0:
                return True
        return False

    def next_candidate(self, *, contacts_first: bool = False, former_first: bool = False) -> Choice | None:
        """Try a remembered silent contact first after a restart, at most once each.

        In a candidate turn a former contact is the fallback. In ordinary task 6
        it takes the candidate's place only when due.
        """
        now = self.base.now()
        silent = [contact for contact in self.contacts if contact.node in self._first
                  and not self.patience.waits(contact.node, now)] if contacts_first and self._first else []
        former = [item for item in self.contacts.former
                  if not self.patience.waits(item.node, now, busy_only=True)] if former_first or contacts_first else []
        waiting = {item.node for item in self.candidates if self.patience.waits(item.node, now, busy_only=True)}
        return next_candidate(self.candidates, former, self.base.draw, self.may_try, silent=silent,
                              former_first=former_first, waits=waiting)


def _same(one: Mapping[str, Any], other: Mapping[str, Any]) -> bool:
    return (one["binding"], one["address"]) == (other["binding"], other["address"])


def _places(record: Record, first: Mapping[str, Any] | None = None) -> tuple[Mapping[str, Any], ...]:
    """The locators of a record as in a card, at most four, with the proven one first."""
    there = [{"binding": item["binding"], "address": item["address"]} for item in record["at"]]
    if first is not None:
        there.sort(key=lambda item: not _same(item, first))
    return tuple(there[:4])
