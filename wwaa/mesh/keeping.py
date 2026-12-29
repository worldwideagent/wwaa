"""What a node holds, and how it answers `find`, `get` and `put` (MSH-017 to MSH-023, MSH-037, MSH-039)."""
import asyncio
import json
import secrets
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from ..signing import KeysError
from ..standard.encoding import b64, canonical, digest, format_time
from ..standard.errors import Refused
from ..standard.identity import Evidence
from ..standard.mesh import addresses, signing
from ..standard.mesh.bundled import require
from ..standard.mesh.carrying import held_set
from ..standard.mesh.finding import check_destination, counts_evidence, found
from ..standard.mesh.forms import check, check_question, object_names
from ..standard.mesh.holding import LISTED, Holder, Page, Result
from ..standard.mesh.limits import Allowance, AtOnce
from ..standard.mesh.lookup import near
from ..standard.mesh.names import BOOK_RECORDS, Region, region_or_none
from ..standard.mesh.reports import Inbox
from ..standard.mesh.signing import signer_of
from ..standard.mesh.slots import nodes_known
from ..standard.mesh.upkeep import ClockState, Coverage, covers
from ..standard.records import Record, check_period, label
from .base import Base
from .evidence import PARTS, TYPES, parts_of
from .mailbox import LocalMailbox
from .meeting import Meeting
from .memory import MARK, RECORD

__all__ = ["Keeping", "Offered", "Shares", "evidence_for"]

TAKEN = LISTED - set(BOOK_RECORDS)
"""The record types that this node takes from others. Records of books are for keepers (MSH-044)."""
_STAY = frozenset({*TYPES, *BOOK_RECORDS})
Sign = Callable[[Record, str], Awaitable[Record]]


@dataclass(frozen=True)
class Shares:
    """What strangers can use of this node. The numbers are a choice of each node (MSH-023).

    Each is for one address. An address group may use as much as four addresses.
    """
    questions: int = 1_200
    """In a minute."""
    megabytes: int = 64
    """In a minute, in both directions."""
    signature_checks: int = 1_200
    """In a minute."""
    signed_answers: int = 60
    """In a minute."""
    waits: int = 4
    """Questions that are held open at one time."""
    store_megabytes: int = 256
    """What the records of all others may take on the disk, about."""


class Offered:
    """The evidence that came with a `put`. It is verified only when a record needs it (MSH-023)."""

    def __init__(self, base: Base, evidence: Mapping[str, Iterable[Record]]):
        self._base = base
        self._parts = parts_of(Evidence(*(tuple(evidence[part]) for part in PARTS)))

    def verify(self, record: Record) -> list[str]:
        name = signer_of(record)[0]
        parts = self._parts.pop(name, None)
        if parts is not None:
            for refusal in self._base.evidence.learn(parts).values():
                raise refusal
        return self._base.verify(record)


def size_of(body: Mapping[str, Any]) -> int:
    """The bytes of a message."""
    return len(canonical(body))


def evidence_for(base: Base, records: Iterable[Record]) -> Evidence:
    """What a receiver needs to check these records. Cards and parcels have no signature."""
    return base.evidence.of(dict.fromkeys(signer_of(record)[0] for record in records if "signatures" in record))


class Keeping:
    """The store of a node, and its answers from it. It never passes a question on (MSH-017)."""

    def __init__(self, base: Base, meeting: Meeting, coverage: Coverage, sign: Sign, shares: Shares = Shares(), *,
                 directory: bool = False, mailboxes: Mapping[str, int] | None = None,
                 check_clock: Callable[[], None] = lambda: None):
        self.base, self.meeting, self.coverage, self.shares = base, meeting, coverage, shares
        self.directory = directory
        self.clock_state = ClockState(False, True, True)
        self.own_ahead: Callable[[Record], Any] = lambda record: None
        """Called with a verified own record whose revision this node does not know (MSH-064)."""
        self.take_parcel: Callable[[Record, str], str] | None = None
        self.not_listed: frozenset[str] = frozenset()
        """Names, identities and record types that the operator refuses (MSH-055)."""
        self.traffic = 0
        """Bytes that others have moved since the start."""
        self._sign = sign
        self._arrived = asyncio.Event()
        minute = 60.0
        self._questions = Allowance(shares.questions, minute)
        self._bytes = Allowance(shares.megabytes * 1_048_576, minute)
        self._checks = Allowance(shares.signature_checks, minute)
        self._signed = Allowance(shares.signed_answers, minute)
        self._waits = AtOnce(16 * shares.waits, 4 * shares.waits, shares.waits)
        self.holder = self._remembered()
        self.mailbox = LocalMailbox(base, mailboxes, self.holder.order) if mailboxes else None
        self._check_clock = check_clock
        self.inbox = Inbox(self.holder.choices)
        if choices := base.state("choices"):
            self.holder.choices.restore(choices, base.now())
        if inbox := base.state("reports"):
            self.inbox.restore(inbox, base.now())
        self._guests_of: Region | None = None
        self.room_to_copy()  # The operator may have changed the storage limit while the node was off.

    # Memory

    def _remembered(self) -> Holder:
        base = self.base
        secret, order = base.state("secret"), base.state("order")
        if secret is None or order is None:
            secret, order = secrets.token_hex(32), secrets.token_urlsafe(9)
            base.set_state("secret", secret)
            base.set_state("order", order)
        holder = Holder(secret=bytes.fromhex(secret), order=order, mesh=base.mesh,
                        most_bytes=self.shares.store_megabytes * 1_048_576)
        rows = [row for _, row in base.memory.read(RECORD)]
        base.evidence.restore(row["record"] for row in rows if row["record"]["type"] in TYPES)
        holder.restore(rows, {tuple(json.loads(name)): mark for name, mark in base.memory.read(MARK)},
                       base.state("following", 0))
        holder.restore_questions(base.state("questions", ()))
        for row in rows:
            if row["record"]["type"] == "wwap.node":
                self.meeting.learned(row["record"])
        return holder

    def new_order(self) -> None:
        """The store comes from a copy, so its positions mean something else to others now (MSH-019)."""
        self.base.set_state("order", secrets.token_urlsafe(9))
        self.holder.order = self.base.state("order")
        if self.mailbox:
            self.mailbox.box.order = self.holder.order

    def remember(self) -> None:
        """Hand every change to the memory. `Base.flush` writes it."""
        for name, local in (("choices", self.holder.choices), ("reports", self.inbox)):
            if local.changed:
                self.base.set_state(name, local.state())
                local.changed = False
        records, marks = self.holder.rows()
        for name, row in records.items():
            self.base.keep(RECORD, name, row)
        for slot, mark in marks.items():
            self.base.keep(MARK, canonical(list(slot)).decode(), mark)
        if records:
            self.base.set_state("following", self.holder.following)
            self.room_to_copy()

    def save(self) -> None:
        """Commit local decisions together with all record and mark changes."""
        self.remember()
        self.base.flush()

    # Taking records

    def offered(self, evidence: Mapping[str, Iterable[Record]]) -> Offered:
        """The evidence of one `put` or of one frame of a pack."""
        return Offered(self.base, evidence)

    def take(self, record: Record, verify: Callable[[Record], Iterable[str]] | None = None) -> Result:
        """Decide about one record from others, whichever way it came. With it, its evidence is kept too."""
        base, now = self.base, self.base.now()
        kind = label(record)[0]
        name = digest(record)
        if kind not in TAKEN or not self.not_listed.isdisjoint((name, kind, record.get("issuer"))):
            return Result(name, "refused", "NOT_WANTED")
        known, groups = self._place_of(record)
        self._sort_guests()
        result = self.holder.offer(record, now, verify or base.verify, groups=groups, known=known,
                                   beside=lambda: self._new_evidence(record))
        if result.status == "refused":
            if kind not in TYPES and name in self.holder:  # It contradicts the first one and stays as the proof.
                self._keep_evidence(signer_of(record)[0])
            if result.known is not None:
                self._look_at_own(record, verify or base.verify)
            return result
        if result.status == "kept":
            self._after(record)
        if kind == "wwap.node":
            self.meeting.learned(record)
        return result

    def _after(self, record: Record) -> None:
        base = self.base
        if record["type"] in TYPES:
            base.evidence.learn(Evidence(*(((record,) if record["type"] == kind else ()) for kind in TYPES)))
        else:
            self._keep_evidence(signer_of(record)[0])
        self._look_at_own(record, base.verify)
        self._arrived.set()
        self._arrived = asyncio.Event()

    def _look_at_own(self, record: Record, verify: Callable[[Record], Iterable[str]]) -> None:
        if record.get("issuer") != self.base.me or "revision" not in record:
            return
        try:
            verify(record)
        except Refused:
            return
        self.own_ahead(record)

    def _keep_evidence(self, signer: str) -> None:
        """A node lists the evidence of a record that it keeps too (MSH-021). `take` has made room for it."""
        there = self.base.evidence.of([signer])
        for part in PARTS:
            for record in getattr(there, part):
                if digest(record) not in self.holder:
                    self.holder.offer(record, self.base.now(), self.base.verify, evidence=True)

    def _new_evidence(self, record: Record) -> int:
        """The bytes of the evidence for a verified record that are not in the store yet."""
        there = {} if record["type"] in TYPES else self.base.evidence.sizes(signer_of(record)[0])
        return sum(size for name, size in there.items() if name not in self.holder)

    def _place_of(self, record: Record) -> tuple[bool, tuple[str, ...]]:
        """The members `known` and `groups` of a place under a key (MSH-039)."""
        kind = record.get("type")
        if kind == "wwap.node" and isinstance(record.get("at"), list):
            group = addresses.group_of_named(
                [place for place in record["at"] if isinstance(place, dict)], self.meeting.carrier.bindings) \
                if all(isinstance(place, dict) and {"binding", "address"} <= place.keys() for place in record["at"]) \
                else None
            return True, () if group is None else (group,)
        if kind != "wwap.listing" or not isinstance(record.get("nodes"), list):
            return True, ()
        nodes = [node for node in record["nodes"] if isinstance(node, str)]
        groups = [group for node in nodes if (group := self.meeting.proven_group(node)) is not None]
        verified = [node for node in nodes if self.meeting.record_of(node) is not None]
        return nodes_known({"type": kind, "nodes": nodes}, verified), tuple(groups)

    @property
    def room(self) -> int:
        """The bytes that the operator allows, less a part for what has to be taken in any case."""
        return self.shares.store_megabytes * 1_048_576 * 7 // 8

    @property
    def full(self) -> bool:
        """Whether hardly anything new fits, even when all records go that go first. The node says so to its owner."""
        self._sort_guests()
        return self.holder.bytes - self.holder.guest_bytes > self.room

    def room_to_copy(self) -> bool:
        """Begin a new wait on filling up. Count time with room only from when it returns (MSH-037)."""
        room = not self.full
        if room != self.coverage.has_room:
            if room:
                self.coverage.store_has_room(self.base.now())
            else:
                self.coverage.store_full(self.base.now())
            self.base.set_state("coverage", self.coverage.state())
        return room

    def _sort_guests(self) -> None:
        """Records of others without a key in the own region go first when the store needs room (MSH-038).

        Evidence and records of books stay: others rely on them, and the first are needed to check the rest.
        So do the listings of a directory, which holds those of the whole space.
        """
        own, me = self.coverage.own, self.base.me
        stay = _STAY | {"wwap.listing"} if self.directory else _STAY
        if own == self._guests_of:
            return
        self._guests_of = own
        self.holder.set_guests(lambda record, keys: own is not None and record["type"] not in stay
                               and record.get("issuer") != me
                               and not any(own.contains(Region.of(key)) for key in keys))

    def keys_changed(self, identity: str) -> None:
        """Records of this identity whose signer lost the right to them go (MSH-007)."""
        self.holder.check_again(identity, signing.rights(self.base.evidence.known(identity)))

    def tidy(self) -> None:
        """Forget what has expired, while the clock can be trusted (MSH-031)."""
        if self.clock_state.delete:
            self.holder.drop_old(self.base.now())
            if self.base.state("questions"):
                self.base.set_state("questions", self.holder.questions())
            self.base.evidence.tidy(self.base.now())
            if self.mailbox:
                self.mailbox.tidy()

    # Answering

    async def handle(self, operation: str, body: Any, address: str) -> Record:
        """Answer a mesh request from this IP address. Raises `Refused`."""
        now, group = self.base.now(), addresses.address_group("https", address)
        host = addresses.host_of(address)
        self._questions.spend(host, group, now)
        size = size_of(body)
        self._bytes.spend(host, group, now, size)
        check_question(operation, body)
        if self.mailbox:
            self._check_clock()
        if operation == "get":
            reply = self._get(body["name"])
        elif operation == "put":
            reply = await self._put(body, host, group)
        elif operation == "report":
            reply = self.inbox.receive(body, group, now)
        else:
            reply = await self._find(body, host, group)
        self.save()
        out = size_of(reply)
        self.traffic += size + out
        # What was sent counts for the next question. This one was answered in good faith.
        try:
            self._bytes.spend(host, group, now, out)
        except Refused:
            pass
        return reply

    def _get(self, name: str) -> Record:
        record = self.holder.get(name, self.base.now())
        if record is None:
            code = self.holder.choices.get_error(name, self.base.now()) or "NOT_HELD"
            raise Refused(code, "No object is available")
        return {"name": name, "bytes": b64(canonical(record))}

    async def _find(self, body: Record, host: str, group: str) -> Record:
        base = self.base
        question = check(body["record"], "wwap.find")
        check_destination(question, base.mesh, base.me)
        self.clock_state.check_question(question)
        if question["issuer"] is not None:
            self._checks.spend(host, group, base.now(), len(question["signatures"]))
            self.offered(body["evidence"]).verify(question)
        if question["sign"]:
            self._signed.spend(host, group, base.now())
        self.holder.check_find(question, base.now(), delete=self.clock_state.delete)
        mailbox = self.mailbox
        recipient = mailbox.box.recipient(question) if mailbox else None

        def evidence_sizes(record: Record) -> Mapping[str, int]:
            signer = signer_of(record)[0]
            return base.evidence.sizes(signer) if counts_evidence(question, base.me, signer) else {}

        def read() -> Page:
            if mailbox and recipient:
                return mailbox.find(question, delete=self.clock_state.delete)
            return self.holder.page(question, base.now(), evidence_sizes)

        page = read()
        if question["issuer"] is not None:
            base.set_state("questions", self.holder.questions())
            self.inbox.signed(question["issuer"], question["nonce"], base.now())
        if question["wait"] and not page.items and question["region"] is not None:
            arrival = mailbox.events[recipient] if mailbox and recipient else self._arrived
            await self._wait_for_more(question["wait"], host, group, arrival)
            self._check_clock()
            self.clock_state.check_question(question)
            page = read()
        now, meeting = base.now(), self.meeting
        region = region_or_none(question["region"])
        names = [contact.node for contact in meeting.contacts]
        base.draw.shuffle(names)
        self.room_to_copy()
        answer = found(
            question, base.me, format_time(now), items=page.items, following=page.following, more=page.more,
            covers=recipient is None and covers(self.coverage, question, now, directory=self.directory),
            region=self.coverage.own,
            **({"extensions": {"left-out/1": page.left_out}} if page.left_out else {}),
            near=[{"id": item.node, "at": [dict(place) for place in item.at],
                   "region": None if item.region is None else str(item.region)}
                  for item in near(meeting.contacts, region, meeting.reference, names, now) if item.at])
        signers = {signer_of(record)[0] for record in page.records if "signatures" in record}
        if question["sign"]:
            try:
                answer = await self._sign(answer, "mesh")
            except KeysError:
                raise Refused("BUSY", "This node cannot sign now") from None
            signers.add(base.me)
        return {"record": answer, "with": page.records, "evidence": base.evidence.of(signers).body()}

    async def _wait_for_more(self, seconds: int, host: str, group: str, arrival: asyncio.Event) -> None:
        """Hold the question open until something new arrives (MSH-018)."""
        self._waits.begin(host, group)
        try:
            end = self.base.forward() + seconds
            while (left := end - self.base.forward()) > 0:
                try:
                    await asyncio.wait_for(arrival.wait(), left)
                    return
                except asyncio.TimeoutError:
                    continue
        finally:
            self._waits.end(host, group)

    async def _put(self, body: Record, host: str, group: str) -> Record:
        base, results = self.base, []
        offered = self.offered(body["evidence"])

        def verify(record: Record) -> list[str]:
            self._checks.spend(host, group, base.now(), len(record["signatures"]))
            return offered.verify(record)

        for record in body["records"]:
            results.append(self._put_one(record, verify, group))
        names = object_names(body)
        # Files and books are for keepers, and this node is none.
        results += [Result(name, "refused", "NOT_WANTED") for name in names[len(body["records"]):]]
        held, evidence = None, Evidence()
        kept = [result.name for result in results if result.status == "kept"]
        if body["receipt"] and kept and self.clock_state.sign:
            try:
                self._signed.spend(host, group, base.now())
                held = await self._sign(held_set(base.me, kept, base.now()), "mesh")
                evidence = base.evidence.of([base.me])
            except (Refused, KeysError):
                held = None
        return {"results": [result.members() for result in results], "held": held, "evidence": evidence.body()}

    def _put_one(self, record: Record, verify: Callable[[Record], list[str]], group: str) -> Result:
        kind = label(record)[0]
        name = digest(record)
        try:
            if self.mailbox and kind == "wwap.parcel" and record.get("to") != self.base.me:
                require(self.clock_state.delete, "BUSY", "The mailbox clock needs confirmation")
                return Result(name, self.mailbox.deliver(record, group))
            if self.mailbox and kind == "wwap.held" and record.get("state") == "delivered":
                check(record, kind)
                check_period(record, self.base.now())
                verify(record)
                self.mailbox.received(record, delete=self.clock_state.delete)
                return Result(name, "kept")
            if kind == "wwap.parcel" and self.take_parcel is not None:
                return Result(name, self.take_parcel(record, group))
            require(kind in TAKEN, "NOT_WANTED", "This node lists only public records, and none of a book")
        except Refused as refusal:
            return Result(name, "refused", refusal.code)
        result = self.take(record, verify)
        if kind == "wwap.node" and result.status in ("kept", "known"):
            self.meeting.offered(record, group)
        return result

