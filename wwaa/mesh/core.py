"""One node: all its parts together, for a program with its own event loop.

`wwaa.mesh.MeshNode` is the same for ordinary programs. Every method here belongs to the thread
of the event loop.
"""
import asyncio
import json
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from random import Random, SystemRandom
from typing import Any

from ..errors import WWAPError
from ..signing import IdentitySigner, KeysError, Signer, SignerUnreachable, WorkingKeySigner, revoked_from, standing
from ..standard.encoding import canonical, digest, format_time, new_identifier, parse_time, raw_digest
from ..standard.errors import Refused
from ..standard.identity import Evidence
from ..standard.mesh import joining, rules, upkeep
from ..standard.mesh.bundled import entries
from ..standard.mesh.carrying import held_set
from ..standard.mesh.contacts import node_state, read_back_from
from ..standard.mesh.finding import LISTING, wants_only_listings
from ..standard.mesh.forms import check, check_question
from ..standard.mesh.lookup import Lookup
from ..standard.mesh.names import Region, check_topic, key_of, region_or_none
from ..standard.mesh.slots import slot_of
from ..standard.records import Record
from ..store import Clock
from . import packs, words
from .asking import Carrier
from .base import Base, _here, question
from .joining import Choice
from .keeping import Keeping, Shares
from .looking import Findings, Looking, Sought
from .meeting import Meeting
from .memory import Memory
from .owning import _RENEWED, Owning
from .parcels import Parcels
from .working import Working

__all__ = ["Core", "Joined", "MeshError", "Settings"]

_ROOM = 262_144
_KEY_REFUSALS = frozenset({"NOT_AUTHORIZED", "NOT_CURRENT", "IDENTITY_FORKED", "UNSUPPORTED_SUITE"})


class MeshError(WWAPError):
    """The mesh cannot do this now."""

    happened = "The node of the mesh cannot do this now."
    todo = "Look at the status of the node."


@dataclass(frozen=True)
class Settings:
    """What the operator decides. Without addresses the node only asks, and nobody hears of it."""

    at: tuple[Mapping[str, Any], ...] = ()
    """Where others reach this node: locators with `binding`, `address` and `pins`."""
    keeps_records: bool = True
    """Whether a node with addresses keeps records for others and answers for a region."""
    listed: bool = True
    """Whether others may name this node and offer its node record (MSH-008)."""
    directory: bool = False
    """Whether it takes the role `directory`, which keeps the listings of the whole space."""
    roles: tuple[str, ...] = ()
    profiles: tuple[str, ...] = ("wwap:mesh-node/1",)
    log_days: int = 0
    """How long you keep logs of questions. This package writes none."""
    place: str | None = None
    """The country whose law you answer to, or None."""
    mesh: str = rules.PUBLIC_MESH
    shares: Shares = Shares()
    capacity_bits: float | None = None
    """The measured bits in a second of a slow shared link, such as radio."""
    mailboxes: tuple[tuple[str, int], ...] = ()
    """Opt in to storing inline parcels. Each pair names a recipient and its space in bytes (MSH-046)."""

    def __post_init__(self) -> None:
        if self.mailboxes:
            if len(dict(self.mailboxes)) != len(self.mailboxes):
                raise ValueError("Give each mailbox recipient just one byte limit")
            if not any(place["binding"] == "https" for place in self.at):
                raise ValueError("This mailbox needs an HTTPS locator")


@dataclass(frozen=True)
class Joined:
    """What a card, a pack or an address has led to."""

    named: int
    """How many nodes it introduced."""
    reached: int
    """How many of them have answered and proven who they are."""
    status: words.Status
    note: str
    """What to tell the person, in plain sentences."""

    def __bool__(self) -> bool:
        return self.reached > 0


class Core:
    """A node of the mesh. It does nothing until `start`."""

    def __init__(self, signer: Signer, *, memory: Memory, clock: Clock, carrier: Carrier,
                 settings: Settings = Settings(), draw: Random | None = None,
                 forward: Callable[[], float] = time.monotonic,
                 beside: Callable[..., Awaitable[Any]] = _here, copies_made: int = 0):
        """`copies_made` counts how often the files of the agent were taken back from a copy."""
        self.signer, self.settings = signer, settings
        self.base = base = Base(signer.identity, memory=memory, clock=clock, draw=draw or SystemRandom(),
                                mesh=settings.mesh, forward=forward, beside=beside)
        self._watch = upkeep.ClockWatch(_instant(base.state("last")), base.now(), forward())
        region = self._region_now()
        self.meeting = Meeting(base, carrier, region)
        if (saved := base.state("coverage")) is not None:
            self.coverage = upkeep.Coverage.resume(region, saved)
        else:
            # Older stores remember the gaps but have no separate clock for each one.
            last = max((contact.answered for contact in self.meeting.contacts), default=None)
            gaps = base.state("held_back")
            self.coverage = upkeep.Coverage(region, last, held_back=None if gaps is None else
                                            [Region.parse(text) for text in gaps])
        self.keeping = Keeping(base, self.meeting, self.coverage, self._sign, settings.shares,
                               directory=settings.directory, mailboxes=dict(settings.mailboxes),
                               check_clock=self._look_at_clock)
        base.evidence.changed = self.keeping.keys_changed
        base.evidence.needed = self._is_needed
        self._key_problem: str | None = None
        self._init_evidence()
        self.owning = Owning(base, self.keeping, self._sign)
        self.looking = Looking(base, self.meeting, self.keeping)
        self.looking.region_answered = self._region_answered
        self.working = Working(base, self.meeting, self.looking, self.keeping, self.owning,
                               capacity_bits=settings.capacity_bits)
        self.working.first_region_pending = lambda: self.first_region_pending
        self.parcels = Parcels(base, self.meeting, self.looking, check_clock=self._look_at_clock)
        self.keeping.take_parcel = self.parcels.take
        self.keeping.own_ahead = self._own_ahead
        self.working.before_action = self._look_at_clock
        self.working.set_region = self._set_region
        self.working.hand_over = self.parcels.hand_over
        self.working.parcels_wait = lambda: self.parcels.waiting
        self.working.renew = self._refresh_own
        self.meeting.answered.append(self._contact_answered)
        self.on = False
        self._run: asyncio.Task[None] | None = None
        self._refresh: asyncio.Task[None] | None = None
        self._refresh_again = False
        self._publishing: str | None = None
        self._reached: datetime | None = None
        self._since = base.now()
        if base.state("copies_made", copies_made) != copies_made:
            self._from_a_copy()
        base.set_state("copies_made", copies_made)

    # Signing, MSH-031 and MSH-064

    def _init_evidence(self) -> None:
        # Runs after Keeping restores from disk so newer own evidence is not overwritten.
        try:
            evidence = self.signer.evidence()
        except KeysError as error:
            self._key_problem = _key_message(error)
            return
        for refusal in self.base.evidence.learn(evidence).values():
            raise refusal

    def _learn_evidence(self, evidence: Evidence) -> None:
        faults = self.base.evidence.learn(evidence)
        if faults:
            self._key_problem = _key_message(next(iter(faults.values())))
            return
        if self.base.me not in self.base.evidence:
            return
        own = self.base.evidence.of([self.base.me])
        added = False
        for record in (*own.identity_records, *own.delegations, *own.revocations):
            if digest(record) not in self.keeping.holder:
                self.keeping.take(record)
                added = True
        if added:
            self.keeping.remember()
            self.base.flush()

    def _sync_evidence(self) -> Evidence | None:
        try:
            evidence = self.signer.evidence()
        except (KeysError, Refused) as error:
            self._key_problem = _key_message(error)
            return None
        self._learn_evidence(evidence)
        return evidence

    async def _sync_evidence_async(self) -> Evidence | None:
        try:
            evidence = await self.base.beside(self.signer.evidence)
        except (KeysError, Refused) as error:
            self._key_problem = _key_message(error)
            return None
        self._learn_evidence(evidence)
        return evidence

    def _raw_signer(self) -> Signer:
        return getattr(self.signer, "current", self.signer)

    def _is_closed(self) -> bool:
        raw = self._raw_signer()
        return isinstance(raw, (WorkingKeySigner, IdentitySigner)) and not raw.key_ids

    def _can_sign(self, purpose: str, evidence: Evidence | None) -> bool:
        if not self.may_sign or evidence is None or self._is_closed():
            return False
        known = self.base.evidence.known(self.base.me)
        state = known.states.get(self.base.me)
        if state is None or state.fork is not None or state.ended_by is not None:
            return False
        at = self.base.now()
        if any(purpose in item["purposes"] and standing(item, known, at) is None
               and revoked_from(item, known) is None for item in evidence.delegations):
            return True
        raw = self._raw_signer()
        return isinstance(raw, IdentitySigner) and len(set(raw.key_ids) & set(state.key_ids)) >= state.threshold

    def _needed_purposes(self) -> tuple[str, ...]:
        purposes: set[str] = set()
        if self.settings.at:
            purposes.add("mesh")
        for record in self.owning.records:
            if record["type"] in _RENEWED:
                purposes.add(entries("record-types")[record["type"]]["purpose"])
        return tuple(sorted(purposes))

    def _check_key_problem(self, evidence: Evidence | None) -> str | None:
        if evidence is None:
            return self._key_problem
        if self._is_closed():
            return _CLOSED_KEY
        if self.may_sign and any(not self._can_sign(purpose, evidence) for purpose in self._needed_purposes()):
            return _MISSING_KEY
        return None

    async def _refresh_own(self, *, publish: bool = False) -> None:
        """Learn own evidence and renew records whose key ends. Start is what publishes the node record."""
        evidence = await self._sync_evidence_async()
        self._key_problem = self._check_key_problem(evidence)
        if not self.may_sign or evidence is None:
            return
        if publish and self.settings.at and self._can_sign("mesh", evidence):
            try:
                await self._publish_node()
            except (KeysError, Refused):
                pass
        await self.owning.renew(lambda purpose: self._can_sign(purpose, evidence))

    async def keys_changed(self) -> None:
        """Learn new own evidence and renew own records whose signing key ended or is going to end."""
        if not self.on:
            await self._sync_evidence_async()
            return
        await self._refresh_own()

    def schedule_keys_changed(self) -> None:
        """Schedule a key check on the event loop of this node."""
        self._refresh_again = True
        if self._refresh is None or self._refresh.done():
            self._refresh = asyncio.ensure_future(self._run_refresh())

    async def _run_refresh(self) -> None:
        while self._refresh_again:
            self._refresh_again = False
            await self.keys_changed()

    @property
    def may_sign(self) -> bool:
        return self.keeping.clock_state.sign and not self.base.state("ahead")

    async def _sign(self, record: Record, purpose: str) -> Record:
        if not self.may_sign:
            raise Refused("BUSY", "This node signs nothing until its operator has looked at a warning")

        def sign_now() -> tuple[Evidence, Record | Exception]:
            if hasattr(self.signer, "sign_with_evidence"):
                return self.signer.sign_with_evidence(record, purpose)
            evidence = self.signer.evidence()
            try:
                return evidence, self.signer.sign(record, purpose)
            except (KeysError, Refused) as error:
                return evidence, error

        try:
            evidence, result = await self.base.beside(sign_now)
        except KeysError as error:
            self._key_problem = _key_message(error)
            raise
        self._learn_evidence(evidence)
        if isinstance(result, KeysError):
            self._key_problem = _key_message(result)
            raise result
        if isinstance(result, Refused):
            if result.code in _KEY_REFUSALS:
                self._key_problem = _key_message(result)
                raise KeysError(result.detail or _MISSING_KEY,
                                "Renew or unlock a working key for the mesh.") from result
            raise result
        self._key_problem = None
        return result

    def _contact_answered(self, node: str, asked: Record | None, found: Record | None) -> None:
        now = self.base.now()

        def live(source: str) -> bool:
            contact = self.meeting.contacts.get(source)
            return contact is not None and contact.live(now)

        if asked is not None and found is not None and found["covers"] and not wants_only_listings(asked):
            # Only Working knows when every page and kind is here.
            self.coverage.copied(Region.parse(asked["region"]), node, more=True, at=now, live=live)
        else:
            self.coverage.contact(now, live=live)
        if self.coverage.copy_due:
            # The first reply after a long absence can itself be a copy page.
            self.working.remember_coverage()
        if found is not None and node in self.meeting.as_of:
            as_of, forward = self.meeting.as_of[node]
            self._watch.heard_from(node, as_of, now, forward)

    def _look_at_clock(self, *, confirm: bool = False) -> None:
        now, forward = self.base.now(), self.base.forward()
        in_doubt = self._watch.in_doubt
        if confirm:
            # The operator may just have corrected the clock since the last status.
            self._watch.look(now, forward)
            self._watch.confirm()
        self.keeping.clock_state = self._watch.look(now, forward)
        self.base.set_state("last", format_time(self._watch.stored))
        if confirm or (in_doubt and not self._watch.in_doubt):
            self._clock_confirmed(self._watch.stored)

    def _clock_confirmed(self, now: datetime) -> None:
        """A recent majority or the operator confirmed this time (MSH-031)."""
        self.meeting.confirm_clock(now)
        self.owning.confirm_clock(now)
        self.working.remember_slot_waits(now)
        self._since = min(self._since, now)
        if self._reached is not None:
            self._reached = min(self._reached, now)
        self.base.flush()

    def confirm_clock(self) -> None:
        """The operator has checked the clock of this computer (MSH-031)."""
        self._look_at_clock(confirm=True)

    def _own_ahead(self, record: Record) -> None:
        """Somebody shows a newer own record than this node remembers (MSH-064)."""
        if digest(record) == self._publishing:
            return
        slot = slot_of(record)
        if slot is None or not self.owning.ahead(record):
            return
        ahead = self.base.state("ahead", {})
        name = canonical(list(slot)).decode()
        if int(record["revision"]) <= int(ahead.get(name, 0)):
            return
        self.base.set_state("ahead", {**ahead, name: record["revision"]})
        if not ahead:
            self._from_a_copy()

    def _from_a_copy(self) -> None:
        self.coverage.hold_back_all(self.base.now())
        self.working.remember_coverage()
        self.keeping.new_order()

    def confirm_only_copy(self) -> None:
        """The operator has made sure that no second copy of this node runs (MSH-064)."""
        ahead = self.base.state("ahead", {})
        self.owning.accept_ahead({tuple(json.loads(name)): int(revision) for name, revision in ahead.items()})
        self.base.set_state("ahead", {})
        self.base.flush()

    # On and off

    async def start(self, *, with_machine: bool = False) -> None:
        """Switch the node on. `with_machine` says that the computer or its network has just come back."""
        if self.on:
            return
        self.on, self._since = True, self.base.now()
        # Local renewal and signing can use the wait before the first attempt.
        if with_machine:
            self.meeting.attempts.first_after(joining.first_attempt_wait(self.base.draw.random()))
        self._look_at_clock()
        self._hold_own()
        await self._refresh_own(publish=True)
        self.base.flush()
        self._run = asyncio.ensure_future(self.working.run())

    async def stop(self) -> None:
        """Stop at once, and keep everything for the next start."""
        self.on = False
        refresh, self._refresh = self._refresh, None
        self._refresh_again = False
        if refresh is not None:
            refresh.cancel()
            await asyncio.wait({refresh})
        run, self._run = self._run, None
        if run is not None:
            run.cancel()
            await asyncio.wait({run})
        await self.working.stop()
        self.meeting.attempts.stop()

    async def network_returned(self) -> None:
        """The network of this computer was gone or is another one now (MSH-028, MSH-058)."""
        self.working.forget_positions()
        contacts = self.meeting.contacts
        if self._run is not None or len(contacts) or contacts.former:
            self.meeting.attempts.first_after(joining.first_attempt_wait(self.base.draw.random()))
        if self._run is not None:
            run = self._run
            run.cancel()
            await asyncio.wait({run})
            if self._run is run:
                self._run = asyncio.ensure_future(self.working.run())

    async def leave(self, seconds: float = rules.LEAVING_WITHIN) -> bytes | None:
        """Withdraw every own record, tell the others for up to 60 seconds, and stop (MSH-053).

        Returns a pack with the withdrawals that could not be finished, or None. Anybody can
        offer them later.
        """
        run, self._run = self._run, None
        if run is not None:
            run.cancel()
            await asyncio.wait({run})
        left: list[Record] = []
        if self.may_sign:
            for record in self.owning.records:
                slot = slot_of(record)
                if slot is not None:
                    await self.owning.withdraw(slot)
            left = [record for record in self.owning.records if record.get("withdrawn")]
        if len(self.meeting.contacts) and left:
            try:
                await asyncio.wait_for(self._say_goodbye(), seconds)
            except asyncio.TimeoutError:
                pass
        unfinished = [record for record in left if self.owning.copies(record) < rules.COPIES
                      and any(self.owning.keys.changed(key) for key in self.owning.keys.of(slot_of(record)))]
        pack = await packs.pack_of(unfinished, self.base, self._sign) if unfinished else None
        await self.stop()
        return pack

    async def _say_goodbye(self) -> None:
        for key in [key for record in self.owning.records if record.get("withdrawn")
                    for key in self.owning.keys.every(slot_of(record))]:
            await self.working.publish_key(key, True)

    # The own node record and region, MSH-008, MSH-038

    def _region_now(self) -> Region | None:
        """The chosen region, or None while the choice is open or when the node keeps nothing for others."""
        return region_or_none(self.base.state("region")) if self._keeps_a_region else None

    @property
    def _keeps_a_region(self) -> bool:
        return bool(self.settings.at) and self.settings.keeps_records

    @property
    def first_region_pending(self) -> bool:
        """Whether the first answered lookup of the own `id` key still has to choose the region."""
        return self._keeps_a_region and region_or_none(self.base.state("region")) is None

    async def _region_answered(self, lookup: Lookup) -> None:
        if not self.first_region_pending or not lookup.answers:
            return
        known: dict[str, Region | None] = {}
        for nodes in (self.meeting.candidates, lookup.named, self.meeting.contacts):
            for named in nodes:
                if named.node != self.base.me:
                    known[named.node] = named.region
        for node in known:
            if (record := self.meeting.records.get(node)) is not None:
                known[node] = region_or_none(record["region"])
        known.pop(self.base.me, None)
        region = upkeep.first_region(len(known), known.values(), key_of("id", new_identifier()))
        await self._set_region(region)

    async def _set_region(self, region: Region) -> None:
        self.base.set_state("region", str(region))
        self.coverage.region_changed(region, self.base.now())
        self.keeping.room_to_copy()
        self.working.remember_coverage()
        self.base.flush()
        self.meeting.region_changed(region)
        await self._publish_node()

    def _node_members(self) -> dict[str, Any]:
        settings = self.settings
        roles = {*settings.roles, *(("directory",) if settings.directory else ())}
        if settings.mailboxes:
            roles.add("mailbox")
        profiles = {*settings.profiles, *(("wwap:directory/1",) if settings.directory else ())}
        return {"issuer": self.base.me, "mesh": settings.mesh, "at": [dict(place) for place in settings.at],
                "region": None if self.coverage.own is None else str(self.coverage.own), "listed": settings.listed,
                "roles": sorted(roles), "profiles": sorted(profiles), "log_days": settings.log_days,
                "place": settings.place, "withdrawn": False}

    async def _publish_node(self) -> None:
        if not self.settings.at or not self.may_sign:
            return
        wait = await self.owning.publish_node(self._node_members())
        if wait > 0 and self.on:
            asyncio.get_running_loop().call_later(wait, lambda: asyncio.ensure_future(self._publish_node()))

    async def move(self, at: Sequence[Mapping[str, Any]]) -> None:
        """The node has other addresses now. They are published at most once in 600 seconds (MSH-035)."""
        self.settings = Settings(**{**vars(self.settings), "at": tuple(at)})
        await self._publish_node()

    def _hold_own(self) -> None:
        """A node holds its own evidence and node record, whatever its region is (MSH-017)."""
        own = self.base.evidence.of([self.base.me])
        for record in (*own.identity_records, *own.delegations, *own.revocations, *self.owning.records):
            self.keeping.take(record)
        self.keeping.remember()

    def _is_needed(self, identity: str) -> bool:
        return identity == self.base.me or self.meeting.contacts.get(identity) is not None \
            or self.keeping.holder.lists(key_of("id", identity))

    # Introductions, MSH-025

    async def join(self, card: bytes | str) -> Joined:
        """Accept a card or a pack from a person. Its nodes are tried at once."""
        raw = card.encode() if isinstance(card, str) else bytes(card)
        if raw.startswith(b"WWAP"):
            report = self.read_pack(raw)
            named = [peer for text in report.cards for peer in joining.read_card(text, self.base.mesh)["peers"]]
            nodes = {peer["id"]: peer["at"] for peer in named}
            for name in report.nodes:
                record = self.meeting.record_of(name)
                if record is not None and record["at"]:
                    nodes.setdefault(name, [{"binding": place["binding"], "address": place["address"]}
                                            for place in record["at"]])
            return await self._introduce(f"pack {raw_digest(raw)}", nodes)
        card_record = joining.read_card(raw, self.base.mesh)
        self.working.card()
        return await self._introduce(f"card {digest(card_record)}",
                                     {peer["id"]: peer["at"] for peer in card_record["peers"]})

    async def add(self, node: str, address: str, binding: str = "https") -> Joined:
        """Enter the name and the address of a node by hand."""
        return await self._introduce(f"entry {raw_digest(f'{node} {binding} {address}'.encode())}",
                                     {node: [{"binding": binding, "address": address}]})

    async def _introduce(self, source: str, nodes: Mapping[str, Sequence[Mapping[str, Any]]]) -> Joined:
        nodes = {node: at for node, at in nodes.items() if node != self.base.me}
        for node, at in nodes.items():
            self.meeting.introduce(node, at, source)
        self.base.flush()
        await self.start()
        reached = await asyncio.gather(*(self._try(node, at, source) for node, at in nodes.items()))
        self.meeting.remember()
        self.base.flush()
        now = self.status()
        note = [words.card_note(list(nodes))]
        if not any(reached):
            note.append("None of its nodes answers now. This node goes on trying them for a day.")
        if len(self._sources()) < rules.JOINED_SOURCES:
            note.append(words.SECOND_CARD)
        return Joined(len(nodes), sum(reached), now, " ".join(note))

    async def _try(self, node: str, at: Sequence[Mapping[str, Any]], source: str) -> bool:
        contact = self.meeting.contacts.get(node)
        if contact is not None and contact.live(self.base.now()) and not self.meeting.other_addresses(node, contact.at):
            return True
        return await self.meeting.meet(Choice(node, tuple(at), frozenset({source})))

    def card(self) -> bytes:
        """A card with this node and the nodes that it knows longest, to hand to a person."""
        try:
            return packs.card_of(self.meeting, self.owning.node_record)
        except ValueError as error:
            raise MeshError("There is nobody to put on a card yet.",
                            "Give this node an address, or wait until it is linked.") from error

    # Packs, MSH-049

    def read_pack(self, raw: bytes) -> packs.PackReport:
        """Take over the records of a pack. Whoever made it, each record is checked as if from the network."""
        report = packs.read_pack(raw, self.keeping)
        for parcel in report.parcels:
            if parcel.get("to") == self.base.me:
                self.parcels.take(parcel, "")
        self.keeping.remember()
        self.base.flush()
        return report

    async def write_pack(self, records: Sequence[Record] | None = None) -> bytes:
        """A pack to hand to somebody. Without records, it is one with which they can join the network."""
        if records is not None:
            return await packs.pack_of(records, self.base, self._sign)
        return await packs.joining_pack(self.meeting, self.owning.node_record, self._sign)

    async def report(self, node: str, report: Record, *, identify: bool = False) -> Record:
        """A report has no sender identity. Only an issuer objecting may prove who it is."""
        check_question("report", report)
        proof = None
        if identify:
            if report["class"] != "objection":
                raise ValueError("Only an objection may identify its sender")
            asked = dict(question(self.base, None), issuer=self.base.me, audience=node, nonce=report["report_id"])
            signed = await self._sign(asked, "ask")
            proof = {"record": signed, "evidence": self.base.evidence.of({self.base.me}).body()}
        reply = await self.meeting.report(node, report, proof)
        if report["class"] == "objection" and reply["state"] == "kept":
            self.working.objection_kept(node, report["about"])
        return reply

    async def collect_parcel(self, mailbox: str, *, wait: int = 0) -> str | None:
        """Ask one known mailbox. Store a new frame before confirming it, even across a lost reply."""
        if type(wait) is not int or not 0 <= wait <= 50:
            raise ValueError("A mailbox wait is between 0 and 50 seconds")
        node = self.meeting.record_of(mailbox)
        if node is None or "mailbox" not in node["roles"] or not any(
                p["binding"] == "https" and p["pins"] for p in node["at"]):
            raise MeshError("No pinned mailbox is known for this identity.", "Join the mailbox by its card first.")
        self._look_at_clock()
        base = self.base
        asked = question(base, Region.of(key_of("to", base.me)), ("wwap.parcel",),
                         limit=1, room=1_048_576, wait=wait, sign=True)
        asked.update(issuer=base.me, audience=mailbox)
        answer = await self.meeting.talk(mailbox, await self._sign(asked, "ask"))
        group = self.meeting.proven_group(mailbox)
        if answer is None or group is None:
            raise MeshError("No verified mailbox answer arrived.", "Ask again with a fresh question.")
        if not answer.records:
            if answer.names:
                raise MeshError("The mailbox listed a parcel without a current frame.",
                                "Retry with a fresh question. This node takes only inline frames.")
            return None
        parcel = answer.records[0]
        name = digest(parcel)
        status = self.parcels.take(parcel, group)
        base.flush()
        # A duplicate can mean the previous confirmation was lost. Acknowledge it again.
        self._look_at_clock()
        receipt = await self._sign(held_set(base.me, [name], base.now(), state="delivered"), "mesh")
        await self.meeting.put(mailbox, {"records": [receipt], "objects": [], "receipt": False,
                                         "evidence": base.evidence.of([base.me]).body()}, private=True)
        return name if status == "kept" else None

    # Looking things up

    async def find(self, topic: str, *, wanted: int = 16, only: Mapping[str, Any] | None = None) -> Findings:
        """Listings under a topic, such as `/ops/cryo`. `only` is a filter of MSH-040."""
        check_topic(topic)
        return await self.looking.find(Sought(key_of("topic", topic), types=(LISTING,), room=_ROOM, filter=only,
                                              wanted=wanted))

    async def look_up(self, kind: str, value: str, types: Sequence[str] = (), *, bits: int = rules.MAX_BITS
                      ) -> Findings:
        """The records under one key: `id` with an identity, `object` with a digest, or `topic`."""
        return await self.looking.find(Sought(key_of(kind, value), types=tuple(sorted(types)), room=_ROOM, bits=bits))

    async def find_node(self, identity: str) -> Record | None:
        """The newest `wwap.node` record of an identity that the mesh shows."""
        found = await self.looking.find(Sought(
            key_of("id", identity), types=("wwap.node",), room=_ROOM,
            fits=lambda record: record["issuer"] == identity))
        return found.records[0] if found.records else None

    # Publishing

    async def offer(self, listing_id: str, *, topics: Sequence[str], title: str, summary: str = "",
                    kind: str = "answer", **members: Any) -> Record:
        """Publish or change a listing (MSH-010). Every other member has a sensible value."""
        self._may_publish()
        listing = {
            "issuer": self.base.me, "listing_id": listing_id, "topics": sorted(set(topics)), "kind": kind,
            "title": title, "summary": summary, "nodes": [self.base.me], "manifest": None, "price": None, "payment": [],
            "availability": "open", "languages": [], "places": [], "evidence": [], "facts": {}, "withdrawn": False,
            **members}
        return await self.owning.publish(LISTING, listing)

    async def withdraw(self, listing_id: str) -> Record | None:
        """Withdraw a listing. The withdrawal goes to everybody who had it."""
        self._may_publish()
        return await self.owning.withdraw((LISTING, self.base.me, listing_id))

    async def publish(self, record: Record) -> None:
        """Publish a public record that the agent has signed, such as a notice or a sealing key."""
        kind = record.get("type", "")
        check(record, kind)
        await self._sync_evidence_async()
        self.base.verify(record)
        name = digest(record)
        held = self.keeping.holder.get(name, self.base.now())
        if held is not None and held != record:
            self.keeping.holder.remove(name)
        self._publishing = name
        try:
            result = self.keeping.take(record)
        finally:
            self._publishing = None
        if result.status == "refused":
            raise MeshError(f"The record is not one that can be published: {result.code}.", "Correct it.",
                            code=result.code)
        await self.owning.publish_signed(record)

    def _may_publish(self) -> None:
        if not self.may_sign:
            raise MeshError("The node signs nothing until you have looked at a warning.",
                            "Read node.status(), and confirm the clock or that there is only one copy.")

    # What the operator sees, MSH-027 and MSH-053

    def _sources(self) -> tuple[str, ...]:
        return tuple(sorted({source for contact in self.meeting.contacts for source in contact.sources}))

    def reached(self) -> None:
        """Another node has asked this one something at its own address."""
        self._reached = self.base.now()

    def status(self) -> words.Status:
        now, base, holder = self.base.now(), self.base, self.keeping.holder
        self._look_at_clock()
        evidence = self._sync_evidence()
        self._key_problem = self._check_key_problem(evidence)
        state = node_state(self.on, self.meeting.contacts, self.owning.node_record is not None,
                           read_back_from(self.owning.read_back, now), now)
        clock = self.keeping.clock_state
        alone_for = now - max(self._since, self._reached or self._since)
        return words.Status(
            state=state.state, reasons=state.reasons, contacts=self.meeting.live(), known=len(self.meeting.contacts),
            waiting=len(self.meeting.candidates), sources=self._sources(),
            region=None if self.coverage.own is None else str(self.coverage.own), records=len(holder),
            stored_bytes=holder.bytes, asked_bytes=self.working.moved, answered_bytes=self.keeping.traffic,
            held=holder.counts, as_of=now,
            warnings=words.warnings(
                clock_wrong=clock.tell, may_sign=clock.sign, second_copy=bool(base.state("ahead")),
                full=self.keeping.full,
                unreached=self.on and bool(self.settings.at) and self.meeting.live() > 0
                and alone_for >= timedelta(days=1),
                key_problem=self._key_problem, re_publish=self.owning.ending_signed()))

    # Answering

    async def handle(self, operation: str, body: Any, address: str) -> Record:
        """Answer a mesh request from the IP address `address`, or raise `Refused`."""
        if not self.on:
            raise Refused("BUSY", "This node is switched off")
        self.reached()
        return await self.keeping.handle(operation, body, address)


_CLOSED_KEY = ("The signing key of this agent is closed, so the node cannot sign its records "
               "until a key is open again.")
_MISSING_KEY = ("This agent has no usable working key for the mesh, so the node cannot sign its records "
                "until it gets one.")
_UNREACHABLE_KEY = ("The signer of this agent does not answer, so the node cannot sign its records "
                    "until it can be reached again.")


def _key_message(error: Exception) -> str:
    if isinstance(error, SignerUnreachable):
        return _UNREACHABLE_KEY
    if isinstance(error, KeysError) and "closed" in error.what_happened.lower():
        return _CLOSED_KEY
    return _MISSING_KEY


def _instant(text: str | None) -> datetime | None:
    return None if text is None else parse_time(text)

