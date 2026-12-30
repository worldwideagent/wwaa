"""The records that a node issues itself: new revisions, their copies, withdrawals (MSH-006, MSH-007, MSH-035, MSH-064)."""
import asyncio
import json
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timedelta
from typing import Any

from ..signing import KeysError, revoked_from, standing
from ..standard import suites
from ..standard.encoding import canonical, digest, format_time, parse_time
from ..standard.errors import Refused
from ..standard.identity import Known
from ..standard.mesh import publishing, rules
from ..standard.mesh.bundled import entries
from ..standard.mesh.forms import build
from ..standard.mesh.slots import Slot, next_revision, slot_of
from ..standard.records import Record
from .base import Base
from .evidence import TYPES
from .keeping import Keeping
from .memory import OWN, PUBLISHED

__all__ = ["Owning"]

_LIFE = timedelta(seconds=rules.RECORD_LIFE)
_MOST_NAMES = 4_096


class Owning:
    """The own records of a node, and who keeps copies of them."""

    def __init__(self, base: Base, keeping: Keeping, sign: Callable[[Record, str], Awaitable[Record]]):
        self.base, self.keeping, self._sign = base, keeping, sign
        self.keys = publishing.OwnRecords()
        self.offers: dict[Slot, publishing.Offers] = {}
        self.changed: list[Callable[[Slot], Any]] = []
        """These are called when a record changed that has to go out at once."""
        self.read_back: dict[str, datetime] = {
            node: parse_time(at) for node, at in base.state("read_back", {}).items()}
        """When each covering node returned the own node record last (MSH-027)."""
        self._records: dict[Slot, Record] = {}
        self._highest: dict[Slot, int] = {}
        self._again: dict[Slot, datetime] = {}
        self._address_changed: datetime | None = None
        self._names: dict[str, None] = {}
        self._turn = asyncio.Lock()
        self._renewing = asyncio.Lock()
        for name, row in base.memory.read(OWN):
            slot = tuple(json.loads(name))
            self._highest[slot] = row["highest"]
            if row["record"] is not None:
                self._hold(slot, row["record"], row["before"])
        for name, row in base.memory.read(PUBLISHED):
            slot = tuple(json.loads(name))
            if slot in self._records and digest(self._records[slot]) == row["name"]:
                self.offers[slot] = publishing.Offers(row["offers"])
                self.keys.restore(slot, row["keys"])

    def remember_publication(self, slot: Slot) -> None:
        """Only for the revision whose name is in the row. New revisions start afresh."""
        self.base.keep(PUBLISHED, _name(slot), {
            "name": digest(self._records[slot]), "offers": self.offers[slot].rows(), "keys": self.keys.state(slot),
        })

    def _hold(self, slot: Slot, record: Record, before: Record | None) -> None:
        self._records[slot] = record
        self.offers[slot] = publishing.Offers()
        self._again[slot] = datetime.max
        if record["type"] in _RENEWED and record.get("expires_at"):
            known = self.base.evidence.known(self.base.me)
            signers = {sig["key_id"] for sig in record.get("signatures", ()) if suites.supports(sig["suite"])}
            state = known.states.get(self.base.me)
            end = None
            if state and len(signers.intersection(state.key_ids)) < state.threshold:
                purpose = entries("record-types")[record["type"]]["purpose"]
                end = max((parse_time(grant["expires_at"]) for grant in known.delegations
                           if grant["identity"] == self.base.me and grant["key"]["key_id"] in signers
                           and purpose in grant["purposes"]), default=None)
            self._again[slot] = publishing.sign_again_at(record, self.base.draw.random(), end)
        self.keys.publish(record, before)

    @property
    def records(self) -> list[Record]:
        """The present revision of each own record, withdrawals too."""
        return list(self._records.values())

    def get(self, slot: Slot) -> Record | None:
        return self._records.get(slot)

    @property
    def node_slot(self) -> Slot:
        return "wwap.node", self.base.me

    @property
    def node_record(self) -> Record | None:
        """The own `wwap.node` record, while it counts."""
        record = self._records.get(self.node_slot)
        if record is None or record["withdrawn"] or self.base.now() >= parse_time(record["expires_at"]):
            return None
        return record

    # New revisions

    async def publish(self, kind: str, members: Mapping[str, Any], *, at_once: bool = True) -> Record:
        """Sign and store the next revision of a record, and let its copies follow.

        `members` are all but the revision and the period. A changed record starts one action
        of the timer at once, unless `at_once` is false.
        """
        async with self._turn:
            return await self._next(kind, members, at_once)

    async def _next(self, kind: str, members: Mapping[str, Any], at_once: bool) -> Record:
        slot = _slot(kind, members)
        while (revision := next_revision(self.base.now(), self._highest.get(slot, 0))) is None:
            # One revision for each second (MSH-006).
            await asyncio.sleep(1 - self.base.now().microsecond / 1e6)
            if self._highest[slot] > self.base.now().timestamp() + rules.CLOCK_JUMP:
                raise ValueError("The clock is earlier than the last revision of this record")
        now = self.base.now()
        record = build(kind, **{**members, "revision": str(revision), "issued_at": format_time(now),
                                "expires_at": format_time(now + _LIFE)})
        return self._store(slot, await self._sign(record, entries("record-types")[kind]["purpose"]), at_once)

    def _store(self, slot: Slot, record: Record, at_once: bool) -> Record:
        before = self._records.get(slot)
        self._highest[slot] = max(self._highest.get(slot, 0), int(record.get("revision", 0)))
        self.base.keep(OWN, _name(slot), {"record": record, "before": before, "highest": self._highest[slot]})
        self._hold(slot, record, before)
        self.base.keep(PUBLISHED, _name(slot), None)
        self.keeping.take(record)
        self.keeping.remember()
        self.base.flush()
        if at_once:
            for tell in self.changed:
                tell(slot)
        return record

    async def publish_signed(self, record: Record) -> None:
        """Take over a public record that the agent has signed itself. Only the agent can make its next revision."""
        self._store(slot_of(record) or (record["type"], digest(record)), record, True)

    async def withdraw(self, slot: Slot) -> Record | None:
        """Withdraw a record. Its withdrawal is published like a new revision (MSH-007)."""
        async with self._turn:
            record = self._records.get(slot)
            if record is None or record.get("withdrawn") or "revision" not in record:
                return record
            return await self._next(record["type"], _withdrawn(record), True)

    def key_ending(self, record: Record, known: Known, at: datetime) -> bool:
        """Whether this own record rests on a key that has ended or has a revocation (MSH-007)."""
        state = known.states.get(self.base.me)
        if state is None or state.fork is not None or state.ended_by is not None:
            return False
        signers = {item["key_id"] for item in record.get("signatures", ()) if suites.supports(item["suite"])}
        if len(signers.intersection(state.key_ids)) >= state.threshold:
            return False
        entry = entries("record-types").get(record["type"])
        purpose = None if entry is None else entry["purpose"]
        if purpose is None:
            return True
        return not any(
            item["identity"] == self.base.me and item["key"]["key_id"] in signers and purpose in item["purposes"]
            and standing(item, known, at) is None and revoked_from(item, known) is None
            for item in known.delegations)

    def ending_signed(self) -> tuple[str, ...]:
        """Types of agent-signed records whose signing key ended or is going to end."""
        now, known = self.base.now(), self.base.evidence.known(self.base.me)
        return tuple(sorted({
            record["type"] for record in self._records.values()
            if record["type"] not in _RENEWED and record["type"] not in TYPES
            and self.key_ending(record, known, now)}))

    async def renew(self, may_sign: Callable[[str], bool] = lambda purpose: True) -> None:
        """Sign the next revision of each record whose time came or whose key ends, and forget expired ones."""
        async with self._renewing:
            now = self.base.now()
            known = self.base.evidence.known(self.base.me)
            for slot, record in list(self._records.items()):
                if "expires_at" in record and now >= parse_time(record["expires_at"]):
                    self._forget(slot)
                    continue
                if record["type"] not in _RENEWED:
                    continue
                key_ends = self.key_ending(record, known, now)
                if not key_ends and (record.get("withdrawn") or now < self._again[slot]):
                    continue
                purpose = entries("record-types")[record["type"]]["purpose"]
                if not may_sign(purpose):
                    continue
                try:
                    async with self._turn:
                        if self._records.get(slot) is not record:
                            continue
                        await self._next(record["type"], _members(record), at_once=key_ends)
                except (KeysError, Refused):
                    continue

    def _forget(self, slot: Slot) -> None:
        self._records.pop(slot)
        self.offers.pop(slot, None)
        self.base.keep(PUBLISHED, _name(slot), None)
        self.keys.forget(slot)
        # The highest revision stays, so that a new record of this slot is not older than what others remember.
        self.base.keep(OWN, _name(slot), {"record": None, "before": None, "highest": self._highest[slot]})

    # The node record

    async def publish_node(self, members: Mapping[str, Any]) -> float:
        """Publish the node record with these members when something in it changed (MSH-008).

        Returns 0, or the seconds until a new address may be published (MSH-035).
        """
        async with self._turn:  # two callers with the same change make one revision
            before = self.node_record
            old = {} if before is None else _members(before)
            if old == members:
                return 0.0
            moves = before is not None and [place["address"] for place in old["at"]] != [
                place["address"] for place in members["at"]]
            if moves:
                wait = publishing.address_wait(self._address_changed or parse_time(before["issued_at"]),
                                               self.base.now())
                if wait > 0:
                    return wait
                self._address_changed = self.base.now()
            await self._next("wwap.node", members, at_once=True)
        return 0.0

    # What others showed

    def returned(self, node: str) -> None:
        """A covering node returned the present node record."""
        now = self.base.now()
        day = timedelta(seconds=rules.JOINED_READ_BACK_WITHIN)
        self.read_back = {name: at for name, at in self.read_back.items() if now - at < day} | {node: now}
        self._save_read_back()

    def confirm_clock(self, at: datetime) -> None:
        self.read_back = {node: min(when, at) for node, when in self.read_back.items()}
        self._save_read_back()

    def _save_read_back(self) -> None:
        self.base.set_state("read_back", {name: format_time(at) for name, at in self.read_back.items()})

    def is_strange(self, name: str) -> bool:
        """Whether a holder shows a name under the own `id` key that this node has not looked at yet."""
        if name in self._names or name in self.keeping.holder:
            return False
        self._names[name] = None
        while len(self._names) > _MOST_NAMES:
            del self._names[next(iter(self._names))]
        return True

    def ahead(self, record: Record) -> bool:
        """Whether this verified own record has a higher revision than this node remembers (MSH-064)."""
        slot = slot_of(record)
        return slot is not None and int(record["revision"]) > self._highest.get(slot, 0)

    def accept_ahead(self, records: Mapping[Slot, int]) -> None:
        """The operator confirmed that no second copy runs. The next revisions come after these."""
        for slot, revision in records.items():
            self._highest[slot] = max(self._highest.get(slot, 0), revision)
            record = self._records.get(slot)
            self.base.keep(OWN, _name(slot), {"record": record, "before": None, "highest": self._highest[slot]})
            self._again[slot] = self.base.now()

    def copies(self, record: Record) -> int:
        """Copies that are known under the key that has the fewest."""
        slot = slot_of(record) or (record["type"], digest(record))
        return min((self.keys.copies(key) for key in self.keys.of(slot)), default=0)


_RENEWED = ("wwap.node", "wwap.listing")
_ITS_OWN = ("type", "version", "revision", "issued_at", "expires_at", "signatures")


def _slot(kind: str, members: Mapping[str, Any]) -> Slot:
    slot = slot_of({"type": kind, **members})
    if slot is None:
        raise ValueError(f"{kind} has no revisions")
    return slot


def _name(slot: Slot) -> str:
    return canonical(list(slot)).decode()


def _members(record: Record) -> dict[str, Any]:
    """All members that a next revision takes over."""
    return {name: value for name, value in record.items() if name not in _ITS_OWN}


def _withdrawn(record: Record) -> dict[str, Any]:
    members = {**_members(record), "withdrawn": True}
    if record["type"] == "wwap.node":
        members |= {"at": [], "region": None, "listed": True}
    elif record["type"] == "wwap.listing":
        # A withdrawal keeps its topics and lasts 90 days (MSH-010).
        members |= {"title": "Withdrawn", "summary": ""}
    return members

