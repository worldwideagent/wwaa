"""Looking something up in the mesh, and putting records there (MSH-033 to MSH-035)."""
import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ..standard.encoding import digest, parse_time
from ..standard.errors import Refused
from ..standard.mesh import rules
from ..standard.mesh.finding import LISTING, asks_for, item_of
from ..standard.mesh.forms import read_content
from ..standard.mesh.lookup import Lookup, Named, Report, region_to_ask, start_order
from ..standard.mesh.names import Region, key_of, keys_of, region_or_none
from ..standard.mesh.signing import signer_of
from ..standard.mesh.slots import Slot, current, slot_of
from ..standard.records import Record
from .asking import purse
from .base import Base, question
from .keeping import Keeping
from .meeting import Answer, Meeting
from .words import nothing_found

__all__ = ["EVIDENCE", "Findings", "Looking", "Sought"]

EVIDENCE = ("wwap.delegation", "wwap.identity", "wwap.revocation")
_PAGES = 4


@dataclass(frozen=True)
class Sought:
    """What a lookup looks for under one key."""
    key: str
    """In hexadecimal, from `key_of`."""
    bits: int = rules.MAX_BITS
    """With fewer bits, nobody who is asked learns the whole key."""
    types: tuple[str, ...] = ()
    room: int = 0
    """The bytes that the records in one answer may have. With 0 there are only names."""
    filter: Mapping[str, Any] | None = None
    name: str | None = None
    """Ends the search when this record was found, like one slot."""
    revision: int = 1
    wanted: int | None = None
    """So many listings are enough. None looks for one slot."""
    fits: Callable[[Record], bool] = lambda record: True
    """Whether a verified record is one that the caller looks for."""


@dataclass(frozen=True)
class Findings:
    """What a lookup brought. It is as good as the holders that answered, and never `current` (MSH-033)."""
    records: tuple[Record, ...]
    """Verified records still offered at the highest revision of each slot."""
    contradictions: tuple[tuple[Record, Record], ...]
    """Pairs of different records with the same revision. Use neither, and show both (MSH-006)."""
    report: Report
    asked: int
    """How many nodes were asked."""
    ended: str
    withdrawals: tuple[Record, ...] = ()
    """Verified withdrawals at the highest revision of a slot (MSH-007).

    A caller can retire an older cached revision. A miss alone says nothing
    about a cached offer. A later revision can open the slot again.
    """
    incomplete: bool = False
    """The search hit the node limit, missed a listed object or could not save an update."""

    def __bool__(self) -> bool:
        return bool(self.records)

    def __str__(self) -> str:
        """The titles of the offers, or what is known when there are none."""
        if not self.records:
            return nothing_found(self.report)
        return "\n".join(f"{record.get('title') or record['type']} (from {record.get('issuer', 'nobody')[:27]})"
                         for record in self.records)


class _Selection:
    """One choice per slot for both the stopping rule and the result."""

    def __init__(self, sought: Sought, keeping: Keeping | None = None):
        self.sought = sought
        self.keeping = keeping
        self.unsaved = False
        self.slots: dict[Slot | str, tuple[Record, ...]] = {}
        self.counted: set[Slot | str] = set()
        self.received: set[str] = set()
        self.omitted: list[tuple[Named, Record]] = []
        self.tried: set[tuple[str, str]] = set()

    def take(self, record: Record, *, local: bool = False) -> int:
        """Choose before matching. The latest revision can be under a different topic."""
        name = digest(record)
        self.received.add(name)
        slot = slot_of(record)
        key = slot or name
        if slot and key in self.slots:
            one, conflict = current((*self.slots[key], record))
            if conflict:
                self.slots[key] = conflict
            else:
                assert one is not None
                self.slots[key] = (one,)
        else:
            self.slots[key] = (record,)

        # Local copies belong to the result, but cannot end the lookup (MSH-033).
        if local or self.sought.wanted is None or record["type"] != LISTING:
            return 0
        before = len(self.counted)
        copies = self.slots[key]
        if len(copies) > 1 or copies[0]["withdrawn"] or not _matches(self.sought, copies[0]):
            self.counted.discard(key)
        elif copies[0] is record or digest(copies[0]) == name:
            self.counted.add(key)
        return len(self.counted) - before

    def reconcile(self) -> int:
        """An existing mark survives a move or eviction. Recheck it after the last reply."""
        keeping = self.keeping
        if keeping is None:
            return 0
        before = len(self.counted)
        now = keeping.base.now()
        changed = False
        for slot, copies in list(self.slots.items()):
            if copies[0]["type"] != LISTING or isinstance(slot, str):
                continue
            mark = keeping.holder.marks.get(slot)
            if mark is None or now >= mark.until:
                continue  # Looking up a topic should not fill storage with new slots.
            revision = int(copies[0]["revision"])
            if revision < mark.revision:
                self.counted.discard(slot)
                del self.slots[slot]
                if (newer := keeping.holder.get(mark.name, now)) is not None:
                    self.take(newer, local=True)
                continue
            if revision == mark.revision and all(digest(r) != mark.name for r in copies):
                self.counted.discard(slot)
                if (other := keeping.holder.get(mark.name, now)) is None:
                    self.unsaved = True
                    del self.slots[slot]
                    continue
                self.take(other, local=True)
            for record in copies:
                name = digest(record)
                if name != mark.name and name not in keeping.holder:
                    keeping.take(record)
                    changed = True
                    # A local refusal can save the mark without keeping the body.
                    if name not in keeping.holder and keeping.holder.marks[slot].name != name:
                        self.unsaved = True
        if changed:
            keeping.save()
        return len(self.counted) - before

    def hear(self, holder: Named, answer: Answer) -> int:
        self.omitted.extend((holder, item) for item in answer.found["items"][answer.shown:])
        return sum(self.take(record) for record in answer.records)

    async def read_more(self, read: Callable[[Named, str], Awaitable[Record | None]]) -> int:
        """A name may be a withdrawal. Another holder may still have a lost copy."""
        change = 0
        for holder, item in self.omitted:
            name = item["name"]
            if name in self.received or (holder.node, name) in self.tried:
                continue
            if self.sought.wanted is not None and len(self.tried) == rules.LOOKUP_NODES:
                break
            self.tried.add((holder.node, name))
            record = await read(holder, name)
            if record is not None and item_of(record) == item:
                change += self.take(record)
        return change


class Looking:
    """Carries out lookups with the contacts of a node."""

    def __init__(self, base: Base, meeting: Meeting, keeping: Keeping):
        self.base, self.meeting, self.keeping = base, meeting, keeping
        self.region_answered: Callable[[Lookup], Awaitable[Any]] | None = None

    async def look_up(self, sought: Sought, heard: Callable[[Named, Answer], Any] = lambda named, answer: None,
                      *, selection: _Selection | None = None,
                      ) -> Lookup:
        """One lookup, with up to 8 questions at a time. `heard` gets each good answer."""
        meeting = self.meeting
        key, reference = Region.of(sought.key), meeting.reference
        lookup = Lookup(key, reference, start_order(meeting.contacts, key, reference),
                        me=self.base.me, wanted=sought.wanted)
        if selection is None and sought.wanted is not None:
            selection = _Selection(sought)
        asking: dict[asyncio.Task[Answer | None], Named] = {}
        try:
            while True:
                while (named := lookup.take()) is not None:
                    asking[asyncio.ensure_future(self._ask(named, sought))] = named
                if not asking:
                    if selection is not None:
                        lookup.listings += await selection.read_more(self.record)
                        lookup.listings += selection.reconcile()
                    # The last answer or a record read by name can take away a result.
                    if lookup.end == "done" and sought.wanted is not None and lookup.listings < sought.wanted:
                        lookup.end = None
                        continue
                    if lookup.answers and sought.key == key_of("id", self.base.me) \
                            and self.region_answered is not None:
                        await self.region_answered(lookup)
                    return lookup
                await asyncio.wait(asking, return_when=asyncio.FIRST_COMPLETED)
                for task in [task for task in asking if task.done()]:
                    self._note(lookup, asking.pop(task), task.result(), sought, selection, heard)
        finally:
            for task in asking:
                task.cancel()

    async def _ask(self, named: Named, sought: Sought) -> Answer | None:
        region, after = region_to_ask(sought.key, named.region, sought.bits), None
        for _ in range(_PAGES):
            asked = question(self.base, region, sought.types, room=sought.room, after=after,
                             extensions={"filter/1": sought.filter} if sought.filter else None)
            answer = await self.ask(named, asked)
            # Only who looks for one name goes on. It can stand behind many others under a topic.
            if answer is None or sought.name is None or sought.name in answer.names or not answer.found["more"]:
                break
            after = answer.found["next"]
        return answer

    async def ask(self, named: Named, asked: Record) -> Answer | None:
        """One question. As part of a background action it waits until the action may move more bytes."""
        count = purse.get()
        if count is not None:
            await count.allow()
        try:
            return await self.meeting.talk(named.node, asked, named.at, self.meeting.sources(named.node))
        finally:
            if count is not None:
                count.close()

    def _note(self, lookup: Lookup, named: Named, answer: Answer | None, sought: Sought,
              selection: _Selection | None, heard: Callable[[Named, Answer], Any]) -> None:
        if answer is None:
            lookup.silent(named.node)
            return
        good = [record for record in answer.records if sought.fits(record)
                and (not sought.types or record["type"] in sought.types) and _listed_under(record, sought.key)]
        revision = max((_revision(record) for record in good), default=None)
        if sought.name is not None:
            revision = sought.revision if sought.name in answer.names else revision
        change = selection.hear(named, answer) if selection is not None else 0
        lookup.answered(named.node, self.meeting.read_near(answer.found["near"]), covers=answer.found["covers"],
                        leaves_out="left-out/1" in answer.found.get("extensions", {}),
                        revision=revision, listings=change, region=region_or_none(answer.found.get("region")),
                        group=self.meeting.contacts.get(named.node).group
                        if self.meeting.contacts.get(named.node) is not None else named.group)
        heard(named, answer)

    async def put(self, holder: Named, body: Record, *, private: bool = False) -> Record | None:
        """Offer objects to one node. Returns its answer, or None."""
        count = purse.get()
        if count is not None:
            await count.allow()
        try:
            return await self.meeting.put(holder.node, body, private=private)
        finally:
            if count is not None:
                count.close()

    async def get(self, holder: Named, name: str) -> bytes | None:
        """One object by its name from one node. None when it does not have it, or did not answer."""
        count = purse.get()
        if count is not None:
            await count.allow()
        try:
            return await self.meeting.get(holder.node, name)
        finally:
            if count is not None:
                count.close()

    async def record(self, holder: Named, name: str) -> Record | None:
        """One record by its name, verified. Evidence that is missing here comes from the same holder."""
        raw = await self.get(holder, name)
        if raw is None:
            return None
        try:
            record = read_content(name, raw)
            if record is None:
                return None
            ends = record.get("expires_at")
            if ends is not None and self.base.now() >= parse_time(ends):
                return None
            if self._verifies(record):
                return record
            region = region_to_ask(key_of("id", signer_of(record)[0]), holder.region)
            await self.ask(holder, question(self.base, region, EVIDENCE, room=rules.ACTION_BYTES))
            return record if self._verifies(record) else None
        except (Refused, ValueError):
            return None

    def _verifies(self, record: Record) -> bool:
        try:
            self.base.verify(record)
        except Refused:
            return False
        return True

    async def find(self, sought: Sought) -> Findings:
        """Look something up for a person or an agent: at others, and in what this node holds.

        In a small network, the only copy that others have can be the one of this node. `look_up`
        leaves it out, because a node that publishes has to know what others hold.
        """
        selection = _Selection(sought, self.keeping)
        for record in self.keeping.holder.under(sought.key, sought.types, self.base.now()):
            selection.take(record, local=True)
        lookup = await self.look_up(sought, selection=selection)
        unread = any(item["name"] not in selection.received for _, item in selection.omitted)
        incomplete = selection.unsaved or unread or lookup.end == f"{rules.LOOKUP_NODES} asked"
        records, pairs, withdrawals = [], [], []
        for copies in selection.slots.values():
            if not any(_matches(sought, record) for record in copies):
                continue
            if len(copies) == 2:
                pairs.append((copies[0], copies[1]))
            elif copies[0].get("withdrawn"):
                withdrawals.append(copies[0])
            else:
                records.append(copies[0])
        return Findings(tuple(records), tuple(pairs), lookup.report, len(lookup.asked), lookup.end or "",
                        tuple(withdrawals), incomplete)


def _matches(sought: Sought, record: Record) -> bool:
    return sought.fits(record) and _listed_under(record, sought.key) and asks_for(_as_question(sought), record)


def _as_question(sought: Sought) -> Mapping[str, Any]:
    return {"types": sought.types, "extensions": {"filter/1": sought.filter} if sought.filter else {}}


def _revision(record: Record) -> int:
    return int(record.get("revision", record.get("sequence", "0")))


def _listed_under(record: Record, key: str) -> bool:
    try:
        return any(key == key_of(*item) for item in keys_of(record))
    except ValueError:
        return True         # The consent to a book does not name it.
