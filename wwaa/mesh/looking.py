"""Looking something up in the mesh, and putting records there (MSH-033 to MSH-035)."""
import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ..standard.encoding import digest
from ..standard.errors import Refused
from ..standard.mesh import rules
from ..standard.mesh.finding import LISTING, asks_for
from ..standard.mesh.forms import read_content
from ..standard.mesh.lookup import Lookup, Named, Report, choose_starts, region_to_ask
from ..standard.mesh.names import Region, key_of, keys_of, region_or_none
from ..standard.mesh.signing import signer_of
from ..standard.mesh.slots import current, slot_of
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

    def __bool__(self) -> bool:
        return bool(self.records)

    def __str__(self) -> str:
        """The titles of the offers, or what is known when there are none."""
        if not self.records:
            return nothing_found(self.report)
        return "\n".join(f"{record.get('title') or record['type']} (from {record.get('issuer', 'nobody')[:27]})"
                         for record in self.records)


class Looking:
    """Carries out lookups with the contacts of a node."""

    def __init__(self, base: Base, meeting: Meeting, keeping: Keeping):
        self.base, self.meeting, self.keeping = base, meeting, keeping
        self.region_answered: Callable[[Lookup], Awaitable[Any]] | None = None

    async def look_up(self, sought: Sought, heard: Callable[[Named, Answer], Any] = lambda named, answer: None,
                      ) -> Lookup:
        """One lookup, with up to 8 questions at a time. `heard` gets each good answer."""
        meeting = self.meeting
        key, reference = Region.of(sought.key), meeting.reference
        lookup = Lookup(key, reference, choose_starts(meeting.contacts, key, reference),
                        me=self.base.me, wanted=sought.wanted)
        seen: set[Any] = set()
        asking: dict[asyncio.Task[Answer | None], Named] = {}
        try:
            while True:
                while (named := lookup.take()) is not None:
                    asking[asyncio.ensure_future(self._ask(named, sought))] = named
                if not asking:
                    if lookup.answers and sought.key == key_of("id", self.base.me) \
                            and self.region_answered is not None:
                        await self.region_answered(lookup)
                    return lookup
                await asyncio.wait(asking, return_when=asyncio.FIRST_COMPLETED)
                for task in [task for task in asking if task.done()]:
                    self._note(lookup, asking.pop(task), task.result(), sought, seen, heard)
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

    def _note(self, lookup: Lookup, named: Named, answer: Answer | None, sought: Sought, seen: set[Any],
              heard: Callable[[Named, Answer], Any]) -> None:
        if answer is None:
            lookup.silent(named.node)
            return
        good = [record for record in answer.records if sought.fits(record)
                and (not sought.types or record["type"] in sought.types) and _listed_under(record, sought.key)]
        revision = max((_revision(record) for record in good), default=None)
        if sought.name is not None:
            revision = sought.revision if sought.name in answer.names else revision
        listings = {slot_of(record) for record in good if record["type"] == LISTING and not record["withdrawn"]}
        lookup.answered(named.node, self.meeting.read_near(answer.found["near"]), covers=answer.found["covers"],
                        leaves_out="left-out/1" in answer.found.get("extensions", {}),
                        revision=revision, listings=len(listings - seen), region=region_or_none(answer.found.get("region")),
                        group=self.meeting.contacts.get(named.node).group
                        if self.meeting.contacts.get(named.node) is not None else named.group)
        seen |= listings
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
            if not self._verifies(record):
                await self.ask(holder, question(self.base, Region.of(key_of("id", signer_of(record)[0])), EVIDENCE,
                                                room=rules.ACTION_BYTES))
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
        slots: dict[Any, dict[str, Record]] = {}
        unread: dict[str, Named] = {}

        def take(record: Record) -> None:
            if sought.fits(record) and _listed_under(record, sought.key) and asks_for(_as_question(sought), record):
                name = digest(record)
                slots.setdefault(slot_of(record) or name, {}).setdefault(name, record)

        def heard(named: Named, answer: Answer) -> None:
            for record in answer.records:
                take(record)
            # The rest did not fit into the answer (MSH-022).
            for item in answer.found["items"][answer.shown:]:
                unread.setdefault(item["name"], named)

        lookup = await self.look_up(sought, heard)
        for record in self.keeping.holder.under(sought.key, sought.types, self.base.now()):
            take(record)
        there = {name for copies in slots.values() for name in copies}
        for name, holder in unread.items():
            if sought.wanted is not None and len(slots) >= sought.wanted:
                break
            if name not in there and (record := await self.record(holder, name)) is not None:
                take(record)
        records, pairs, withdrawals = [], [], []
        for copies in slots.values():
            one, two = current(copies.values()) if len(copies) > 1 else (next(iter(copies.values())), None)
            if two is not None:
                pairs.append(two)
            elif one is not None:
                if one.get("withdrawn"):
                    withdrawals.append(one)
                else:
                    records.append(one)
        return Findings(tuple(records), tuple(pairs), lookup.report, len(lookup.asked), lookup.end or "",
                        tuple(withdrawals))


def _as_question(sought: Sought) -> Mapping[str, Any]:
    return {"types": sought.types, "extensions": {"filter/1": sought.filter} if sought.filter else {}}


def _revision(record: Record) -> int:
    return int(record.get("revision", record.get("sequence", "0")))


def _listed_under(record: Record, key: str) -> bool:
    try:
        return any(key == key_of(*item) for item in keys_of(record))
    except ValueError:
        return True         # The consent to a book does not name it.
