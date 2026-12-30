"""The one timer of a node and its tasks (MSH-035 to MSH-038)."""
import asyncio
import logging
from collections import OrderedDict
from collections.abc import Callable, Coroutine, Mapping
from datetime import datetime, timedelta
from typing import Any

from ..standard.encoding import digest, format_time, parse_time
from ..standard.mesh import publishing, rules, upkeep
from ..standard.mesh.choices import Subject, scope
from ..standard.mesh.contacts import Contact, list_of
from ..standard.mesh.lookup import Named
from ..standard.mesh.names import Region, key_of
from ..standard.mesh.slots import Slot
from ..standard.mesh.upkeep import CANDIDATE, CHECK, COPY, EXPLORE, HAND_OVER, PUBLISH
from ..standard.records import Record
from .asking import NO_EVIDENCE, Purse, purse
from .base import Base, question
from .joining import Choice
from .keeping import TAKEN, Keeping
from .looking import Looking, Sought
from .meeting import Answer, Meeting
from .memory import COPIED
from .owning import Owning

__all__ = ["Working"]

_log = logging.getLogger("wwaa.mesh")

_FIRST = ("wwap.identity", "wwap.revocation")
_COPY_ORDER = (_FIRST, ("wwap.node",), tuple(sorted(TAKEN - {*_FIRST, "wwap.node", "wwap.notice"})))
"""A non-book holder asks separately for each priority and for notices (MSH-037)."""
_REMEMBERED = 16_384
_TIDY = timedelta(hours=1)


class _Task:
    """One of the tasks. What does not fit into one action goes on at the next turn (MSH-036)."""

    def __init__(self, run: Callable[[], Coroutine[Any, Any, None]]):
        self._run = run
        self._purse = Purse()
        self._job: asyncio.Task[None] | None = None

    @property
    def unfinished(self) -> bool:
        return self._job is not None

    async def turn(self, most: int) -> int:
        """Work until the job is done or may move no more bytes. Returns the bytes that it moved."""
        self._purse.fill(most)
        if self._job is None:
            before = purse.set(self._purse)
            self._job = asyncio.ensure_future(self._run())
            purse.reset(before)
        job, used_up = self._job, asyncio.ensure_future(self._purse.used_up())
        try:
            await asyncio.wait({job, used_up}, return_when=asyncio.FIRST_COMPLETED)
        except asyncio.CancelledError:
            await self.stop()
            raise
        finally:
            used_up.cancel()
        if job.done() and self._job is job:  # another turn or a stop can have taken it away meanwhile
            self._job = None
            if not job.cancelled() and job.exception() is not None:
                # A mistake in one task must not end the others. The next turn begins anew.
                _log.error("A task of the mesh made a mistake", exc_info=job.exception())
        return self._purse.moved

    async def stop(self) -> None:
        job, self._job = self._job, None
        if job is not None:
            job.cancel()
            await asyncio.wait({job})


class Working:
    """All background work of a node: one action, a wait, and the next action."""

    def __init__(self, base: Base, meeting: Meeting, looking: Looking, keeping: Keeping, owning: Owning, *,
                 capacity_bits: float | None = None):
        self.base, self.meeting, self.looking = base, meeting, looking
        self.keeping, self.owning, self.coverage = keeping, owning, keeping.coverage
        self.capacity_bits = capacity_bits
        self._start = base.now(), base.forward()
        self.timer = upkeep.Timer(base.now(), map(parse_time, base.state("hurried", [])))
        self.moved = 0
        """Bytes of all actions since the start."""
        self.actions: list[tuple[int, float]] | None = None
        """The task and the end of each action by the clock that runs forward, when somebody wants to see them."""
        self.before_action: Callable[[], Any] = lambda: None
        self.set_region: Callable[[Region], Coroutine[Any, Any, None]] | None = None
        self.hand_over: Callable[[], Coroutine[Any, Any, None]] | None = None
        self.parcels_wait: Callable[[], bool] = lambda: False
        self.renew: Callable[[], Coroutine[Any, Any, None]] = owning.renew
        self.first_region_pending: Callable[[], bool] = lambda: False
        self._offered_first = False
        self._wake = asyncio.Event()
        self._changed: dict[Slot, None] = {}
        self._slot_at = {tuple(slot): min(datetime.fromisoformat(at), self._start[0])
                         for slot, at in base.state("slot_actions", [])}
        self._copied: dict[str, Record] = dict(base.memory.read(COPIED))
        self._refused: OrderedDict[str, datetime] = OrderedDict()
        self._knows_me: OrderedDict[str, frozenset[str]] = OrderedDict()
        self._checks = {Region.parse(name): row for name, row in base.state("neighbour_checks", {}).items()}
        self._visited = {Region.parse(name) for name in base.state("neighbours_visited", [])}
        meeting.lost.append(self._lost)
        self._tidied = base.now()
        self._had_contact = meeting.live() > 0
        self._tasks = {PUBLISH: _Task(self._publish), COPY: _Task(self._copy), CHECK: _Task(self._check),
                       HAND_OVER: _Task(self._hand_over), EXPLORE: _Task(self._explore),
                       CANDIDATE: _Task(self._candidate)}
        meeting.met.append(self._wake.set)
        owning.changed.append(self._go_on)

    # The timer, MSH-036

    def card(self) -> None:
        """Begin the count again, including when this node stops before its next turn."""
        self.timer.card()
        self.base.set_state("hurried", [])

    def _timer_time(self) -> datetime:
        """Use elapsed time while running, anchored once for waits across restarts (MSH-031)."""
        start, forward = self._start
        return start + timedelta(seconds=self.base.forward() - forward)

    async def run(self) -> None:
        """Wait for the first allowed attempt, then work until cancelled."""
        await self.meeting.attempts.ready()
        while True:
            if self.meeting.alone:
                # The first node of a network, or one without a card, does nothing.
                while self.meeting.alone:
                    self._wake.clear()
                    await self._wake.wait()
                await self._pause(self._draw(rules.NEW_NODE_WAIT))
            wait = await self.act()
            while await self._pause(wait):
                # A record changed. That starts one action at once.
                wait = await self._turn(PUBLISH, changed=True)

    def _go_on(self, slot: Slot) -> None:
        """One change of this slot can wake the timer every 600 seconds (MSH-035)."""
        self._changed.pop(slot, None)
        record = self.owning.get(slot)
        if record is None or len(self.meeting.contacts) == 0:
            return
        last = self._slot_at.get(slot)
        if last is not None and publishing.publish_after(
                (self._timer_time() - last).total_seconds(), bool(record.get("withdrawn"))):
            return
        self._changed[slot] = None
        self._wake.set()

    async def _pause(self, seconds: float) -> bool:
        """Wait. Returns true when a record changed that has to go out at once."""
        end = self.base.forward() + seconds
        while (left := end - self.base.forward()) > 0:
            self._wake.clear()
            if len(self.meeting.contacts):
                if not self._had_contact and self.timer.publish_first(
                        self.meeting.live(), self.owning.keys.fewest_copies):
                    # A proof while idle wakes the timer. Count the publication like any other turn.
                    return False
                if self._changed:
                    return True
            try:
                await asyncio.wait_for(self._wake.wait(), left)
            except asyncio.TimeoutError:
                return False
        return False

    async def act(self) -> float:
        """One action. Returns the seconds until the next one."""
        meeting, now = self.meeting, self.base.now()
        self.before_action()
        live = meeting.live()
        self._had_contact = self._had_contact or live > 0
        copies = self.owning.keys.fewest_copies if len(meeting.contacts) else None
        task = self.timer.next(self._work(), live, now, copies, met=len(meeting.contacts) > 0)
        self.base.set_state("hurried", [format_time(at) for at in self.timer.hurried])
        self.base.flush()
        if now - self._tidied >= _TIDY:
            self._tidy(now)
        await self.renew()
        return await self._turn(task)

    async def _turn(self, task: int | None, changed: bool = False) -> float:
        live, moved = self.meeting.live(), 0
        if changed and self._tasks[PUBLISH].unfinished:
            await self._tasks[PUBLISH].stop()
        if task is not None:
            moved = await self._tasks[task].turn(upkeep.most_bytes(live))
        self.moved += moved
        self._remember()
        if self.actions is not None and task is not None:
            self.actions.append((task, self.base.forward()))
        return self._draw(self.timer.wait(moved, self.meeting.live(), self.owning.keys.fewest_copies,
                                          self.capacity_bits))

    def _draw(self, wait: tuple[float, float]) -> float:
        return self.base.draw.uniform(*wait)

    def _work(self) -> set[int]:
        """The tasks that have something to do."""
        meeting, there = self.meeting, set()
        if len(meeting.contacts):
            if self._tasks[PUBLISH].unfinished or self.owning.keys.due(self.base.now(), self._contacts()):
                there.add(PUBLISH)
            if self._tasks[COPY].unfinished or self._ready_copies():
                there.add(COPY)
            if self._next_check() is not None:
                there.add(CHECK)
            if self.parcels_wait():
                there.add(HAND_OVER)
        if self._tasks[CHECK].unfinished:
            there.add(CHECK)
        if self._tasks[EXPLORE].unfinished or self._background() or self._contact() is not None:
            there.add(EXPLORE)
        return there

    def _remember(self, *, stopping: bool = False) -> None:
        self.meeting.remember(immediate=stopping)
        self.keeping.remember()
        self.remember_coverage()
        if stopping:
            self.remember_slot_waits(self.base.now())
        self.base.flush()

    def remember_coverage(self) -> None:
        """Save the waits in the same write as any change of region or restoration of the store."""
        if self.coverage.copy_due:
            # A new gap in coverage makes all copy sources due (MSH-036).
            for node, state in self._copied.items():
                for part in ("ordinary", "notices"):
                    if part in state:
                        state[part]["wait"] = 0
                        if self.coverage.forget_offers:
                            state[part]["covered"] = False
                self.base.keep(COPIED, node, state)
            self.coverage.copy_due = self.coverage.forget_offers = False
        self.base.set_state("held_back", [str(region) for region in self.coverage.held_back])
        self.base.set_state("coverage", self.coverage.state())

    def _tidy(self, now: datetime) -> None:
        self._tidied = now
        self.keeping.tidy()
        self.meeting.contacts.forget_former(now)
        self.meeting.forget_people()
        self._refused = OrderedDict((name, at) for name, at in self._refused.items() if now - at < timedelta(days=1))
        for node in [node for node in self._copied if self.meeting.contacts.get(node) is None]:
            del self._copied[node]
            self.base.keep(COPIED, node, None)

    def forget_positions(self) -> None:
        """Another address must not go on where this one stopped, because that would connect the two (MSH-058)."""
        for node in self._copied:
            self.base.keep(COPIED, node, None)
        self._copied.clear()

    async def stop(self) -> None:
        for task in self._tasks.values():
            await task.stop()
        self._remember(stopping=True)

    # Publishing and reading back, MSH-035

    def _contacts(self) -> set[str]:
        return {contact.node for contact in self.meeting.contacts}

    def objection_kept(self, node: str, about: Record) -> None:
        """Only a successful objection concerning this record lifts its one-day wait."""
        subject = scope(about)
        for record in self.owning.records:
            name = digest(record)
            slot = publishing.slot_of(record)
            if subject in Subject.of(name, record, slot).scopes():
                slot = slot or (record["type"], name)
                if self.owning.offers[slot].refused(node):
                    self.owning.offers[slot].objection_kept(node)
                    self.owning.keys.objection_kept(slot, node)
                    self.owning.remember_publication(slot)
        self.base.flush()

    def remember_slot_waits(self, wall: datetime) -> None:
        """Write the elapsed ages on the current wall clock for the next start (MSH-031, MSH-036)."""
        now = self._timer_time()
        self._slot_at = {slot: at for slot, at in self._slot_at.items()
                         if publishing.publish_after((now - at).total_seconds(), False)}
        rows = [[list(slot), (wall - (now - at)).isoformat()] for slot, at in self._slot_at.items()]
        self.base.set_state("slot_actions", rows)

    def _changed_key(self) -> publishing.OwnKey | None:
        """Use the action for this change, even if another slot has an older waiting key."""
        while self._changed:
            slot = next(iter(self._changed))
            del self._changed[slot]
            keys = self.owning.keys.every(slot)
            if not keys:
                continue
            self._slot_at[slot] = self._timer_time()
            self.remember_slot_waits(self.base.now())
            self.base.flush()
            return keys[0]
        return None

    async def _publish(self) -> None:
        keys, new = self.owning.keys, self.timer.new
        key = self._key_of_the_choice() or self._changed_key() or keys.next(
            new, at=self.base.now(), contacts=self._contacts())
        if key is not None:
            self._changed.pop(key.slot, None)
            await self.publish_key(key, new)

    def _key_of_the_choice(self) -> publishing.OwnKey | None:
        """The own `id` key while a new node has not chosen its region: its lookup comes first (MSH-038)."""
        if not self.first_region_pending() or self.owning.node_record is None:
            return None
        return publishing.OwnKey(self.owning.node_slot, "id", self.base.me)

    async def publish_key(self, key: publishing.OwnKey, new: bool = False) -> None:
        """Look up one key of an own record, and offer the record to those who should have it."""
        record, keys, me = self.owning.get(key.slot), self.owning.keys, self.base.me
        own_id = key.slot == self.owning.node_slot and (key.kind, key.value) == ("id", me)
        choosing = own_id and self.first_region_pending()
        if record is None:
            return
        name, revision = digest(record), int(record.get("revision", "0"))
        shown: list[Named] = []
        offered_before: list[Named] = []
        strange: list[tuple[Named, str]] = []
        if new and not self._offered_first:
            self._offered_first = True
            for contact in self.meeting.contacts.live(self.base.now()):
                named = self.meeting.named(contact)
                if publishing.first_offer(new, named.region, key.region) \
                        and await self._offer(named, key, record):
                    offered_before.append(named)

        def heard(named: Named, answer: Answer) -> None:
            if name in answer.names:
                shown.append(named)
            if own_id:
                strange.extend((named, other) for other in answer.names if self.owning.is_strange(other))

        sought = Sought(key_of(key.kind, key.value), types=(record["type"],), name=name, revision=revision)
        lookup = await self.looking.look_up(sought, heard)
        for holder, other in strange:
            # Somebody shows an own record that this node does not know. It can be a newer one (MSH-064).
            found = await self.looking.record(holder, other)
            if found is not None:
                self.keeping.take(found)
        current = self.owning.get(key.slot)
        if current is not record:
            if not (choosing and not self.first_region_pending() and current is not None):
                return
            record = current
            name, revision = digest(record), int(record.get("revision", "0"))
            shown, offered_before = [], []
        keys.shown(key, [named.node for named in shown])
        history = self.owning.offers[key.slot]
        work = history.publication((n for n, _ in lookup.answers), key.region, lookup.reference, shown,
                                   offered_before, self.base.now())
        for named, _ in lookup.answers:
            if history.passed(named.node):
                keys.absent(key.slot, named.node)
            elif history.refused(named.node):
                keys.refused(key, named.node)
        for named in offered_before:
            if not history.passed(named.node):
                keys.kept(key, named.node)
        for named in shown:
            keys.kept_too(key.slot, named)
            covering = named.region is not None and named.region.contains(key.region)
            if key.slot == self.owning.node_slot and covering:
                self.owning.returned(named.node)
        while (choice := work.take()) is not None:
            if self.owning.get(key.slot) is not record:
                return
            if await self._offer(choice, key, record):
                work.kept(choice)
        if self.owning.get(key.slot) is record:
            keys.done(key, at=self.base.now(), contacts=self._contacts(), returned=len(shown))
            self.owning.remember_publication(key.slot)

    async def _offer(self, named: Named, key: publishing.OwnKey, record: Record) -> bool:
        """Offer a record, and with it the other own ones that this node may list."""
        now = self.base.now()
        if not self._may_offer(record, named.node, now, together=False):
            return False
        others = [item for item in self.owning.records if self._may_offer(item, named.node, now, together=True)]
        batch = [dict(item) for item in publishing.offer_with(record, others, named.region)]
        results = await self._put(named, batch)
        if results is None or self.owning.get(key.slot) is not record:
            return False
        for item, result in zip(batch, results):
            slot = publishing.slot_of(item) or (item["type"], digest(item))
            if self.owning.get(slot) is not item and self.owning.get(slot) != item:
                continue
            history = self.owning.offers[slot]
            if result["status"] != "refused":
                history.received(named.node, True, self.base.now())
                if not history.passed(named.node):
                    self.owning.keys.kept_too(slot, named)
            elif result["code"] == "NOT_WANTED":
                history.received(named.node, False, self.base.now())
                self.owning.keys.absent(slot, named.node)
                for own in self.owning.keys.of(slot):
                    self.owning.keys.refused(own, named.node)
            elif result["known"] is not None and self.owning.is_strange(result["known"]):
                found = await self.looking.record(named, result["known"])
                if found is not None:
                    self.keeping.take(found)
            if self.owning.get(slot) == item:
                self.owning.remember_publication(slot)
        taken = results[0]["status"] != "refused" and self.owning.get(key.slot) is record
        if taken and not self.owning.offers[key.slot].passed(named.node):
            self.owning.keys.kept(key, named.node)
            self.owning.remember_publication(key.slot)
        self.base.flush()
        return taken

    async def _put(self, named: Named, batch: list[Record]) -> list[Mapping[str, Any]] | None:
        """Send own records, with the own evidence when this node has not taken it from here before."""
        own = self.base.evidence.of([self.base.me])
        seen = frozenset(self.base.evidence.sizes(self.base.me))
        without = self._knows_me.get(named.node) == seen
        for evidence in ((NO_EVIDENCE, own.body()) if without else (own.body(),)):
            reply = await self.looking.put(named, {"evidence": evidence, "records": batch, "objects": [],
                                                   "receipt": False})
            if reply is None:
                return None
            results: list[Mapping[str, Any]] = reply["results"]
            if any(result["code"] in ("EVIDENCE_MISSING", "NOT_AUTHORIZED", "SIGNATURE_INVALID")
                   for result in results):
                continue
            self._remembered(self._knows_me, named.node, seen)
            return results
        return results

    def _may_offer(self, record: Record, node: str, at: datetime, *, together: bool) -> bool:
        name, slot = digest(record), publishing.slot_of(record)
        if self.keeping.holder.choices.refusal(Subject.of(name, record, slot), at):
            return False
        history = self.owning.offers[slot or (record["type"], name)]
        return history.may_offer(node, at, together=together)

    @staticmethod
    def _remembered(table: OrderedDict[str, Any], node: str, value: Any) -> None:
        table[node] = value
        table.move_to_end(node)
        while len(table) > _REMEMBERED // 8:
            table.popitem(last=False)

    # Copying, MSH-037

    def _sources_of_copies(self) -> list[Contact]:
        own = self.coverage.own
        if own is None:
            return []
        return [contact for contact in self.meeting.contacts
                if contact.region is not None and (contact.region.contains(own) or own.contains(contact.region))]

    def _ready_copies(self) -> list[tuple[Contact, Region, str]]:
        """Separate waits for notice pages and the other records, per overlapping contact."""
        own, now = self.coverage.own, self.base.now()
        if own is None or not self.keeping.room_to_copy():
            return []
        if self.coverage.copy_due:
            self.remember_coverage()
        ready = []
        for contact in self._sources_of_copies():
            if self.meeting.patience.waits(contact.node, now):
                continue
            region = max(own, contact.region, key=lambda r: r.bits)
            state = self._copied.get(contact.node, {})
            for part in ("ordinary", "notices"):
                prior = state.get(part) if state.get("region") == str(region) else None
                if not prior or prior.get("unfinished") or (now - parse_time(prior["at"])).total_seconds() >= prior["wait"]:
                    ready.append((contact, region, part))
        return ready

    async def _copy(self) -> None:
        """Use one contact and one kind of work. Only complete pages advance a cursor."""
        ready = self._ready_copies()
        if not ready:
            return
        parts = {part for _, _, part in ready}
        since = self.base.state("since_notices", 0)
        notices = "notices" in parts and upkeep.asks_for_notices(since, "ordinary" in parts)
        part = "notices" if notices else "ordinary"
        self.base.set_state("since_notices", 0 if notices else min(9, since + 1))
        now = self.base.now()
        contact, region, _ = min(
            (row for row in ready if row[2] == part),
            key=lambda row: (not row[0].live(now), self._copied.get(row[0].node, {}).get(part, {}).get("at", "")))
        state = self._copied.get(contact.node)
        if state is None or state.get("region") != str(region) or "after" in state:
            # Earlier copies used an unfiltered cursor. A new set of types needs a new cursor.
            state = self._copied[contact.node] = {"region": str(region)}
        order = (("wwap.notice",),) if notices else _COPY_ORDER
        progress = state.setdefault(part, {"after": [None] * len(order), "wait": 0})
        progress.update(at=format_time(now), covered=False, unfinished=True)
        self.base.keep(COPIED, contact.node, state)
        named, covered = self.meeting.named(contact), True
        before = self.keeping.holder.following
        for number, types in enumerate(order):
            result = await self._copy_part(named, region, types, progress, number)
            if result is None:
                # No page. Retry after the contact wait (MSH-028), without
                # starting a new hour-long wait for a finished copy (MSH-036).
                if self._copied.get(contact.node) is state and self.keeping.holder.following != before:
                    progress["wait"] = 0
                    self.base.keep(COPIED, contact.node, state)
                return
            if not result:
                covered = False
            if not self.keeping.room_to_copy():
                covered = False
                break
        if self._copied.get(contact.node) is not state:
            return  # An address or region changed while a page was in flight.
        progress.pop("unfinished")
        progress["covered"] = covered
        progress["at"] = format_time(self.base.now())
        learned = self.keeping.holder.following != before
        progress["wait"] = publishing.next_wait(progress["wait"], reset=learned)
        self.base.keep(COPIED, contact.node, state)
        if all(state.get(k, {}).get("covered") for k in ("ordinary", "notices")):
            self.coverage.copied(region, contact.node, covers=True, more=False, at=self.base.now())

    async def _copy_part(self, named: Named, own: Region, types: tuple[str, ...], state: Record,
                         number: int) -> bool | None:
        """Return coverage for a complete copy, or None for an interrupted page."""
        covered = True
        while True:
            after = state["after"][number]
            # First the names alone. Of what this node has already, nothing is sent again.
            answer = await self.looking.ask(named, question(self.base, own, types, after=after))
            if answer is None:
                return None
            items = [item for item in answer.found["items"] if self._is_missing(item)]
            if len(items) * 4 <= len(answer.found["items"]):
                for item in items:
                    if not await self._fetch(named, item["name"]):
                        return None
            elif not await self._copy_page(named, own, types, after, answer.found["items"]):
                return None
            state["after"][number] = answer.found["next"]
            if named.node in self._copied:
                self.base.keep(COPIED, named.node, self._copied[named.node])
            covered = covered and answer.found["covers"]
            if not answer.found["more"]:
                return covered

    async def _copy_page(self, named: Named, own: Region, types: tuple[str, ...], after: str | None,
                         items: list[Mapping[str, Any]]) -> bool:
        """The records of one page of names, as many at a time as an action may move."""
        left = len(items)
        while left > 0:
            count = purse.get()
            room = max(rules.ACTION_BYTES_FEW_CONTACTS // 2, 0 if count is None else count.left // 2)
            fitting, size = 0, 0
            for item in items[len(items) - left:]:
                size += int(item["size"])
                if fitting and size > room:
                    break
                fitting += 1
            asked = question(self.base, own, types, after=after, limit=fitting,
                             room=room if fitting > 1 else rules.MAX_PUT_BYTES)
            answer = await self.looking.ask(named, asked)
            if answer is None or not answer.found["items"]:
                return answer is not None
            for record in sorted(answer.records, key=upkeep.copy_first):
                self._take(record, digest(record))
            for item in answer.found["items"][answer.shown:]:
                if self._is_missing(item) and not await self._fetch(named, item["name"]):
                    return False
            left -= len(answer.found["items"])
            after = answer.found["next"]
        return True

    def _is_missing(self, item: Mapping[str, Any]) -> bool:
        return item["name"] not in self.keeping.holder and item["name"] not in self._refused

    async def _fetch(self, named: Named, name: str) -> bool:
        record = await self.looking.record(named, name)
        if record is None and self.meeting.patience.waits(named.node, self.base.now()):
            return False  # A busy or unreachable peer says nothing about the record.
        self._take(record, name)
        return True

    def _take(self, record: Record | None, name: str) -> None:
        if record is None or self.keeping.take(record).status == "refused":
            # Not asked again today, whoever else offers it.
            self._refused[name] = self.base.now()
            while len(self._refused) > _REMEMBERED:
                self._refused.popitem(last=False)

    # Healing, MSH-038

    def _next_check(self) -> Region | None:
        own = self.coverage.own
        if not own or not own.bits:
            return None
        now = self._timer_time()
        passed = {region: (now - datetime.fromisoformat(row["at"])).total_seconds() for region, row in self._checks.items()}
        waits = {region: row["wait"] for region, row in self._checks.items()}
        return (upkeep.next_neighbour(own, self._visited, passed, waits)
                or upkeep.next_neighbour(own, (), passed, waits))

    def _save_checks(self) -> None:
        self.base.set_state("neighbour_checks", {str(region): row for region, row in self._checks.items()})

    def _lost(self, contact: Contact) -> None:
        own = self.coverage.own
        if own is None:
            return
        i = list_of(own, contact.region)
        if i is not None and i >= 0:
            there = own.neighbour(i)
            if there in self._checks:
                # End the longer wait, but retain the one-hour minimum.
                self._checks[there] = {**self._checks[there], "wait": 0}
                self._save_checks()

    async def _check(self) -> None:
        """Give every due neighbour a turn, nearest first, even across region changes."""
        own, base, meeting = self.coverage.own, self.base, self.meeting
        there = self._next_check()
        if there is None:
            return
        i = there.bits - 1
        now = self._timer_time()
        neighbours = {own.neighbour(bit) for bit in range(own.bits)}
        self._visited.intersection_update(neighbours)
        if there in self._visited:
            self._visited.clear()
        self._visited.add(there)
        base.set_state("neighbours_visited", sorted(map(str, self._visited)))
        # Keep the timestamps of recent checks if we change back to an earlier region.
        self._checks = {r: row for r, row in self._checks.items()
                        if r in neighbours or (now - datetime.fromisoformat(row["at"])).total_seconds() < rules.REGION_GAP}
        prior = self._checks.get(there, {"low": 0, "wait": 0})
        self._checks[there] = {**prior, "at": now.isoformat()}
        self._save_checks()
        base.flush()  # Record the attempt even if the node stops while asking.
        asked = question(base, there, ("wwap.node",), limit=1)
        for contact in upkeep.whom_to_ask(own, i, meeting.contacts, at=base.now()):
            await self.looking.ask(meeting.named(contact), asked)
        for candidate in meeting.candidates.inside(there)[:rules.CHECK_ASKS]:
            if meeting.may_try(candidate.node, candidate.at):
                await meeting.meet(Choice(candidate.node, candidate.at, candidate.sources))
        left = sum(meeting.may_try(item.node, item.at) for item in meeting.candidates.inside(there))
        stored, room = self.keeping.holder.region_bytes(own), self.keeping.room
        result = upkeep.check_neighbour(own, i, meeting.contacts, left, prior["low"], stored, room)
        wait = upkeep.after_check(self._checks[there]["wait"], 0, result.count)
        self._checks[there] = {"at": self._timer_time().isoformat(), "low": result.low, "wait": wait}
        self._save_checks()
        if self.set_region is None or self.coverage.own != own:
            return
        narrower = upkeep.narrow(own, meeting.contacts, stored, room)
        if narrower != own:
            await self.set_region(narrower)
        elif result.region != own:
            await self.set_region(result.region)

    # New contacts, MSH-025, MSH-028, MSH-036

    def _contact(self) -> tuple[Contact, Region | None] | None:
        """Apply task 6 to the actual contact lists, including outstanding waits."""
        meeting, now = self.meeting, self.base.now()
        rows = []
        for contact in meeting.contacts:
            row: Record = {"id": contact.node, "region": contact.region, "unanswered": contact.unanswered,
                           "heard": (now - contact.answered).total_seconds()}
            if meeting.patience.waits(contact.node, now):
                row["retry"] = 1
            elif contact.failures:
                row["retry"] = 0
            rows.append(row)
        node, region = upkeep.ask_contact(self.coverage.own, rows, alone=not meeting.live())
        contact = meeting.contacts.get(node) if node else None
        return (contact, region) if contact is not None else None

    async def _ask_contact(self) -> bool:
        """Ask the question for this contact's list. Return whether there was somebody to ask."""
        chosen = self._contact()
        if chosen is None:
            return False
        contact, region = chosen
        state = prior = None
        if region is None:
            asked = question(self.base, None)
        elif list_of(self.coverage.own, contact.region) == -1:
            state = self._copied.get(contact.node, {})
            prior = state.get("ordinary") if state.get("region") == str(region) else None
            asked = question(self.base, region, _FIRST, after=prior["after"][0] if prior else None)
        else:
            asked = question(self.base, region, ("wwap.node",), limit=1)
        answer = await self.looking.ask(self.meeting.named(contact), asked)
        if (answer and prior and not prior.get("unfinished") and asked["after"] is not None
                and self._copied.get(contact.node) is state and prior["after"][0] == asked["after"]
                and answer.found["next"] != asked["after"]):
            # The contact's order moved. Let task 2 check all priorities from
            # their saved positions. Task 6 did not copy even the first page.
            prior["wait"] = 0
            self.base.keep(COPIED, contact.node, state)
        return True

    def _background(self) -> str | None:
        last = self.base.state("tried_former")
        passed = (self._timer_time() - datetime.fromisoformat(last)).total_seconds() if last else rules.FORMER_CONTACT_GAP
        return upkeep.tries_background(len(self.meeting.candidates), len(self.meeting.contacts.former), passed)

    async def _try_next(self, *, short: bool) -> bool:
        choice = self.meeting.next_candidate(contacts_first=short,
                                             former_first=not short and self._background() == "former contact")
        if choice is None:
            return False
        if choice.former:
            self.base.set_state("tried_former", self._timer_time().isoformat())
            self.base.flush()
        await self.meeting.meet(choice)
        return True

    async def _explore(self) -> None:
        """With no live contact this is a contact turn. Use the other kind only as a fallback."""
        alone = not self.meeting.live()
        if await self._ask_contact() and alone:
            return
        await self._try_next(short=alone)

    async def _candidate(self) -> None:
        """Try somebody new. A new node that has nobody to try publishes in this turn."""
        if await self._try_next(short=True):
            return
        if self.timer.new and len(self.meeting.contacts):
            key = self._key_of_the_choice() or self.owning.keys.next(True)
            if key is not None:
                await self.publish_key(key, True)
        else:
            await self._ask_contact()

    async def _hand_over(self) -> None:
        if self.hand_over is not None:
            await self.hand_over()
