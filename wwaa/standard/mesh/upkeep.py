"""What a node does by itself: one timer, its clock, holding back and healing.

MSH-031, MSH-036 to MSH-038 and MSH-064.
"""
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from . import publishing, rules
from .addresses import limit_applies, under_group_limit
from .bundled import require
from .contacts import Contact, list_of
from .finding import wants_only_listings
from .lookup import fits, reference_bits
from .names import BOOK_RECORDS, WHOLE_SPACE, Region, region_or_none

# The timer, MSH-036

PUBLISH, COPY, CHECK, HAND_OVER, FETCH, EXPLORE = TASKS = range(1, 7)
"""The six tasks of MSH-036 in their order. The last one asks a contact and tries a candidate."""
CANDIDATE = 0
"""With few contacts: try the next candidate that MSH-028 allows, or a former contact when there is none."""


class Timer:
    """Which background action comes next, and how long to wait after it. A node has one of these.

    A node is new during its first 12 actions from its first contact on, as long as it has fewer
    than 4 live contacts or knows fewer than 4 copies under one of its own keys. A new node
    hurries: the first node of its network can stop at any moment. Before its first contact it
    only tries candidates (MSH-036).

    Prove contacts and publish only at the turns of this timer. Whoever does it at once after
    every start loses nothing by a crash, and then the limit of 12 means nothing.
    """

    def __init__(self, started: datetime, hurried: Iterable[datetime] = (), *, last: int = EXPLORE):
        """`started` is now, and `hurried` is what this property had before the last stop.

        A program that crashes and starts again and again goes on counting, so it never hurries
        more than 12 times in an hour.
        """
        again = timedelta(seconds=rules.NEW_NODE_AGAIN_AFTER)
        self._hurried = [time for time in hurried if abs(started - time) < again][-rules.NEW_NODE_ACTIONS:]
        self._actions = len(self._hurried)
        self._met = bool(self._hurried)
        self._first = True
        self._new = False
        self._last = last
        self._few = 0

    @property
    def hurried(self) -> tuple[datetime, ...]:
        """Instants of the first 12 live turns, including those with enough contacts and copies."""
        return tuple(self._hurried)

    def card(self) -> None:
        """A card from a person restarts the count. The first contact still occurs once per start."""
        self._hurried.clear()
        self._actions = 0

    def publish_first(self, live: int, fewest_copies: int | None) -> bool:
        """The first live turn since this start can borrow even a candidate turn (MSH-036)."""
        return (self._first and live > 0 and self._actions < rules.NEW_NODE_ACTIONS
                and fewest_copies is not None and fewest_copies < rules.NEW_NODE_COPIES)

    def next(self, work: Collection[int], live: int, at: datetime, fewest_copies: int | None = None, *,
             met: bool = True) -> int | None:
        """The next action: one of `TASKS`, `CANDIDATE`, or None when nothing has work.

        `work` has the tasks that have something to do, and `live` is the number of live
        contacts. `fewest_copies` is `OwnRecords.fewest_copies`. When `new` is true
        afterwards, `PUBLISH` takes the key with the fewest copies, and so does `CANDIDATE`
        when there is nobody to try.

        `met` says whether the node has a contact, or had one since it started. Otherwise the
        first node of a network would have used up its 12 actions when the second one comes.
        Make no call while there is not even a candidate, because then the node does nothing.
        """
        self._met = self._met or met
        if not self._met:
            return CANDIDATE
        first = self.publish_first(live, fewest_copies)
        if live:
            self._first = False
            self._actions += 1
            if self._actions <= rules.NEW_NODE_ACTIONS:
                self._hurried.append(at)
        self._new = self._is_new(live, fewest_copies)
        task = next_task(self._last, work, live, self._few, self._new, first=first)
        self._few = 0 if live >= rules.FEW_CONTACTS else self._few + 1
        if task == "candidate":
            return CANDIDATE
        if task == "contact":
            return EXPLORE
        if task == "fewest copies":
            # A new node borrows this turn. The ordinary task still has it.
            return PUBLISH
        if task is not None:
            self._last = task
        return task

    def _is_new(self, live: int, fewest_copies: int | None) -> bool:
        few = live > 0 and (live < rules.FEW_CONTACTS
                            or (fewest_copies is not None and fewest_copies < rules.NEW_NODE_COPIES))
        return few and self._actions <= rules.NEW_NODE_ACTIONS

    @property
    def new(self) -> bool:
        """Whether the last action was one of a new node."""
        return self._new

    def wait(self, moved: int, live: int, fewest_copies: int | None = None,
             capacity_bits: float | None = None) -> tuple[float, float]:
        """`wait_after` for the last action, with the contacts and copies that are there after it.

        If the first contact enables immediate publication, the next turn has no wait.
        """
        new = self._new if self._met else live > 0
        return wait_after(moved, live, capacity_bits, new=new and self._is_new(live, fewest_copies),
                          first=self.publish_first(live, fewest_copies))


def most_bytes(live: int) -> int:
    """How many bytes one action may move. One object, or one record with its evidence, is sent whole."""
    return rules.ACTION_BYTES if live >= rules.FEW_CONTACTS else rules.ACTION_BYTES_FEW_CONTACTS


def wait_after(moved: int, live: int, capacity_bits: float | None = None, *, new: bool = False,
               leaves: bool = False, first: bool = False) -> tuple[float, float]:
    """The shortest and the longest wait in seconds after an action. Draw one between them.

    `new` is for a new node, which `Timer.wait` knows. `leaves` and the immediate `first`
    turn have no wait. `capacity_bits` is the measured capacity of a slow shared link.
    """
    if leaves or first:
        return 0.0, 0.0
    usual = rules.WAIT if live >= rules.FEW_CONTACTS else rules.WAIT_FEW_CONTACTS
    shortest, longest = rules.NEW_NODE_WAIT if new else usual
    longer = max(moved, most_bytes(live)) // most_bytes(live)
    shortest, longest = shortest * longer, longest * longer
    if capacity_bits is not None and capacity_bits < rules.SLOW_LINK_BITS:
        least = 8 * moved / (rules.SLOW_LINK_PART * capacity_bits)
        shortest, longest = max(shortest, least), max(longest, least)
    return shortest, longest


def asks_for_notices(since: int, others_wait: bool) -> bool:
    """Make every tenth copying action a separate question for notices (MSH-037)."""
    return not others_wait or since >= 9


def copies_after(brought: Iterable[str]) -> int:
    """Copy wait after each turn. A contact's retry delay is separate (MSH-028)."""
    brought = list(brought)
    if not brought or brought[-1] in ("more", "interrupted"):
        return 0
    return publishing.backoff(what != "nothing" for what in brought if what != "interrupted")


def checks_after(checks: Iterable[tuple[int, int]]) -> int:
    """The wait after neighbour checks with `(gone, count)` results."""
    wait = 0
    for gone, count in checks:
        wait = after_check(wait, gone, count)
    return wait


def after_check(previous: int, gone: int, count: int) -> int:
    """The next wait for this particular neighbour."""
    return publishing.next_wait(previous, reset=gone > 0 or count < rules.THIN)


def ask_contact(own: Region | None, contacts: Iterable[Mapping[str, Any]], alone: bool = False
                ) -> tuple[str | None, Region | None]:
    """The contact of task 6 and the region to ask about (MSH-036)."""
    contacts = list(contacts)
    over = [item for item in contacts if item.get("retry", 1) <= 0]
    rest = [item for item in contacts if "retry" not in item]
    silent = all(item["heard"] >= rules.ASK_AFTER for item in contacts) or sum(
        item["heard"] < rules.CONTACT_LIVE for item in contacts) < rules.ASK_BELOW
    contact = over[0] if over else max(rest, key=lambda item: item["heard"]) if rest and silent else None
    if alone:
        contact = min([*over, *rest], key=lambda item: (item.get("unanswered", 0), item["heard"]), default=None)
    if contact is None or own is None or contact["region"] is None:
        return (contact["id"] if contact else None), None
    number = list_of(own, contact["region"])
    region = max((own, contact["region"]), key=lambda item: item.bits) if number == -1 else own.neighbour(number)
    return contact["id"], region


def tries_background(candidates: int, former: int, passed: float) -> str | None:
    """Whether task 6 tries a former contact or a candidate."""
    if former and passed >= rules.FORMER_CONTACT_GAP:
        return "former contact"
    return "candidate" if candidates else None


def next_task(last: int, work: Collection[int], live: int, actions: int, new: bool = False,
              first: bool = False) -> int | str | None:
    """The next task, including candidate/contact turns and new-node publication."""
    if live < rules.FEW_CONTACTS and actions % 2 == 0 and not first:
        return "candidate"
    if not live:
        return "contact"
    if new:
        return "fewest copies"
    return min(work, key=lambda task: (task - last - 1) % len(TASKS)) if work else None


def is_new(actions: int, before: Iterable[float], live: int, copies: Mapping[str, int],
           before_card: int | None = None) -> bool:
    """Whether the node is new during its first 12 qualifying actions (MSH-036)."""
    done = actions + sum(passed < 3_600 for passed in before) if before_card is None else actions - before_card
    return done < rules.NEW_NODE_ACTIONS and 0 < live and (
        live < rules.FEW_CONTACTS or min(copies.values(), default=rules.NEW_NODE_COPIES) < rules.NEW_NODE_COPIES)


def at_once(new: bool, actions: int, copies: Mapping[str, int]) -> bool:
    """Whether the first turn after the first contact comes at once and publishes."""
    return new and actions == 0 and min(copies.values(), default=rules.NEW_NODE_COPIES) < rules.NEW_NODE_COPIES


def fewest_key(keys: Mapping[str, Sequence[int]]) -> str:
    """The key with the fewest known copies and refusals together."""
    return min(keys, key=lambda name: sum(keys[name]))


def only_by_timer(ran_last: float | None) -> bool:
    """A restart within an hour proves contacts and publishes only at timer turns."""
    return ran_last is not None and ran_last < 3_600


# The clock, MSH-031

@dataclass(frozen=True)
class ClockState:
    """Whether to tell the operator, and what the node may do now.

    Without `sign` it signs nothing at all, so `held` in the answer to a `put` is null too.
    """
    tell: bool
    sign: bool
    delete: bool

    def check_question(self, question: Mapping[str, Any]) -> None:
        """Refuse only a question that asks for a signed answer while the node must not sign.

        Every other one is answered, and `as_of` states the clock of the node. Otherwise two
        nodes that were both off would wait for each other for ever (MSH-031).
        """
        require(self.sign or not question["sign"], "BUSY", "This node signs nothing until its clock is confirmed")


class ClockWatch:
    """Compare the wall clock with stored time, a forward clock, and recent contacts (MSH-031)."""

    def __init__(self, stored: datetime | None, wall: datetime, forward: float):
        self._stored = wall if stored is None else stored
        self._wall = wall
        self._offset = wall.timestamp() - forward
        self._doubt = False
        self._answers: dict[str, tuple[float, float, float]] = {}
        self._begin_doubt(stored, wall)

    def _begin_doubt(self, stored: datetime | None, wall: datetime) -> None:
        if stored is not None:
            behind = timedelta(seconds=rules.CLOCK_JUMP)
            self._doubt = wall < stored - behind or wall > stored + timedelta(seconds=rules.CLOCK_NOT_TRUSTED_AFTER)

    @property
    def stored(self) -> datetime:
        """The instant that the node keeps while its clock is in doubt."""
        return self._stored

    def heard_from(self, name: str, as_of: datetime, wall: datetime, forward: float) -> None:
        """Remember only the last answer of each contact and carry its clock forward."""
        self._answers[name] = as_of.timestamp(), wall.timestamp() - forward, forward

    def _recent(self, wall: datetime, forward: float) -> list[float]:
        return [as_of + forward - then for as_of, offset, then in self._answers.values()
                if forward - then < rules.JOINED_READ_BACK_WITHIN
                and abs(wall.timestamp() - forward - offset) <= rules.CLOCK_JUMP]

    def look(self, wall: datetime, forward: float, contacts: Sequence[datetime] = (),
             others: Sequence[datetime] = ()) -> ClockState:
        """Return what to tell the operator, and whether the node may sign and delete."""
        recent = [*(time.timestamp() for time in contacts), *self._recent(wall, forward)]
        self._doubt |= abs(wall.timestamp() - forward - self._offset) > rules.CLOCK_JUMP
        self._wall, self._offset = wall, wall.timestamp() - forward
        now = wall.timestamp()
        close = sum(abs(now - other) <= rules.CLOCK_JUMP for other in recent)
        if now > self._stored.timestamp() and 2 * close > len(recent):
            self._doubt = False
        if not self._doubt:
            self._stored = max(self._stored, wall)
        clocks = recent or [time.timestamp() for time in others]
        differ = sum(abs(now - other) > rules.CLOCK_JUMP for other in clocks)
        apart = 2 * differ > len(clocks)
        return ClockState(self._doubt or apart, self._signs(), not self._doubt and not apart)

    def _signs(self) -> bool:
        return not self._doubt and self._wall >= self._stored

    def starts_again(self, wall: datetime, forward: float) -> None:
        """Start again with the stored instant, without answers from the earlier run."""
        self._wall, self._offset, self._answers = wall, wall.timestamp() - forward, {}
        self._begin_doubt(self._stored, wall)

    def answer_at(self, sign: bool) -> datetime:
        """The clock for `as_of`, refusing a signed answer while signing is not allowed."""
        require(self._signs() or not sign, "BUSY", "This node signs nothing until its clock is confirmed")
        return self._wall

    def confirm(self) -> None:
        """The operator confirmed the time that the wall clock shows."""
        self._doubt = False
        self._stored = min(self._stored, self._wall)


# Holding back, MSH-037 and MSH-064

def _overlap(first: Region, second: Region) -> bool:
    return first.contains(second) or second.contains(first)


@dataclass
class _Part:
    region: Region
    since: datetime
    copying: set[str]
    copied: bool = False


class Coverage:
    """For which regions a node may answer with `covers` true (MSH-037)."""

    def __init__(self, own: Region | None, last_contact: datetime | None = None, *,
                 held_back: Iterable[Region] | None = None):
        self.own = own
        beginning = datetime(1970, 1, 1, tzinfo=timezone.utc)
        regions = [own] if held_back is None and own is not None else list(held_back or ())
        since = last_contact or beginning
        self._parts = [_Part(region, since, set()) for region in regions]
        self._live = self._last = last_contact
        self._room: datetime | None = beginning
        self.copy_due = False
        """A new wait ends the delays on all copy sources, even for the same region (MSH-036)."""
        self.forget_offers = False
        """Only a wait for the whole region replaces the old offers (MSH-037)."""

    @property
    def held_back(self) -> tuple[Region, ...]:
        return tuple(part.region for part in self._parts)

    def state(self) -> dict[str, Any]:
        """Local memory for an ordinary restart. Keep the full precision of the node's clock."""
        return {"region": str(self.own) if self.own is not None else None,
                "copy_due": self.copy_due,
                "forget_offers": self.forget_offers,
                "last": self._last.isoformat() if self._last else None,
                "live": self._live.isoformat() if self._live else None,
                "room": self._room.isoformat() if self._room else None,
                "parts": [{"region": str(part.region), "since": part.since.isoformat(),
                           "copying": sorted(part.copying), "copied": part.copied} for part in self._parts]}

    @classmethod
    def resume(cls, own: Region | None, state: Mapping[str, Any]) -> "Coverage":
        """An ordinary restart changes nothing, even when several waits overlap (MSH-037)."""
        coverage = cls(own)
        if own != region_or_none(state["region"]):
            return coverage
        coverage.copy_due = state["copy_due"]
        coverage.forget_offers = state.get("forget_offers", coverage.copy_due)
        coverage._last = datetime.fromisoformat(state["last"]) if state["last"] else None
        coverage._live = datetime.fromisoformat(state["live"]) if state["live"] else None
        coverage._room = datetime.fromisoformat(state["room"]) if state["room"] else None
        coverage._parts = [
            _Part(Region.parse(part["region"]), datetime.fromisoformat(part["since"]),
                  set(part["copying"]), part["copied"]) for part in state["parts"]]
        return coverage

    def _hold_back(self, region: Region | None, at: datetime) -> None:
        if region is not None:
            self._parts.append(_Part(region, at, set()))
            self.copy_due = True

    def hold_back_all(self, at: datetime | None = None) -> None:
        """A new wait for the whole region replaces all earlier waits (MSH-037)."""
        self._parts = []
        self.forget_offers = True
        self._hold_back(self.own, at or datetime(1970, 1, 1, tzinfo=timezone.utc))

    @property
    def has_room(self) -> bool:
        """Whether the store has room to copy, as of the latest check."""
        return self._room is not None

    def store_full(self, at: datetime) -> None:
        self.hold_back_all(at)
        self._room = None

    def store_has_room(self, at: datetime) -> None:
        self._room = at

    def region_changed(self, own: Region | None, at: datetime | None = None) -> None:
        """Keep the clock and copy progress of every part that stays (MSH-037)."""
        old, self.own = self.own, own
        if own is None or old is None or not _overlap(old, own):
            self.hold_back_all(at)
        elif own.contains(old):
            start = at or datetime(1970, 1, 1, tzinfo=timezone.utc)
            for i in range(own.bits, old.bits):
                self._hold_back(old.neighbour(i), start)
        else:
            self._parts = [part for part in self._parts if _overlap(part.region, own)]
            for part in self._parts:
                if part.region.contains(own):
                    part.region = own

    def copied(self, region: Region, node: str, covers: bool = True, more: bool = False,
               at: datetime | None = None, *, live: Callable[[str], bool] | None = None) -> None:
        """A live contact answered while this node copied `region` from it."""
        if at is not None:
            self._lapse(at)
        for part in self._parts:
            if covers and region.contains(part.region):
                part.copying.add(node)
                part.copied |= not more
        if at is not None:
            self._answered(at, live)

    def contact_is_gone(self, node: str) -> None:
        for part in self._parts:
            part.copying.discard(node)

    def contact(self, at: datetime, *, live: Callable[[str], bool] | None = None) -> None:
        """A contact gave a well-formed answer."""
        self._lapse(at)
        self._answered(at, live)

    def _answered(self, at: datetime, live: Callable[[str], bool] | None) -> None:
        if live is not None:
            for part in self._parts:
                if part.copying:
                    part.copying = {node for node in part.copying if live(node)}
        if self._last is None or at - self._last >= timedelta(seconds=rules.CONTACT_LIVE):
            self._live = at
        self._last = at
        self._end(at)

    def _lapse(self, at: datetime) -> None:
        if self._last is not None and at - self._last > timedelta(seconds=rules.ALONE_FOR):
            self.hold_back_all(self._last + timedelta(seconds=rules.ALONE_FOR))
            self._last = self._live = None

    def _end(self, at: datetime) -> None:
        complete = timedelta(seconds=rules.COMPLETE_AFTER)
        self._parts = [part for part in self._parts if self._room is None
                       or at - max(part.since, self._live or part.since, self._room) < complete
                       or part.copying and not part.copied]

    def covers(self, region: Region | None, at: datetime) -> bool:
        """The member `covers` of an answer to a question about `region`."""
        self._lapse(at)
        if region is None or self.own is None or not self.own.contains(region):
            return False
        return not any(_overlap(region, part.region) for part in self._parts)


def covers(coverage: Coverage, question: Mapping[str, Any], at: datetime, *, directory: bool = False) -> bool:
    """The member `covers` of the answer to a question (MSH-019, MSH-041).

    `directory` says that the node has the role `directory` and holds listings of the whole space.
    """
    region = region_or_none(question["region"])
    return region is not None and ((directory and wants_only_listings(question)) or coverage.covers(region, at))


def copy_first(record: Mapping[str, Any]) -> int:
    """The place of a record when parts of a network meet again: the lowest is copied first (MSH-037)."""
    kind = record["type"]
    if kind in ("wwap.revocation", "wwap.identity"):
        return 0
    if kind in BOOK_RECORDS:
        return 1
    if kind == "wwap.notice":
        return 4
    return 2 if kind == "wwap.node" or record.get("withdrawn") else 3


@dataclass(frozen=True)
class OwnRecord:
    """What follows when a node meets a record of its own."""
    tell: bool
    sign: bool


def own_record_seen(revision: int, remembered: int, *, awaiting_confirmation: bool = False) -> OwnRecord:
    """Compare a verified own record from another node with the highest revision that this one remembers.

    A higher one means that the node started from an old copy, or that somebody else uses its
    key. Tell the operator and call `Coverage.hold_back_all` on the first such sighting.
    Sign nothing until the operator confirms that no second copy runs, even
    when the next record is older (MSH-064).
    """
    ahead = revision > remembered
    return OwnRecord(tell=ahead, sign=not (ahead or awaiting_confirmation))


# Healing, MSH-038

def next_neighbour(own: Region, checked: Iterable[Region] = (), passed: Mapping[Region, float] = {},
                   waits: Mapping[Region, float] = {}, soon: Iterable[Region] = ()) -> Region | None:
    """The nearest unchecked neighbour whose wait is over (MSH-036, MSH-038)."""
    checked, soon = set(checked), set(soon)
    for i in reversed(range(own.bits)):
        region = own.neighbour(i)
        gap = rules.REGION_GAP if region in soon else max(rules.REGION_GAP, waits.get(region, 0))
        if region not in checked and (region not in passed or passed[region] >= gap):
            return region
    return None


def copy_source(own: Region, contacts: Iterable[Mapping[str, Any]], last: str | None) -> tuple[str | None, Region | None]:
    """The next contact to copy from and the smaller of the two regions (MSH-036)."""
    mine = [item for item in contacts if item["region"] is not None and _overlap(own, item["region"])]
    place = [item["id"] for item in mine].index(last) + 1 if last else 0
    contact = next((item for item in [*mine[place:], *mine[:place]] if item.get("wait", 0) <= 0), None)
    if contact is None:
        return None, None
    return contact["id"], max((own, contact["region"]), key=lambda region: region.bits)


# Healing, MSH-038

@dataclass(frozen=True)
class NeighbourCheck:
    """The result of one check. `region` is the own region that follows from it."""
    count: int
    low: int
    """How many checks of this neighbour in a row counted fewer than 4. Give it to the next check."""
    region: Region


def whom_to_ask(own: Region, i: int, contacts: Iterable[Contact], *, at: datetime | None = None) -> list[Contact]:
    """Up to 8 contacts for a check of `N(i)`: those there not heard from for longest first, then others."""
    there = own.neighbour(i)
    ordered = sorted(contacts, key=lambda item: item.answered)
    ordered.sort(key=lambda item: item.region is None or not there.contains(item.region))
    chosen = ordered[:rules.CHECK_ASKS]
    if at is None:
        return chosen
    # A recent answer from inside N(i) uses a place without another question.
    return [item for item in chosen if item.region is None or not there.contains(item.region)
            or at - item.answered >= timedelta(hours=8)]


def check_neighbour(own: Region, i: int, contacts: Iterable[Contact], candidates: int, low: int,
                    stored: int, room: int) -> NeighbourCheck:
    """Count who holds the neighbour region `N(i)`, and widen the own region when too few do.

    `candidates` is the number of nodes in `N(i)` that are left to try. Invented ones cannot
    hold up the repair, because three low counts in a row are enough. `stored` has the bytes of
    the records with a key in the own region, `Holder.region_bytes`, and `room` those that the
    operator allows. The region stays when these records, doubled for each bit less, do not fit.
    """
    everybody, there = list(contacts), own.neighbour(i)
    counted = [item for item in everybody if item.region is not None and
               (there.contains(item.region) or fits(item.region, there, own.bits))]
    limited = limit_applies(item.group for item in everybody)
    count = len(under_group_limit(counted, lambda item: item.group, limited))
    low = low + 1 if count < rules.VERY_THIN else 0
    thin = count < rules.THIN and candidates == 0
    widens = stored << own.bits - i <= room and (thin or low >= rules.VERY_THIN_CHECKS)
    return NeighbourCheck(count, low, own.first(i) if widens else own)


def narrow(own: Region, contacts: Iterable[Contact], stored: int, room: int, drawn_half: int = 0) -> Region:
    """The own region with one bit more, or unchanged when it fits or when too few others hold it.

    `stored` and `room` are those of `check_neighbour`. So records of others with keys outside
    of the region never make it narrower, however many somebody offers. Wider claims do not count,
    because they could make every node leave. The half with fewer nodes stays, and the first
    one when both have the same number.
    """
    if stored <= room:
        return own
    regions = [item.region for item in contacts if list_of(own, item.region) == -1 and item.region is not None]
    near = [region for region in regions if region.bits >= own.bits - rules.FITTING_BITS]
    if own.bits == rules.MAX_BITS or len(near) <= rules.NARROW_ABOVE:
        return own
    halves = own.halves()
    ordered = halves[drawn_half], halves[1 - drawn_half]
    return min(ordered, key=lambda half: sum(half.contains(region) for region in near))


def first_region(known: int, regions: Iterable[Region | None], drawn: str) -> Region:
    """The region of a new node that knows `known` nodes with these regions. `drawn` is a random key."""
    if known < rules.WHOLE_SPACE_BELOW:
        return WHOLE_SPACE
    return Region.of(drawn, reference_bits(None, regions))
