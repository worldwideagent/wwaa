"""Whom to ask and whom to name: levels, `near` and lookups (MSH-020, MSH-033, MSH-034)."""
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import islice
from statistics import median_low
from typing import Any

from . import rules
from .addresses import limit_applies, under_group_limit
from .contacts import Contact
from .names import WHOLE_SPACE, Region

# Levels, section 2 and MSH-020

def reference_bits(own: Region | None, regions: Iterable[Region | None]) -> int:
    """The number of bits of the own region, or the lower median of those of the contacts, or 0."""
    if own is not None:
        return own.bits
    known = [region.bits for region in regions if region is not None]
    return median_low(known) if known else 0


def fits(region: Region | None, target: Region, reference: int) -> bool:
    """Whether a node with this region is a fitting node for the key or region `target`."""
    return region is not None and region.contains(target) and region.bits >= reference - rules.FITTING_BITS


def level(region: Region | None, target: Region, reference: int) -> tuple[bool, int, bool]:
    """The level of a node for a key or region. A higher value is a higher level.

    All fitting nodes have the same one. A wider claim costs nothing, so it earns nothing.
    """
    if fits(region, target, reference):
        return True, 0, False
    if region is None:
        return False, 0, False
    return False, region.shared(target), region.contains(target)


def near(contacts: Iterable[Contact], target: Region | None, reference: int, drawn: Sequence[str],
         at: datetime) -> list[Contact]:
    """Whom to name in an answer (MSH-020).

    `drawn` has the names of all contacts in a new random order. The half that is known
    longest gets the first places, so that many new nodes cannot fill the whole answer.
    """
    known = sorted(contacts, key=lambda item: item.since)
    limited = limit_applies(item.group for item in known)
    recent = [item for item in known if at - item.answered < timedelta(seconds=rules.NEAR_ANSWERED_WITHIN)]
    order = {node: place for place, node in enumerate(drawn)}
    by_draw = sorted(recent, key=lambda item: order.get(item.node, len(order)))
    taken: Counter[str] = Counter()
    chosen: list[Contact] = []
    if target is not None:
        def by_level(item: Contact) -> tuple[bool, int, bool]:
            return level(item.region, target, reference)
        longest = sorted(recent[:(len(recent) + 1) // 2], key=by_level, reverse=True)
        chosen = under_group_limit(longest, _group, limited, taken)[:rules.NEAR_LONGEST_KNOWN]
        taken = Counter(_group(item) for item in chosen)
    others = under_group_limit((item for item in by_draw if item not in chosen), _group, limited, taken)
    others = others[:rules.NEAR_PLACES - len(chosen)]
    if target is not None:
        others.sort(key=lambda item: level(item.region, target, reference), reverse=True)
    return (chosen + others)[:rules.NEAR_PLACES]


def _group(item: Any) -> str:
    return item.group


# Lookup, MSH-033

_NOT_STATED = object()

@dataclass(frozen=True)
class Named:
    """A node as an answer names it. Its region and address group are claims."""
    node: str
    region: Region | None
    group: str
    at: tuple[Mapping[str, Any], ...] = ()
    address: str = ""


class _Path:
    """One of the paths of a lookup: its answers, and how many nodes were taken from each."""

    def __init__(self, start: Named):
        self.answers: list[list[Named]] = [[start]]
        self.taken = [0]
        self.waiting = False
        self.arrived = False

    def add(self, named: Iterable[Named]) -> None:
        self.answers.append(list(named)[:rules.NEAR_PLACES])
        self.taken.append(0)


@dataclass(frozen=True)
class Report:
    """What to tell a person about a lookup without a result (MSH-034). Never that something does not exist."""
    answers: int
    covering: int
    groups: int
    leave_out: int = 0

    def __str__(self) -> str:
        if not self.answers:
            return "no answer"
        return (f"not found by {self.covering} nodes in {self.groups} address groups, "
                f"nor by {self.answers - self.covering} others. "
                f"{self.leave_out} of them left something out by choice")


def _distinct(starts: Iterable[Named], me: str | None) -> Iterator[Named]:
    seen = set()
    for named in starts:
        key = named.node, named.address
        if named.node != me and key not in seen:
            seen.add(key)
            yield named


class Lookup:
    """One lookup of a key. It decides whom to ask, and when it is over.

    Call `take` for the next node, ask it, and report with `answered` or `silent`. Several
    questions can be open at a time, at most one on each path. Asked one after the other,
    the order is exactly the one of MSH-033. An answer that fails a check is reported with
    `silent`, and never ends a lookup.
    """

    def __init__(self, key: Region, reference: int, starts: Iterable[Named], *, me: str | None = None,
                 wanted: int | None = None):
        self.key = key
        self.reference = reference
        self.wanted = wanted
        """How many verified listings the caller wants, or None when it looks for one slot."""
        self.found: int | None = None
        """The highest revision that was verified so far."""
        self.listings = 0
        self.asked: list[str] = []
        self.answers: list[tuple[Named, int | None]] = []
        """Every node that answered, with the revision that it showed. `publishing` goes on with them."""
        self.end: str | None = None
        """`done`, `64 asked` or `nobody left` when the lookup is over."""
        self._me = me
        self._starts = _distinct(starts, me)
        self._paths = [_Path(start) for start in islice(self._starts, rules.LOOKUP_PATHS)]
        self._turn = 0
        self._found_in_round = False
        self._from_one_group = rules.LOOKUP_FROM_ONE_GROUP
        self._groups_asked: Counter[str] = Counter()
        self._open: dict[str, tuple[_Path, Named]] = {}
        self._since_newest = 0
        self._covering: dict[str, str] = {}
        self._leave_out: set[str] = set()
        self._silent: dict[str, str] = {}

    # Who is next

    def take(self) -> Named | None:
        """The next node to ask. None when the lookup is over, or when every path waits for an answer."""
        while self.end is None and not self._is_over():
            if self._turn == len(self._paths):
                if self._open and not self._found_in_round:
                    return None
                self._next_round()
                continue
            path = self._paths[self._turn]
            self._turn += 1
            if path.arrived and self.wanted is None and self._ready():
                continue
            choice = None if path.waiting else self._next(path)
            if choice is not None:
                self._found_in_round = path.waiting = True
                self._open[choice.node] = path, choice
                self.asked.append(choice.node)
                self._groups_asked[choice.group] += 1
                self._silent[choice.node] = choice.address
                return choice
        return None

    def _is_over(self) -> bool:
        if self._done():
            self.end = "done"
        elif len(self.asked) >= rules.LOOKUP_NODES:
            if self._open:
                return True
            self.end = f"{rules.LOOKUP_NODES} asked"
        return self.end is not None

    def _next_round(self) -> None:
        if not self._found_in_round:
            left = [named for path in self._paths for answer in path.answers for named in answer
                    if not self._was_asked(named)]
            if left:
                self._from_one_group += 1
            elif not self.answers and (more := self._next_starts()):
                for path, named in zip(self._paths, more, strict=False):
                    path.add([named])
            else:
                self.end = "done" if self._ready() else "nobody left"
        self._turn, self._found_in_round = 0, False

    def _next_starts(self) -> list[Named]:
        # Only a lookup with no checked answers reaches this fallback.
        remaining = (named for named in self._starts if named.node not in self.asked)
        return list(islice(remaining, len(self._paths)))

    def _was_asked(self, named: Named) -> bool:
        if named.node == self._me:
            return True
        if named.node not in self.asked:
            return False
        return not (named.node in self._silent and self.asked.count(named.node) < 2
                    and named.address != self._silent[named.node])

    def _next(self, path: _Path) -> Named | None:
        free = [(level(named.region, self.key, self.reference), number, named)
                for number, answer in enumerate(path.answers) for named in answer
                if not self._was_asked(named) and self._groups_asked[named.group] < self._from_one_group]
        if not free:
            return None
        highest = max(item[0] for item in free)
        best = [item for item in free if item[0] == highest]
        if highest[0]:
            # Take fitting nodes from different answers, so that no single one leads the path.
            fewest = min(path.taken[number] for _, number, _ in best)
            best = [item for item in best if path.taken[item[1]] == fewest]
        _, number, named = best[0]
        path.taken[number] += 1
        return named

    # What came back

    def answered(self, node: str, named: Iterable[Named] = (), *, covers: bool = False, revision: int | None = None,
                 listings: int = 0, leaves_out: bool = False,
                 region: Region | None | object = _NOT_STATED, group: str | None = None) -> None:
        """A checked answer came. Its own region and reached group replace the earlier claims."""
        path, asked = self._closed(node)
        self._silent.pop(node, None)
        path.add(named)
        if group is not None and group != asked.group:
            self._groups_asked[asked.group] -= 1
            self._groups_asked[group] += 1
        asked = Named(node, asked.region if region is _NOT_STATED else region, group or asked.group,
                      asked.at, asked.address)
        self.answers.append((asked, revision))
        if leaves_out:
            self._leave_out.add(node)
        self.listings += listings
        if revision is not None and (self.found is None or revision > self.found):
            self.found, self._since_newest = revision, 0
        elif self.found is not None:
            self._since_newest += 1
        if covers and fits(asked.region, self.key, self.reference):
            path.arrived = True
            self._covering[node] = asked.group

    def silent(self, node: str) -> None:
        """No answer came, or it failed a check. The node counts as asked."""
        self._closed(node)

    def _closed(self, node: str) -> tuple[_Path, Named]:
        path, asked = self._open.pop(node)
        path.waiting = False
        if not self._found_in_round:
            # Every path was waiting. This one can go on.
            self._turn = 0
        return path, asked

    def _ready(self) -> bool:
        groups = set(self._covering.values())
        if len(self._covering) < rules.LOOKUP_COVERING:
            return False
        if len(groups) < rules.LOOKUP_GROUPS and any(
                fits(named.region, self.key, self.reference) and named.group not in groups
                for path in self._paths for answer in path.answers for named in answer
                if not self._was_asked(named)):
            return False
        if self.wanted is not None:
            return self.listings >= self.wanted
        return self.found is not None and self._since_newest >= rules.LOOKUP_WITHOUT_NEWER

    def _done(self) -> bool:
        if not self._ready():
            return False
        if self.wanted is not None or all(path.arrived for path in self._paths):
            return True
        if len(self.asked) >= 32:
            return True
        return all(path.arrived or not any(not self._was_asked(named) for answer in path.answers for named in answer)
                   for path in self._paths)

    @property
    def named(self) -> list[Named]:
        """Every starting node and every node named by an answer, including those asked."""
        return [named for path in self._paths for answer in path.answers for named in answer]

    @property
    def report(self) -> Report:
        return Report(len(self.answers), len(self._covering), len(set(self._covering.values())), len(self._leave_out))


def _first_paths(starts: Iterable[Named]) -> list[Named]:
    return list({named.node: named for named in starts}.values())[:rules.LOOKUP_PATHS]


def choose_starts(contacts: Iterable[Contact], key: Region, reference: int) -> list[Named]:
    """The first contact of each path, up to eight (MSH-033)."""
    return list(islice(start_order(contacts, key, reference), rules.LOOKUP_PATHS))


def start_order(contacts: Iterable[Contact], key: Region, reference: int) -> Iterator[Named]:
    """Rank contacts as needed, from different sources where possible (MSH-033).

    Among equal ones the higher level comes first, then the one known longer. All contacts
    that nobody introduced count for one source, so that strangers do not come first.
    """
    left = sorted(contacts, key=lambda item: item.since)
    left.sort(key=lambda item: level(item.region, key, reference), reverse=True)
    used: Counter[str] = Counter()
    while left:
        item = min(left, key=lambda item: min(used[name] for name in item.sources or {rules.NO_SOURCE}))
        left.remove(item)
        used.update(item.sources or {rules.NO_SOURCE})
        yield Named(item.node, item.region, item.group, item.at)


def region_to_ask(key: str, region: Region | None, bits: int = rules.MAX_BITS) -> Region:
    """The region of the question to one node (MSH-033).

    A node whose region does not contain the key learns at most 8 bits more of it than its
    region has. `bits` hides more of the key from everybody.
    """
    whole, own = Region.of(key), region or WHOLE_SPACE
    if region is not None and region.contains(whole):
        return whole.first(bits)
    return whole.first(min(bits, own.bits + rules.LOOKUP_EXTRA_BITS))
