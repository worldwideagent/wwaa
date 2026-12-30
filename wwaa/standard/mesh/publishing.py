"""The copies of own records: where to offer them, what to read back and when to sign again (MSH-035, MSH-036)."""
from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..encoding import canonical, digest, format_time, parse_time
from . import rules
from .lookup import Named, level
from .names import Region, key_of, keys_of, region_or_none
from .slots import Slot, slot_of


# One key of one record

class Publication:
    """Offer in lookup order within each level (MSH-035).

    Start with the nodes that returned this revision. `promised` and `refused`
    give seconds since the last offer to nodes that claimed a copy or answered
    NOT_WANTED. Tell the plan which offers succeeded, one at a time.
    """

    def __init__(self, nodes: Iterable[Named], key: Region, reference: int, kept: Iterable[Named] = (), *,
                 promised: Mapping[str, float] | None = None, refused: Mapping[str, float] | None = None,
                 offered: Collection[str] = ()):
        unique = {named.node: named for named in nodes}
        by_level = sorted(unique.values(), key=lambda item: level(item.region, key, reference), reverse=True)
        self._covering = {item.node for item in by_level if _may_list(item.region, key)}
        self._left = iter(sorted(by_level, key=lambda item: item.node not in self._covering))
        self._kept = {item.node for item in kept}
        self._few = len(self._kept) < rules.NEW_NODE_COPIES
        self._promised, self._refused = promised or {}, refused or {}
        self._offered = set(offered)
        self._good: dict[str, str] = {}

    @property
    def copies(self) -> int:
        return len(self._kept)

    def take(self) -> Named | None:
        for item in self._left:
            node = item.node
            if len(self._good) >= rules.COPIES:
                groups = set(self._good.values())
                if node not in self._covering or len(groups) >= rules.COPY_GROUPS:
                    return None
                if item.group in groups:
                    continue
            if node in self._kept:
                self._good[node] = item.group
                continue
            if node in self._offered or self._refused.get(node, rules.DAY) < rules.DAY:
                continue
            if not self._few and self._promised.get(node, rules.DAY) < rules.DAY:
                continue
            return item
        return None

    def kept(self, named: Named) -> None:
        """A node passed over for not returning a promised copy must show it before it counts again."""
        if named.node not in self._promised:
            self._kept.add(named.node)
            self._good[named.node] = named.group


class Offers:
    """Replies for one revision, shared across its keys and batched offers.

    The last offer time determines when a node may be tried again. A returned
    copy clears a broken promise. A successful objection clears only a refusal.
    """

    def __init__(self, rows: Iterable[Sequence[str]] = ()):
        self._last = {node: (status, parse_time(when)) for node, status, when in rows}

    def rows(self) -> list[list[str]]:
        return [[node, status, format_time(when)] for node, (status, when) in self._last.items()]

    def received(self, node: str, kept: bool, at: datetime) -> None:
        previous = self._last.get(node)
        status = "passed" if previous and previous[0] == "passed" else "kept"
        self._last[node] = (status if kept else "refused", at)

    def shown(self, node: str, at: datetime) -> None:
        last = self._last.get(node)
        self._last[node] = ("kept", last[1] if last else at)

    def missing(self, node: str) -> None:
        prior = self._last.get(node)
        if prior and prior[0] == "kept":
            self._last[node] = ("passed", prior[1])

    def objection_kept(self, node: str) -> None:
        if self.refused(node):
            del self._last[node]

    def refused(self, node: str) -> bool:
        return node in self._last and self._last[node][0] == "refused"

    def passed(self, node: str) -> bool:
        return node in self._last and self._last[node][0] == "passed"

    def may_offer(self, node: str, at: datetime, *, together: bool = False) -> bool:
        previous = self._last.get(node)
        if not previous:
            return True
        if previous[0] == "refused":
            return (at - previous[1]).total_seconds() >= rules.DAY
        return not together

    def publication(self, nodes: Iterable[Named], key: Region, reference: int,
                    shown: Iterable[Named], before: Iterable[Named], at: datetime) -> Publication:
        nodes, shown, before = list(nodes), list(shown), list(before)
        returned, offered = {item.node for item in shown}, {item.node for item in before}
        for item in nodes:
            if item.node in returned:
                self.shown(item.node, at)
            elif item.node not in offered:
                self.missing(item.node)
        promised, refused = {}, {}
        for item in nodes:
            previous = self._last.get(item.node)
            if previous:
                status, when = previous
                if status in ("refused", "passed"):
                    ages = refused if status == "refused" else promised
                    ages[item.node] = (at - when).total_seconds()
        return Publication(nodes, key, reference, [*shown, *before], promised=promised, refused=refused,
                           offered=offered)


def offer_again(answers: Iterable[tuple[Named, int | None]], revision: int, key: Region,
                reference: int) -> list[Named]:
    """Whom to offer a record after its key was read back (MSH-035).

    `answers` is that of the `Lookup`, and `revision` that of the own record. These are the
    ones of the 8 nearest covering nodes that did not show it, however many other nodes did.
    Whoever wants to hide a record can claim any number of copies, but cannot take the
    place of the nearest nodes by that.
    """
    covering = [(named, shown) for named, shown in answers if _may_list(named.region, key)]
    covering.sort(key=lambda answer: level(answer[0].region, key, reference), reverse=True)
    return [named for named, shown in covering[:rules.COPIES] if shown != revision]


def offer_with(first: Mapping[str, Any], others: Iterable[Mapping[str, Any]],
               region: Region | None) -> list[Mapping[str, Any]]:
    """The records of one `put` to a node with this region (MSH-035).

    These are `first` and, as far as they fit, the other own ones that the node may list. A
    young network gets its copies in a few questions that way. Report each one that is kept
    with `OwnRecords.kept_too`.
    """
    chosen, left = [first], rules.MAX_PUT_BYTES - len(canonical(first))
    for record in others:
        size = len(canonical(record))
        if (record != first and len(chosen) < rules.MAX_PUT_OBJECTS and size <= left
                and any(_may_list(region, Region.of(key_of(*key))) for key in keys_of(record))):
            chosen.append(record)
            left -= size
    return chosen


def first_offer(first_turn: bool, region: Region | None, key: Region) -> bool:
    """Only the first turn can offer before lookup, to contacts that may cover the key."""
    return first_turn and (region is None or region.contains(key))


def _may_list(region: Region | None, key: Region) -> bool:
    return region is not None and region.contains(key)


def publication_plan(key: Region, reference: int, nodes: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Run the same publication over a completed trace of responses."""
    data = {item["id"]: item for item in nodes}
    named = [Named(node, region_or_none(item["region"]), item["group"]) for node, item in data.items()]
    work = Publication(named, key, reference, (n for n in named if data[n.node]["returned"]),
                       promised={n: d["kept_before"] for n, d in data.items() if "kept_before" in d},
                       refused={n: d["refused_before"] for n, d in data.items() if "refused_before" in d})
    offered = []
    while (choice := work.take()) is not None:
        offered.append(choice.node)
        if data[choice.node]["status"] in ("kept", "known"):
            work.kept(choice)
    return {"offered": offered, "known_copies": work.copies}


def offer_together(own: Iterable[Mapping[str, Any]], receiver: Region | None, refuses: Collection[str] = (),
                   left: int = rules.MAX_OBJECT_BYTES, passed_over: Collection[str] = (),
                   wanted: Region | None = None) -> dict[str, Any]:
    """Records carried by one offer, and known copies of each key afterwards (MSH-035)."""
    own = list(own)
    wanted = wanted or Region.parse(next(iter(own[0]["copies"])))
    offered, size, copies = [], 0, Counter()
    for record in own:
        fits = len(offered) < rules.MAX_PUT_OBJECTS and size + record["size"] <= left
        covered = receiver is not None and any(receiver.contains(Region.parse(key)) for key in record["copies"])
        if record is own[0] or (covered and record["id"] not in passed_over and fits):
            offered.append(record["id"])
            size += record["size"]
        for key, known in record["copies"].items():
            region = Region.parse(key)
            copied = (record["id"] in offered and record["id"] not in refuses
                      and (region == wanted or (receiver is not None and receiver.contains(region))))
            copies[key] = known + copied
    return {"offered": offered, "copies": dict(copies)}


def keys_to_publish(record: Mapping[str, Any], before: Mapping[str, Any] | None = None) -> list[tuple[str, str]]:
    """Kind and value of every key to which a new revision goes, also those that only the one before had."""
    keys = [*keys_of(record), *(keys_of(before) if before is not None else ())]
    return list(dict.fromkeys(keys))


# All keys of all own records

@dataclass(frozen=True)
class OwnKey:
    """One own record under one of its keys."""
    slot: Slot
    kind: str
    value: str

    @property
    def region(self) -> Region:
        """What to look up."""
        return Region.of(key_of(self.kind, self.value))


@dataclass
class _Copies:
    old: bool
    """Only the revision before had this key. The new one goes there once."""
    nodes: set[str] = field(default_factory=set)
    changed: bool = True
    turn: int = 0
    refusals: set[str] = field(default_factory=set)
    contacts: set[str] = field(default_factory=set)
    checked: datetime | None = None
    delay: int = 0

    def ready(self, at: datetime, contacts: Collection[str]) -> bool:
        if self.changed or self.checked is None:
            return True
        passed = (at - self.checked).total_seconds()
        return passed >= self.delay or looks_again(len(self.nodes), self.contacts, contacts, passed)


class OwnRecords:
    """Which key of the own records has its turn, and who is known to keep a copy there (MSH-035, MSH-036).

    The timer gives a turn to one key at a time. Look the key up, and report with `shown` who
    returned the record. Then offer it: with a `Publication` when `changed` says so or the
    node is new, and otherwise to those of `offer_again`. Report each that takes it with
    `kept`, the records that went along by `offer_with` with `kept_too`, and call `done`.
    """

    def __init__(self) -> None:
        self._keys: dict[OwnKey, _Copies] = {}
        self._turn = 0

    def __len__(self) -> int:
        return len(self._keys)

    def publish(self, record: Mapping[str, Any], before: Mapping[str, Any] | None = None) -> None:
        """Take a new or changed record. After a restart, give each one again.

        `before` is the revision before it, when the node started again since then.
        """
        slot = slot_of(record) or (record["type"], digest(record))
        current = keys_of(record)
        left = [(key.kind, key.value) for key in self.forget(slot)]
        for key in dict.fromkeys([*keys_to_publish(record, before), *left]):
            self._keys[OwnKey(slot, *key)] = _Copies(old=key not in current)

    def every(self, slot: Slot) -> list[OwnKey]:
        """All keys to which the present revision of a record goes."""
        return [key for key in self._keys if key.slot == slot]

    def of(self, slot: Slot) -> list[OwnKey]:
        """The keys of one record, without those that only its last revision had."""
        return [key for key, copies in self._keys.items() if key.slot == slot and not copies.old]

    def forget(self, slot: Slot) -> list[OwnKey]:
        """Take out a record, for example when its withdrawal has expired. Returns the keys that it had."""
        gone = [key for key in self._keys if key.slot == slot]
        for key in gone:
            del self._keys[key]
        return gone

    @property
    def fewest_copies(self) -> int | None:
        """The number of known copies under the key that has the fewest. None without an own record."""
        return min((len(copies.nodes) for copies in self._keys.values() if not copies.old), default=None)

    def next(self, new: bool = False, *, at: datetime | None = None, contacts: Collection[str] = ()) -> OwnKey | None:
        """The key that has its turn now. `new` is that of the `Timer`.

        A new node takes the key with the fewest copies. Every other one takes what changed
        first, and then all keys in turn.
        """
        there = {key: copies for key, copies in self._keys.items() if not (new and copies.old)} or self._keys
        if not new and at is not None:
            there = {k: c for k, c in there.items() if c.ready(at, contacts)}
        choice = min(there, key=lambda key: (len(there[key].nodes | there[key].refusals)
                                             if new else not there[key].changed, there[key].turn), default=None)
        if choice is not None:
            self._turn += 1
            self._keys[choice].turn = self._turn
        return choice

    def due(self, at: datetime, contacts: Collection[str]) -> bool:
        """Whether a regular publication or read-back has work now."""
        return any(c.ready(at, contacts) for c in self._keys.values())

    def state(self, slot: Slot) -> list[dict[str, Any]]:
        """Remember copy counts and read-back waits for one revision (MSH-036)."""
        return [{"kind": key.kind, "value": key.value, "nodes": sorted(c.nodes), "refusals": sorted(c.refusals),
                 "turn": c.turn, "changed": c.changed, "contacts": sorted(c.contacts),
                 "checked": format_time(c.checked) if c.checked else None, "delay": c.delay}
                for key, c in self._keys.items() if key.slot == slot]

    def restore(self, slot: Slot, rows: Iterable[Mapping[str, Any]]) -> None:
        """Restore after publishing the same revision. Old keys may have finished already."""
        left = set(self.every(slot))
        for row in rows:
            key = OwnKey(slot, row["kind"], row["value"])
            if key not in left:
                continue
            left.remove(key)
            copies = self._keys[key]
            copies.nodes = set(row["nodes"])
            copies.refusals = set(row["refusals"])
            copies.turn, copies.changed = row["turn"], row["changed"]
            copies.contacts = set(row["contacts"])
            copies.checked = parse_time(row["checked"]) if row["checked"] else None
            copies.delay = row["delay"]
            self._turn = max(self._turn, copies.turn)
        for key in left:
            if self._keys[key].old:
                del self._keys[key]

    def refused(self, key: OwnKey, node: str) -> None:
        copies = self._keys[key]
        copies.nodes.discard(node)
        copies.refusals.add(node)

    def absent(self, slot: Slot, node: str) -> None:
        for key in self.every(slot):
            self._keys[key].nodes.discard(node)

    def objection_kept(self, slot: Slot, node: str) -> None:
        for key in self.every(slot):
            copies = self._keys[key]
            copies.refusals.discard(node)
            copies.changed = True

    def copies(self, key: OwnKey) -> int:
        """How many nodes said that they keep a copy, or showed one. Any of them can lie."""
        return len(self._keys[key].nodes)

    def changed(self, key: OwnKey) -> bool:
        """Whether the present revision was not published under this key yet."""
        return self._keys[key].changed

    def shown(self, key: OwnKey, nodes: Collection[str]) -> None:
        """These nodes returned the present revision now. What others said before counts no longer."""
        self._keys[key].nodes = set(nodes)
        self._keys[key].refusals.clear()

    def kept(self, key: OwnKey, node: str) -> None:
        """This node answered `kept` or `known`."""
        self._keys[key].nodes.add(node)
        self._keys[key].refusals.discard(node)

    def kept_too(self, slot: Slot, named: Named) -> None:
        """This node keeps the record of this slot, so it is a copy under each key that the node may list."""
        for key, copies in self._keys.items():
            if key.slot == slot and _may_list(named.region, key.region):
                copies.nodes.add(named.node)
                copies.refusals.discard(named.node)

    def done(self, key: OwnKey, *, at: datetime | None = None, contacts: Collection[str] = (),
             returned: int = 0) -> None:
        """The record was offered under this key to everybody who should have it."""
        if self._keys[key].old:
            del self._keys[key]
        else:
            copies = self._keys[key]
            if at is not None:
                copies.checked, copies.contacts = at, set(contacts)
                if copies.changed:
                    copies.delay = 900
                else:
                    copies.delay = next_wait(copies.delay, reset=returned < rules.COPIES)
            copies.changed = False


# When

def publish_after(passed: float, withdrawn: bool) -> float:
    """When a changed slot starts its own publication action (MSH-035)."""
    return 0 if withdrawn else max(0, rules.NEW_ADDRESS_APART - passed)


def signs_next(life: int, withdrawn: bool, delegation: int | None = None) -> list[int] | None:
    """Seconds until renewal. A delegation can shorten the effective lifetime."""
    if delegation is not None:
        life = min(life, delegation)
    return None if withdrawn else [life // 4, life // 2]


def next_wait(previous: int, *, reset: bool) -> int:
    """Start at one hour and double up to eight hours (MSH-035, MSH-036)."""
    return 3600 if reset or previous < 3600 else min(2 * previous, 8 * 3600)


def backoff(again: Iterable[bool]) -> int:
    """The wait after several turns. True restarts the progression."""
    wait = 0
    for reset in again:
        wait = next_wait(wait, reset=reset)
    return wait


def reads_back_after(returned: Iterable[int]) -> int:
    """When a key is read back after these numbers of returned copies (MSH-035)."""
    returned = list(returned)
    return backoff(count < rules.COPIES for count in returned) if returned else 900


def looks_again(copies: int, then: Collection[str], now: Collection[str], passed: float | None) -> bool:
    """Whether a new contact makes a key with fewer than four copies due (MSH-035)."""
    return copies < rules.NEW_NODE_COPIES and not set(now) <= set(then) and (passed is None or passed >= 600)


def next_key(waiting: Sequence[str], due: Mapping[str, float], now: float) -> str | None:
    """The changed key first, otherwise the due key whose time came first (MSH-036)."""
    ready = [name for name in due if due[name] <= now]
    return waiting[0] if waiting else min(ready, key=due.get) if ready else None


def sign_again_at(record: Mapping[str, Any], draw: float, delegation_end: datetime | None = None) -> datetime:
    """When to sign the next revision: after a quarter to a half of the life of this one."""
    issued = parse_time(record["issued_at"])
    part = rules.SIGN_AGAIN_FROM + draw * (rules.SIGN_AGAIN_UNTIL - rules.SIGN_AGAIN_FROM)
    end = parse_time(record["expires_at"])
    if delegation_end is not None:
        end = min(end, delegation_end)
    return issued + part * (end - issued)


def address_wait(last: datetime | None, at: datetime) -> float:
    """Seconds until a new address of the node may be published. Every other change goes out at once."""
    return 0.0 if last is None else max(0.0, rules.NEW_ADDRESS_APART - (at - last).total_seconds())
