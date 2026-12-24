"""The copies of own records: where to offer them, what to read back and when to sign again (MSH-035, MSH-036)."""
from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..encoding import canonical, digest, parse_time
from . import rules
from .lookup import Named, level
from .names import Region, key_of, keys_of, region_or_none
from .slots import Slot, slot_of


# One key of one record

class Publication:
    """Where to offer a record under one key: `take` the next node, then report `kept` or `refused`.

    `nodes` are those that a lookup found and that can be asked. It ends with 8 copies in
    at least 4 address groups where possible, or with nobody left.
    """

    def __init__(self, nodes: Iterable[Named], key: Region, reference: int, kept: Iterable[Named] = ()):
        unique = {named.node: named for named in nodes}
        self._left = sorted(unique.values(), key=lambda item: level(item.region, key, reference), reverse=True)
        self._kept: dict[str, str] = {}
        for named in kept:
            self.kept(named)

    @property
    def copies(self) -> int:
        return len(self._kept)

    def take(self) -> Named | None:
        groups = set(self._kept.values())
        copies_left = rules.COPIES - len(self._kept)
        groups_left = rules.COPY_GROUPS - len(groups)
        elsewhere = [named for named in self._left if named.group not in groups]
        if copies_left <= 0 and (groups_left <= 0 or not elsewhere):
            return None
        # The last copies go to new address groups when too few hold one.
        choice = next(iter(elsewhere if elsewhere and copies_left <= groups_left else self._left), None)
        if choice is not None:
            self._left.remove(choice)
        return choice

    def kept(self, named: Named) -> None:
        """This node keeps the record now, or had it already."""
        self._kept[named.node] = named.group
        self._left = [item for item in self._left if item.node != named.node]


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


def _may_list(region: Region | None, key: Region) -> bool:
    return region is not None and region.contains(key)


def publication_plan(key: Region, reference: int, nodes: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Whom to offer a record after a lookup, and the copies then known (MSH-035)."""
    nodes = list(nodes)
    ranked = sorted(nodes, key=lambda item: level(region_or_none(item["region"]), key, reference), reverse=True)
    covering = [item for item in ranked if _may_list(region_or_none(item["region"]), key)]
    offered, good = [], []
    few = sum(item["returned"] for item in nodes) < 4
    passed = [item for item in nodes if not item["returned"] and "kept_before" in item]
    for item in [*covering, *(item for item in ranked if item not in covering)]:
        region = region_or_none(item["region"])
        full = len(good) >= rules.COPIES and (item not in covering or len(set(good)) >= rules.COPY_GROUPS
                                              or item["group"] in good)
        again = item not in passed or few or item["kept_before"] >= rules.JOINED_READ_BACK_WITHIN
        if not item["returned"] and not full and again:
            offered.append(item["id"])
        if not full and item not in passed and (item["returned"] or item["status"] in ("kept", "known")):
            good.append(item["group"])
    copies = sum(item["returned"] or (item["id"] in offered and item not in passed
                                     and item["status"] in ("kept", "known")) for item in nodes)
    return {"offered": offered, "known_copies": copies}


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

    def next(self, new: bool = False) -> OwnKey | None:
        """The key that has its turn now. `new` is that of the `Timer`.

        A new node takes the key with the fewest copies. Every other one takes what changed
        first, and then all keys in turn.
        """
        there = {key: copies for key, copies in self._keys.items() if not (new and copies.old)} or self._keys
        choice = min(there, key=lambda key: (len(there[key].nodes) if new else not there[key].changed,
                                             there[key].turn), default=None)
        if choice is not None:
            self._turn += 1
            self._keys[choice].turn = self._turn
        return choice

    def copies(self, key: OwnKey) -> int:
        """How many nodes said that they keep a copy, or showed one. Any of them can lie."""
        return len(self._keys[key].nodes)

    def changed(self, key: OwnKey) -> bool:
        """Whether the present revision was not published under this key yet."""
        return self._keys[key].changed

    def shown(self, key: OwnKey, nodes: Collection[str]) -> None:
        """These nodes returned the present revision now. What others said before counts no longer."""
        self._keys[key].nodes = set(nodes)

    def kept(self, key: OwnKey, node: str) -> None:
        """This node answered `kept` or `known`."""
        self._keys[key].nodes.add(node)

    def kept_too(self, slot: Slot, named: Named) -> None:
        """This node keeps the record of this slot, so it is a copy under each key that the node may list."""
        for key, copies in self._keys.items():
            if key.slot == slot and _may_list(named.region, key.region):
                copies.nodes.add(named.node)

    def done(self, key: OwnKey) -> None:
        """The record was offered under this key to everybody who should have it."""
        if self._keys[key].old:
            del self._keys[key]
        else:
            self._keys[key].changed = False


# When

def publish_after(passed: float, withdrawn: bool) -> float:
    """When a changed slot starts its own publication action (MSH-035)."""
    return 0 if withdrawn else max(0, rules.NEW_ADDRESS_APART - passed)


def signs_next(life: int, withdrawn: bool) -> list[int] | None:
    """The random interval for the next revision, or None for a withdrawal."""
    return None if withdrawn else [life // 4, life // 2]


def backoff(again: Iterable[bool]) -> int:
    """One, two, four, then eight hours; true restarts that progression."""
    again = list(again)
    since = again[::-1].index(True) if True in again else len(again) - 1
    return 3_600 * min(2 ** since, 8)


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


def sign_again_at(record: Mapping[str, Any], draw: float) -> datetime:
    """When to sign the next revision: after a quarter to a half of the life of this one."""
    issued = parse_time(record["issued_at"])
    part = rules.SIGN_AGAIN_FROM + draw * (rules.SIGN_AGAIN_UNTIL - rules.SIGN_AGAIN_FROM)
    return issued + part * (parse_time(record["expires_at"]) - issued)


def address_wait(last: datetime | None, at: datetime) -> float:
    """Seconds until a new address of the node may be published. Every other change goes out at once."""
    return 0.0 if last is None else max(0.0, rules.NEW_ADDRESS_APART - (at - last).total_seconds())
