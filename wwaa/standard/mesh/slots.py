"""Slots, marks and the places under a key (mesh.md 4 and 8.3, MSH-006, MSH-007, MSH-039)."""
from collections import Counter
from collections.abc import Collection, Hashable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from ..encoding import digest, parse_time
from ..records import Record
from . import rules

Slot = tuple[str, ...]


# Slots and marks, MSH-006 and MSH-007

def slot_of(record: Mapping[str, Any]) -> Slot | None:
    """Records with the same slot replace each other. None for a record that is not replaced."""
    kind = record["type"]
    if kind == "wwap.node":
        return kind, record["issuer"]
    if kind == "wwap.listing":
        return kind, record["issuer"], record["listing_id"]
    if kind == "wwap.feed":
        return kind, record["issuer"], record["feed_id"]
    if kind == "wwap.sealing-key":
        return kind, record["issuer"], record["method"]
    if kind == "wwap.held":
        return kind, record["issuer"], record["of"]["kind"], record["of"]["name"] or record["root"]
    return None


def next_revision(at: datetime, last: int = 0) -> int | None:
    """The revision of an own record that is signed at `at`: the seconds since 1970 (MSH-006).

    `last` is the last one that was used for the slot. None means to wait for the next second.
    """
    revision = int(at.timestamp())
    return revision if revision > last else None


@dataclass(frozen=True)
class Mark:
    """The highest verified revision of a slot. It outlives the record, so keep it in the store."""
    revision: int
    name: str
    until: datetime


def mark_for(record: Mapping[str, Any], name: str, received: datetime) -> Mark:
    """The mark that a verified record leaves when it is received for the first time."""
    later = max(received, parse_time(record["issued_at"]))
    return Mark(int(record["revision"]), name, later + timedelta(seconds=rules.MARK_LIFE))


def current(records: Iterable[Record]) -> tuple[Record | None, tuple[Record, Record] | None]:
    """What a reader uses of verified records of one slot from several holders (MSH-006).

    Returns the one with the highest revision, or two that contradict each other. Then use
    neither, and show both.
    """
    best: dict[str, Record] = {}
    for record in records:
        highest = max((int(item["revision"]) for item in best.values()), default=-1)
        if int(record["revision"]) > highest:
            best = {}
        if int(record["revision"]) >= highest:
            best.setdefault(digest(record), record)
    found = list(best.values())
    return (None, (found[0], found[1])) if len(found) > 1 else (found[0] if found else None, None)


# Places, MSH-039

@dataclass(frozen=True)
class Place:
    """One slot that wants a place under a key.

    `drawn` is its place in a random draw with a local secret. `groups` are the address
    groups that count under a topic. `known` is false for a listing whose nodes are not verified.
    """
    slot: Hashable
    issuer: str
    drawn: int = 0
    groups: tuple[str, ...] = ()
    known: bool = True
    by_the_issuer: bool = False


def places_kept(offered: Sequence[Place], *, topic: bool, own_key: bool,
                places: int = rules.PLACES_FOR_ONE_KEY) -> list[Place]:
    """Which slots stay under one key and type. `offered` begins with the slot held longest.

    `own_key` says that this is the `id` key of their issuer. A further copy adds its address
    group to those of the slot and does not take another place (MSH-039).
    """
    held: dict[Hashable, Place] = {}

    def leaving() -> Hashable:
        # A notice of the subject's issuer takes no part, even in the group counts.
        candidates = [p for p in held.values() if not p.by_the_issuer]
        if not candidates:
            return next(reversed(held))
        brought = Counter(group for place in candidates for group in place.groups)
        counts_for = {p.slot: min(p.groups or ("",), key=lambda group: (brought[group], group))
                      for p in candidates}
        count = Counter(counts_for.values())
        highest = max(count.values())
        most = [slot for slot, group in counts_for.items() if count[group] == highest]
        return max(most[len(most) // 2:], key=lambda slot: held[slot].drawn)

    for place in offered:
        if place.slot in held:
            before = held[place.slot]
            held[place.slot] = replace(before, groups=tuple(sorted({*before.groups, *place.groups})))
        elif own_key or sum(item.issuer == place.issuer for item in held.values()) < rules.PLACES_FOR_ONE_ISSUER:
            held[place.slot] = place
            if len(held) > places:
                del held[leaving()]
    return list(held.values())


def unreachable(last_reached: datetime, at: datetime) -> bool:
    """Whether a listing may go because none of its nodes was reached for 7 days (MSH-039)."""
    return at - last_reached >= timedelta(seconds=rules.UNREACHABLE_LISTING)


def nodes_known(record: Mapping[str, Any], verified_nodes: Collection[str]) -> bool:
    """The member `known` of a listing: whether a verified record of one of its nodes is there."""
    return record["type"] != "wwap.listing" or any(node in verified_nodes for node in record["nodes"])
