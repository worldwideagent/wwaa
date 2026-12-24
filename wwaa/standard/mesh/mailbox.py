"""Parcels, and the box in which a node keeps them for the identities that it serves (MSH-045, MSH-046)."""
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..encoding import b64, canonical, digest, format_time, parse_time, raw_digest
from ..records import Record
from . import rules
from .bundled import require
from .finding import asks_for, item_of, next_of, start_of
from .forms import build, check
from .holding import Page
from .names import Region, key_of
from .tree import Tree


def new_parcel(to: str, at: datetime, *, frame: bytes | None = None, file: Mapping[str, str] | None = None,
               seal: str | None = None, inside_ends: datetime | None = None) -> Record:
    """Make a parcel with a message, or with the summary of a file that is sent beside it (MSH-045).

    `inside_ends` is `expires_at` of the record inside. Do not put a private record into
    `frame` without `seal`, unless both sides accept that everybody on the way can read it.
    """
    latest = at + timedelta(seconds=rules.PARCEL_LIFE)
    ends = latest if inside_ends is None else min(latest, inside_ends)
    return build("wwap.parcel", to=to, expires_at=format_time(ends), frame=None if frame is None else b64(frame),
                 file=None if file is None else dict(file), seal=seal)


def check_parcel(parcel: Record, at: datetime) -> Record:
    """Check the form and the period of a parcel, whoever brought it (MSH-045).

    Whatever is in `frame` came from the network. An error in it changes no state.
    """
    check(parcel, "wwap.parcel")
    ends = parse_time(parcel["expires_at"])
    require(at < ends <= at + timedelta(seconds=rules.PARCEL_AHEAD), "NOT_CURRENT",
            "The parcel has expired, or lasts longer than 30 days")
    return parcel


@dataclass
class _Parcel:
    record: Record
    group: str
    size: int
    position: int
    ends: datetime
    wanted: dict[str, int] = field(default_factory=dict)
    parts: dict[str, bytes] = field(default_factory=dict)


@dataclass
class _Box:
    space: int
    parcels: dict[str, _Parcel] = field(default_factory=dict)                   # by name, in the order of arrival
    delivered: dict[str, dict[str, datetime]] = field(default_factory=dict)     # names and their ends, by group

    def used(self, group: str | None = None) -> int:
        parcels = sum(parcel.size for parcel in self.parcels.values() if group in (None, parcel.group))
        delivered = sum(200 * len(names) for where, names in self.delivered.items() if group in (None, where))
        return parcels + delivered

    def took(self, name: str) -> bool:
        return name in self.parcels or any(name in names for names in self.delivered.values())

    def forget(self, at: datetime) -> None:
        """Drop what has expired."""
        self.parcels = {name: parcel for name, parcel in self.parcels.items() if at < parcel.ends}
        left = {group: {name: ends for name, ends in names.items() if at < ends}
                for group, names in self.delivered.items()}
        self.delivered = {group: names for group, names in left.items() if names}

    def deliver(self, name: str) -> bool:
        """The recipient has this parcel. Its name stays, so that it is not taken again.

        Names cost a sender nearly nothing. When there are too many, the oldest one of the
        address group with the most goes, so nobody can block the box or push out others.
        """
        parcel = self.parcels.pop(name, None)
        if parcel is None:
            return False
        if sum(map(len, self.delivered.values())) >= rules.PARCELS_REMEMBERED:
            most = max(self.delivered, key=lambda group: len(self.delivered[group]))
            del self.delivered[most][next(iter(self.delivered[most]))]
        self.delivered.setdefault(parcel.group, {})[name] = parcel.ends
        return True


def first_parts(file: Mapping[str, str] | None) -> dict[str, int]:
    """The root tile and one-piece file that a mailbox takes first for a parcel."""
    if file is None:
        return {}
    names, below = int(file["count"]), 1
    while names > rules.TILE_NAMES:
        names, below = -(-names // rules.TILE_NAMES), below + 1
    return {file["root"]: below, **({file["name"]: 0} if file["count"] == "1" else {})}


class Mailbox:
    """The parcels of the identities that a node agreed to serve.

    `space` has the bytes for each of them, which the node publishes. Parcels are never in
    a `Holder`, so no other question can show that one exists.
    """

    def __init__(self, space: Mapping[str, int], *, order: str, mesh: str = rules.PUBLIC_MESH):
        self.order, self.mesh = order, mesh
        self._boxes = {name: _Box(size) for name, size in space.items()}
        self._regions = {Region.of(key_of("to", name)): name for name in space}
        self._next = 0

    def deliver(self, parcel: Record, group: str, at: datetime) -> str:
        """Take a parcel that came from this address group. Returns `kept` or `known`.

        Refuses with `NOT_WANTED` for an identity that is not served, and with `BUSY` before
        an older parcel would have to go.
        """
        check_parcel(parcel, at)
        box = self._boxes.get(parcel["to"])
        require(box is not None, "NOT_WANTED", "This node keeps no parcels for the recipient")
        box.forget(at)
        name, size = digest(parcel), len(canonical(parcel))
        if box.took(name):
            return "known"
        fits = (box.used() + size <= box.space
                and (box.used(group) + size) * rules.MAILBOX_PART_OF_ONE_GROUP <= box.space)
        require(fits, "BUSY", "There is no space for this parcel")
        box.parcels[name] = _Parcel(parcel, group, size, self._next, parse_time(parcel["expires_at"]),
                                    first_parts(parcel["file"]))
        self._next += 1
        return "kept"

    def deliver_object(self, raw: bytes, at: datetime) -> str:
        """Take a tile or piece that belongs to the file of a parcel (MSH-046)."""
        name = raw_digest(raw)
        for box in self._boxes.values():
            box.forget(at)
            for parcel in box.parcels.values():
                if name not in parcel.wanted:
                    continue
                if name in parcel.parts:
                    return "known"
                size = len(raw)
                fits = (box.used() + size <= box.space
                        and (box.used(parcel.group) + size) * rules.MAILBOX_PART_OF_ONE_GROUP <= box.space)
                require(fits, "BUSY", "There is no space for this piece of a parcel")
                parcel.size += size
                parcel.parts[name] = raw
                below = parcel.wanted[name]
                if below:
                    parcel.wanted.update({"shake256-512:" + raw[offset:offset + 64].hex(): below - 1
                                          for offset in range(0, len(raw), 64)})
                return "kept"
        require(False, "NOT_WANTED", "This object belongs to no parcel here")
        return "refused"

    def get_object(self, name: str, at: datetime) -> bytes:
        """Get a received tile or piece, never a parcel itself."""
        for box in self._boxes.values():
            box.forget(at)
            for parcel in box.parcels.values():
                if name in parcel.parts:
                    return parcel.parts[name]
        require(False, "NOT_HELD", "This node has no such object")
        return b""

    def find(self, question: Record, at: datetime) -> Page | None:
        """Answer a checked question about the `to` key of a served identity. None for every other one.

        Verify the signature of the question first. Give the other questions to the `Holder`.
        """
        require(question["mesh"] == self.mesh, "NOT_WANTED", "This node belongs to another mesh")
        region = question["region"]
        name = None if region is None else self._regions.get(Region.parse(region))
        if name is None:
            return None
        require(question["issuer"] == name, "NOT_AUTHORIZED", "Only the recipient can ask for its parcels")
        box, start, room = self._boxes[name], start_of(question, self.order), question["bytes"]
        box.forget(at)
        there = [parcel for parcel in box.parcels.values()
                 if parcel.position >= start and asks_for(question, parcel.record)]
        chosen, more = there[:question["limit"]], len(there) > question["limit"]
        fitting = []
        for parcel in chosen:
            room -= parcel.size
            if room < 0:
                break
            fitting.append(parcel.record)
        after = chosen[-1].position + 1 if more else max(start, self._next)
        return Page([item_of(parcel.record) for parcel in chosen], fitting,
                    next_of(self.order, after, question), more)

    def get(self, name: str, asker: str | None, at: datetime) -> Record | None:
        """One parcel by its name, for its recipient only."""
        box = self._boxes.get(asker or "")
        if box is None:
            return None
        box.forget(at)
        parcel = box.parcels.get(name)
        return None if parcel is None else parcel.record

    def received(self, held: Record, at: datetime, names: Iterable[str] | None = None) -> list[str]:
        """Delete what the recipient says has arrived, and return the names.

        `held` is a verified `wwap.held` record. Any other identity and any other state
        change nothing. The record contains only a root. Without `names`, those parcels are
        meant that lie one after another in the box and have this root.
        """
        if "signatures" in held:
            check(held, "wwap.held")
        require(held["state"] != "delivered" or held["count"] == "1", "BINDING_MISMATCH",
                "Each delivered statement names one parcel")
        box = self._boxes.get(held["issuer"])
        if box is None or held["of"]["kind"] != "set" or held["state"] != "delivered":
            return []
        box.forget(at)
        if names is None:
            found = _run(list(box.parcels), int(held["count"]), held["root"])
        else:
            found = list(names)
            require((held["root"], held["count"]) == (Tree(found).root, str(len(found))), "BINDING_MISMATCH",
                    "The record is about other names")
        return [name for name in found if box.deliver(name)]


def _run(names: list[str], count: int, root: str) -> list[str]:
    """The run of `count` names with this root. It looks at the oldest ones, and never hashes without end."""
    if count == 0:
        return []
    for start in range(min(len(names) - count + 1, max(1, rules.NAMES_TO_COMPARE // count))):
        if Tree(names[start:start + count]).root == root:
            return names[start:start + count]
    return []
