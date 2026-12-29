"""Parcels between two nodes that reach each other (MSH-036, MSH-045 to MSH-048).

A node hands its parcels to the recipient itself, and takes those that are for it. It keeps none
for others, because that is the work of a mailbox.
"""
from collections.abc import Callable
from datetime import datetime
from typing import Any

from ..standard.encoding import canonical, digest, format_time, parse_time, unb64
from ..standard.mesh.addresses import group_of_named
from ..standard.mesh.lookup import Named
from ..standard.mesh.mailbox import check_parcel, new_parcel
from ..standard.mesh.names import key_of, region_or_none
from ..standard.mesh.bundled import require
from ..standard.records import Record
from .asking import NO_EVIDENCE
from .base import Base
from .looking import Looking, Sought
from .meeting import Meeting
from .memory import PARCEL

__all__ = ["Parcels"]

_ROOM = 65_536


class Parcels:
    """The parcels that wait for their recipients, and those that have arrived here."""

    MOST_BYTES = 16 * 1_048_576
    """The space for parcels that arrived. At most a quarter goes to those of one address group (MSH-046)."""

    def __init__(self, base: Base, meeting: Meeting, looking: Looking, *,
                 check_clock: Callable[[], None] = lambda: None):
        self.base, self.meeting, self.looking = base, meeting, looking
        self._check_clock = check_clock
        self._rows: dict[str, dict[str, Any]] = dict(base.memory.read(PARCEL))

    def _keep(self, name: str, row: dict[str, Any] | None) -> None:
        if row is None:
            self._rows.pop(name, None)
        else:
            self._rows[name] = row
        self.base.keep(PARCEL, name, row)

    def _forget_old(self) -> None:
        if not self._rows:
            return
        self._check_clock()
        if not self.looking.keeping.clock_state.delete:
            return
        now = self.base.now()
        expired = [name for name, row in self._rows.items() if now >= parse_time(row["ends"])]
        for name in expired:
            self._keep(name, None)
        if expired:
            self.base.flush()

    # Sending

    def send(self, to: str, frame: bytes, *, seal: str | None = None, ends: datetime | None = None) -> str:
        """Let one complete frame travel to an identity. Returns the name of the parcel.

        Without `seal`, everybody who carries it can read it. This node carries it itself, over a
        connection whose key was checked.
        """
        parcel = new_parcel(to, self.base.now(), frame=frame, seal=seal, inside_ends=ends)
        name = digest(parcel)
        if name in self._rows:
            return name
        self._keep(name, {"way": "out", "record": parcel, "ends": parcel["expires_at"], "tried": None, "held": None})
        self.base.flush()
        return name

    @property
    def waiting(self) -> bool:
        self._forget_old()
        return any(row["way"] == "out" and row["held"] is None for row in self._rows.values())

    def taken(self, name: str) -> Record | None:
        """The signed statement of the recipient that it has this parcel, or None (MSH-048)."""
        self._forget_old()
        row = self._rows.get(name)
        held = row["held"] if row is not None and row["way"] == "out" else None
        # A known reply ends retransmission. Only a signed receipt can be shown to another party.
        return held if held is not None and held.get("type") == "wwap.held" else None

    async def hand_over(self) -> None:
        """Hand over one parcel, the one that was tried the longest time ago."""
        self._forget_old()
        there = {name: row for name, row in self._rows.items() if row["way"] == "out" and row["held"] is None}
        name = min(there, key=lambda name: there[name]["tried"] or "", default=None)
        if name is None:
            return
        row = {**there[name], "tried": format_time(self.base.now())}
        self._keep(name, row)
        parcel = row["record"]
        named = await self._recipient(parcel["to"])
        if named is None:
            return
        reply = await self.looking.put(named, {"evidence": NO_EVIDENCE, "records": [parcel], "objects": [],
                                               "receipt": True}, private=parcel["seal"] is None)
        if reply is None or reply["results"][0]["status"] == "refused":
            return
        held = reply["held"]
        if held is not None and held["issuer"] == parcel["to"]:
            self.base.verify(held)
            row = {**row, "held": held}
        elif reply["results"][0]["status"] == "known":
            # It has the parcel since an earlier try, whose answer was lost.
            row = {**row, "held": {"known": name}}
        self._keep(name, row)
        self.base.flush()

    async def _recipient(self, identity: str) -> Named | None:
        record = self.meeting.record_of(identity)
        if record is None:
            await self.looking.find(Sought(key_of("id", identity), types=("wwap.node",), room=_ROOM,
                                           fits=lambda record: record["issuer"] == identity))
            record = self.meeting.record_of(identity)
        if record is None:
            return None
        group = group_of_named(record["at"], self.meeting.carrier.bindings)
        return None if group is None else Named(identity, region_or_none(record["region"]), group,
                                                tuple(record["at"]))

    # Receiving

    def take(self, parcel: Record, group: str) -> str:
        """Take a parcel for this identity. Returns `kept` or `known`, or raises `Refused`."""
        check_parcel(parcel, self.base.now())
        require(parcel["to"] == self.base.me, "NOT_WANTED", "This node keeps no parcels for others")
        require(parcel["frame"] is not None, "NOT_WANTED", "This node takes no parcels with a file beside them")
        self._forget_old()
        name, size = digest(parcel), len(canonical(parcel))
        if name in self._rows:
            return "known"
        used = [row for row in self._rows.values() if row["way"] == "in"]
        require(sum(row["size"] for row in used) + size <= self.MOST_BYTES
                and (sum(row["size"] for row in used if row["group"] == group) + size) * 4 <= self.MOST_BYTES,
                "BUSY", "There is no space for this parcel")
        self._keep(name, {"way": "in", "record": parcel, "ends": parcel["expires_at"], "group": group, "size": size})
        return "kept"

    def arrived(self) -> dict[str, bytes]:
        """The frames that have arrived, by the name of their parcel. Treat each as if it came from the network."""
        self._forget_old()
        return {name: unb64(row["record"]["frame"]) for name, row in self._rows.items()
                if row["way"] == "in" and row["record"] is not None}

    def done(self, name: str) -> None:
        """The agent has dealt with this parcel. Its name stays until it expires, so it is not taken twice."""
        row = self._rows.get(name)
        if row is not None and row["way"] == "in":
            self._keep(name, {**row, "record": None, "size": 0})
            self.base.flush()
