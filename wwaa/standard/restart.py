"""WIR-053, the restart note of one record keeper.

This is a model for a book in memory. Keep the note outside every copy of
the book. A durable implementation must store the proposed change *before*
replacing that note and keep the previous state until the replacement is
confirmed. The confirmed state alone can be shown to a caller.
"""
from dataclasses import dataclass
from typing import Generic, Protocol, TypeVar

from .encoding import canonical, new_identifier, raw_digest
from .errors import Refused

State = TypeVar("State")


@dataclass(frozen=True)
class Note:
    number: int
    digest: str


class Place(Protocol):
    def read(self) -> Note | None: ...

    def replace(self, expected: Note | None, new: Note) -> bool:
        """Compare and replace in a single step. Return False on a mismatch."""


class History(Generic[State]):
    """One copy. Give it independent snapshots and the bytes of each change."""

    def __init__(self, initial: State, name: str, place: Place):
        first = Note(0, raw_digest(canonical({"book": name})))
        if not place.replace(None, first):
            raise Refused("BUSY", "This place already holds a restart note")
        self._notes = [first]
        self.confirmed = initial
        self._pending: tuple[Note, State] | None = None
        self.stopped = False

    @property
    def local(self) -> State:
        """Snapshot on this copy's storage, including an interrupted decision."""
        return self._pending[1] if self._pending else self.confirmed

    def propose(self, changed: State, change: bytes) -> None:
        """Store locally. Do not reply yet, even if the process stops here."""
        if self.stopped or self._pending is not None:
            raise Refused("BUSY", "Restart this copy before making a change")
        last = self._notes[-1]
        number = last.number + 1
        # Copies can independently receive byte-for-byte identical work. One
        # cannot treat the other's successful write as its own confirmation.
        body = {"number": str(number), "before": last.digest, "change": raw_digest(change),
                "id": new_identifier()}
        self._pending = Note(number, raw_digest(canonical(body))), changed

    def publish(self, place: Place) -> None:
        """Replace the note of the preceding decision before replying."""
        if self.stopped:
            raise Refused("BUSY", "Read the restart note before publishing again")
        if self._pending is None:
            raise ValueError("There is no pending decision")
        self._replace(place, self._notes[-1])

    def start(self, place: Place) -> None:
        """Complete an interrupted write only from a note of this copy's own history."""
        self.stopped = True
        stored = place.read()
        if self._pending and stored == self._pending[0]:
            self._confirm()
            return
        if stored is None or stored not in self._notes:
            self._stop()
        if self._pending or stored != self._notes[-1]:
            self._replace(place, stored)
        else:
            self.stopped = False

    def _replace(self, place: Place, expected: Note) -> None:
        self.stopped = True
        latest = self._pending[0] if self._pending else self._notes[-1]
        if not place.replace(expected, latest):
            self._stop()
        self._confirm()

    def _confirm(self) -> None:
        if self._pending is not None:
            note, self.confirmed = self._pending
            self._notes.append(note)
            self._pending = None
        self.stopped = False

    def _stop(self) -> None:
        self._pending = None
        self.stopped = True
        raise Refused("BUSY", "The restart note is missing or belongs to another history")
