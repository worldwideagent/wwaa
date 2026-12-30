"""A member's restart note under LDG-011.

Supply checked notes for one member of one book. The caller stores its
statement and its previous note durably, and confirms any rescue separately.
The independent place must support atomic replacement.
"""
from collections.abc import Collection
from typing import Protocol

from ..encoding import canonical
from ..records import Record
from .submit import history

_NORMAL = ("checkpoint", "seen", "turn")


class Place(Protocol):
    """Text outside every copy and backup of the member's storage."""

    def read(self) -> str | None:
        """Return the durable text, None if absent, or raise OSError if uncertain."""

    def replace(self, expected: str | None, text: str) -> bool:
        """Write durably if the text still equals expected, in one step."""


def initial(term: Record) -> Record:
    """The first note of a new member or standby, before consent (LDG-011).

    Never use this to replace a missing note after a restart.
    """
    return {"term": term["term"], "epoch": "0", "promised": "0",
            "confirmed": history(()), "seen": history(()), "subject": None,
            "stopped": None, "rescue_round": None, "rescue_seen": None, "rescue_locked": None}


def publish(place: Place, accepted: Record | None, wanted: Record) -> bool:
    """Can the locally stored statement leave? Recheck after a lost reply.

    Use None only for the first note. Retry a lost write once if the
    preceding note is still there. On False, withhold the statement.
    """
    previous = None if accepted is None else canonical(accepted).decode()
    new = canonical(wanted).decode()
    for _ in range(2):
        try:
            if place.replace(previous, new):
                return True
        except OSError:
            pass  # The write might already have happened.
        try:
            found = place.read()
        except OSError:
            return False
        if found == new:
            return True
        if found != previous:
            return False
    return False


def _position(note: Record, same_epoch: bool) -> list[int]:
    stopped, locked = note["stopped"], note["rescue_locked"]
    position = [int(note["epoch"]), int(note["promised"]),
                -1 if stopped is None else int(stopped["size"]) if same_epoch else 0,
                -1 if note["rescue_round"] is None else int(note["rescue_round"]),
                -1 if locked is None else int(locked["round"])]
    if same_epoch:
        position.extend((int(note["confirmed"]["size"]), int(note["seen"]["size"])))
    return position


def older(found: Record, last: Record) -> bool:
    """A lower term, or a step back without a step forward in the same term."""
    if found["term"] != last["term"]:
        return int(found["term"]) < int(last["term"])
    same = found["epoch"] == last["epoch"]
    left, right = (_position(n, same) for n in (found, last))
    return left != right and all(a <= b for a, b in zip(left, right))


def _role(note: Record) -> tuple[str, ...]:
    if note["stopped"] is not None:
        return ("stop",)
    if note["rescue_round"] is not None or note["rescue_locked"] is not None:
        return ("rescue", "rescue-seen")
    return _NORMAL


def may_sign(stored: Record, accepted: Record, found: Record | None, *,
             held: Collection[str] = (), covered: Record | None = None) -> tuple[str, ...]:
    """Kinds to consider after recovery. Every statement still needs its own checks.

    accepted is the last note written or accepted by this copy. held names
    roots for which all entries are present. Supply only a verified covered
    checkpoint or rescue start for this book, also with all its entries.
    When found equals accepted or stored, republish stored before signing.
    Otherwise discard any unannounced statement and retain the newer note.
    """
    if found is None or older(found, accepted):
        return ()
    if found == stored or found == accepted:
        return _role(stored)
    if covered is not None and int(covered["term"]) > int(found["term"]):
        return _NORMAL
    if found["stopped"] is not None:
        return ("stop",) if found["stopped"]["root"] in held else ()
    if _role(found) != _NORMAL:
        return _role(found)
    if covered is not None and covered["term"] == found["term"]:
        ahead = int(covered["epoch"]) > int(found["promised"])
        complete = covered["epoch"] == found["promised"] and int(covered["size"]) >= int(found["seen"]["size"])
        if ahead or complete:
            return _NORMAL
    if found["confirmed"]["root"] not in held:
        return ()
    return _NORMAL if found["seen"]["root"] in held else ("turn",)
