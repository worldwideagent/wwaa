"""One light replacement while a quorum remains (LDG-059).

These decisions take checked observations of one member. They do not send
a request, sign a change or authorize rescue.
"""
from collections.abc import Collection
from dataclasses import dataclass

from ..mesh.books import promoted_member
from ..records import Record, require, seconds_between
from .forms import check
from .groups import authorized, bound, successor


@dataclass(frozen=True)
class Replacement:
    due: bool
    warns: bool
    promotes: str | None


def candidates(term: Record, due: Collection[str]) -> list[str]:
    """The first writer must go first if due. Otherwise the writer may choose."""
    members = set(due)
    bound(members <= set(term["members"]))
    first = term["writers"][0]
    return [first] if first in members else sorted(members)


def assess(term: Record, heard: Collection[str], at: str, *, ready: Collection[str],
           promoted: bool | None, forked: bool = False) -> Replacement:
    """Assess one member of a certified term.

    Supply the joining instant and any newer qualifying checkpoints and
    turns during continuous membership. Only include standby members ready
    for this change. Set promoted to None for an ordinary term, otherwise
    to whether the last promoted member confirmed a covered checkpoint.
    """
    require(bool(heard), "EVIDENCE_MISSING", "Need the time this member joined")
    authorized(term["standby"] is not None)
    quiet = min(seconds_between(when, at) for when in heard)
    wait = term["replace_seconds"]
    pending = promoted is False and seconds_between(term["issued_at"], at) < wait
    late = forked or quiet >= wait
    spare = len(term["standby"]) > max(4, term["standby_quorum"])
    # Whole seconds. Do not round the one-third warning down.
    warning = min(wait, term["pulse_seconds"] + min((wait + 2) // 3, 86400))
    warns = quiet >= warning or (late and not spare)
    due = late and not pending
    choice = None
    if due and spare:
        choice = next((who for who in term["standby"] if who in ready), None)
    return Replacement(due, warns, choice)


def check_wait(term: Record, proposed: Record, heard: Collection[str], at: str, *,
               member: str, asked: str | None, answered: bool, promoted: bool | None, forked: bool = False) -> None:
    """Check the shape and local wait before giving working-key consent.

    Observations must concern the departing member. Supply the time the
    newest covered checkpoint was sent and whether the member answered
    or is otherwise known alive. Check the entry separately under LDG-020.
    """
    check(proposed, "wwap.book")
    successor(term, proposed)
    authorized(proposed["rescue"] is None and promoted_member(proposed, term) is not None)
    bound(set(term["members"]) - set(proposed["members"]) == {member})
    status = assess(term, heard, at, ready=(), promoted=promoted, forked=forked)
    authorized(status.due)
    if not forked:
        authorized(not answered and asked is not None and seconds_between(asked, at) >= term["silent_seconds"])
