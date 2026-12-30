"""Pauses stated in a book and the dates that move with them (LDG-019)."""
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta

from ..encoding import parse_time
from ..exchange import LONGEST_SILENCE_SECONDS, after_pauses
from ..records import Record, require
from .forms import grace


def check_entry(entry: Record, covered: Sequence[datetime | None], pulse_seconds: int) -> None:
    """Check a pause against the two possible starting instants.

    Supply c for the newest covered checkpoint and, if known, its direct
    predecessor. Apply the turn, rescue and previous pause rules first.
    None represents a time before the first checkpoint.
    """
    require(len(covered) <= 2, "BINDING_MISMATCH", "Only the last two points of coverage can count")
    recorded = parse_time(entry["recorded_at"])
    since = parse_time(entry["since"]) if entry["since"] is not None else None
    threshold = LONGEST_SILENCE_SECONDS
    if entry["kind"] != "turn":
        threshold = max(threshold, pulse_seconds)

    def expected(begin: datetime | None) -> datetime | None:
        if begin is not None and recorded - begin > timedelta(seconds=threshold):
            return begin
        return None

    require(any(since == expected(begin) for begin in covered or [None]),
            "BINDING_MISMATCH", "The stated pause disagrees with the covered history")
    names = [row for row in entry["names"] if row["name"] == "pause"]
    require(len(names) == int(since is not None) and all(row["until"] is None for row in names),
            "BINDING_MISMATCH", "Only an entry that states a pause names it, without an end")


def deadline(date: datetime, entries: Iterable[Record], term: Record, *,
             quoted_term: Record | None = None) -> tuple[datetime, datetime]:
    """Return the adjusted date and when a book entry can first let it pass.

    Supply a verified history with its stated pauses and the terms of this
    book. For a payment keep the longer of the present and quoted waits.
    The wait counts when testing whether the date has already passed.
    """
    wait = timedelta(seconds=max(grace(term), grace(quoted_term) if quoted_term else 0))
    pauses = ((parse_time(row["since"]), parse_time(row["recorded_at"]))
              for row in entries if row["since"] is not None)
    passes = after_pauses(date + wait, pauses)
    return passes - wait, passes
