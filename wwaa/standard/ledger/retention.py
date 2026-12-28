"""Retention of the signed records behind a covered history (LDG-043).

This review is local to one book and never deletes anything. Entries and
the digests they contain stay in the book.
"""
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass

from ..encoding import digest, parse_time
from ..records import DAY, Record, require
from .book import replay
from .groups import bound


@dataclass(frozen=True)
class Review:
    """Positions whose own retention requirements have expired.

    Check the record itself too. A more recent or still open entry might
    need the same record.
    """

    positions: tuple[str, ...]
    _released: frozenset[str]

    def allows(self, record: Record) -> bool:
        """Does this book release all its claims on this known, signed record?"""
        if not record.get("signatures") or record["type"] in ("wwap.entry", "wwap.book", "wwap.turn"):
            return False
        return digest(record) in self._released


def _pending(name: str, chain: list[Record]) -> bool:
    if name.startswith("outside:"):
        return sum(int(p["delta"]) for e in chain for p in e["postings"] if p["account"] == "reversible") != 0
    return not any(r["type"] == "wwap.payment-result" for e in chain for r in e["results"])


def review(checkpoint: Record, entries: Sequence[Record], *, keep_seconds: int,
           first_term: Record | None = None) -> Review:
    """Supply every verified entry through the newest covered checkpoint.

    Use its issued_at, never the current time. Verify its history, terms and
    rules before calling. Supply the first term for a carry-over.
    """
    require(type(keep_seconds) is int and keep_seconds >= 400 * DAY, "MALFORMED", "Keep at least 400 days")
    local = replay(checkpoint, entries, first_term=first_term)
    when = parse_time(checkpoint["issued_at"])
    chains = defaultdict(list)
    sent = {}
    old, protected = set(), set()
    for entry in entries:
        age = (when - parse_time(entry["recorded_at"])).total_seconds()
        bound(age >= 0)
        if age > keep_seconds and entry["kind"] not in ("turn", "members"):
            old.add(entry["position"])
        for item in entry["names"]:
            chains[item["name"]].append(entry)
        if entry["kind"] in ("out", "pass"):
            link = entry["to"]
            sent[link["book"], link["sequence"]] = entry["position"]

    for row in local.rows():
        if row["row"] == "transit":
            protected.add(sent[row["book"], row["sequence"]])
        elif row["row"] == "name" and row["until"] is None:
            chain = chains[row["name"]]
            if row["position"] not in old or _pending(row["name"], chain):
                protected.update(e["position"] for e in chain)

    eligible = old - protected
    positions = tuple(e["position"] for e in entries if e["records"] and e["position"] in eligible)
    released, needed = set(), set()
    for entry in entries:
        names = released if entry["position"] in eligible else needed
        names.update(entry["records"])
    return Review(positions, frozenset(released - needed))
