"""Compare verified revisions of one hold in any delivery order (TRD-010).

Keep the signed records for the operator. Do not conclude that a revision is
missing merely because one holder sent a different part of the history.
"""
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass

from .encoding import digest, parse_time
from .records import Record, require


@dataclass(frozen=True)
class Claim:
    consistent: bool
    owed: int
    held: int
    released: int
    returned: int


def _amounts(row: Record) -> tuple[int, int, int]:
    return int(row["held"]), int(row["released"]), int(row["returned"])


def follows(old: Record, new: Record) -> bool:
    """Rules that can be decided from two verified revisions, possibly with a gap."""
    gap = int(new["revision"]) - int(old["revision"])
    if gap <= 0:
        return False
    for field in ("hold_id", "issuer", "subject", "caller", "acceptance_digest"):
        if old.get(field) != new.get(field):
            return False
    if old["state"] in ("finished", "closed", "lapsed"):
        return False
    if old["state"] == "confirmed" and new["state"] not in ("confirmed", "finished"):
        return False
    if old["state"] == "reserved" and new["state"] == "finished" and gap == 1:
        return False
    before = {part["slice_id"]: part for part in old["slices"]}
    after = {part["slice_id"]: part for part in new["slices"]}
    if before.keys() != after.keys():
        return False
    for name, part in before.items():
        other = after[name]
        if sum(_amounts(part)) != sum(_amounts(other)):
            return False
        if part["state"] == "final" and part != other:
            return False
        if old["acceptance_digest"] is not None:
            if part["state"] == "stated" and other["state"] == "waiting":
                return False
            if part["state"] == other["state"] == "waiting" and parse_time(other["until"]) < parse_time(part["until"]):
                return False
            if other["state"] != "final" and any(_amounts(other)[1:]):
                return False
    return True


class HoldHistory:
    """All signed observations for one subject. The reader verifies each signature first."""

    def __init__(self, *, issuer: str, subject: str, payees: Mapping[str, str]):
        self.issuer, self.subject = issuer, subject
        self._payees = dict(payees)
        self._records: dict[str, Record] = {}

    def add(self, hold: Record) -> None:
        """Add a verified hold. Store every distinct body, including contradictions."""
        self.add_verified(digest(hold), hold)

    def add_verified(self, name: str, hold: Record) -> None:
        """For a trusted store that already established the record's digest."""
        number = int(hold["revision"])
        require(hold["subject"] == self.subject and hold["issuer"] == self.issuer, "BINDING_MISMATCH",
                "A hold belongs to a different subject or issuer")
        require(number >= 1 and (number == 1) == (hold["previous"] is None),
                "BINDING_MISMATCH", "Only the first revision has no predecessor")
        require(sorted(s["slice_id"] for s in hold["slices"]) == sorted(self._payees),
                "BINDING_MISMATCH", "The hold must list each slice once")
        if name not in self._records:
            self._records[name] = deepcopy(hold)

    @property
    def records(self) -> tuple[Record, ...]:
        """Export the signed observations without giving out a mutable reference."""
        return tuple(deepcopy(r) for r in self._records.values())

    def claim(self, who: str) -> Claim:
        """Follow every branch to its latest known tip. Only a verified conflict creates alternatives."""
        require(self._records, "EVIDENCE_MISSING", "No revision of the hold is known")
        owner = any(who == r["caller"] for r in self._records.values())

        def amounts(name: str) -> tuple[int, int, int]:
            parts = [_amounts(p) for p in self._records[name]["slices"]
                     if owner or self._payees[p["slice_id"]] == who]
            return tuple(map(sum, zip(*parts))) if parts else (0, 0, 0)

        def benefit(name: str) -> tuple[int, int, str]:
            held, paid, _ = amounts(name)
            return (-paid, -held, name) if owner else (paid, held, name)

        levels: dict[int, list[str]] = {}
        for name, hold in self._records.items():
            levels.setdefault(int(hold["revision"]), []).append(name)
        tips: set[str] = set()
        consistent = True
        for number, names in sorted(levels.items()):
            if len(names) > 1:
                consistent = False
            consumed = set()
            for name in names:
                hold = self._records[name]
                parent = hold["previous"]
                if number == 1:
                    continue
                if parent in self._records:
                    prior = self._records[parent]
                    if int(prior["revision"]) == number - 1 and follows(prior, hold):
                        consumed.add(parent)
                    else:
                        consistent = False
                elif number - 1 in levels:
                    consistent = False
                elif tips:
                    # A missing revision is not a contradiction. Preserve a
                    # better competing branch when the parent is unknown.
                    candidates = [t for t in tips if follows(self._records[t], hold)]
                    if candidates:
                        consumed.add(min(candidates, key=benefit))
                    else:
                        consistent = False
            tips.difference_update(consumed)
            tips.update(names)
        held, paid, back = amounts(max(tips, key=benefit))
        return Claim(consistent, back if owner else paid, held, paid, back)
