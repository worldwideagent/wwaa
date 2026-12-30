"""Evidence that two statements disagree (LDG-024, LDG-046, LDG-048, LDG-053).

Supply covered entries and checkpoints, valid terms and authenticated witness
statements. A contradiction is a decision about both records, not about which
one to discard. Keep both.
"""
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from ..encoding import digest
from ..errors import Refused
from ..records import Record, require
from . import groups, histories
from .forms import check
from .groups import CheckSignature, bound


@dataclass(frozen=True)
class Finding:
    """Show a fault even if a later term can continue."""

    fault: bool
    stops: bool


def current_turn(proof: Record, term: Record, *, verify: CheckSignature) -> bool:
    """Does this change of writer have a quorum now, outside a later certificate?"""
    record = check(proof["record"], "wwap.turn")
    bound(record["book"] == (term["book"] or digest(term)) and record["term"] == term["term"])
    if record["writer"] not in term["writers"] or verify(record) is None:
        return False

    def current(item: Record) -> groups.Signature | None:
        vote = verify(item)
        return vote if vote and vote.current else None

    voters = groups.votes("turn", record, record["start"], term, proof["cosigns"], current)
    return len(voters[record["epoch"]]) >= term["quorum"]


def _disagree(left: Record, right: Record, tiles: Sequence[str]) -> bool:
    earlier, later = sorted((left, right), key=lambda item: int(item["size"]))
    return not histories.extends(earlier, later, tiles)


def _rescue(term: Record, other: Record, stopped: Record | None, tiles: Sequence[str]) -> bool:
    if other["type"] == "wwap.book":
        return term["term"] == other["term"] and digest(term) != digest(other)
    if other["type"] == "wwap.entry":
        return other["kind"] == "members" and other["records"] != [digest(term)]
    bound(other["type"] == "wwap.checkpoint")
    if int(other["term"]) + 1 != int(term["term"]):
        return False
    start = term["rescue"]["from"] if term["rescue"] else stopped
    if start is None:
        raise Refused("EVIDENCE_MISSING", "The stop statements must identify the halted history")
    return int(other["size"]) > int(start["size"]) or not histories.extends(other, start, tiles)


def compare(first: Record, second: Record, *, confirmed_term: str, rescued_terms: Collection[str] = (),
            tiles: Sequence[str] = (), stopped: Record | None = None,
            covered_in: Sequence[str] | None = None) -> Finding:
    """Compare two proven statements of one book.

    Give the last term already confirmed and the terms that ended by rescue.
    A book record here means a proven rescue. For one that completed an ordinary
    change, supply the size and root in its stop statements as `stopped`.
    For two entries, `covered_in` names the term of each covering checkpoint.
    An entry alone does not name the term that certified it.
    """
    bound(first["book"] == second["book"])
    kind = first["type"]
    if "wwap.book" in (kind, second["type"]):
        if kind != "wwap.book":
            first, second = second, first
        fault = _rescue(first, second, stopped, tiles)
    else:
        bound(kind == second["type"])
        if kind == "wwap.checkpoint":
            fault = _disagree(first, second, tiles)
        elif kind == "wwap.turn":
            fault = (first["term"] == second["term"] and first["epoch"] == second["epoch"]
                     and digest(first) != digest(second))
        else:
            bound(kind == "wwap.entry")
            fault = first["position"] == second["position"] and digest(first) != digest(second)

    if not fault:
        return Finding(False, False)
    if first["type"] == "wwap.entry":
        if covered_in is None:
            if confirmed_term != "0":
                raise Refused("EVIDENCE_MISSING", "Supply the terms of both covering checkpoints")
            covered_in = ("0", "0")
        bound(len(covered_in) == 2)
        terms = covered_in
    else:
        # A rescue belongs to the term that it ended.
        terms = [str(int(r["term"]) - 1) if r["type"] == "wwap.book" else r["term"]
                 for r in (first, second) if "term" in r]
    ended = any(int(t) < int(confirmed_term) and t not in rescued_terms for t in terms)
    return Finding(True, not ended)


def compare_holders(relied: Record, responses: Iterable[tuple[str, Record, Sequence[str]]], *,
                    large_credit: bool = False) -> Literal["go on", "wait", "tell the user"]:
    """Compare covered heads from independent holders of one book over 24 hours (LDG-046).

    For each answer supply the verified holder identity, the checkpoint and
    the path of the shorter history's last entry in the longer one.
    """
    holders = set()
    current = False
    for holder, tip, tiles in responses:
        bound(tip["book"] == relied["book"])
        require(not _disagree(relied, tip, tiles), "BOOK_CONFLICT", "Two covered histories disagree")
        holders.add(holder)
        current |= int(tip["size"]) >= int(relied["size"])
    if large_credit and len(holders) < 2:
        return "wait"
    return "go on" if current else "tell the user"


def keeper_agreed_twice(first: Record, second: Record, *, verify: CheckSignature) -> bool:
    """Check consents on two proposed first terms that carry over an older ledger (LDG-048)."""
    for part in (first, second):
        record = check(part["record"], "wwap.book")
        bound(record["term"] == "0" and record["carried"] is not None)
        groups.consent(record, part["consents"], None, verify)
    left, right = first["record"], second["record"]
    return (digest(left) != digest(right)
            and all(left["carried"][key] == right["carried"][key] for key in ("keeper", "last")))


def witness_disagreed(first: Record, second: Record) -> bool:
    """Compare authenticated statements by one outside witness on the same payment or return."""
    if any(first[key] != second[key] for key in ("type", "name", "issuer")):
        return False
    bound(first["type"] in ("wwap.paid-in", "wwap.paid-out"))
    extra = "for" if first["type"] == "wwap.paid-out" else "reversible_until"
    return any(first[key] != second[key] for key in ("book", "account", "amount", extra))
