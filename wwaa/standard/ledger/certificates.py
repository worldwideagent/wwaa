"""Read a book certificate (LDG-012 to LDG-014, LDG-026 and LDG-032).

The reader supplies its own accepted book name and signature checks. An entry
in a certificate is evidence only after its path reaches the covered head.
"""
from dataclasses import dataclass

from ..encoding import digest
from ..records import Record, require
from . import groups, histories
from .forms import check
from .groups import CheckSignature, authorized, bound


@dataclass(frozen=True)
class Coverage:
    """The history and results a reader proved, without retaining mutable wire records."""

    book: str
    term_record: str
    size: int
    root: str
    entries: tuple[int, ...]
    results: tuple[tuple[str, int], ...]
    rescues: tuple[tuple[str, int, int, int], ...]

    def summary(self) -> Record:
        result = {"term_record": self.term_record, "size": str(self.size), "root": self.root,
                  "entries": [str(n) for n in self.entries]}
        if self.rescues:
            result["rescued"] = [{"term": term, **groups.after_rescue(n, q, k)} for term, n, q, k in self.rescues]
        return result


def check_head(head: Record, term: Record, book: str, verify: CheckSignature) -> Record:
    """The epoch selects the writer. A distinct quorum must cover this checkpoint."""
    tip = check(head["checkpoint"], "wwap.checkpoint")
    bound(tip["book"] == book and term["term"] == tip["term"])
    turn = head["turn"]
    bound((turn is None) == (tip["epoch"] == "0"))
    writer = term["writers"][0]
    if turn:
        change = check(turn["record"], "wwap.turn")
        bound(all(change[key] == tip[key] for key in ("book", "term", "epoch")))
        bound(int(change["start"]["size"]) <= int(tip["size"]))
        writer = change["writer"]
        authorized(writer in term["writers"] and verify(change) is not None)
        votes = groups.votes("turn", change, change["start"], term, turn["cosigns"], verify)
        authorized(len(votes[tip["epoch"]]) >= term["quorum"])
    authorized(writer == tip["writer"] and verify(tip) is not None)
    votes = groups.votes("checkpoint", tip, tip, term, head["cosigns"], verify)
    authorized(len(votes[tip["epoch"]]) >= term["quorum"])
    return tip


def check_path(book: str, tip: Record, entry: Record, tiles: list[str]) -> int:
    """Ledger sends separate tiles. Check the boundaries before using the common tree."""
    check(entry, "wwap.entry")
    position = int(entry["position"])
    bound(entry["book"] == book)
    bound(histories.leaf(tip, position, tiles) == digest(entry))
    return position


def _members(book: str, term: Record, proof: Record, tip: Record) -> None:
    entry = proof["entry"]
    bound(check_path(book, tip, entry, proof["tiles"]) + 1 == int(tip["size"]))
    groups.check_entry(term, entry)


def check_rescue(book: str, previous: Record, term: Record, proof: Record, verify: CheckSignature) -> tuple[int, int]:
    """A rescue either finishes an existing change or names the halted history itself."""
    authorized(previous["standby"] is not None)
    rescue = term["rescue"]
    bound((proof["entry"] is None) == (rescue is not None) == (proof["tiles"] is None))
    stops = proof["old_cosigns"]
    authorized(bool(stops))
    if rescue:
        start = rescue["from"]
    else:
        start = stops[0]
        _members(book, term, proof, start)
    members = check_stops(previous, term, start, stops, verify)
    rounds = groups.votes("rescue", term, start, previous, proof["standby_cosigns"], verify)
    authorized(any(len(people) >= previous["standby_quorum"] for people in rounds.values()))
    return int(start["size"]), members


def old_members(previous: Record, term: Record) -> set[str]:
    """A rescue without a planned change can neither add outsiders nor change rules."""
    authorized(groups.participants(term) <= groups.participants(previous) and term["rules"] == previous["rules"])
    named = set(term["rescue"]["old_members"])
    authorized(named <= set(previous["members"]) and len(named) > len(previous["members"]) - previous["quorum"])
    return named


def check_stops(previous: Record, term: Record, start: Record, stops: list[Record], verify: CheckSignature,
                *, pending: bool = False) -> int:
    """Count each old member once across all its reported epochs."""
    stopped = groups.votes("stop", term, start, previous, stops, verify)
    members = set().union(*stopped.values())
    if term["rescue"]:
        named = old_members(previous, term)
        bound(term["rescue"]["from"] == start and all(item["issuer"] in named for item in stops))
        require(members == named, "EVIDENCE_MISSING" if pending else "NOT_AUTHORIZED",
                "An old member's stop statement is missing")
    else:
        authorized(len(members) > len(previous["members"]) - previous["quorum"])
    return len(members)


def coverage(certificate: Record, book: str, *, verify: CheckSignature, known: Record | None = None,
             trusted_term: str | None = None) -> Coverage:
    """Verify coverage, starting from the book name or a previously confirmed term.

    `verify` must authenticate the exact signed statement, the signer's role
    and purpose. Return None if the signature cannot be checked. A signature
    under an earlier authority may still prove an older change of writer.
    """
    check(certificate, "wwap.certificate")
    terms = certificate["terms"]
    if terms and terms[0]["proof"] is None:
        authorized(digest(terms[0]["record"]) == book)
    bound(certificate["book"] == book)
    if known is not None:
        check(known, "wwap.book")
        bound((known["book"] or digest(known)) == book)
    if trusted_term is not None:
        bound(known is not None and digest(known) == trusted_term)
    term, start, rescues = known, 0, []
    for number, part in enumerate(certificate["terms"]):
        new = check(part["record"], "wwap.book")
        proof = part["proof"]
        groups.consent(new, part["consents"], term if proof else None, verify)
        if proof is None:
            authorized(number == 0)
        else:
            require(term is not None, "EVIDENCE_MISSING", "The preceding term is missing")
            groups.successor(term, new)
            bound(new["book"] == book)
            if "head" in proof:
                bound(new["rescue"] is None)
                tip = check_head(proof["head"], term, book, verify)
                _members(book, new, proof, tip)
                start = int(tip["size"])
            else:
                start, participants = check_rescue(book, term, new, proof, verify)
                rescues.append((new["term"], len(term["members"]), term["quorum"], participants))
        term = new
    require(term is not None, "EVIDENCE_MISSING", "No accepted term for this certificate")
    tip = check_head(certificate["head"], term, book, verify)
    bound(int(tip["size"]) >= start)
    entries, results = [], []
    for item in certificate["entries"]:
        entry = item["entry"]
        position = check_path(book, tip, entry, item["tiles"])
        entries.append(position)
        results.extend((digest(record), position) for record in entry["results"])
    return Coverage(book, digest(term), int(tip["size"]), tip["root"], tuple(entries), tuple(results), tuple(rescues))
