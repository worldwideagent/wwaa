"""Pick a history to try when a member returns a better start (LDG-016).

A candidate is a reason to fetch, replay and propose a history. It is
never authority to begin writing. Group votes by statement and subject.
"""
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from ..encoding import digest
from ..errors import Refused
from ..mesh.tree import Tree
from ..records import Record
from . import groups
from .forms import check
from .groups import CheckSignature, authorized, bound


@dataclass(frozen=True)
class Attempt:
    start: Record | None
    last_covered: str | None


def _proof(proof: Record, kind: str, term: Record, name: str, verify: CheckSignature) -> Record:
    def historical(vote: Record) -> groups.Signature | None:
        # This is evidence of a past decision. A key can have ended since.
        result = verify(vote)
        return groups.Signature(True, result.identity_key) if result is not None else None

    if kind == "turn":
        subject = check(proof["record"], "wwap.turn")
        history = subject["start"]
    else:
        subject = check(proof["checkpoint"], "wwap.checkpoint")
        history = subject
    bound(subject["term"] == term["term"] and subject["book"] == name)
    writers = term["writers"] if subject["epoch"] != "0" else term["writers"][:1]
    authorized(subject["writer"] in writers and verify(subject) is not None)
    votes = groups.votes(kind, subject, history, term, proof["cosigns"], historical)
    authorized(len(votes[subject["epoch"]]) >= term["quorum"])
    return subject


def _complete(history: Record, prefix: int, entries: dict[int, Record], available: set[str]) -> bool:
    size = int(history["size"])
    if size - prefix > len(entries):
        return False
    for pos in range(prefix, size):
        entry = entries.get(pos)
        if entry is None or not available.issuperset(entry["records"]):
            return False
        if entry["kind"] == "members" and not {"consents", "ready"} <= available:
            return False
    if size <= len(entries) and all(i in entries for i in range(size)):
        return Tree(digest(entries[i]) for i in range(size)).root == history["root"]
    return True


def next_start(term: Record, replies: Sequence[Record], tried: Sequence[Record], *,
               base: Iterable[Record] = (), verify: CheckSignature) -> Attempt:
    """Return a start not yet tried, with the latest covered instant it could use.

    Provide the authenticated term and replies from members. Supply prior
    attempts with start and last_covered, or bare histories to exclude.
    Only records that match their digest can fill gaps in another reply.
    """
    name = term["book"] or digest(term)
    local = {int(e["position"]): e for e in base if e["book"] == name}
    entries = {}
    conflicts = set()
    records: set[str] = set()
    for reply in replies:
        for e in reply.get("entries") or ():
            if e["book"] == name:
                pos = int(e["position"])
                if entries.setdefault(pos, e) != e:
                    conflicts.add(pos)
        for key, item in (reply.get("papers") or {}).items():
            if item and (key in ("ready", "consents") or
                         isinstance(item, dict) and "type" in item and "version" in item and digest(item) == key):
                records.add(key)

    # Fill gaps from unambiguous entries. Try conflicting replies separately
    # against their own commitment, in either arrival order.
    for pos in conflicts:
        del entries[pos]
    choices = set()
    covered = []
    for reply in replies:
        supplied = {int(e["position"]): e for e in reply.get("entries") or () if e["book"] == name}
        line = entries | supplied | local
        prefix, available = 0, set(records)
        for label, kind in (("covered", "checkpoint"), ("turn", "turn"), ("confirmed", "seen")):
            if not reply.get(label):
                continue
            try:
                item = _proof(reply[label], kind, term, name, verify)
            except Refused:
                continue
            if kind == "checkpoint":
                prefix = int(item["size"])
                covered.append((prefix, item["issued_at"]))
            if kind == "turn":
                available.add(digest(item))
            history = item["start"] if kind == "turn" else item
            if _complete(history, prefix, line, available):
                choices.add((int(item["epoch"]), int(history["size"]), history["root"]))

    # A newer covered instant permits trying the same history again.
    skipped, attempts = set(), set()
    for old in tried:
        if "start" not in old:
            skipped.add((old["size"], old["root"]))
            continue
        head, when = old["start"], old.get("last_covered")
        attempts.add((head["size"], head["root"], when))
        if when:
            covered.append((int(head["size"]), when))
    for _, size, root in sorted(choices, reverse=True):
        latest = max((t for n, t in covered if n <= size), default=None)
        if (str(size), root) not in skipped and (str(size), root, latest) not in attempts:
            return Attempt({"size": str(size), "root": root}, latest)
    return Attempt(None, max((t for _, t in covered), default=None))
