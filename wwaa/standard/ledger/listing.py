"""Records a public holder of one book keeps (LDG-047)."""
from collections.abc import Iterable, Sequence

from ..encoding import digest
from ..records import Record, require
from .groups import bound, participants


def _statement_allowed(record: Record, term: Record) -> bool:
    kind = record["statement"]
    if kind in ("rescue", "rescue-seen"):
        return record["issuer"] in (term["standby"] or ())
    return kind in ("seen", "checkpoint", "turn", "ready", "stop") and record["issuer"] in term["members"]


def kept_positions(records: Sequence[Record], terms: Iterable[Record], *,
                   faults: Iterable[int] = (), proofs: Sequence[Sequence[int]] = (),
                   extended: bool = False) -> list[int]:
    """Select positions in a public list of one book. The term records stay separately.

    Supply authenticated records, the known terms, and positions of verified evidence.
    Each proof starts with its covered checkpoint. Set extended only after checking
    that the newest covered checkpoint continues all earlier ones (MSH-065).
    No ordering of terms or times alone proves that.
    """
    named = {digest(term): term for term in terms}
    by_term = {term["term"]: term for term in named.values()}
    books = {term["book"] or name for name, term in named.items()}
    bound(len(books) <= 1 and len(by_term) == len(named))

    latest = {}
    checkpoints = {}
    eligible = set()
    for position, record in enumerate(records):
        kind = record["type"]
        if kind == "wwap.book-consent":
            term = named.get(record["book_record"])
            if term is None:
                continue
            allowed = participants(term)
            previous = named.get(term["previous"])
            if previous:
                allowed.update(previous["members"])
            if term["carried"]:
                allowed.add(term["carried"]["keeper"])
            signer = record["issuer"]
            if signer not in allowed:
                continue
            epoch = size = 0
        elif kind in ("wwap.turn", "wwap.checkpoint", "wwap.cosign"):
            term = by_term.get(record["term"])
            if term is None or record["book"] not in books:
                continue
            if kind == "wwap.cosign":
                if not _statement_allowed(record, term):
                    continue
                signer = record["issuer"]
            else:
                signer = record["writer"]
                if signer not in term["writers"]:
                    continue
            epoch = int(record["epoch"])
            size = int(record["start"]["size"] if kind == "wwap.turn" else record["size"])
        else:
            continue

        eligible.add(position)
        # When all four fields tie, retain the last occurrence in this list.
        order = int(term["term"]), epoch, size, record["issued_at"], position
        slot = kind, record.get("statement"), signer
        if slot not in latest or latest[slot] < order:
            latest[slot] = order
        if kind == "wwap.checkpoint":
            checkpoints[position] = order

    keep = set(faults)
    bound(keep <= eligible)
    for proof in proofs:
        require(bool(proof) and proof[0] in checkpoints and set(proof) <= eligible,
                "BINDING_MISMATCH", "A proof needs a listed checkpoint and its public evidence")
    if extended and proofs:
        keep.update(max(proofs, key=lambda proof: checkpoints[proof[0]]))
    else:
        for proof in proofs:
            keep.update(proof)
    keep.update(order[-1] for order in latest.values())
    return sorted(keep)
