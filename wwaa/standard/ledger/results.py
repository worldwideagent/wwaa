"""Match book results in a checked reply to covered entries (LDG-032).

A proof covers the exact record digest. It does not check the contents of
a receipt against a purchase or give permission to spend. Check the body,
the quote and each result's own rules as well.
"""
from collections.abc import Iterable

from .. import records
from ..encoding import digest
from ..records import Record, require
from .certificates import Coverage, coverage
from .groups import CheckSignature, bound


def _positions(quote: Record, results: list[Record], proofs: Iterable[Coverage]) -> list[int]:
    positions = {}
    for proof in proofs:
        bound(proof.book == quote["extensions"]["book/1"]["book"])
        for name, position in proof.results:
            # A second proof need not arrive in book order.
            positions[name] = min(position, positions.get(name, position))
    answer = []
    for record in results:
        name = digest(record)
        bound(record.get("issuer") == quote["record_keeper"] and name in positions)
        answer.append(positions[name])
    return answer


def position(quote: Record, result: Record, proof: Coverage) -> int:
    """Find a single result in a certificate already checked by coverage()."""
    return _positions(quote, [result], [proof])[0]


def _from_book(item: Record, writer: str) -> bool:
    kind = item.get("type")
    if kind == "wwap.certificate":
        return False
    rule = records.signed_rule(*records.label(item))
    if "signatures" not in item:
        return True
    # A writer can also sign its statement. It still needs the book's proof.
    keeper = kind == "wwap.operation" or rule["purpose"] == "record-payment"
    return keeper and item.get("issuer") == writer


def prove_reply(quote: Record, body: Record, book: str, *, verify: CheckSignature,
                known: Record | None = None) -> list[int]:
    """Return covered positions in result order, using only evidence in this reply.

    Supply the accepted book name, and optionally a previously confirmed term
    for certificates that omit older terms. Results follow operation, receipt,
    then the records in 'with' or the Submit reply, skipping other parties.
    """
    bound(quote["extensions"]["book/1"]["book"] == book)
    papers = body.get("with", body.get("records", []))
    results = [item for item in (body.get("operation"), body.get("receipt"), *papers)
               if item is not None and _from_book(item, quote["record_keeper"])]
    certificates = [item for item in papers if item["type"] == "wwap.certificate" and item.get("book") == book]
    require(certificates or not results, "EVIDENCE_MISSING", "A book result needs a certificate in this reply")
    proofs = (coverage(item, book, verify=verify, known=known) for item in certificates)
    return _positions(quote, results, proofs)
