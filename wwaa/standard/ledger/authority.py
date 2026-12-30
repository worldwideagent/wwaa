"""Scope of a working key at one book (LDG-034 and LDG-051)."""
from collections.abc import Collection, Iterable

from ..records import Record, asset_of, require


def spending_limit(limits: Iterable[Record], writers: Collection[str],
                   asset_id: str, exponent: int) -> tuple[int, int]:
    """Return the per-operation and total caps on positive spending at this book.

    Supply all present and earlier writers, from the verified term history.
    As in WIR-022, a null keeper is a fallback. Zero needs no limit.
    """
    named, fallback = [], []
    for item in limits:
        if asset_of(item) != (asset_id, exponent):
            continue
        if item["record_keeper"] is None:
            fallback.append(item)
        elif item["record_keeper"] in writers:
            named.append(item)
    applies = named or fallback
    require(bool(applies), "NOT_AUTHORIZED", "The delegation has no limit for this asset and book")
    return min(int(item["max_per_operation"]) for item in applies), min(int(item["max_total"]) for item in applies)


def authority_counts(by_core: bool, *, position: int | None = None, ended: int | None = None) -> bool:
    """Only the timing of a verified key change or revocation (LDG-051).

    Supply a position only for an order deciding an entry. For signatures
    on the history itself, use the ordinary Core result. This comparison
    assumes successful signature, purpose and delegation checks.
    """
    if position is None:
        return by_core
    return ended is None or position < ended
