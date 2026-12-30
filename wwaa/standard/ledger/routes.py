"""Routes between books (LDG-027, LDG-063 and LDG-064).

Read the signed manifests and verify who writes each book first. A route is
a suggestion. Even an advertised limit can be used up before the buyer pays.
"""
from collections import defaultdict
from collections.abc import Collection, Iterator, Mapping
from typing import Any

from .. import records
from ..data import schema
from ..records import Record, asset_of, require

_WAYS = schema.definition("urn:wwap:schema:ledger:1#/$defs/book-ways~11")


def check_ways(value: list[Record], critical: Collection[str] = ()) -> None:
    """Check book-ways/1 when present. A writer may omit it altogether."""
    require("book-ways/1" not in critical, "MALFORMED", "Book routes cannot be critical")
    _WAYS(value, "book-ways/1")
    books = [item["book"] for item in value]
    require(books == sorted(set(books)), "MALFORMED", "List each book once, in order")
    for item in value:
        for side in ("from", "to"):
            names = [(row["book"], *asset_of(row)) for row in item[side]]
            require(names == sorted(set(names)), "MALFORMED", "List each way once, in order")
            require(all(other != item["book"] for other, _, _ in names), "BINDING_MISMATCH",
                    "A book cannot route to itself")


def routes(stated: Mapping[str, Mapping[str, Any]], clearing: Collection[str], first: str, last: str,
           asset_id: str, exponent: int) -> Iterator[tuple[str, ...]]:
    """Yield possible via lists, shortest first. An empty tuple is a direct route.

    `stated` maps each book to its verified lists. Only books offering the
    clearing profile may be intermediaries. Choose the first route accepted
    by the owner. When none is found show the manifests read and their dates.
    """
    if first == last:
        return
    edges: dict[str, set[str]] = defaultdict(set)
    asset = asset_id, exponent
    for here, sides in stated.items():
        for row in sides["from"]:
            if asset_of(row) == asset:
                edges[row["book"]].add(here)
        for row in sides["to"]:
            receiver = row["book"]
            # A complete receiving list decides even when the sender disagrees.
            if asset_of(row) == asset and (receiver not in stated or len(stated[receiver]["from"]) == 1024):
                edges[here].add(receiver)

    middle = set(clearing) - {first, last}
    hops = {book: sorted(destinations & middle) for book, destinations in edges.items()}

    def paths(book: str, via: tuple[str, ...], left: int) -> Iterator[tuple[str, ...]]:
        if left == 0:
            if last in edges.get(book, ()):
                yield via
            return
        for next_book in hops.get(book, ()):
            if next_book not in via:
                yield from paths(next_book, (*via, next_book), left - 1)

    for count in range(4):
        yield from paths(first, (), count)


def transfer_amount(price: int, free: int | None, opens_with: int) -> int:
    """Minimum top-up in units of one asset. None means no account. Zero means no transfer."""
    for amount in (price, opens_with):
        records.counter(amount)
    if free is None:
        return max(opens_with, price) if price else 0
    records.counter(free)
    return max(0, price - free)
