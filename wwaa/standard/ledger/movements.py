"""Local effects of payments between books (LDG-029, LDG-030, LDG-049).

A transfer and the other book's certificate are checked separately. These
checks compare one entry with the rows already in the local copy.
"""
from collections import Counter

from ..records import Record, asset_of
from .groups import authorized, bound

Rows = dict[tuple, Record]


def identity_account(account: str) -> bool:
    return account not in ("own", "missing", "reversible") and not account.startswith(("book:", "old:"))


def after_decision(numbers: list[str], sequence: str) -> list[str]:
    """Remove one open number. The last represents an unbounded tail."""
    first, decided = int(numbers[-1]), int(sequence)
    if decided < first:
        bound(sequence in numbers)
        return [n for n in numbers if n != sequence]
    # Check capacity before doing work proportional to the gap.
    bound(len(numbers) + decided - first <= 257)
    return [*numbers[:-1], *map(str, range(first, decided)), str(decided + 1)]


def _peer(rows: Rows, book: str) -> Record:
    return rows.get(("book", book), {"row": "book", "book": book, "sent": "0", "returned": "0",
                                     "refused": "0", "open": ["0"]})


def _step(value: str) -> str:
    return str(int(value) + 1)


def _decide(rows: Rows, entry: Record, source: Record) -> None:
    book = source["book"]
    authorized(any(k[:2] == ("limit", book) for k in rows))
    peer = _peer(rows, book)
    numbers = after_decision(peer["open"], source["sequence"])
    refused = _step(peer["refused"]) if entry["kind"] == "refused" else peer["refused"]
    bound(numbers == source["open"] and refused == source["refused"])
    rows["book", book] = dict(peer, open=numbers, refused=refused)


def _outgoing(rows: Rows, entry: Record, dest: Record) -> dict[tuple, int]:
    book, owner = dest["book"], dest["account"]
    peer = _peer(rows, book)
    bound(owner is not None and dest["sequence"] == peer["sent"])
    bound(dest["entry"] is None and dest["open"] is None)
    account = "book:" + book
    amounts = [p for p in entry["postings"] if p["account"] == account]
    bound(len(amounts) == 1)
    payment = amounts[0]
    asset, amount = asset_of(payment), int(payment["delta"])
    bound(amount > 0)
    price = sum(int(p["delta"]) for p in entry["postings"] if p["account"] == "own")
    bound(price >= 0)
    if entry["kind"] == "pass":
        bound(book != entry["from"]["book"] and price == 0)
        payer = "book:" + entry["from"]["book"]
    else:
        bound(owner == entry["by"])
        payer = owner
    rows["book", book] = dict(peer, sent=_step(peer["sent"]))
    rows["transit", book, peer["sent"]] = {
        "row": "transit", "book": book, "sequence": peer["sent"], "account": owner,
        "asset_id": asset[0], "exponent": asset[1], "amount": str(amount),
    }
    moves = {(payer, "free", *asset): -amount - price, (account, "held", *asset): amount}
    if price:
        moves["own", "free", *asset] = price
    return moves


def _back(rows: Rows, dest: Record) -> dict[tuple, int]:
    book = dest["book"]
    bound(dest["entry"] is not None and dest["open"] is None)
    payment = rows.pop(("transit", book, dest["sequence"]), None)
    bound(payment is not None and payment["account"] == dest["account"])
    peer = _peer(rows, book)
    rows["book", book] = dict(peer, returned=_step(peer["returned"]))
    asset, amount = asset_of(payment), int(payment["amount"])
    return {("book:" + book, "held", *asset): -amount, (dest["account"], "free", *asset): amount}


def _taken(rows: Rows, dest: Record) -> dict[tuple, int]:
    book, numbers = dest["book"], dest["open"]
    bound(dest["entry"] is not None and dest["account"] is None and bool(numbers))
    pending = set(numbers)
    limit = int(numbers[-1])
    totals = Counter()
    for key in list(rows):
        if key[:2] == ("transit", book) and key[2] not in pending and int(key[2]) < limit:
            payment = rows.pop(key)
            totals[asset_of(payment)] += int(payment["amount"])
    bound(bool(totals))
    return {("book:" + book, part, *unit): change for unit, amount in totals.items()
            for part, change in (("held", -amount), ("free", amount))}


def apply(rows: Rows, entry: Record) -> None:
    """Update payment rows on a private candidate state. Check the exact postings."""
    source, dest, kind = entry["from"], entry["to"], entry["kind"]
    for link in (source, dest):
        if link:
            bound(entry["book"] != link["book"])
    if source:
        _decide(rows, entry, source)
    if kind == "in":
        payments = [p for p in entry["postings"] if identity_account(p["account"])]
        bound(len(payments) == 1)
        payment = payments[0]
        unit, amount = asset_of(payment), int(payment["delta"])
        bound(amount > 0)
        moves = {("book:" + source["book"], "free", *unit): -amount, (payment["account"], "free", *unit): amount}
    elif kind in ("out", "pass"):
        moves = _outgoing(rows, entry, dest)
    elif kind == "back":
        moves = _back(rows, dest)
    elif kind == "taken":
        moves = _taken(rows, dest)
    else:
        return
    bound({(p["account"], p["part"], *asset_of(p)): int(p["delta"]) for p in entry["postings"]} == moves)
