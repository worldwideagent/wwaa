"""Check a transfer against the decisions of other books (LDG-027 to 030, 049, 050).

The caller verifies certificates. The local balance changes, sequence
numbers and pending payments are checked separately in movements.
"""
from collections.abc import Mapping
from datetime import timedelta

from ..encoding import digest, parse_time
from ..records import Record, asset_of, require
from .groups import authorized, bound
from .matters import changes, order_name
from .movements import Rows
from .usage import Usage, listed


def _entry(proofs: Mapping[str, Record], name: str) -> Record:
    require(name in proofs, "EVIDENCE_MISSING", "The other entry is missing")
    peer = proofs[name]
    bound(peer["type"] == "wwap.entry")
    return peer


def settlement(entry: Record, named: list[Record]) -> None:
    """A final deposit at the other book repays the debt once (LDG-028)."""
    for posting in entry["postings"]:
        account, delta = posting["account"], int(posting["delta"])
        if not account.startswith("book:") or delta >= 0:
            continue
        authorized(bool(named))
        names = [n for n in entry["names"] if n["name"] != "pause"]
        bound(len(named) == len(names) == 1)
        other = named[0]
        bound(other["type"] == "wwap.entry" and other["kind"] == "post" and other["book"] == account[5:])
        bound(names[0] == {"name": digest(other), "last": None, "until": None})
        unit = asset_of(posting)
        bound(changes(entry) == {(account, "free", *unit): delta, ("own", "free", *unit): -delta})
        target = "book:" + entry["book"]
        credited = [p for p in other["postings"] if p["account"] == target]
        bound(credited == [dict(posting, account=target, delta=str(-delta))])


def _decided(entry: Record, rows: Rows, proofs: Mapping[str, Record]) -> None:
    outgoing = entry["to"]
    target, sequence = outgoing["book"], outgoing["sequence"]
    peer = _entry(proofs, outgoing["entry"])
    decision = peer["from"]
    bound(peer["book"] == target and decision is not None)
    bound(decision["book"] == entry["book"] and decision["sequence"] == sequence)
    returned = int(rows.get(("book", target), {}).get("returned", "0"))
    if entry["kind"] == "back":
        authorized(peer["kind"] == "refused")
        start = _entry(proofs, decision["entry"])
        link = start["to"]
        bound(start["book"] == entry["book"] and start["kind"] in ("out", "pass") and link is not None)
        bound(link["book"] == target and link["sequence"] == sequence)
        returned += 1
    else:
        bound(peer["kind"] in ("in", "pass", "refused") and outgoing["open"] == decision["open"])
    bound(int(decision["refused"]) == returned)


def _limits(record: Record, here: str, target: str, unit: Record) -> list[Record]:
    if record["type"] != "wwap.entry" or record["kind"] != "limit" or record["book"] != target:
        return []
    return [item for item in record["limits"] if item["book"] == here and asset_of(item) == asset_of(unit)]


def _can_refuse(entry: Record, order: Record, following: str | None, rows: Rows, rules: Record,
                usage: Usage, proofs: Mapping[str, Record]) -> bool:
    sender, money = entry["from"]["book"], order["amount"]
    when, amount = int(parse_time(entry["recorded_at"]).timestamp()), int(money["amount"])
    if usage.overdue(rows, sender, when, rules["owed_for_seconds"]):
        return True

    def balance(book: str, part: str) -> int:
        key = ("balance", "book:" + book, part, *asset_of(money))
        return int(rows.get(key, {}).get("delta", "0"))

    cap = rows.get(("limit", sender, *asset_of(money)), {})
    if balance(sender, "free") + int(cap.get("amount", "0")) < amount:
        return True
    if following is None:
        known = any(key[:2] == ("balance", order["to_account"]) for key in rows)
        return not known and amount < listed(rules["opens_with"], money)
    # Only a limit on this route and asset gives room to forward.
    offers = [(int(peer["position"]), int(item["amount"])) for peer in proofs.values()
              for item in _limits(peer, entry["book"], following, money)]
    owed = balance(following, "free") + balance(following, "held")
    return not offers or owed + amount > max(offers)[1]


def check(entry: Record, named: list[Record], rows: Rows, rules: Record, usage: Usage,
          proofs: Mapping[str, Record], doubt: bool) -> None:
    kind, here = entry["kind"], entry["book"]
    if kind in ("back", "taken"):
        _decided(entry, rows, proofs)
        return
    orders = [item for item in named if item["type"] == "wwap.transfer"]
    bound(len(orders) == 1)
    order = orders[0]
    route = [order["book"], *order["via"], order["to_book"]]
    bound(here in route)
    index = route.index(here)
    following = route[index + 1] if index + 1 < len(route) else None
    money = order["amount"]
    unit, amount = asset_of(money), int(money["amount"])
    at = parse_time(entry["recorded_at"])
    if kind in ("out", "pass"):
        bound(following is not None and entry["to"]["book"] == following)
        bound(entry["to"]["account"] == order["issuer"])
        bound(any(_limits(peer, here, following, money) for peer in named))
        bound(changes(entry).get(("book:" + following, "held", *unit)) == amount)
    if kind == "out":
        bound(index == 0)
        require(entry["recorded_at"] < order["expires_at"], "NOT_CURRENT", "The transfer has expired")
        bound([n["name"] for n in entry["names"] if n["name"] != "pause"] == [order_name(order)])
        return

    source = entry["from"]
    start = _entry(proofs, source["entry"])
    sender, link = source["book"], start["to"]
    bound(index > 0 and sender == route[index - 1] == start["book"])
    bound(start["kind"] == ("out" if index == 1 else "pass") and link is not None)
    bound(link["book"] == here and link["sequence"] == source["sequence"])
    bound(link["account"] == order["issuer"] and digest(order) in start["records"])
    bound(changes(start).get(("book:" + here, "held", *unit)) == amount)
    sent = parse_time(start["recorded_at"])
    tail = rows.get(("book", sender), {}).get("open", ["0"])[-1]
    if int(source["sequence"]) > int(tail):
        bound(at - sent > timedelta(days=30))
    if kind == "refused":
        authorized(doubt or _can_refuse(entry, order, following, rows, rules, usage, proofs))
    else:
        bound(sent <= at and (kind == "in") == (following is None))
        bound(changes(entry).get(("book:" + sender, "free", *unit)) == -amount)
        if kind == "in":
            bound(changes(entry).get((order["to_account"], "free", *unit)) == amount)
