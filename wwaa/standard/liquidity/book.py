"""Read the balances of one asset from a previously verified Ledger history (LQO-011, 012)."""
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from itertools import groupby
from operator import itemgetter

from ..encoding import canonical, digest
from ..mesh.tree import Tree
from ..records import Record, require
from .forms import group_label


def _groups(together: Iterable[Sequence[str]]) -> dict[str, str]:
    mapping = {}
    for people in together:
        label = group_label(people)
        for person in people:
            require(person not in mapping, "MALFORMED", "An identity occurs in multiple groups")
            mapping[person] = label
    return mapping


def _matter(held: dict, owner: str, entry: Record, delta: int) -> str:
    """Find a hold by any shared LDG-041 name, independently of its order and expiry."""
    names = [(owner, row["name"]) for row in entry["names"] if row["name"] != "pause"]
    matches = {held[n] for n in names if n in held}
    if matches:
        require(len(matches) == 1, "EVIDENCE_MISSING", "The posting could change several holds")
        return matches.pop()
    require(bool(names) and delta > 0, "EVIDENCE_MISSING", "The original hold is unknown")
    for name in names:
        held[name] = entry["position"]
    return entry["position"]


def book_evidence(book: str, asset: tuple[str, int], entries: Sequence[Record], *, covered_at: str,
                  after: str, start: str, end: str, together: Iterable[Sequence[str]] = ()) -> Record:
    """Supply, lots and source for one cut, after checking the covering checkpoint elsewhere.

    Pass the entire verified prefix from position zero. A posting's amount is
    in the asset's smallest unit. The entries alone do not identify payees.
    """
    require(start < end, "MALFORMED", "Empty reporting period")
    prefix = []
    for i, entry in enumerate(entries):
        require(entry["book"] == book and entry["position"] == str(i), "BINDING_MISMATCH", "Wrong book or position")
        if i:
            require(entry["recorded_at"] >= entries[i - 1]["recorded_at"], "MALFORMED", "Unordered history")
        if entry["recorded_at"] < end:
            prefix.append(entry)
    require(0 <= int(after) <= len(prefix), "MALFORMED", "Invalid previous position")
    source = {"issuer": book, "after": after, "to": str(len(prefix)), "records": str(len(prefix) - int(after)),
              "complete_to": min(covered_at, end), "digest": Tree(digest(row) for row in prefix).root}
    unavailable = {"source": source, "supply": [], "balances": None}
    # A partial source still has rows. Its complete_to prevents the report from using them.

    groups = _groups(together)
    held = {}
    active = defaultdict(list)
    lots = Counter()
    supply = [{"at": start, "amount": "0"}]
    balance = 0

    # Settle a whole second at once. Moving between two identities of one
    # group then has no effect on the age of the group's free balance.
    for at, same_second in groupby(prefix, itemgetter("recorded_at")):
        change = Counter()
        net = 0
        for entry in same_second:
            for row in entry["postings"]:
                if (row["asset_id"], row["exponent"]) != asset:
                    continue
                owner, kind, delta = row["account"], row["part"], int(row["delta"])
                if owner in ("own", "reversible", "missing") or owner.startswith("book:"):
                    net -= delta
                    continue
                if owner.startswith("old:"):
                    key = None, "unknown", owner
                else:
                    if owner not in groups:
                        groups[owner] = group_label([owner])
                    matter = _matter(held, groups[owner], entry, delta) if kind == "held" else None
                    key = groups[owner], kind, matter
                change[key] += delta
        require(net == sum(change.values()), "BINDING_MISMATCH", "Postings do not balance")
        if net:
            balance += net
            point = {"at": at, "amount": str(balance)}
            if at <= start:
                supply[0] = point
            else:
                supply.append(point)
        for key, delta in change.items():
            stack = active[key]
            if delta > 0:
                stack.append((at, delta))
            while delta < 0:
                require(bool(stack), "EVIDENCE_MISSING", "The history does not explain this balance change")
                since, amount = stack.pop()
                removed = min(amount, -delta)
                if at > start:
                    lots[key[0], key[1], since, at] += removed
                if amount > removed:
                    stack.append((since, amount - removed))
                delta += removed
    for (group, kind, _), stack in active.items():
        for since, amount in stack:
            lots[group, kind, since, None] += amount
    if any(len(r["amount"]) > 24 for r in supply) or any(x >= 10**24 for x in lots.values()):
        return unavailable
    balances = [{"group": group, "payee": None, "class": kind, "amount": str(amount), "from": since, "to": until}
                for (group, kind, since, until), amount in lots.items()]
    return {"source": source, "supply": supply, "balances": sorted(balances, key=canonical)}
