"""Relate a proposed entry to records that the caller has verified (LDG-005, LDG-041).

The caller supplies the applicable rules and authenticated records. Check
the authority to act and the contract that determines the amount separately.
"""
from collections.abc import Collection, Iterable
from copy import deepcopy
from datetime import timedelta

from ..encoding import canonical, digest, parse_time, raw_digest
from ..records import Record, require
from . import outside, transfers
from .groups import authorized, bound
from .matters import Matters, order_name
from .movements import Rows
from .usage import Usage, listed


def acceptance_name(record: Record) -> str:
    """An acceptance and a close for the same operation have one name."""
    return raw_digest(canonical(["wwap.acceptance", record["audience"], record["caller"], record["operation_key"]]))


def _opening(record: Record, entry: Record, names: dict[str, Record], rules: Record) -> None:
    kind, when = record["type"], entry["recorded_at"]
    spends = any(p["part"] == "free" and int(p["delta"]) < 0 for p in entry["postings"])
    if kind in ("wwap.payment", "wwap.transfer"):
        name = order_name(record)
        bound(name in names and names[name]["last"] is None)
        bound(names[name]["until"] == max(when, record["expires_at"]))
        if spends:
            terms = record if kind == "wwap.transfer" else record.get("extensions", {}).get("book/1")
            bound(terms is not None and terms["book"] == entry["book"])
            require(listed(rules["prices"], record["amount"]) <= int(terms["fee"]),
                    "LIMIT_TOO_LOW", "The entry price exceeds the owner's fee ceiling")
        if kind == "wwap.transfer" and entry["kind"] == "post":
            bound(record["book"] == entry["book"] and not entry["postings"] and when >= record["expires_at"])
    elif kind == "wwap.acceptance" and spends:
        name = acceptance_name(record)
        bound(name in names and names[name]["last"] is None)
    elif kind == "wwap.close":
        item = names.get(acceptance_name(record))
        bound(item is not None)
        if item["last"] is None:
            bound(item["until"] is not None and
                  parse_time(item["until"]) - parse_time(when) == timedelta(days=90, seconds=600))


class Evidence:
    """The causes known to a reader. Include records beyond those named by the entry.

    Supply checked records and certified entries. A later book may rely
    on an order without checking its signature (LDG-027). Give its digest
    in unproven. Set doubt only for a reason under LDG-024, LDG-046 or
    the rules of the term. Use binding only to recheck a covered entry or
    the start of a turn (LDG-010). Missing records leave the decision open.
    """

    def __init__(self, verified: Iterable[Record], *, writers: Collection[str] = (),
                 unproven: Iterable[str] = (), doubt: bool = False, binding: bool = False):
        self.writers = frozenset(writers)
        self._unproven = frozenset(unproven)
        self._doubt = doubt or binding
        self._binding = binding
        self._records = {}
        for record in verified:
            name = digest(record)
            if name not in self._unproven or record["type"] == "wwap.transfer":
                self._records[name] = deepcopy(record)

    def _get(self, name: str) -> Record:
        require(name in self._records, "EVIDENCE_MISSING", "Missing cause of the entry")
        return self._records[name]

    def check(self, entry: Record, rows: Rows, rules: Record, history: Matters, usage: Usage) -> None:
        """Verify the supporting records against the current local state."""
        kind = entry["kind"]
        if kind == "limit":
            return
        if kind in ("out", "post"):
            require(self._unproven.isdisjoint(entry["records"]), "SIGNATURE_INVALID",
                    "The first book needs a verified order")
        found = [self._get(k) for k in entry["records"]]
        if entry["by"] is not None:
            authorized(any(entry["by"] == r.get(k) for r in found for k in ("issuer", "caller", "owner")))
        names = {n["name"]: n for n in entry["names"] if n["name"] != "pause"}
        if kind in ("in", "out", "back", "taken", "refused", "pass"):
            if kind == "out":
                for record in found:
                    _opening(record, entry, names, rules)
            transfers.check(entry, found, rows, rules, usage, self._records, self._doubt)
            return
        require(kind == "post", "UNSUPPORTED_CRITICAL", "No record check for this entry kind")
        transfers.settlement(entry, found)
        # Recheck what the entry actually names. A member's private knowledge
        # of a return or witness conflict cannot veto a binding history.
        known = found if self._binding else self._records.values()
        payment = outside.Payment(entry, rows, history, rules, known, self.writers, binding=self._binding)
        if (any(r["type"] in ("wwap.paid-in", "wwap.paid-out") for r in found)
                or any(n.startswith("outside:") for n in names)
                or any(p["account"] in ("missing", "reversible")
                       or (p["account"] == "own" and p["part"] == "free" and int(p["delta"]) < 0)
                       for p in entry["postings"])):
            payment.check(found)
            return
        for record in found:
            if record["type"] == "wwap.payment" and "pay-out/1" in record.get("extensions", {}):
                bound(len(found) == 1)
                payment.order(record)
                return
            if record["type"] in ("wwap.payment", "wwap.transfer", "wwap.close", "wwap.identity", "wwap.revocation"):
                bound(entry["by"] is not None)
            _opening(record, entry, names, rules)
