"""Which offer can become a purchase and when a slot opens again (MKT-014 to 017, 020)."""

from collections.abc import Collection, Iterable

from .. import records
from ..encoding import canonical, digest
from ..records import Record, require
from .calls import _needed, bind


def ended_without_charge(offer: Record, acceptance: Record, record: Record) -> bool:
    """Test already authenticated evidence from the party that keeps the payment record."""
    if (
        acceptance["quote_digest"] != digest(offer)
        or record["issuer"] != offer["record_keeper"]
        or record["acceptance_digest"] != digest(acceptance)
    ):
        return False
    if record["type"] == "wwap.operation":
        return record["state"] == "refused"
    if record["type"] == "wwap.receipt":
        return record["charged"]["amount"] == record["still_chargeable"]["amount"] == "0"
    if record["type"] == "wwap.hold":
        return all(s["held"] == s["released"] == "0" for s in record["slices"])
    return False


def _original(call: Record, quote: Record, offer: Record | None) -> Record:
    replace = quote.get("extensions", {}).get("call/1", {}).get("replaces")
    if replace is None:
        return quote
    bind(
        "wwap:final-quote/1" in call["required_profiles"] and offer is not None and digest(offer) == replace,
        "original offer",
    )
    original = offer.get("extensions", {}).get("call/1")
    bind(original is not None and original.get("replaces") is None, "expected an original offer")
    allowed = {"quote_id", "issued_at", "expires_at", "signatures", "request_digest"}
    changed = {**quote["extensions"], "call/1": dict(quote["extensions"]["call/1"], replaces=None)}
    fixed = {k: v for k, v in offer.items() if k not in allowed}
    current = {k: v for k, v in quote.items() if k not in allowed}
    bind(canonical(fixed) == canonical(dict(current, extensions=changed)), "final quote differs")
    bind(quote["expires_at"] >= call["decide_by"], "expires_at")
    return offer


def check_result_time(call: Record, result: Record, withdrawn: bool) -> None:
    rule = call["rule"]
    full = rule["choose"] == "first" and len(result["entries"]) == rule["max_offers"]
    at = result["recorded_at"]
    require(
        (withdrawn or full or at >= call["offers_close"]) and at < call["decide_by"],
        "NOT_CURRENT",
        "recorded_at",
    )


def check_acceptance(
    call: Record,
    quote: Record,
    results: Iterable[Record],
    at: str,
    *,
    ended: Collection[str],
    accepted: Collection[str],
    offer: Record | None = None,
) -> None:
    """The record keeper's check at reservation, with authenticated results and proven purchase ends.

    Validate call, quote, order and signatures first. Commit the acceptance of
    the original offer and the reservation together. A final quote shares its slot.
    """
    original = _original(call, quote, offer)
    subject, key = digest(call), digest(original)
    bind("call/1" in original.get("critical_extensions", ()), "missing call extension")
    bind(original["request_digest"] == subject, "request_digest")
    held = {digest(r): r for r in results}
    bind(len(held) == 1, "expected one distinct result")
    result = next(iter(held.values()))
    records.check(result, "wwap.call-result")
    bind(result["call_digest"] == subject and result["issuer"] == call["decider"], "result")
    ranking = result["ranking"]
    check_result_time(call, result, not ranking)
    eligible = [x["offer_digest"] for x in result["entries"] if x["code"] is None]
    bind(not ranking or sorted(ranking) == sorted(eligible), "ranking")

    remaining = call["slots"]
    for name in ranking:
        if name == key or remaining == 0:
            break
        if name not in ended:
            remaining -= 1
    require(
        at < call["decide_by"] and key in ranking and remaining > 0 and key not in ended,
        "QUOTE_EXPIRED",
        "offer",
    )
    require(key not in accepted, "OPERATION_KEY_CONFLICT", "offer already accepted")


class CallHold:
    """Read the movements in one call hold. The caller supplies verified events in order."""

    def __init__(self, call: Record):
        bind(call["held"], "no call hold")
        self.end = call["decide_by"]
        self.total = int(_needed(call))
        self.prices: dict[str, int] = {}
        self.ended: set[str] = set()
        self.released = 0
        self.finished = False

    def advance(self, at: str) -> None:
        if at >= self.end:
            self.finished = True

    def take(self, at: str, purchase: str, price: int) -> None:
        self.advance(at)
        if purchase in self.prices:
            bind(self.prices[purchase] == price, "purchase amount")
            return
        require(not self.finished, "QUOTE_EXPIRED", "call ended")
        require(0 < price <= self.total - self.released, "FUNDS_NOT_AVAILABLE", "call hold")
        self.prices[purchase] = price
        self.released += price

    def purchase_ended(self, at: str, purchase: str) -> None:
        self.advance(at)
        bind(purchase in self.prices, "purchase")
        if not self.finished and purchase not in self.ended:
            self.ended.add(purchase)
            self.released -= self.prices[purchase]

    def close(self, at: str, *, withdrawn: bool) -> None:
        """Both paths return the rest. Any purchase proves a result was signed."""
        self.advance(at)
        if withdrawn:
            require(not self.prices, "NOT_CURRENT", "withdrawal after the result")
        else:
            bind(not self.prices, "empty ranking after a purchase")
        self.finished = True

    def slice(self) -> Record:
        rest = self.total - self.released
        result = "met" if self.released else "not-met"
        return {
            "slice_id": "all",
            "state": "final" if self.finished else "waiting",
            "until": None if self.finished else self.end,
            "result": result if self.finished else None,
            "held": "0" if self.finished else str(rest),
            "released": str(self.released),
            "returned": str(rest) if self.finished else "0",
        }
