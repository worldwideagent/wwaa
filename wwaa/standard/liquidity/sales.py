"""Qualified sales, bounds on work and price evidence (LQO-017 to 020)."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import accumulate

from ..records import Record, seconds_between

PPM = 1_000_000
ROLES = ("buyer", "provider", "venue")


def _kept(sale: Record) -> int:
    return int(sale["paid"]) - int(sale["returned"]) - int(sale["credited"])


def _reason(row: Record, policy: Record, cut: Record, weights: dict[str, int],
            counts: Counter, links: set[tuple[str, str]]) -> str | None:
    # Ordered by LQO-017. Report only the first applicable exclusion.
    if row["operation"] != row["root"]:
        return "nested"
    if counts[row["root"], row["item"]] > 1:
        return "conflict"
    if row["state"] != "final":
        return row["state"]
    if seconds_between(row["final_at"], cut["start"]) > policy["maturity_seconds"]:
        return "earlier"
    if seconds_between(row["final_at"], cut["end"]) <= policy["maturity_seconds"]:
        return "later"
    if row["class"] not in weights:
        return "other-class"
    if not int(row["units"]):
        return "no-units"
    if row["returned"] is None:
        return "unattributed"
    if _kept(row) <= 0:
        return "nothing-kept"
    buyer, supplier = row["buyer"], row["provider"]
    if buyer is None or supplier is None or row["funding"] == "unknown":
        return "unknown-party"
    for other in (supplier, *row["payees"]):
        if buyer == other or (min(buyer, other), max(buyer, other)) in links:
            return "related"
    if row["funding"] == "sponsored":
        return "sponsored"
    if int(row["fee"]) * PPM < int(policy["minimum_fee"]) * weights[row["class"]] * int(row["units"]):
        return "low-fee"
    return None


def qualify(policy: Record, cut: Record, weights: dict[str, int], stops: set[str]) -> tuple[Record, list[Record]]:
    """Return the public work totals and *private* rows needed by demand and price."""
    counts = Counter((s["root"], s["item"]) for s in cut["sales"] if s["operation"] == s["root"])
    links = {(a, b) for a, b in cut["links"]}
    excluded, work = Counter(), Counter()
    qualified = []
    contested = 0
    for row in cut["sales"]:
        units = int(row["units"]) * weights.get(row["class"], 0)
        reason = _reason(row, policy, cut, weights, counts, links)
        if reason is None:
            qualified.append(row)
            continue
        excluded[reason] += 1
        work[reason] += units
        if reason == "contested" and int(row["fee"]) * PPM >= int(policy["minimum_fee"]) * units:
            contested += units

    pairs = {(row["buyer"], row["provider"]) for row in qualified}
    low = high = turnover = 0
    for row in qualified:
        amount = int(row["units"]) * weights[row["class"]]
        high += amount
        if (row["provider"], row["buyer"]) not in pairs:
            low += amount
        turnover += _kept(row)

    if excluded["conflict"]:
        stops.add("SALE_CONFLICT")
    if PPM * work["unknown-party"] > policy["limits"]["unknown_ppm"] * (high + work["unknown-party"]):
        stops.add("PARTIES_UNKNOWN")
    if PPM * contested > policy["limits"]["contested_ppm"] * (high + contested):
        stops.add("SALES_CONTESTED")
    summary = {
        "low": str(low), "high": str(high), "turnover": str(turnover), "rows": str(len(qualified)),
        "buyers": str(len({b for b, _ in pairs})), "providers": str(len({p for _, p in pairs})),
        "excluded": [{"reason": r, "rows": str(excluded[r]), "work": str(work[r])} for r in sorted(excluded)],
    }
    return summary, qualified


class _Prices:
    """Cumulative work by price. Removing a group only changes the pairs it touches."""

    def __init__(self, work: Counter):
        self.prices = sorted(work)
        self.prefix = list(accumulate((work[x] for x in self.prices), initial=0))
        self.total = self.prefix[-1]

    def median(self, remove: Counter | None = None) -> Fraction:
        """Smallest price reaching half. A venue can move a pair to a different price."""
        if not remove:
            return self.prices[bisect_left(self.prefix, (self.total + 1) // 2) - 1]
        change = _Prices(remove)

        def remaining(i: int) -> int:
            j = bisect_right(change.prices, self.prices[i])
            return self.prefix[i + 1] - change.prefix[j]

        half = (self.total - change.total + 1) // 2
        return self.prices[bisect_left(range(len(self.prices)), half, key=remaining)]


def _bounds(evidence: list, cap: int) -> tuple[Fraction, Fraction, Fraction]:
    """Work at the pair level. Avoid rebuilding the whole market for each omission."""
    pairs = defaultdict(lambda: defaultdict(Counter))
    totals = Counter()
    for row, amount, work in evidence:
        pairs[row["buyer"], row["provider"]][row["venue"]][amount] += work
        totals[amount] = 0  # Any sale price can become a pair median after an omission.

    removed = {role: defaultdict(Counter) for role in ROLES}
    for (buyer, provider), venues in pairs.items():
        work = Counter()
        for sales in venues.values():
            work.update(sales)
        pair = _Prices(work)
        at, weight = pair.median(), min(pair.total, cap)
        totals[at] += weight
        removed["buyer"][buyer][at] += weight
        removed["provider"][provider][at] += weight
        for venue, sales in venues.items():
            change = removed["venue"][venue]
            change[at] += weight
            if len(venues) > 1:
                # A surviving pair must be re-priced and capped again.
                change[pair.median(sales)] -= min(pair.total - sales.total(), cap)

    market = _Prices(totals)
    central = low = high = market.median()
    for role in removed.values():
        if len(role) > 1:
            for change in role.values():
                value = market.median(change)
                low, high = min(low, value), max(high, value)
    return low, central, high


def _ratio(value: Fraction) -> Record:
    return {"numerator": str(value.numerator), "denominator": str(value.denominator)}


def price(rule: Record, rows: list[Record], weights: dict[str, int], stops: set[str]) -> Record | None:
    evidence = []
    shares = {role: Counter() for role in ROLES}
    for row in rows:
        if row["venue"] is None or int(row["offers"]) < rule["min_offers"]:
            continue
        work = int(row["units"]) * weights[row["class"]]
        evidence.append((row, Fraction(_kept(row) * PPM, work), work))
        for role in ROLES:
            shares[role][row[role]] += work
    if len(evidence) < rule["min_trades"] or any(len(shares[k]) < rule["min_groups"][k] for k in ROLES):
        stops.add("PRICE_THIN")
        return None
    total = sum(shares["buyer"].values())
    if any(max(shares[k].values()) * PPM > total * rule["max_share_ppm"][k] for k in ROLES):
        stops.add("PRICE_CONCENTRATED")
        return None

    low, central, high = _bounds(evidence, int(rule["pair_cap"]))
    return {"central": _ratio(central), "low": _ratio(low), "high": _ratio(high),
            "trades": str(len(evidence)), **{role + "s": str(len(shares[role])) for role in ROLES}}
