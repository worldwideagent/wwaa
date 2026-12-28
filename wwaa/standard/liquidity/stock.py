"""Operating stock and unmet demand during a half-open cut (LQO-016, 021)."""
from collections import Counter, defaultdict
from fractions import Fraction

from ..records import Record, seconds_between
from .sales import PPM

LIMIT = 10**12
CLASSES = ("free", "held", "bond", "outside", "collector", "unknown")
CAUSES = ("funds", "capacity", "price", "other")


def stock(policy: Record, cut: Record, stops: set[str]) -> Record | None:
    """Check every interval where supply and lots are constant. A balanced close alone is insufficient."""
    start, end = cut["start"], cut["end"]
    changes = {max(start, s["at"]): int(s["amount"]) for s in cut["supply"]}
    amount, count = Counter(), Counter()
    closing = Counter()
    area = {k: 0 for k in ("free", "held", "bond")}
    idle, oldest = 0, None
    for row in cut["balances"]:
        value, kind = int(row["amount"]), row["class"]
        begin, finish = max(start, row["from"]), row["to"] or end
        amount[begin] += value
        count[begin] += 1
        if kind in area:
            area[kind] += value * seconds_between(begin, finish)
        if finish < end:
            amount[finish] -= value
            count[finish] -= 1
            continue
        closing[kind] += value
        age = seconds_between(row["from"], end)
        if kind == "free" and age >= policy["limits"]["idle_seconds"]:
            idle += value
        if kind == "held":
            oldest = max(oldest or 0, age)

    supply = total = active = 0
    for instant in sorted(changes.keys() | amount.keys()):
        supply = changes.get(instant, supply)
        total += amount[instant]
        active += count[instant]
        if not 0 <= supply - total <= max(active - 1, 0):
            stops.add("STOCK_NOT_BALANCED")
            return None
    if closing["unknown"] * PPM > policy["limits"]["unknown_ppm"] * supply:
        stops.add("OWNERS_UNKNOWN")
    return {"supply": str(supply), "rounding": str(supply - total), "idle_free": str(idle),
            "oldest_hold_seconds": oldest, "closing": {k: str(closing[k]) for k in CLASSES},
            "area": {k: str(v) for k, v in area.items()}}


def _capacity(cut: Record, rows: list[Record]) -> Counter:
    """Bound each provider's reported spare room by its best actual cut."""
    delivered = Counter()
    for sale in rows:
        delivered[sale["provider"], sale["class"]] += int(sale["units"])
    for prior in cut["history"]:
        for item in prior["delivered"]:
            pair = item["provider"], item["class"]
            delivered[pair] = max(delivered[pair], int(item["units"]))
    idle = Counter()
    for provider in cut["capacity"]:
        kind = provider["class"]
        unused = int(provider["offered"]) - int(provider["used"])
        idle[kind] += min(unused, delivered[provider["provider"], kind])
    return idle


def demand(cut: Record, weights: dict[str, int], rows: list[Record], work: Record, reuse: int | None) -> Record:
    known = {sale["buyer"] for sale in rows}
    for prior in cut["history"]:
        known.update(prior["buyers"])
    unserved = Counter()
    buyers = defaultdict(set)
    units, bills = Counter(), Counter()
    newcomers, oldest = 0, None
    for need in cut["unserved"]:
        kind, cause, who = need["class"], need["cause"], need["buyer"]
        if kind not in weights:
            continue
        effort = int(need["units"]) * weights[kind]
        if who not in known:
            newcomers += effort
            continue
        oldest = max(oldest or 0, seconds_between(need["since"], cut["end"]))
        unserved[cause] += effort
        units[kind, cause] += int(need["units"])
        buyers[cause].add(who)
        if cause == "funds":
            bills[who] += int(need["price"])

    room = _capacity(cut, rows)
    fundable = sum(w * min(room[k], units[k, "funds"]) for k, w in weights.items())
    lacking = sum(w * max(0, units[k, "capacity"] - room[k]) for k, w in weights.items())

    free, incoming = Counter(), Counter()
    for lot in cut["balances"]:
        if lot["to"] is not None:
            continue
        if lot["class"] == "free":
            free[lot["group"]] += int(lot["amount"])
        if lot["class"] == "held" and lot["payee"] in bills and lot["payee"] != lot["group"]:
            incoming[lot["payee"]] += int(lot["amount"])
    short = {b: max(0, owing - free[b]) for b, owing in bills.items()}
    elsewhere = sum(value for b, value in free.items() if b not in bills)
    covered = None
    if reuse is not None:
        covered = str(sum(min(gap, incoming[b] * reuse // PPM) for b, gap in short.items()))
    return {"unserved": {k: str(unserved[k]) for k in CAUSES}, "newcomers": str(newcomers),
            "asked": str(int(work["high"]) + sum(unserved.values())), "fundable": str(fundable),
            "capacity_short": str(lacking), "rationed_groups": str(len(buyers["funds"])),
            "waiting_groups": str(len(buyers["capacity"])), "short": str(sum(short.values())),
            "incoming": str(sum(incoming.values())), "free_elsewhere": str(elsewhere),
            "reuse_ppm": reuse, "covered": covered, "oldest_seconds": oldest}


def reuse_rate(policy: Record) -> int:
    lowest = min(Fraction(int(r["turnover"]) * policy["cut_seconds"], int(r["stock_area"]))
                 for r in policy["reference"])
    return max(PPM, min(LIMIT, int(lowest * PPM)))
