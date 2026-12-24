"""Local qualification of caller-verified SVU-REF/0 evidence (LIQ-012–017).

Never feed this adapter raw offers. Owners verify receipts, map aliases to
common controlling groups, bind matched terms and supply complete lineage,
including grant ancestry and mirrors normalized to the original operation.
Unsettled and recent sales never count as demand. The result reports how many
there are, what they are worth and how old the oldest pending one is.
SALE represents one delivered unit's cumulative status, not a financial delta.
Time is integer seconds. The first revision assigns the service to [start, cut).
Revisions observed before as_of (default cut) restate that vintage. The latest
status must mature by as_of. Pending outcomes cannot clear funds via this view.

FUNDING rows describe linked funding lots only. COMPUTE and RIGHTS name
non-sale legs. Group identifiers and private receipts remain in caller custody.
All amounts are integer micro-KNC. paid_micro includes mandatory charges once.
fee_micro is net of reversals before offsets. Audit, rights and reversible
components are disjoint fee slices. returns_micro bounds attributed rebates.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict

from .canonical import digest
from .vouch import BUILTINS, ENDOWMENT, GENESIS_ACCOUNTS

_MAX = (1 << 53) - 1
_PUBLIC = frozenset(GENESIS_ACCOUNTS) | {ENDOWMENT}
_KEY = ("authority", "root", "unit")
_GROUPS = ("buyer", "provider", "venue")
_AMOUNTS = (
    "paid_micro",
    "refund_micro",
    "fee_micro",
    "offset_micro",
    "rights_micro",
    "audit_micro",
    "reversible_micro",
    "returns_micro",
)
_FLAGS = ("sponsored", "builtin", "agreement", "citation", "open_market", "delivered")
_STATUS = ("booking", "inventory", "rights")
_SALE = {
    *_KEY,
    *_GROUPS,
    *_AMOUNTS,
    *_FLAGS,
    *_STATUS,
    "kind",
    "time",
    "series",
    "benchmark",
    "revision",
    "prior",
    "funding",
    "independent",
    "operators",
    "payment",
    "cost_lot",
}


def _require(condition):
    if not condition:
        raise ValueError("invalid liquidity sale evidence or policy")


def _uint(value):
    _require(type(value) is int and 0 <= value <= _MAX)
    return value


def _name(value):
    _require(type(value) is str and 0 < len(value) <= 256 and value == value.strip())


def _names(values):
    _require(type(values) is list)
    for name in values:
        _name(name)


def _validate(row):
    _require(type(row) is dict and "time" in row)
    _uint(row["time"])
    kind = row.get("kind")
    if kind == "FUNDING":
        _require(set(row) == {"kind", "time", "id", "parents", "group", "sponsored"})
        _name(row["id"])
        _name(row["group"])
        _names(row["parents"])
        _require(type(row["sponsored"]) is bool)
        return
    if kind in ("COMPUTE", "RIGHTS"):
        _require(set(row) == {"kind", "time", "id", *_KEY})
        for field in ("id", *_KEY):
            _name(row[field])
        return
    _require(kind == "SALE" and set(row) == _SALE)
    _require(row["series"] == "KNC-GENESIS" and row["benchmark"] == "SVU-REF/0")
    for field in (*_KEY, *_GROUPS):
        _name(row[field])
    _uint(row["revision"])
    if row["prior"] is not None:
        _name(row["prior"])
    if row["cost_lot"] is not None:
        _name(row["cost_lot"])
    _names(row["funding"])
    _names(row["operators"])
    _require(type(row["independent"]) in (bool, type(None)))
    _require(all(type(row[field]) is bool for field in _FLAGS))
    _require(all(row[field] in ("FINAL", "VOID", "PENDING") for field in _STATUS))
    _require(row["payment"] in ("CAPTURED", "VOID", "PENDING"))
    for field in _AMOUNTS:
        _uint(row[field])
    _require(row["refund_micro"] <= row["paid_micro"])
    _require(row["offset_micro"] <= row["fee_micro"] <= row["paid_micro"])
    _require(
        sum(row[k] for k in ("rights_micro", "audit_micro", "reversible_micro"))
        <= row["fee_micro"]
    )


def revision_digest(row):
    """Commit to the complete prior normalized record, including its own link."""
    return digest("WWAA-LIQ-SALE/0.1", row)


def _latest(rows):
    ordered = sorted(rows, key=lambda r: r["revision"])
    prior = None
    disposition = None
    fixed = (
        *_GROUPS,
        "funding",
        "sponsored",
        "paid_micro",
        "cost_lot",
        "builtin",
        "operators",
        "open_market",
    )
    for n, row in enumerate(ordered):
        if row["revision"] != n or row["prior"] != prior:
            return None
        if n and (
            row["time"] < ordered[n - 1]["time"]
            or row["refund_micro"] < ordered[n - 1]["refund_micro"]
            or any(row[k] != ordered[0][k] for k in fixed)
        ):
            return None
        # A contested cut can suspend reliance. It cannot erase the original
        # disposition. A reversal of a capture adds to the cumulative refund.
        if row["payment"] != "PENDING":
            if disposition is not None and row["payment"] != disposition:
                return None
            disposition = row["payment"]
        prior = revision_digest(row)
    return ordered[-1]


def _ancestry(row, funding, first):
    """Traverse dependency lots. A cycle, gap or time inversion is unresolved."""
    stack = [(lot, first, False) for lot in row["funding"]]
    seen, path, groups = set(), set(), set()
    sponsored = row["sponsored"]
    while stack:
        key, bound, closing = stack.pop()
        lot = funding.get(key)
        if closing:
            path.remove(key)
            seen.add(key)
            continue
        if not lot or key in path or lot["time"] > bound:
            return "MISSING_ANCESTRY"
        if key in seen:
            continue
        path.add(key)
        groups.add(lot["group"])
        sponsored |= lot["sponsored"]
        stack.append((key, bound, True))
        stack.extend((parent, lot["time"], False) for parent in lot["parents"])
    if sponsored or groups.intersection(_PUBLIC) or row["buyer"] in _PUBLIC:
        return "SPONSORED"
    if groups.intersection([row["provider"], row["venue"], *row["operators"]]):
        return "RELATED"


def _components(graph):
    """Label directed cycles in linear time, including ultimately excluded flows."""
    reverse = defaultdict(set)
    for buyer, providers in graph.items():
        for provider in providers:
            reverse[provider].add(buyer)
    # Iterative Kosaraju avoids recursion on deep supply chains.
    seen, order = set(), []
    for start in graph:
        stack = [(start, False)]
        while stack:
            node, closing = stack.pop()
            if closing:
                order.append(node)
            elif node not in seen:
                seen.add(node)
                stack.append((node, True))
                stack.extend((other, False) for other in graph.get(node, ()))
    labels = {}
    for start in reversed(order):
        pending = [start]
        while pending:
            node = pending.pop()
            if node not in labels:
                labels[node] = start
                pending.extend(reverse.get(node, ()))
    return labels


def _exclude(row, links, components, first, as_of, maturity, fee_floor):
    if row["independent"] is None:
        return "UNKNOWN_CONTROL"
    if (
        not row["independent"]
        or components[row["buyer"]] == components[row["provider"]]
    ):
        return "RELATED"
    issue = _ancestry(row, links, first)
    if issue:
        return issue
    if (
        row["builtin"]
        or row["provider"] in BUILTINS
        or set(BUILTINS).intersection(row["operators"])
    ):
        return "BUILTIN"
    groups = {row[k] for k in _GROUPS}
    if (
        len(groups) < 3
        or groups.intersection(_PUBLIC)
        or _PUBLIC.intersection(row["operators"])
    ):
        return "RELATED"
    operators = row["operators"]
    if (
        len(operators) != 8
        or len(set(operators)) != 8
        or groups.intersection(operators)
    ):
        return "INVALID_COMMITTEE"
    if row["payment"] == "PENDING" or any(row[k] == "PENDING" for k in _STATUS):
        return "PENDING"
    if row["payment"] != "CAPTURED" or not all(row[k] == "FINAL" for k in _STATUS):
        return "VOID"
    if not row["delivered"] or row["refund_micro"] == row["paid_micro"]:
        return "REVERSED"
    if not row["citation"] or not row["agreement"]:
        return "QUALITY"
    if not row["open_market"]:
        return "NON_MARKET"
    if row["time"] + maturity > as_of:
        return "IMMATURE"
    net_fee = row["fee_micro"] - row["offset_micro"]
    if net_fee > _price(row):
        return "UNATTRIBUTED_FEE"
    if not net_fee:
        return "ZERO_FEE"
    if net_fee < fee_floor:
        return "LOW_FEE"


def _price(row):
    return row["paid_micro"] - row["refund_micro"]


def _median_without(prices, omitted):
    """Lower median in sorted prices excluding one group's sorted row positions."""
    low, high = 0, len(prices) - 1
    rank = (len(prices) - len(omitted) + 1) // 2
    while low < high:
        mid = (low + high) // 2
        if mid + 1 - bisect_right(omitted, mid) < rank:
            low = mid + 1
        else:
            high = mid
    return prices[low]


def _distribution(rows, group_cap_bps, stops):
    ordered = sorted(rows, key=_price)
    prices = [_price(row) for row in ordered]
    count = len(prices)
    controls = defaultdict(list)
    for i, row in enumerate(ordered):
        for group in {row[k] for k in _GROUPS}.union(row["operators"]):
            controls[group].append(i)
    peak = max(map(len, controls.values()), default=0)
    counts = {k: len({row[k] for row in rows}) for k in _GROUPS}
    if count < 3 or min(counts.values()) < 2:
        stops.add("THIN_MARKET")
    # Unit weights are fixed. Reject the cohort rather than infer unsupported
    # market prices from a group whose influence exceeds its declared cap.
    if count and (peak == count or peak * 10000 > group_cap_bps * count):
        stops.add("CONCENTRATION")
    lower = upper = median = None
    if not stops:
        median = prices[(count - 1) // 2]
        removed = [_median_without(prices, indexes) for indexes in controls.values()]
        lower, upper = min([median, *removed]), max([median, *removed])
    return {
        "price_micro": median,
        "price_low_micro": lower,
        "price_high_micro": upper,
        "price_p10_micro": prices[(count - 1) // 10] if median else None,
        "price_p90_micro": prices[(9 * count - 1) // 10] if median else None,
        "distinct_groups": counts,
        "max_group_units": peak,
    }


def incentive_stress(cost_micro, *, award_micro, capture_bps, rebates_micro=0):
    """Conservative recapture test for a hypothetical award. No award mechanism."""
    for n in (cost_micro, award_micro, rebates_micro):
        _uint(n)
    if capture_bps is None:
        return {"possible_gain_micro": None, "bounded_loss": False}
    _require(_uint(capture_bps) <= 10000)
    gain = (award_micro * capture_bps + 9999) // 10000 + rebates_micro - cost_micro
    _uint(abs(gain))
    return {"possible_gain_micro": gain, "bounded_loss": gain < 0}


def qualify(
    events, *, cut, fee_floor, maturity, group_cap_bps=5000, start=0, as_of=None
):
    """Private aggregates from verified records. Missing/invalid evidence fails closed."""
    as_of = cut if as_of is None else as_of
    _require(_uint(start) < _uint(cut) <= _uint(as_of))
    _require(0 < _uint(group_cap_bps) <= 10000)
    _uint(maturity)
    _uint(fee_floor)
    _require(type(events) is list)
    evidence = {}
    for row in events:
        _validate(row)
        if row["time"] < as_of:
            evidence[revision_digest(row)] = row
    funding, history, graph = {}, defaultdict(list), defaultdict(set)
    lots = defaultdict(set)
    stops = set()
    excluded = Counter()
    auxiliary = set()
    for key in sorted(evidence):
        row = evidence[key]
        if row["kind"] == "FUNDING":
            if row["id"] in funding:
                stops.add("FUNDING_CONFLICT")
                funding[row["id"]] = None
            else:
                funding[row["id"]] = row
            continue
        unit = tuple(row[k] for k in _KEY)
        if row["kind"] != "SALE":
            auxiliary.add(unit)
            excluded["AUXILIARY"] += 1
            continue
        history[unit].append(row)
        graph[row["buyer"]].add(row["provider"])
        if row["cost_lot"] is not None:
            lots[row["cost_lot"]].add(unit)
    if auxiliary - history.keys():
        stops.add("MISSING_PARENT")
    components = _components(graph)
    eligible = []
    waiting = {"PENDING": [], "IMMATURE": []}
    costs = 0
    for rows in history.values():
        row = _latest(rows)
        if row is None:
            stops.add("BROKEN_REVISION")
            excluded["BROKEN_REVISION"] += 1
            continue
        first = min(r["time"] for r in rows)
        if not start <= first < cut:
            continue
        reason = _exclude(row, funding, components, first, as_of, maturity, fee_floor)
        if reason:
            excluded[reason] += 1
            if reason in waiting:
                waiting[reason].append((row["paid_micro"], as_of - first))
            if reason in ("UNKNOWN_CONTROL", "MISSING_ANCESTRY", "UNATTRIBUTED_FEE"):
                stops.add(reason)
            continue
        eligible.append(row)
        if row["cost_lot"] is None:
            continue
        if len(lots[row["cost_lot"]]) > 1:
            stops.add("SHARED_COST_LOT")
            continue
        # Only independently evidenced irreversible lots can contribute. Charge
        # no credit twice, never use a tariff split to infer a retirement.
        net = row["fee_micro"] - row["offset_micro"]
        for field in (
            "audit_micro",
            "rights_micro",
            "reversible_micro",
            "returns_micro",
        ):
            net -= row[field]
        costs += max(0, min(net, _price(row)))
    stats = _distribution(eligible, group_cap_bps, stops)
    pending, immature = waiting["PENDING"], waiting["IMMATURE"]
    return dict(
        units=len(eligible),
        turnover_micro=_uint(sum(map(_price, eligible))),
        irreversible_micro=_uint(costs),
        stop_reasons=sorted(stops),
        excluded=dict(sorted(excluded.items())),
        pending_units=len(pending),
        pending_micro=_uint(sum(paid for paid, _ in pending)),
        oldest_pending_seconds=max((age for _, age in pending), default=0),
        immature_units=len(immature),
        immature_micro=_uint(sum(paid for paid, _ in immature)),
        evidence_digest=digest("WWAA-LIQ-EVIDENCE/0.1", sorted(evidence)),
        **stats,
    )
