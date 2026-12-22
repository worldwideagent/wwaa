"""Read one matched SVU cohort from a complete, owner-verified cut (LIQ-012–017).

The caller establishes source coverage, ancestry, finality, accepted time and
beneficial groups. The service digest freezes quality, adjudication and deadlines.
Operators are eligible control groups with valid reveals. A built-in or subsidized
input must be tagged even on a child. Amounts are integer micro-KNC per item.
This reader neither authenticates these facts nor authorizes any operation.
"""

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from fractions import Fraction


def _name(value):
    return isinstance(value, str) and bool(value.strip()) and value == value.strip()


def _natural(value):
    return type(value) is int and value >= 0


@dataclass(frozen=True)
class SaleEvent:
    """Normalize invoices and mirrors to one root sale with itemized net corrections.

    The stable event ID survives retries and branch transfers. A refund cites
    the original sale key and records only the reversed principal and fee.
    Optional add-ons are recorded separately at the original sale.
    """

    series: str
    authority: str
    root: str
    unit: str
    event_id: str
    vintage: int
    kind: str
    origin: str
    service: str = ""
    buyer: str = ""
    provider: str = ""
    venue: str = ""
    operators: tuple[str, ...] = ()
    completed_at: int | None = None
    mature_at: int | None = None
    settled: bool = False
    rights_final: bool = False
    delivered: bool = False
    quality_passed: bool = False
    market_price: bool = False
    amount: int = 0
    fee: int = 0
    fee_credit: int = 0
    discount: int = 0
    optional: int = 0

    @property
    def key(self):
        return self.series, self.authority, self.root, self.unit

    def __post_init__(self):
        if not all(map(_name, (*self.key, self.event_id))):
            raise ValueError("Missing sale or correction identity")
        if self.kind not in ("sale", "invoice", "compute", "rights", "refund"):
            raise ValueError("Unsupported sale event")
        if self.origin not in (
            "independent",
            "sponsored",
            "related",
            "builtin",
            "unknown",
        ):
            raise ValueError("Unsupported funding origin")
        numbers = (
            self.vintage,
            self.amount,
            self.fee,
            self.fee_credit,
            self.discount,
            self.optional,
        )
        flags = (
            self.settled,
            self.rights_final,
            self.delivered,
            self.quality_passed,
            self.market_price,
        )
        if not all(map(_natural, numbers)) or any(type(v) is not bool for v in flags):
            raise ValueError("Invalid cut, amount or decision")
        if not isinstance(self.operators, (tuple, list)) or not all(
            map(_name, self.operators)
        ):
            raise ValueError("Invalid operator groups")
        object.__setattr__(self, "operators", tuple(self.operators))
        if self.kind == "sale":
            if not all(
                map(_name, (self.service, self.buyer, self.provider, self.venue))
            ):
                raise ValueError("Missing service or control group")
            if not all(
                map(_natural, (self.completed_at, self.mature_at))
            ) or self.completed_at > min(self.vintage, self.mature_at):
                raise ValueError("Invalid service timing")
        elif (
            any(flags)
            or self.operators
            or self.service
            or self.buyer
            or self.provider
            or self.venue
            or self.completed_at is not None
            or self.mature_at is not None
            or self.optional
            or self.discount
            or self.fee_credit
            or (self.kind != "refund" and (self.amount or self.fee))
        ):
            raise ValueError("Unallocated sale data")


@dataclass(frozen=True)
class SaleReport:
    units: int
    turnover: int
    optional: int
    zero_fee: int
    excluded: dict[str, int]
    price: int | None
    price_reason: str
    groups: dict[str, int]
    price_trades: int


def _review(sale, events, as_of, fee_floor):
    """Evaluate the full lineage, independent of event delivery order."""
    refunds = [e for e in events if e.kind == "refund"]
    amount = sale.amount - sale.discount - sum(e.amount for e in refunds)
    fee = sale.fee - sale.fee_credit - sum(e.fee for e in refunds)
    if min(amount, fee) < 0 or any(e.vintage < sale.vintage for e in refunds):
        raise ValueError("Unreconciled item refund or credit")
    origins = {event.origin for event in events}
    for origin in ("unknown", "sponsored", "related", "builtin"):
        if origin in origins:
            return origin, 0
    if sale.buyer == sale.provider or sale.buyer in sale.operators:
        return "related", 0
    if not (
        sale.settled
        and sale.delivered
        and sale.rights_final
        and sale.mature_at <= as_of
    ):
        return "pending", 0
    if not sale.quality_passed or len(sale.operators) != 8:
        return "incomplete", 0
    if len(set(sale.operators)) != 8:
        return "overlap", 0
    if not amount:
        return "no_retained_service", 0
    if fee < fee_floor:
        return "below_floor" if fee else "zero_fee", 0
    return "", amount + fee


def _price(trades, min_groups, min_trades, group_cap, stop):
    # Each trade starts with one vote. Reduce its weight by the tightest
    # control-group cap across all three dimensions, without rounding.
    counts = {
        k: Counter(getattr(s, k) for _, s in trades)
        for k in ("buyer", "provider", "venue")
    }
    groups = {k: len(c) for k, c in counts.items()}
    if stop or min(groups.values()) < min_groups:
        return None, stop or "thin_groups", groups
    weighted = []
    for price, sale in trades:
        concentration = max(c[getattr(sale, k)] for k, c in counts.items())
        weighted.append((price, sale.key, min(1, Fraction(group_cap, concentration))))
    total = sum(weight for _, _, weight in weighted)
    if total < min_trades:
        return None, "thin_depth", groups
    cumulative = 0
    for price, _, weight in sorted(weighted):
        cumulative += weight
        if 2 * cumulative >= total:
            return price, "observed", groups


def measure_sales(
    events: Iterable[SaleEvent],
    *,
    series: str,
    service: str,
    start: int,
    end: int,
    as_of: int,
    fee_floor: int,
    min_groups: int,
    min_trades: int,
    group_cap: int,
) -> SaleReport:
    """Classify [start, end) completions using corrections known through as_of.

    The group cap is in unit votes. An unavailable market price stays null.
    Keep earlier vintages and the source records separately for replay.
    """
    policy = (start, end, as_of, fee_floor, min_groups, min_trades, group_cap)
    if (
        not _name(series)
        or not _name(service)
        or not all(map(_natural, policy))
        or not start < end <= as_of
        or min(min_groups, min_trades) < 2
        or not fee_floor
        or not group_cap
    ):
        raise ValueError("Invalid service observation policy")
    lineages = defaultdict(list)
    seen = {}
    for event in events:
        if not isinstance(event, SaleEvent):
            raise TypeError("Expected an itemized sale event")
        if event.series != series:
            raise ValueError("Series mismatch")
        if event.vintage > as_of:
            continue
        identity = event.authority, event.event_id
        if identity in seen:
            if event != seen[identity]:
                raise ValueError("Conflicting event identity")
            continue
        seen[identity] = event
        lineages[event.key].append(event)

    units = turnover = optional = 0
    excluded = Counter()
    trades = []
    for lineage in lineages.values():
        roots = [e for e in lineage if e.kind == "sale"]
        if len(roots) != 1:
            raise ValueError("Missing or conflicting item allocation")
        sale = roots[0]
        if sale.service != service:
            raise ValueError("Service mismatch")
        if not start <= sale.completed_at < end:
            continue
        reason, price = _review(sale, lineage, as_of, fee_floor)
        if reason:
            excluded[reason] += 1
            continue
        units += 1
        turnover += price
        optional += sale.optional
        if sale.market_price:
            trades.append((price, sale))
    stop = "unknown_lineage" if excluded["unknown"] else ""
    price, reason, groups = _price(trades, min_groups, min_trades, group_cap, stop)
    return SaleReport(
        units,
        turnover,
        optional,
        excluded["zero_fee"],
        dict(excluded),
        price,
        reason,
        groups,
        len(trades),
    )
