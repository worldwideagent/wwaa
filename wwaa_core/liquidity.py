"""Opt-in VOUCH-LIQUIDITY/0.1 local observer.

No scheduler, writable connection, network, signing key or effect API. Authority
evidence and independent pins come from the caller. Checkpoints are private,
non-authoritative JSON reports. Replay the same inputs to verify a report.
"""

from __future__ import annotations

from fractions import Fraction
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from .canonical import canonical_bytes, digest, strict_loads
from .liquidity_book import validate_book
from .vouch import Q64

PROFILE = "VOUCH-LIQUIDITY/0.1"
# 0.2 leaves reservations paid by an excluded account out of operating stock,
# reports unsettled sales and can stop with CONDITION_MISMATCH. The two schemas
# can differ on the same cut, so compare only reports of one schema.
SCHEMA = "WWAA-LIQ-OBSERVATION/0.2"
SCHEMAS = ("WWAA-LIQ-OBSERVATION/0.1", SCHEMA)
DAY = 86_400
SCALE = 1_000_000
ROLES = {"ledger", "settlement", "rights", "service", "market", "coverage"}
UInt = Annotated[int, Field(ge=0, le=2**53 - 1)]
Positive = Annotated[int, Field(ge=1, le=2**53 - 1)]
Pin = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Calibration(_Record):
    basket: Pin
    reference_micro: Positive
    turns_low_ppm: Positive
    turns_high_ppm: Positive
    min_fee_micro: Positive
    maturity_seconds: UInt
    max_lag_seconds: UInt
    group_cap_bps: Annotated[int, Field(gt=0, le=5000)]
    calibration_end: UInt


class Position(_Record):
    # The position through which a caller verified every preceding record.
    root: Pin
    contiguous: UInt
    head: UInt
    through: UInt


class Conditions(_Record):
    # Ranges derived from historical hold-time and collateral traces.
    hold_low: UInt
    hold_high: UInt
    bond_low: UInt
    bond_high: UInt
    spare_slots: UInt
    capacity_refusals: UInt
    funding_refusals: UInt
    delayed: UInt
    oldest_pending_seconds: UInt
    unserved_seconds: UInt
    queue_p50_seconds: UInt
    queue_p95_seconds: UInt
    backfill_bps: Annotated[int, Field(ge=0, le=10000)]
    covered_liabilities_micro: UInt
    min_headroom_micro: UInt
    actual_cost_micro: UInt
    idle_float: bool
    payer_depleted: bool
    cost_decline: bool
    censored: bool
    controls_disagree: bool
    covered: bool


class Window(_Record):
    series: Literal["KNC-GENESIS"]
    benchmark: Literal["SVU-REF/0"]
    branch: Pin
    observer: Pin
    book_digest: Pin
    end: Positive
    as_of: Positive
    vintage: UInt
    previous: Pin | None
    corrects: Pin | None
    policy: Calibration
    owners: dict[str, Position]
    conditions: Conditions
    events: list[dict]


def _normalized(manifest):
    window = Window.model_validate(manifest)
    if window.end < DAY or window.end % DAY or window.as_of < window.end:
        raise ValueError("expected a complete UTC observation day")
    policy, cond = window.policy, window.conditions
    if (
        policy.turns_low_ppm > policy.turns_high_ppm
        or cond.queue_p50_seconds > cond.queue_p95_seconds
        or cond.hold_low > cond.hold_high
        or cond.bond_low > cond.bond_high
        or set(window.owners) - ROLES
    ):
        raise ValueError("invalid interval or evidence role")
    if any(owner.contiguous > owner.head for owner in window.owners.values()):
        raise ValueError("invalid owner position")
    # Stable under transport redelivery and reordering. Distinct corrections survive.
    unique = {canonical_bytes(row) for row in window.events}
    window.events = [strict_loads(row) for row in sorted(unique)]
    return window


def evidence_pin(manifest):
    """Reference digest for a source to authenticate out of band."""
    return digest(PROFILE + "/window", _normalized(manifest).model_dump())


def _sealed(report):
    report["report_digest"] = digest(PROFILE + "/report", report)
    return report


def _check_previous(previous, window, policy_digest):
    if previous is None:
        if window.previous is not None or window.vintage or window.corrects is not None:
            raise ValueError("missing observation predecessor")
        return False
    record = previous.copy()
    seal = record.pop("report_digest", None)
    if (
        not seal
        or seal != window.previous
        or seal != digest(PROFILE + "/report", record)
        or record.get("profile") != PROFILE
        or record["branch"] != window.branch
        or record["observer"] != window.observer
        or record["policy_digest"] != policy_digest
        or record["as_of"] > window.as_of
    ):
        raise ValueError("invalid or unrelated predecessor")
    correction = record["end"] == window.end
    if correction:
        if (
            window.corrects != seal
            or window.vintage != record["vintage"] + 1
            or record["book"]["book_digest"] != window.book_digest
        ):
            raise ValueError("invalid observation correction")
    elif (
        window.end != record["end"] + DAY
        or window.vintage
        or window.corrects is not None
    ):
        raise ValueError("noncontiguous observation history")
    return correction


def _registry(window, previous, correction, stops):
    """Private replay guard for a continuous observation series.

    Keep one-way fingerprints in the local checkpoint. An audit may restate
    a day with more evidence, but must retain each previously pinned row.
    """
    from .liquidity_sales import revision_digest

    earlier, current, rows = set(), set(), set()
    if previous:
        past = previous["registry"]
        earlier.update(past["earlier"])
        if not correction:
            earlier.update(past["current"])
    for row in window.events:
        if row["time"] >= window.as_of:
            continue
        rows.add(revision_digest(row))
        if (
            row["kind"] != "SALE"
            or row["revision"]
            or not (window.end - DAY <= row["time"] < window.end)
        ):
            continue
        unit = [row[k] for k in ("series", "authority", "root", "unit")]
        current.add(digest(PROFILE + "/unit", unit))
        if row["cost_lot"] is not None:
            current.add(digest(PROFILE + "/cost", row["cost_lot"]))
    if correction and not set(previous["registry"]["rows"]).issubset(rows):
        raise ValueError("correction rewrites pinned evidence")
    if earlier.intersection(current):
        stops.add("CROSS_DAY_REUSE")
    if "UNPINNED_EVIDENCE" in stops:
        # Never persist unauthenticated rows as historical facts.
        if correction:
            return previous["registry"]
        current.clear()
        rows.clear()
    return {
        "earlier": sorted(earlier),
        "current": sorted(current),
        "rows": sorted(rows),
    }


def _ratio(value):
    if value is None:
        return None
    return [str(value.numerator), str(value.denominator)]


def _range(work, stock, window):
    p, c = window.policy, window.conditions
    if not work or not stock:
        return None, None
    base = work * p.reference_micro
    low = (Fraction(base, p.turns_high_ppm) + c.hold_low + c.bond_low) / stock
    high = (Fraction(base, p.turns_low_ppm) + c.hold_high + c.bond_high) / stock
    return low, high


def _classify(window, low, high, sales, stops):
    c, ref = window.conditions, window.policy.reference_micro
    lo, hi = sales["price_low_micro"], sales["price_high_micro"]
    if stops or low is None or lo is None or hi is None:
        return "UNKNOWN"
    if c.capacity_refusals and not c.spare_slots:
        return "CAPACITY_REVIEW"
    if c.controls_disagree or c.cost_decline or c.delayed or c.capacity_refusals:
        return "MIXED"
    scarce = c.funding_refusals and c.spare_slots
    if low * 100 > 105 and hi * 100 < 90 * ref and scarce and not c.idle_float:
        return "TIGHT_REVIEW"
    if (
        high * 100 < 95
        and lo * 100 > 110 * ref
        and c.idle_float
        and not c.funding_refusals
        and not c.payer_depleted
    ):
        return "LOOSE_REVIEW"
    if (
        95 <= low * 100 <= high * 100 <= 105
        and 90 * ref <= lo * 100 <= hi * 100 <= 110 * ref
        and not (c.funding_refusals or c.idle_float or c.payer_depleted)
    ):
        return "IN_BAND"
    return "MIXED"


def observe(book, manifest=None, *, expected_digest=None, previous=None):
    """Inspect a validated checkpoint. No manifest means a balance-only reading.

    The caller verifies owner signatures and pins the normalized evidence digest
    outside this function. A digest computed by the reader itself cannot establish
    origin. Missing, incomplete or unpinned evidence cannot establish scarcity.
    """
    validate_book(book)
    book = strict_loads(canonical_bytes(book))
    stops = set(book["stop_reasons"])
    report = {
        "profile": PROFILE,
        "schema": SCHEMA,
        "access_policy": "PRIVATE",
        "stock_unit": "micro-KNC",
        "day_seconds": DAY,
        "mode": "OBSERVE",
        "posting_authority": False,
        "series": "KNC-GENESIS",
        "book": book,
        "state": "UNKNOWN",
        "trace": [],
        "streak": 0,
        "cooldown": 0,
        "review_due": False,
        "work_ppm": None,
    }
    if manifest is None:
        if previous is not None or expected_digest is not None:
            raise ValueError("evidence required")
        report["stop_reasons"] = sorted(stops | {"NO_MARKET_EVIDENCE"})
        return _sealed(report)

    from .liquidity_sales import qualify

    window = _normalized(manifest)
    source = digest(PROFILE + "/window", window.model_dump())
    policy, cond, end = window.policy, window.conditions, window.end
    rules = digest(PROFILE + "/policy", policy.model_dump())
    if source != expected_digest:
        stops.add("UNPINNED_EVIDENCE")
    if window.book_digest != book["book_digest"]:
        raise ValueError("wrong book checkpoint")
    correction = _check_previous(previous, window, rules)
    if (
        book["as_of_stamp"] != end
        or book["stamp"] >= end
        or end - book["stamp"] > policy.max_lag_seconds
    ):
        stops.add("STALE_CHECKPOINT")
    if policy.calibration_end > end - DAY:
        stops.add("IN_SAMPLE_CALIBRATION")
    if window.as_of - end > policy.max_lag_seconds:
        stops.add("STALE_MARKET")
    if cond.censored:
        stops.add("CENSORED")
    if not cond.covered:
        stops.add("COVERAGE_BREACH")
    if set(window.owners) != ROLES:
        stops.add("MISSING_OWNER")
    for role, pos in window.owners.items():
        if pos.contiguous != pos.head or pos.through < window.as_of:
            stops.add("OWNER_GAP")
        if role == "ledger" and (
            pos.root != book["journal_digest"] or pos.head != book["sequence"]
        ):
            stops.add("LEDGER_MISMATCH")
        if previous and role in previous["owners"]:
            past = previous["owners"][role]
            if (
                pos.contiguous < past["contiguous"]
                or pos.head < past["head"]
                or (pos.head == past["head"] and pos.root != past["root"])
            ):
                stops.add("OWNER_CONFLICT")
    sales = qualify(
        window.events,
        start=end - DAY,
        cut=end,
        as_of=window.as_of,
        fee_floor=policy.min_fee_micro,
        maturity=policy.maturity_seconds,
        group_cap_bps=policy.group_cap_bps,
    )
    registry = _registry(window, previous, correction, stops)
    stops.update(sales["stop_reasons"])
    if sales["pending_units"] and not cond.delayed:
        # The host reports no delay while its own events show unsettled sales.
        stops.add("CONDITION_MISMATCH")
    if not sales["units"] or not sales["price_micro"]:
        stops.add("NO_REFERENCE_MARKET")
    stock = Fraction(
        sum(int(book["shares"][k]) for k in "FHB") * int(book["index_q64"]), Q64
    )
    if not stock:
        stops.add("EMPTY_OPERATING_STOCK")
    if previous and book["stamp"] < previous["book"]["stamp"]:
        stops.add("BOOK_ROLLBACK")

    trace = [
        label
        for flag, label in (
            (cond.cost_decline, "LOWER_INPUT_COST"),
            (cond.capacity_refusals and not cond.spare_slots, "WORKER_OUTAGE"),
            (cond.payer_depleted, "ONE_WAY_DEPLETION"),
            (cond.delayed, "SETTLEMENT_DELAY"),
            (cond.controls_disagree, "CONTROL_SENSITIVITY"),
            (cond.funding_refusals, "FUNDING_REFUSALS"),
        )
        if flag
    ]
    prior_work = None
    if previous:
        prior_work = previous["prior_work_ppm" if correction else "work_ppm"]
    if stops:
        work = None
    else:
        today = sales["units"] * SCALE
        work = today if prior_work is None else (today + 3 * int(prior_work)) // 4
    low, high = _range(work, stock, window)
    state = _classify(window, low, high, sales, stops)
    # A correction never gives the same day a second vote. Unknown days
    # invalidate a streak. Count seven complete days after a review flag.
    cooldown = previous["cooldown"] if previous else 0
    if not correction:
        if cooldown:
            cooldown -= 1
        elif state in {"TIGHT_REVIEW", "LOOSE_REVIEW"}:
            report["streak"] = 1 + (
                previous["streak"] if previous and previous["state"] == state else 0
            )
            if report["streak"] == 3:
                report.update(review_due=True, streak=0)
                cooldown = 7
    report.update(
        branch=window.branch,
        observer=window.observer,
        start=end - DAY,
        end=end,
        as_of=window.as_of,
        vintage=window.vintage,
        previous=window.previous,
        corrects=window.corrects,
        evidence_digest=source,
        policy_digest=rules,
        policy=policy.model_dump(),
        benchmark=window.benchmark,
        owners={role: pos.model_dump() for role, pos in window.owners.items()},
        missing_ranges={
            role: [pos.contiguous + 1, pos.head]
            for role, pos in window.owners.items()
            if pos.contiguous < pos.head
        },
        missing_roles=sorted(ROLES - window.owners.keys()),
        registry=registry,
        conditions=cond.model_dump(),
        service=sales,
        stop_reasons=sorted(stops),
        trace=trace,
        stock_micro=_ratio(stock),
        state=state,
        cooldown=cooldown,
        work_ppm=str(work) if work is not None else None,
        prior_work_ppm=prior_work,
        need_ratio_low=_ratio(low),
        need_ratio_high=_ratio(high),
    )
    return _sealed(report)
