"""Calculate the result of a private, read-only observation. No clock or balance writes."""
from fractions import Fraction
from math import ceil, floor

from ..encoding import canonical, digest
from ..records import Record, check, require, seconds_between
from .forms import OBSERVATION, PARTS, POLICY, check_input
from .sales import PPM, price, qualify
from .stock import LIMIT, demand, reuse_rate, stock


def _availability(policy: Record, cut: Record, stops: set[str]) -> set[str]:
    complete = {(r["part"], r["issuer"]) for r in cut["sources"]
                if r["complete_to"] >= cut["end"] and int(r["records"]) == int(r["to"]) - int(r["after"])}
    missing = {s["part"] for s in policy["required_sources"] if (s["part"], s["issuer"]) not in complete}
    missing.update(k for k in PARTS if cut[k] is None)
    stops.update(k.upper() + "_MISSING" for k in missing)
    return set(PARTS) - missing


def _reference(policy: Record, cut: Record, stops: set[str]) -> bool:
    """Check the whole window before choosing the boundary for policy and reference."""
    cursor = cut["start"]
    history = cut["history"]
    continuous = len(history) == policy["window_cuts"] - 1
    for previous in reversed(history):
        if previous["end"] != cursor or seconds_between(previous["start"], previous["end"]) != policy["cut_seconds"]:
            continuous = False
        cursor = previous["start"]
    if not continuous:
        stops.add("HISTORY_INCOMPLETE")
        cursor = cut["start"]
    refs = policy["reference"]
    if sum(seconds_between(r["start"], r["end"]) for r in refs) < 604_800:
        stops.add("REFERENCE_SHORT")
    if refs and refs[-1]["end"] > cursor:
        stops.add("REFERENCE_OVERLAP")
    if policy["issued_at"] > cursor:
        stops.add("POLICY_LATE")
    return stops.isdisjoint({"REFERENCE_SHORT", "REFERENCE_OVERLAP", "POLICY_LATE"})


def _band(low: Fraction, high: Fraction) -> Record:
    return {"low_ppm": min(LIMIT, floor(PPM * low)), "high_ppm": min(LIMIT, ceil(PPM * high))}


def _need(refs: list[Record], history: list[Record], weights: dict[str, int], stocks: Record, work: Record,
          usable: bool, stops: set[str]) -> Record | None:
    if "HISTORY_INCOMPLETE" in stops:
        return None
    area = sum(map(int, stocks["area"].values()))
    low, high = int(work["low"]), int(work["high"])
    for prior in history:
        area += int(prior["stock_area"])
        low += int(prior["work_low"])
        high += sum(weights[s["class"]] * int(s["units"]) for s in prior["delivered"])
    if not area:
        stops.add("NO_STOCK")
    if not high:
        stops.add("NO_WORK")
    if not (area and high and usable):
        return None
    # The high-work ratio can be the lower endpoint of the interval.
    values = [Fraction(w * int(r["stock_area"]), int(r[key]) * area)
              for r in refs for w, key in ((low, "work_low"), (high, "work_high"))]
    return _band(min(values), max(values))


def _relative_price(refs: list[Record], observed: Record) -> Record:
    def value(row: Record) -> Fraction:
        return Fraction(int(row["numerator"]), int(row["denominator"]))

    prices = [value(r["price"]) for r in refs]
    return _band(value(observed["low"]) / max(prices), value(observed["high"]) / min(prices))


def _findings(policy: Record, stocks: Record | None, work: Record | None, needs: Record | None,
              ratios: Record) -> set[str]:
    limits, bands = policy["limits"], policy["bands"]
    found = set()
    if stocks:
        free = int(stocks["closing"]["free"])
        if free and int(stocks["idle_free"]) * PPM >= limits["idle_ppm"] * free:
            found.add("BALANCES_IDLE")
    if work and int(work["low"]) < int(work["high"]):
        found.add("TRADE_BOTH_WAYS")
    if needs:
        for key, groups, code in (("fundable", "rationed_groups", "PAYERS_SHORT"),
                                  ("capacity_short", "waiting_groups", "CAPACITY_SHORT")):
            amount = int(needs[key])
            if (amount and amount * PPM >= int(needs["asked"]) * limits["unserved_ppm"]
                    and int(needs[groups]) >= limits["rationed_groups"]):
                found.add(code)
        if needs["covered"] is not None:
            short, covered = int(needs["short"]), int(needs["covered"])
            if short and covered == short:
                found.add("RECEIPTS_ON_HOLD")
            if covered < short and int(needs["free_elsewhere"]) * needs["reuse_ppm"] >= PPM * (short - covered):
                found.add("FREE_ELSEWHERE")
    for name, value in ratios.items():
        if not value:
            continue
        lower, upper = bands[name + "_low_ppm"], bands[name + "_high_ppm"]
        if value["low_ppm"] > upper:
            found.add(name.upper() + "_HIGH")
        elif value["high_ppm"] < lower:
            found.add(name.upper() + "_LOW")
        elif lower <= value["low_ppm"] and value["high_ppm"] <= upper:
            found.add(name.upper() + "_IN_BAND")
    return found


def _state(stops: set[str], found: set[str]) -> str:
    if stops:
        return "UNKNOWN"
    if "CAPACITY_SHORT" in found:
        return "CAPACITY_REVIEW"
    if "PAYERS_SHORT" in found:
        if "RECEIPTS_ON_HOLD" in found:
            return "TIMING_REVIEW"
        if "FREE_ELSEWHERE" in found:
            return "DISTRIBUTION_REVIEW"
        if {"NEED_HIGH", "PRICE_LOW"} <= found and "BALANCES_IDLE" not in found:
            return "TIGHT_REVIEW"
    elif "BALANCES_IDLE" in found:
        if {"NEED_LOW", "PRICE_HIGH"} <= found:
            return "LOOSE_REVIEW"
    elif {"NEED_IN_BAND", "PRICE_IN_BAND"} <= found:
        return "IN_BAND"
    return "MIXED"


def compute(policy: Record, cut: Record) -> Record:
    """Compute the private result for one cut from a checked policy and supplied evidence.

    This does not authenticate sources, authorize publication or decide any transaction.
    """
    weights = check_input(policy, cut)
    stops = set()
    available = _availability(policy, cut, stops)
    usable = _reference(policy, cut, stops)
    stocks = stock(policy, cut, stops) if "balances" in available else None
    ratios = {"need": None, "price": None}
    work = prices = needs = None
    publishable = False
    if "sales" in available:
        work, rows = qualify(policy, cut, weights, stops)
        rule = policy["price_rule"]
        publishable = all(int(work[k + "s"]) >= rule["min_groups"][k] for k in ("buyer", "provider"))
        prices = price(rule, rows, weights, stops)
        if prices and usable:
            ratios["price"] = _relative_price(policy["reference"], prices)
        if stocks:
            ratios["need"] = _need(policy["reference"], cut["history"], weights, stocks, work, usable, stops)
            if {"unserved", "capacity"} <= available:
                needs = demand(cut, weights, rows, work, reuse_rate(policy) if usable else None)
    findings = _findings(policy, stocks, work, needs, ratios)
    state = _state(stops, findings)
    streak = 0
    if state.endswith("_REVIEW"):
        last = cut["last"]
        streak = 1
        if last and last["end"] == cut["start"] and last["state"] == state:
            streak += last["streak"]
    return {"state": state, "streak": streak, "stops": sorted(stops), "findings": sorted(findings),
            "stocks": stocks, "work": work, "price": prices, "demand": needs,
            "ratios": ratios, "publishable": publishable}


def check_observation(policy: Record, observation: Record, cut: Record | None = None) -> None:
    """Check the binding after signature verification. Only a holder of the input can replay the report."""
    check(policy, POLICY)
    check(observation, OBSERVATION)
    start, end = observation["start"], observation["end"]
    require(observation["policy_digest"] == digest(policy) and seconds_between(start, end) == policy["cut_seconds"],
            "BINDING_MISMATCH", "The policy or cut does not match")
    if cut is not None:
        require(cut.get("start") == start and cut.get("end") == end and observation["input_digest"] == digest(cut),
                "BINDING_MISMATCH", "Different input")
        require(canonical(observation["result"]) == canonical(compute(policy, cut)),
                "BINDING_MISMATCH", "The observation does not follow from this input")


def public_summary(policy: Record, observation: Record, cut: Record) -> Record | None:
    """Return only the five LQO-030 fields, after checking the input against a signed observation.

    Check both signatures first. This local view is unsigned. For a revision
    return None and announce only its existence, even if the original market
    was large. A single changed row can identify a participant.
    """
    check_observation(policy, observation, cut)
    if observation["revision"] != "1":
        return None
    result = observation["result"]
    return {"policy_digest": observation["policy_digest"], "start": observation["start"], "end": observation["end"],
            "state": result["state"], "stops": list(result["stops"])}


def compare(first: Record, second: Record) -> str:
    """Compare two observations under LQO-029. Keep both records if they conflict."""
    if any(first[k] != second[k] for k in ("policy_digest", "start", "end")):
        return "not-comparable"
    if first["input_digest"] != second["input_digest"]:
        return "different-evidence"
    return "agree" if canonical(first["result"]) == canonical(second["result"]) else "conflict"
