"""Offline, private KNC-GENESIS observations. No signer, account store or transport."""

import os
import re
import tempfile
from dataclasses import asdict, dataclass
from fractions import Fraction
from pathlib import Path

from wwaa_core.canonical import canonical_bytes, digest, strict_loads
from wwaa_core.vouch import GENESIS_ACCOUNTS, Q64, SUPPLY

from .liquidity_sales import SaleEvent, measure_sales

PROFILE = "VOUCH-LIQUIDITY/0.1"
SERIES = "KNC-GENESIS"
DAY = 86400


def _nat(n):
    if type(n) is not int or n < 0:
        raise ValueError("expected nonnegative integer")
    return n


def _ratio(x):
    return [str(x.numerator), str(x.denominator)]


def _bounds(pair, *, positive=False):
    lo, hi = pair
    if _nat(lo) > _nat(hi) or (positive and not lo):
        raise ValueError("invalid range")
    return lo, hi


@dataclass(frozen=True)
class Calibration:
    """Frozen prior daily turnover interval, free stock and target stocks in micro-KNC."""

    cohort: str
    version: str
    through: int
    prior_turnover: list[int]
    mean_free: int
    target_holds: list[int]
    target_bonds: list[int]
    reference_price: int
    price_error: int

    def ranges(self, cohort, start, units, stock, price):
        if (
            not isinstance(self.version, str)
            or not self.version.strip()
            or self.cohort != cohort
            or _nat(self.through) > start
        ):
            raise ValueError("incompatible reference period")
        volume = _bounds(self.prior_turnover, positive=True)
        holds = _bounds(self.target_holds)
        bonds = _bounds(self.target_bonds)
        if not all((_nat(self.mean_free), _nat(self.reference_price), units, stock)):
            raise ValueError("missing denominator or demand")
        if not price or _nat(self.price_error) >= price:
            raise ValueError("no qualified price")
        velocity = [Fraction(v, self.mean_free) for v in volume]
        # One complete observation day. Pair the low velocity with the high need.
        need = [
            (self.reference_price * units / v + h + b) / stock
            for v, h, b in zip(reversed(velocity), holds, bonds, strict=True)
        ]
        prices = [
            Fraction(price + d, self.reference_price)
            for d in (-self.price_error, self.price_error)
        ]
        return velocity, need, prices


def diagnostic(need, prices, pressures):
    """Evaluate full ratio intervals. No policy action follows from the return value."""
    if not isinstance(pressures, list) or any(
        p not in ("capacity", "scarce", "idle") for p in pressures
    ):
        return "UNKNOWN"
    if not need or not prices:
        return "UNKNOWN"
    lo, hi = need
    low, high = prices
    if not (0 < lo <= hi and 0 < low <= high):
        return "UNKNOWN"
    if "capacity" in pressures:
        return "CAPACITY_REVIEW"
    if lo * 100 > 105 and high * 100 < 90 and set(pressures) == {"scarce"}:
        return "TIGHT_REVIEW"
    if hi * 100 < 95 and low * 100 > 110 and set(pressures) == {"idle"}:
        return "LOOSE_REVIEW"
    if (
        not pressures
        and 95 <= lo * 100 <= hi * 100 <= 105
        and 90 <= low * 100 <= high * 100 <= 110
    ):
        return "IN_BAND"
    return "MIXED"


def partition(positions, index):
    """Each view refers to the same original backing slice, including branch mirrors."""
    if (
        not isinstance(index, str)
        or not re.fullmatch("[1-9][0-9]{0,19}", index)
        or int(index) > Q64
    ):
        raise ValueError("invalid Q64 index")
    lots = {}
    shares = dict.fromkeys("FHBX", 0)
    for row in positions:
        if set(row) != {"backing", "bucket", "shares"}:
            raise ValueError("unrecognized stock fields")
        key, bucket, amount = row["backing"], row["bucket"], _nat(row["shares"])
        if not isinstance(key, str) or not key.strip() or bucket not in shares:
            raise ValueError("unclassified stock")
        if key in lots:
            if lots[key] != (bucket, amount):
                raise ValueError("conflicting backing")
            continue
        lots[key] = bucket, amount
        shares[bucket] += amount
    if sum(shares.values()) != SUPPLY:
        raise ValueError("unreconciled supply")
    values = {k: v * int(index) for k, v in shares.items()}
    values["C"] = SUPPLY * Q64 - sum(values.values())
    return values


def example():
    """Synthetic cold start. Ring-fenced pools and built-in balances stay outside F."""
    return {
        "schema": 1,
        "series": SERIES,
        "branch": "example",
        "ledger": "sandbox",
        "observer": "local",
        "policy": "fixture",
        "service": "citation-v1",
        "cohort": "independent",
        "start": 0,
        "end": DAY,
        "as_of": DAY,
        "prior": None,
        "correction": None,
        "index": str(Q64),
        "positions": [
            {"backing": k, "bucket": "X", "shares": v}
            for k, v in GENESIS_ACCOUNTS.items()
        ],
        "owners": {"fixture": [0, 0, "genesis"]},
        "sales": [],
        "controls": {"fee_floor": 1, "min_groups": 2, "min_trades": 2, "group_cap": 1},
        "calibration": None,
        "pressures": [],
        "stops": [],
    }


def _check_cut(cut):
    if (
        not isinstance(cut, dict)
        or cut.keys() != example().keys()
        or _nat(cut["schema"]) != 1
        or cut["series"] != SERIES
    ):
        raise ValueError("unsupported cut or critical field")
    for name in ("ledger", "branch", "policy", "observer", "service", "cohort"):
        if not isinstance(cut[name], str) or not cut[name].strip():
            raise ValueError("missing cut identity")
    if (
        _nat(cut["end"]) - _nat(cut["start"]) != DAY
        or cut["start"] % DAY
        or _nat(cut["as_of"]) < cut["end"]
    ):
        raise ValueError("a mature UTC day is required")
    if cut["prior"] is not None and (
        not re.fullmatch("[0-9a-f]{64}", cut["prior"])
        or not isinstance(cut["correction"], str)
        or not cut["correction"].strip()
    ):
        raise ValueError("unbound correction")
    if cut["prior"] is None and cut["correction"] is not None:
        raise ValueError("missing prior digest")
    if not isinstance(cut["owners"], dict) or not isinstance(cut["sales"], list):
        raise TypeError("missing source records")
    stops = cut["stops"]
    if not isinstance(stops, list) or any(
        s
        not in (
            "STALE",
            "CENSORED",
            "COVERAGE_BREACH",
            "UNKNOWN_OVERLAP",
            "POLICY_MISMATCH",
            "EVIDENCE_EXPIRED",
            "BALANCE_PROOF_FAILED",
            "MISSING_OWNER",
        )
        for s in stops
    ):
        raise ValueError("unknown quality flag")


def observe(cut):
    """Consume a trusted private cut. The source must attest the owner set and positions."""
    _check_cut(cut)
    stops = set(cut["stops"])
    owners = cut["owners"]
    if not owners:
        stops.add("MISSING_OWNER")
    for name, (contiguous, final, checkpoint) in owners.items():
        if (
            not isinstance(name, str)
            or not name.strip()
            or not isinstance(checkpoint, str)
            or not checkpoint.strip()
            or _nat(contiguous) != _nat(final)
        ):
            stops.add("OWNER_GAP")
    stocks = None
    try:
        stocks = partition(cut["positions"], cut["index"])
    except (ValueError, TypeError):
        stops.add("BALANCE_PROOF_FAILED")
    sales = [SaleEvent(**row) for row in cut["sales"]]
    if any(s.authority not in owners for s in sales):
        stops.add("MISSING_OWNER")
    summary = measure_sales(
        sales,
        series=SERIES,
        service=cut["service"],
        start=cut["start"],
        end=cut["end"],
        as_of=cut["as_of"],
        **cut["controls"],
    )
    if summary.price is None:
        stops.add(summary.price_reason.upper())
    state, ratios = "UNKNOWN", {}
    if not stops:
        try:
            stock = Fraction(sum(stocks[k] for k in "FHB"), Q64)
            v, g, p = Calibration(**cut["calibration"]).ranges(
                cut["cohort"], cut["start"], summary.units, stock, summary.price
            )
            state = diagnostic(g, p, cut["pressures"])
            if state == "UNKNOWN":
                stops.add("INVALID_PRESSURE")
            ratios = {
                name: [_ratio(x) for x in bounds]
                for name, bounds in (("velocity", v), ("need", g), ("price", p))
            }
        except (ValueError, TypeError):
            stops.add("CALIBRATION_UNAVAILABLE")
    measured = asdict(summary)
    for field in ("turnover", "optional", "price"):
        if measured[field] is not None:
            measured[field] = str(measured[field])
    return {
        "profile": PROFILE,
        "mode": "OBSERVE",
        "posting_rights": 0,
        "access": "PRIVATE",
        "identity": {
            key: cut[key]
            for key in (
                "schema",
                "ledger",
                "series",
                "branch",
                "policy",
                "observer",
                "cohort",
                "service",
                "start",
                "end",
                "as_of",
                "prior",
                "correction",
            )
        },
        "source": digest("WWAA-LIQ-CUT/1", cut),
        "inputs": digest(
            "WWAA-LIQ-INPUTS/1", {k: v for k, v in cut.items() if k != "observer"}
        ),
        "owners_root": digest("WWAA-LIQ-OWNERS/1", owners),
        "index": cut["index"] if stocks else None,
        "total_shares": str(SUPPLY) if stocks else None,
        "stocks_micro_q64": {k: str(v) for k, v in stocks.items()} if stocks else None,
        "calibration": digest("WWAA-LIQ-BASE/1", cut["calibration"])
        if cut["calibration"]
        else None,
        "service": measured
        if not stops
        or stops <= {"THIN_GROUPS", "THIN_DEPTH", "CALIBRATION_UNAVAILABLE"}
        else None,
        "ratios": ratios,
        "state": state,
        "stops": sorted(stops),
    }


def _consistent(root, inputs):
    results = set()
    for path in root.glob(inputs + ".*.json"):
        item = strict_loads(path.read_bytes())
        if item["inputs"] != inputs or path.stem != inputs + "." + digest(
            "WWAA-LIQ-RECORD/1", item
        ):
            raise ValueError("corrupt journal record")
        item.pop("source")
        item["identity"].pop("observer")
        results.add(canonical_bytes(item))
    if len(results) != 1:
        raise ValueError("conflicting observations retained, pause experiment")


def archive(directory, report):
    """Preserve immutable private traces. A conflicting result blocks interpretation."""
    root = Path(directory)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = digest("WWAA-LIQ-RECORD/1", report)
    source = report["inputs"]
    if not re.fullmatch("[a-f0-9]{64}", source):
        raise ValueError("invalid source digest")
    identity = report["identity"]
    if identity["prior"]:
        prior = identity["prior"]
        if not re.fullmatch("[a-f0-9]{64}", prior):
            raise ValueError("invalid prior digest")
        matches = list(root.glob("*." + prior + ".json"))
        if len(matches) != 1:
            raise ValueError("missing prior record")
        old = strict_loads(matches[0].read_bytes())
        if (
            digest("WWAA-LIQ-RECORD/1", old) != prior
            or old["identity"]["as_of"] >= identity["as_of"]
            or any(
                old["identity"][k] != v
                for k, v in identity.items()
                if k not in ("prior", "correction", "as_of")
            )
        ):
            raise ValueError("invalid prior cut")
        _consistent(root, old["inputs"])
    filename = root / f"{source}.{key}.json"
    data = canonical_bytes(report)
    with tempfile.NamedTemporaryFile(dir=root, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
            try:
                os.link(tmp.name, filename)
            except FileExistsError:
                if filename.read_bytes() != data:
                    raise ValueError("corrupt journal record")
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    descriptor = os.open(root, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    _consistent(root, source)
    return key


def read_cut(path, expected, journal):
    if path:
        cut = strict_loads(Path(path).read_bytes())
        if isinstance(cut, dict) and cut.get("prior") and not journal:
            raise ValueError("correction requires the original journal")
        if not expected or expected != digest("WWAA-LIQ-CUT/1", cut):
            raise ValueError("missing or mismatched trusted cut digest")
    else:
        cut = example()
        if expected:
            raise ValueError("unexpected digest for built-in example")
    report = observe(cut)
    return {
        "record": report,
        "digest": archive(journal, report)
        if journal
        else digest("WWAA-LIQ-RECORD/1", report),
    }
