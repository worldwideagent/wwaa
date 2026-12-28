"""WWAP Liquidity policy, private cut and observation (LQO-007 to 015, 027)."""
from collections.abc import Iterable
from math import gcd
from operator import itemgetter

from .. import records
from ..data import schema
from ..encoding import canonical, digest, raw_digest
from ..errors import Refused
from ..records import Record, require, seconds_between

PARTS = ("balances", "sales", "unserved", "capacity")
POLICY = "wwap.liquidity-policy"
INPUT = "wwap.liquidity-input"
OBSERVATION = "wwap.liquidity-observation"


def group_label(identities: Iterable[str]) -> str:
    """Label a nonempty group already determined by the grouping policy (LQO-010)."""
    require(not isinstance(identities, (str, bytes)), "MALFORMED", "Pass a collection of identities")
    first = None
    for name in identities:
        require(isinstance(name, str) and name.isascii() and bool(name), "MALFORMED", "Invalid identity")
        if first is None or name < first:
            first = name
    require(first is not None, "MALFORMED", "A group needs an identity")
    return "g" + raw_digest(first.encode("ascii")).partition(":")[2][:32]


def _valid(ok: bool, what: str) -> None:
    require(ok, "MALFORMED", what)


def _ordered(values: Iterable, name: str) -> None:
    it = iter(values)
    previous = next(it, None)
    for value in it:
        _valid(previous < value, f"{name} must be in order without repeats")
        previous = value


def _distinct(rows: list[Record], *keys: str) -> None:
    _valid(len({tuple(row[k] for k in keys) for row in rows}) == len(rows),
           f"Repeated combination of {', '.join(keys)}")


def _reduced(price: Record) -> None:
    _valid(gcd(int(price["numerator"]), int(price["denominator"])) == 1, "Price is not in lowest terms")


def _policy(policy: Record) -> None:
    _ordered(map(itemgetter("class"), policy["basket"]), "Basket")
    sources = policy["required_sources"]
    _ordered(map(itemgetter("part", "issuer"), sources), "Required sources")
    _valid({s["part"] for s in sources} == set(PARTS), "Each part needs a source")
    bands = policy["bands"]
    for name in ("need", "price"):
        _valid(bands[name + "_low_ppm"] < bands[name + "_high_ppm"], f"Invalid {name} band")
    end = None
    for ref in policy["reference"]:
        _valid((end is None or end <= ref["start"]) and ref["start"] < ref["end"],
               "Reference periods must be ordered, positive and disjoint")
        end = ref["end"]
        _valid(0 < int(ref["work_low"]) <= int(ref["work_high"]), "Invalid reference work")
        _valid(int(ref["stock_area"]) > 0 and int(ref["turnover"]) > 0, "Empty reference stock or turnover")
        _reduced(ref["price"])


def _observation(row: Record) -> None:
    require((row["revision"] == "1") == (row["previous"] is None),
            "BINDING_MISMATCH", "Only the first observation has no predecessor")
    result = row["result"]
    for key in ("stops", "findings"):
        _ordered(result[key], key)
    if result["price"] is not None:
        for key in ("low", "central", "high"):
            _reduced(result["price"][key])
    if result["work"] is not None:
        _ordered(map(itemgetter("reason"), result["work"]["excluded"]), "Exclusions")


FORM_RULES = {POLICY: _policy, OBSERVATION: _observation}


def _lots(cut: Record) -> None:
    start, end = cut["start"], cut["end"]
    supply, lots = cut["supply"], cut["balances"]
    _valid(bool(supply) == (lots is not None), "Supply and balances must be available together")
    if not supply:
        return
    _ordered(map(itemgetter("at"), supply), "Supply")
    _valid(supply[0]["at"] <= start and all(start < row["at"] < end for row in supply[1:]),
           "Supply does not describe this cut")
    _distinct(lots, "group", "payee", "class", "from", "to")
    for lot in lots:
        finish = lot["to"]
        _valid(finish is None or finish < end, "Use null for a lot that lasts until the end")
        _valid(max(start, lot["from"]) < (finish or end), "A lot has no time in this cut")
        _valid(int(lot["amount"]) > 0, "A lot must be positive")
        _valid(lot["class"] not in ("free", "held", "bond") or lot["group"] is not None, "Missing owner")
        _valid(lot["payee"] is None or lot["class"] == "held", "Only a hold can name a payee")


def check_input(policy: Record, cut: Record) -> dict[str, int]:
    """Check private evidence and return basket weights. The unsigned input has no Core size limit."""
    try:
        schema.record(INPUT)(cut, "")
        records.check(policy, POLICY)
    except Refused as error:
        raise Refused("MALFORMED", "Invalid policy or input") from error
    require(cut["policy_digest"] == digest(policy), "BINDING_MISMATCH", "Wrong observation policy")
    start, end = cut["start"], cut["end"]
    _valid(seconds_between(start, end) == policy["cut_seconds"], "Wrong cut length")
    weights = {row["class"]: row["weight_ppm"] for row in policy["basket"]}
    for key in ("sources", "links", *PARTS):
        _ordered(map(canonical, cut[key] or []), key)
    _distinct(cut["sources"], "part", "issuer")
    for source in cut["sources"]:
        _valid(int(source["records"]) <= int(source["to"]) - int(source["after"]), "Invalid source range")
    for a, b in cut["links"]:
        _valid(a < b, "Put the smaller group first")
    _lots(cut)
    for sale in cut["sales"] or []:
        _ordered(sale["payees"], "Payees")
        _valid((sale["state"] == "final") == (sale["final_at"] is not None), "Inconsistent final time")
    needs = cut["unserved"] or []
    _distinct(needs, "need")
    for need in needs:
        _valid(need["since"] < end and int(need["units"]) > 0, "Invalid unserved request")
        _valid(need["price"] is not None or need["cause"] != "funds", "Missing offer price")
    capacity = cut["capacity"] or []
    _distinct(capacity, "provider", "class")
    for row in capacity:
        _valid(int(row["used"]) <= int(row["offered"]), "More units used than offered")
    _valid(cut["last"] is None or cut["last"]["end"] <= start, "The last observation extends into this cut")
    _ordered(map(itemgetter("start"), cut["history"]), "History")
    for prior in cut["history"]:
        _valid(prior["start"] < prior["end"] <= start, "History must precede this cut")
        _ordered(prior["buyers"], "Earlier buyers")
        delivered = prior["delivered"]
        _valid(bool(prior["buyers"]) == bool(delivered), "Earlier sales need both buyers and deliveries")
        _ordered(map(canonical, delivered), "Earlier deliveries")
        _distinct(delivered, "provider", "class")
        _valid(all(item["class"] in weights for item in delivered), "Earlier deliveries outside the basket")
        high = sum(int(item["units"]) * weights[item["class"]] for item in delivered)
        _valid(int(prior["work_low"]) <= high, "Earlier work beyond the delivered units")
    return weights
