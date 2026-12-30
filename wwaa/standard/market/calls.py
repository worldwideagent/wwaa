"""Call terms and worker checks, after checking the signers (MKT-001 to 005, 011, 017, 035)."""

from collections.abc import Collection, Iterable, Mapping
from operator import itemgetter

from .. import data, records
from ..data.schema import strictly_sorted
from ..encoding import canonical, digest, raw_digest
from ..identity import Delegation
from ..records import Record, counter, require, seconds_between

DRAW = "wwap:call-draw/1"
EVIDENCE = "wwap:evidence-choice/1"
PROFILES = frozenset({DRAW, EVIDENCE})


def bind(ok: bool, name: str) -> None:
    require(ok, "BINDING_MISMATCH", name)


def form(ok: bool, name: str) -> None:
    require(ok, "MALFORMED", name)


def supported(ok: bool, name: str) -> None:
    require(ok, "UNSUPPORTED_CRITICAL", name)


def parties(call: Record) -> list[str]:
    """All identities disqualified from offering, once each."""
    settle = call.get("settle", {})
    return sorted(
        {
            call["issuer"],
            call["decider"],
            call["record_keeper"],
            settle.get("event_by"),
            settle.get("arbiter"),
            call["rule"].get("draw", {}).get("issuer"),
        }
        - {None}
    )


def _size(call: Record) -> int:
    return len(canonical({k: v for k, v in call.items() if k != "signatures"}))


def _needed(call: Record) -> str:
    return counter(call["slots"] * int(call["max_price"]["amount"]))


def _call(call: Record) -> None:
    for key, limit in (("title", 120), ("summary", 1000)):
        form(len(call[key].encode("utf-8")) <= limit, key)
    for key in ("open_to", "topics", "usage", "required_profiles"):
        form(strictly_sorted(call.get(key, [])), key)
    form(strictly_sorted([itemgetter("criterion", "issuer")(i) for i in call.get("must_show", [])]), "must_show")
    form(_size(call) <= 4096, "call size")
    form(sum(int(call[k]["size"]) for k in ("test", "details") if k in call) <= 2097152, "files")
    form(int(_needed(call)) > 0, "max_price")
    supported(call["rail"] in data.registry("rails"), "rail")
    supported(call["refund"] in data.registry("refund-rules"), "refund")
    supported(all(k in data.registry("uses") for k in call["usage"]), "usage")

    start, close, end = call["issued_at"], call["offers_close"], call["decide_by"]
    bind(start < close < end and seconds_between(start, end) <= 90 * 86400, "decide_by")
    restricted = "must_show" in call or "open_to" in call
    keeper = call["record_keeper"]
    bind(restricted or ("settle" in call and keeper is not None), "unrestricted call")
    owners = (call["issuer"], call["decider"])
    if "settle" in call:
        term = call["settle"]
        supported(term["event"] in data.registry("events"), "event")
        judge, arbiter = term["event_by"], term["arbiter"]
        if arbiter is not None:
            bind(arbiter not in (*owners, judge) and term["decide_within_seconds"] >= 86400, "arbiter")
        if judge in owners:
            bind(
                arbiter is not None
                and term["object_within_seconds"] >= 172800
                and term["if_silent"] == "release"
                and term["if_undecided"] == "payee",
                "settle",
            )

    rail = call["rail"]
    bind(rail != "none" and keeper != call["issuer"], "rail")
    bind((keeper is None) == (data.registry("rails")[rail]["record_keeper"] == "provider"), "record_keeper")
    bind(not call["held"] or keeper is not None, "held")
    rule = call["rule"]
    choose = rule["choose"]
    supported(choose in ("first", "draw", "evidence", "lowest-price"), "choose")
    bind(rule["max_offers"] >= max(rule["min_offers"], call["slots"]), "max_offers")
    if choose == "first":
        bind(rule["min_offers"] == 1 and "draw" not in rule, "first")
    if choose in ("draw", "evidence"):
        bind(restricted and "draw" in rule, "draw")
    if "draw" in rule:
        bind(rule["draw"]["issuer"] not in owners, "drawer")
    bind(("policy_digest" in rule) == (choose == "evidence"), "policy_digest")


def check_call(
    call: Record, profiles: Collection[str] = PROFILES, *, definitions: Mapping[str, Record] | None = None
) -> None:
    """Check the terms and the optional choice profiles a participant actually implements."""
    records.check(call, "wwap.call", definitions or (), definitions=definitions)
    rule = call["rule"]
    supported("draw" not in rule or DRAW in profiles, DRAW)
    supported(rule["choose"] != "evidence" or EVIDENCE in profiles, EVIDENCE)


def check_files(call: Record, objects: Iterable[bytes]) -> None:
    """Check the attached bytes of a checked call. Keep them with the offer."""
    expected = {(call[k]["digest"], int(call[k]["size"])) for k in ("test", "details") if k in call}
    bind({(raw_digest(obj), len(obj)) for obj in objects} == expected, "call files")


def has_hold(call: Record, hold: Record | None) -> bool:
    """Check whether a confirmed hold covers every slot of the call at its maximum."""
    if not call["held"] or hold is None:
        return False
    records.check(hold, "wwap.hold")
    return (
        hold["issuer"] == call["record_keeper"]
        and hold["caller"] == call["issuer"]
        and hold["subject"] == digest(call)
        and hold["acceptance_digest"] is None
        and hold["state"] == "confirmed"
        and sum(int(x["held"]) for x in hold["slices"]) == int(_needed(call))
        and all(x["until"] == call["decide_by"] for x in hold["slices"])
    )


def obliges(record: Record) -> bool:
    """Whether this verified message, bound to the purchase, starts a duty to work (MKT-035)."""
    return (record["type"] == "wwap.operation" and record["state"] == "accepted") or (
        record["type"] == "wwap.hold"
        and record["state"] == "confirmed"
        and record["acceptance_digest"] is not None
    )


def check_amount(record: Record, delegation: Delegation) -> int:
    """Check one promise under MKT-034. Check aggregate use separately."""
    require(delegation.identity == record["issuer"], "NOT_AUTHORIZED", "issuer")
    require(any("spend" in d["purposes"] for d in delegation.records), "NOT_AUTHORIZED", "spend")
    if record["type"] == "wwap.budget-use":
        return 0  # The acceptance counts the entire price.
    if record["type"] == "wwap.call":
        price = dict(record["max_price"], amount=_needed(record) if record["held"] else "0")
    else:
        form(record["type"] == "wwap.budget", "call or budget")
        unit = record["per_period"]
        price = dict(unit, amount=counter(int(unit["amount"]) * record["periods"]))
    delegation.check_amount(price, record["record_keeper"])
    return int(price["amount"])
