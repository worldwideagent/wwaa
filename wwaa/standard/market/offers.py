"""An offered quote and the work behind it. All records here have verified signatures."""

from collections.abc import Collection, Iterable, Mapping
from datetime import datetime

from .. import order_terms, records, trade
from ..data import schema
from ..encoding import digest
from ..errors import Refused
from ..records import Record, asset_of, require, seconds_between
from .calls import bind, parties

EXTENSIONS = {"call/1", "order/1", "subject-to-availability/1"}


def shown(
    call: Record,
    worker: str,
    presentation: Record | None,
    permissions: Iterable[Record],
    ended: Collection[str],
    at: datetime,
) -> list[Record]:
    """Return only the requested permissions shown for this call, privately to the decider."""
    if presentation is None:
        return []
    papers = list(permissions)
    try:
        records.check(presentation, "wwap.presentation")
        bind(presentation["issuer"] == worker, "issuer")
        trade.check_presentation(presentation, papers, audience=call["decider"], nonce=call["call_id"], at=at)
    except Refused:
        return []
    proved = []
    for rule in call.get("must_show", ()):
        for paper in papers:
            try:
                records.check(paper, "wwap.attestation")
                trade.check_permission(
                    paper,
                    issuers={rule["issuer"]},
                    criterion=rule["criterion"],
                    at=at,
                    withdrawn=digest(paper) in ended,
                )
            except Refused:
                continue
            proved.append(dict(rule))
            break
    return proved


def check_offer(
    call: Record,
    offer: Record,
    at: str,
    proved: Iterable[Record] = (),
    *,
    withdrawn: bool = False,
) -> None:
    """MKT-006 and 007 for a checked call. Check list capacity, order and consents separately."""
    records.check(offer, "wwap.quote", EXTENSIONS)
    extension = offer.get("extensions", {}).get("call/1")
    require(extension is not None and "call/1" in offer.get("critical_extensions", ()), "MALFORMED", "call/1")
    schema.definition("urn:wwap:schema:market:1#/$defs/call~11")(extension, "call/1")
    bind(offer["request_digest"] == digest(call), "request_digest")
    bind(offer["caller"] == call["issuer"], "caller")
    bind(offer["service_id"] == call["call_id"], "service_id")
    require(at < call["offers_close"], "NOT_CURRENT", "offers_close")
    require(not withdrawn, "NOT_AVAILABLE", "call")
    worker = offer["issuer"]
    require(
        worker not in parties(call) and ("open_to" not in call or worker in call["open_to"]),
        "NOT_AUTHORIZED",
        "issuer",
    )
    proofs = list(proved)
    require(all(x in proofs for x in call.get("must_show", ())), "NOT_AUTHORIZED", "must_show")
    value, limit = offer["price"], call["max_price"]
    require(asset_of(value) == asset_of(limit), "ASSET_MISMATCH", "price")
    if call["rule"]["choose"] == "lowest-price":
        bind(int(value["amount"]) <= int(limit["amount"]), "price")
    else:
        bind(value["amount"] == limit["amount"], "price")
    bind(offer["expires_at"] >= call["decide_by"], "expires_at")
    bind(extension["replaces"] is None, "replaces")
    require(offer["selected_profiles"] == call["required_profiles"], "UNSUPPORTED_PROFILE", "selected_profiles")
    terms = offer["terms"]
    bind(set(call["usage"]) <= set(terms["rights"]), "rights")
    bind(terms["deliver_within_seconds"] <= call["deliver_within_seconds"], "deliver_within_seconds")
    bind(terms["refund"] == call["refund"], "refund")
    bind(offer["rail"] == call["rail"], "rail")
    bind(offer["record_keeper"] == (call["record_keeper"] or worker), "record_keeper")
    bind(not terms["documents"], "documents")
    bind((trade.order_of_quote(offer) is not None) == ("settle" in call), "order/1")


def check_order(call: Record, order: Record, worker: str, deliver_within_seconds: int) -> None:
    """Check what MKT-008 adds to Trade. Check the quote and the order under Trade too."""
    bind("settle" in call, "settle")
    terms = call["settle"]
    bind(order["issuer"] == worker and order["caller"] == call["issuer"], "issuer or caller")
    bind(
        order["rail"] == call["rail"] and order["record_keeper"] == (call["record_keeper"] or worker),
        "rail or record keeper",
    )
    bind(order["goods"] == call["test"], "goods")
    for key in ("object_within_seconds", "arbiter", "decide_within_seconds", "if_undecided"):
        bind(order[key] == terms[key], key)
    decide = call["decide_by"]
    bind(min(order["confirm_by"], order["expires_at"]) >= decide, "confirmation or expiry")
    work = {s["slice_id"] for s in order["slices"] if s["role"] != "source"}
    for part in order["slices"]:
        bind(
            seconds_between(decide, part["deadline"]) == deliver_within_seconds + terms["judge_within_seconds"],
            "deadline",
        )
        bind(part["payee"] not in (terms["event_by"], terms["arbiter"]), "payee")
        bind(
            part["event_by"] == terms["event_by"] and part["if_silent"] == terms["if_silent"],
            "event_by or if_silent",
        )
        if part["role"] == "source":
            bind(part["event"] == "used" and bool(work.intersection(part["depends_on"])), "source")
        else:
            bind(part["event"] == terms["event"], "event")


def check_consents(
    call: Record,
    offer: Record,
    order: Record,
    consents: Mapping[str, trade.Consent],
    notices: Iterable[Record],
    at: datetime,
) -> None:
    """Check consents to this order, including agreements in advance (MKT-005)."""
    trade.check_order_quote(order, offer)
    check_order(call, order, offer["issuer"], offer["terms"]["deliver_within_seconds"])
    name = digest(call)
    judge, arbiter = call["settle"]["event_by"], order["arbiter"]
    confirmed, withdrawn = {}, set()
    for notice in notices:
        records.check(notice, "wwap.notice", {"arbiter-statement/1"})
        who = notice["issuer"]
        if notice["kind"] == "withdrawn":
            withdrawn.add((who, notice["subject"]))
        if notice["kind"] == "confirmed" and notice["subject"] == name and who in (judge, arbiter):
            confirmed[who, digest(notice)] = notice
    agreed = set()
    for (who, key), notice in confirmed.items():
        if (who, key) in withdrawn:
            continue
        if who == arbiter:
            statement = notice.get("extensions", {}).get("arbiter-statement/1")
            if statement is None:
                continue
            others = {call["issuer"], call["decider"], judge}
            if "draw" in call["rule"]:
                others.add(call["rule"]["draw"]["issuer"])
            order_terms.check_named_ties(others, call["record_keeper"], arbiter, statement)
        agreed.add(who)
    # A missing arbiter statement cannot cancel a separate, complete notice.
    valid = {k: c for k, c in consents.items() if k != arbiter or c.statement is not None}
    trade.check_consents(order, valid, at, agreed=agreed)


def check_entry(call: Record, offer: Record, entry: Record) -> None:
    records.check(entry, "wwap.offer-entry")
    bind(
        entry["issuer"] == call["decider"]
        and entry["call_digest"] == digest(call)
        and entry["offer_digest"] == digest(offer),
        "offer entry",
    )


def delivery(call: Record, until: str, arrives: str, passes: bool) -> str:
    """An arrival exactly one judging period before the deadline is late."""
    on_time = seconds_between(arrives, until) > call["settle"]["judge_within_seconds"]
    return "met" if passes and on_time else "not-met"
