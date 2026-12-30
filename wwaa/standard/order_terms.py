"""Who chose the arbiter, who is related and who can agree once for many orders."""
from datetime import datetime
from typing import Any, Iterable, Mapping

from .encoding import parse_time
from .records import DAY, require

Record = Mapping[str, Any]


def chosen_by(order: Record, *, under_call: bool = False) -> str | None:
    """The choice that both sides sign. Only the caller can compare it with its original list."""
    arbiter = order["arbiter"]
    claimed = order.get("extensions", {}).get("arbiter-from/1") == "caller"
    if arbiter is None:
        require(not claimed, "BINDING_MISMATCH", "A choice needs an arbiter")
        return None
    require(order["decide_within_seconds"] >= DAY, "BINDING_MISMATCH", "An arbiter needs at least one day")
    require(arbiter not in (order["caller"], order["issuer"]) and
            all(arbiter not in (p["payee"], p["event_by"]) for p in order["slices"]),
            "BINDING_MISMATCH", "The arbiter has another role in this order")
    if under_call or claimed:
        return "caller"
    require(order["if_undecided"] != "payee" and
            all(p["if_silent"] != "release" or p["event_by"] == order["caller"] for p in order["slices"]),
            "BINDING_MISMATCH", "Silence could pay through an arbiter chosen only by the seller")
    return "issuer"


def arbiter_facts(order: Record, accepted: Iterable[str] | None, *, under_call: bool = False) -> dict[str, Any]:
    """The caller checks its own signed request and sees who gains from silence (TRD-009, 051)."""
    choice = chosen_by(order, under_call=under_call)
    if choice == "caller" and not under_call:
        require(order["arbiter"] in (accepted or ()), "BINDING_MISMATCH",
                "This arbiter was not in the caller's request")
    outcomes = {p["slice_id"]: "payee" if p["if_silent"] == "release" else "caller"
                for p in order["slices"]}
    return {"chosen_by": choice, "nobody_decides": None if choice is None else {
        "with_an_event": order["if_undecided"], "without_an_event": outcomes}}


def check_ties(order: Record, statement: Record | None) -> None:
    """Compare a verified arbiter statement with all the parties in this order (TRD-052)."""
    parties = {order["issuer"], order["caller"]}
    for part in order["slices"]:
        parties.update((part["event_by"], part["payee"]))
    check_named_ties(parties, order["record_keeper"], order["arbiter"], statement)


def check_named_ties(parties: set[str], keeper: str | None, arbiter: str | None, statement: Record | None) -> None:
    """TRD-052 for the people known at the time of a call or an order."""
    require(statement is not None, "NOT_AUTHORIZED", "The arbiter has made no statement")
    named = (parties | {keeper}) - {arbiter, None}
    require(named <= {t["identity"] for t in statement["ties"]}, "BINDING_MISMATCH",
            "The arbiter left somebody out of its statement")
    for tie in statement["ties"]:
        relations = tie["relations"]
        require("none-known" not in relations or len(relations) == 1, "BINDING_MISMATCH",
                "The arbiter both knows a tie and denies it")
        require(tie["identity"] not in parties or "same-owner" not in relations, "BINDING_MISMATCH",
                "The arbiter and another party have the same owner")


def _fixed(record: Record, *changing: str) -> dict[str, Any]:
    return {k: v for k, v in record.items() if k not in changing}


def fits_model(order: Record, model: Record, person: str, at: datetime) -> bool:
    """Whether this particular person's consent can cover the new order (TRD-049)."""
    if person == order["arbiter"] or at >= parse_time(model["expires_at"]):
        return False
    variable = ("order_id", "goods", "confirm_by", "issued_at", "expires_at", "signatures",
                "caller", "price", "slices")
    if _fixed(order, *variable) != _fixed(model, *variable):
        return False
    if (_fixed(order["price"], "amount") != _fixed(model["price"], "amount")
            or int(order["price"]["amount"]) > int(model["price"]["amount"])
            or len(order["slices"]) != len(model["slices"])):
        return False
    latest = max(parse_time(p["deadline"]) for p in model["slices"])
    for part, original in zip(order["slices"], model["slices"]):
        if parse_time(part["deadline"]) > latest:
            return False
        if part["payee"] == person and int(part["amount"]) < int(original["amount"]):
            return False
        for role in ("payee", "event_by"):
            if original[role] == model["caller"]:
                if part[role] != order["caller"]:
                    return False
            elif part[role] != original[role] or part[role] == order["caller"]:
                return False
        changing = ("amount", "deadline", "payee", "event_by")
        if _fixed(part, *changing) != _fixed(original, *changing):
            return False
    return True


def model_consents(order: Record, models: Mapping[str, Record], notices: Mapping[str, Record],
                   at: datetime) -> set[str]:
    """Verified models and notices indexed by digest. Only a signer's own withdrawal counts."""
    gone = {(notice["issuer"], notice["subject"]) for notice in notices.values() if notice["kind"] == "withdrawn"}
    return {notice["issuer"] for name, notice in notices.items()
            if notice["kind"] == "confirmed" and (notice["issuer"], name) not in gone
            and notice["subject"] in models and fits_model(order, models[notice["subject"]], notice["issuer"], at)}
