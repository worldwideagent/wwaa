"""Shared parts of the tests for WWAP Trade: the published vectors, and small records that pass the form check."""
import json
from datetime import timedelta
from pathlib import Path

import pytest

from core_support import outcome, refused, who
from wwaa.standard import trade
from wwaa.standard.encoding import digest, format_time, parse_time, raw_digest

__all__ = ["FORMS", "GROUPS", "START", "UNIT", "an_order", "cases", "confirmed", "example", "money", "new_hold",
           "outcome", "part", "refused", "stored", "time", "view", "when", "who"]

VECTORS = Path(__file__).resolve().parents[1] / "vectors" / "trade"
GROUPS = {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in sorted(VECTORS.glob("*.json"))}
START = parse_time("2027-01-01T00:00:00Z")
FORMS = {case["expected_type"]: case["record"] for case in reversed(GROUPS["forms"]["cases"])
         if case["expect"] == {"accepted": True}}
UNIT = {"asset_id": "test:credit", "exponent": 0}


def cases(group):
    return [pytest.param(case, id=case["id"]) for case in GROUPS[group]["cases"]]


def when(seconds):
    return START + timedelta(seconds=seconds)


def time(seconds):
    return format_time(when(seconds))


def money(amount, unit=UNIT):
    return {**unit, "amount": str(amount)}


def example(kind, **members):
    """The accepted example of `forms.json` with other members."""
    assert set(members) <= set(FORMS[kind]) | {"extensions", "critical_extensions"}, "a member that the record does not have"
    issued = {"issued_at": time(0)} if "issued_at" in FORMS[kind] else {}
    return {**FORMS[kind], **issued, **members}


def part(name, payee, amount, stated_by="buyer", deadline=100, *needs, silent="return", event="delivered"):
    return {"slice_id": name, "payee": who(payee), "role": "maker", "amount": str(amount), "event": event,
            "event_by": who(stated_by), "deadline": time(deadline), "if_silent": silent, "depends_on": list(needs)}


def an_order(*parts, **members):
    values = {"issuer": who("seller"), "caller": who("buyer"), "rail": "clearing", "record_keeper": who("keeper"),
              "arbiter": who("arbiter"), "decide_within_seconds": 86_400, "if_undecided": "caller",
              "object_within_seconds": 0, "confirm_by": time(10), "expires_at": time(10), "slices": list(parts),
              "price": money(sum(int(item["amount"]) for item in parts)), **members}
    if values["arbiter"] is not None and "extensions" not in values:
        values.update(extensions={"arbiter-from/1": "caller"}, critical_extensions=["arbiter-from/1"])
    return trade.check_record(example("wwap.order", **values), "wwap.order")


def new_hold(order, at="2027-01-01T00:00:00Z", **members):
    return trade.Hold(order, **{"hold_id": "hold-1", "subject": raw_digest(b"order"),
                                "acceptance_digest": raw_digest(b"acceptance"), "at": parse_time(at), **members})


def confirmed(order, **members):
    return new_hold(order, subject=digest(order), **members).confirm(when(1))


def view(hold):
    return {"state": hold.state, "slices": [list(entry.values()) for entry in hold.slices]}


def stored(state):
    """The same state machine after a visit to a database."""
    return type(state).from_dict(json.loads(json.dumps(state.to_dict())))
