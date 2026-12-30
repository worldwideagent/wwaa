"""Shared parts of the tests for WWAP Core: the published vectors, and the records of one small purchase."""
import json
from datetime import datetime, timedelta, timezone
from functools import cache
from hashlib import shake_256
from pathlib import Path

import pytest

from wwaa.standard import identity, records, suites
from wwaa.standard.encoding import b64, digest, format_time, raw_digest, signed_bytes
from wwaa.standard.errors import Refused

VECTORS = Path(__file__).resolve().parents[1] / "vectors" / "core"
GROUPS = {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in sorted(VECTORS.glob("*.json"))}
FAST = "slh-dsa-shake-128f"
NOW = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)
UNIT = ("urn:example:test-unit", 0)
QUESTION = b"Which wall carries the beam?"
ANSWER = b"The north wall carries it."


def cases(group):
    return [pytest.param(case, id=case["id"]) for case in GROUPS[group]["cases"]]


def named(group):
    return GROUPS[group].get("records", {})


def outcome(run):
    """What `run` returns, or the refusal in the form of a vector."""
    try:
        return run()
    except Refused as refusal:
        return {"error": refusal.code}


def refused(code, run, *arguments, **options):
    """Run it, require a refusal with this code, and return the refusal."""
    with pytest.raises(Refused) as caught:
        run(*arguments, **options)
    assert caught.value.code == code, str(caught.value)
    return caught.value


def after(seconds=0, **parts):
    return NOW + timedelta(seconds=seconds, **parts)


def at(seconds=0, **parts):
    return format_time(after(seconds, **parts))


# Signatures without cryptography. They keep the tests of the other rules fast. The vectors
# and test_core_suites.py use the real ones.

def _mark(public, message):
    return shake_256(public + message).digest(suites.SUITES[FAST].signature_bytes)


def use_marks(patch):
    """Let `suites.sign` and `suites.verify` work with a hash of the public key and the message."""
    patch.setattr(suites, "sign", lambda suite, secret, message: _mark(secret[-32:], message))
    patch.setattr(suites, "verify", lambda suite, public, message, signature: signature == _mark(public, message))
    patch.setattr(identity, "_good_signatures", identity._GoodSignatures(64))


@cache
def key(name):
    public = shake_256(name.encode()).digest(32)
    return suites.KeyPair(FAST, public, bytes(32) + public)


def attach(record, *pairs):
    """Sign with marks, whatever `suites` does at this moment."""
    message = signed_bytes(record)
    new = [{"suite": pair.suite, "key_id": identity.key_id(pair.suite, pair.public),
            "value": b64(_mark(pair.public, message))} for pair in pairs]
    return {**record, "signatures": [*record.get("signatures", ()), *new]}


def changed(record, *pairs, **members):
    """The record with other members, signed again."""
    return attach({name: value for name, value in {**record, **members}.items() if name != "signatures"}, *pairs)


# Identities

def key_objects(*names):
    return sorted((identity.key_object(key(name)) for name in names), key=lambda item: item["key_id"])


def person(name, following=None, threshold=1, keys=None, **members):
    """The first identity record of somebody. The keys are named after them unless `keys` says otherwise."""
    names = keys or [f"{name}-0"]
    record = records.build("wwap.identity", **{
        "identity": None, "sequence": "0", "previous": None, "threshold": threshold, "keys": key_objects(*names),
        "next": promise(following), "issued_at": at(days=-10), "nonce": f"nonce-{name}", **members})
    return attach(record, *(key(item) for item in names[:threshold]))


def promise(names, threshold=1):
    names = [names] if isinstance(names, str) else names
    return names and {"keys_digest": identity.key_set_digest(key_objects(*names), threshold), "threshold": threshold}


def successor(first, following, signers, **members):
    """The identity record after `first`, with the key named `following`."""
    record = records.build("wwap.identity", **{
        "identity": first["identity"] or digest(first), "sequence": str(int(first["sequence"]) + 1),
        "previous": digest(first), "threshold": 1, "keys": key_objects(following), "next": None,
        "issued_at": at(days=-1), "nonce": f"nonce-{following}", **members})
    return attach(record, *(key(name) for name in signers))


def limit(per_operation=100, total=1000, keeper=None, unit=UNIT):
    return {"asset_id": unit[0], "exponent": unit[1], "record_keeper": keeper,
            "max_per_operation": str(per_operation), "max_total": str(total)}


def delegation(first, worker, *purposes, limits=(), signers=None, sequence="0", **members):
    name = first["identity"] or digest(first)
    record = records.build("wwap.delegation", **{
        "delegation_id": f"delegation-{worker}", "identity": name, "identity_sequence": sequence,
        "key": identity.key_object(key(worker)), "purposes": sorted(purposes), "limits": list(limits),
        "not_before": at(days=-5), "expires_at": at(days=30), **members})
    return attach(record, *(key(item) for item in signers or [first["nonce"].removeprefix("nonce-") + "-0"]))


def revocation(first, *delegations, signers=None, **members):
    record = records.build("wwap.revocation", **{
        "identity": digest(first), "identity_sequence": "0", "reason": "The computer was lost",
        "delegation_ids": sorted(item["delegation_id"] for item in delegations), "effective_at": at(hours=-1),
        **members})
    return attach(record, *(key(item) for item in signers or [first["nonce"].removeprefix("nonce-") + "-0"]))


# One purchase. These records are not signed, because `exchange` compares records that were verified before.

def who(name):
    return raw_digest(name.encode())


CALLER, PROVIDER, KEEPER, SOURCE = map(who, ("caller", "provider", "keeper", "source"))


def money(amount, unit=UNIT):
    return records.money(*unit, amount)


def content(data=QUESTION):
    return {"media_type": "text/plain", "size": str(len(data)), "digest": raw_digest(data)}


def request(**members):
    return records.build("wwap.request", **{
        "request_id": "request-1", "caller": CALLER, "audience": PROVIDER, "service_id": "beams",
        "input": content(), "usage": ["read"], "payment": [], "required_profiles": ["wwap:provider/1"],
        "optional_profiles": [], "issued_at": at(), "expires_at": at(hours=1), **members})


def quote(price=100, *, number=1, terms=None, payees=None, **members):
    payees = payees or [{"identity": PROVIDER, "role": "provider", "amount": str(price)}]
    return records.build("wwap.quote", **{
        "quote_id": f"quote-{number}", "issuer": PROVIDER, "caller": CALLER, "request_digest": digest(request()),
        "service_id": "beams", "price": money(price), "rail": "prepaid" if price else "none",
        "record_keeper": PROVIDER, "selected_profiles": ["wwap:provider/1"], "issued_at": at(),
        "expires_at": at(600), "terms": {
            "rights": ["read"], "deliver_within_seconds": 60, "retain_seconds": 86400,
            "refund": "full-if-undelivered", "documents": [], "payees": payees if price else [], **(terms or {})},
        **members})


def acceptance(offer, *, number=1, **members):
    return records.build("wwap.acceptance", **{
        "operation_key": f"operation-{number}", "caller": CALLER, "audience": PROVIDER,
        "quote_digest": digest(offer), "max_total": offer["price"], "issued_at": at(),
        "expires_at": at(300), **members})


def about(accepted):
    return {"operation_key": accepted["operation_key"], "acceptance_digest": digest(accepted)}


def operation(accepted, state, *, revision=1, **members):
    return records.build("wwap.operation", **{
        **about(accepted), "operation_id": "server-1", "issuer": PROVIDER, "caller": CALLER, "state": state,
        "revision": str(revision),
        "answer_digest": who("answer") if state == "ready" else None, "receipt_digest": None, "code": None,
        "recorded_at": at(30), **members})


def receipt(accepted, charged=100, *, returned=0, still=0, previous=None, unit=UNIT, **members):
    revision = str(int(previous["revision"]) + 1) if previous else "1"
    status = "reversed" if 0 < charged == returned else "booked"
    return records.build("wwap.receipt", **{
        **about(accepted), "receipt_id": "receipt-1", "revision": revision, "issuer": PROVIDER,
        "previous": digest(previous) if previous else None, "caller": CALLER, "provider": PROVIDER,
        "answer_digest": who("answer") if charged else None, "rail": "prepaid", "charged": money(charged, unit),
        "returned": money(returned, unit), "still_chargeable": money(still, unit), "status": status,
        "payees": [{"identity": PROVIDER, "role": "provider", "amount": str(charged)}] if charged else [],
        "recorded_at": at(30), **members})


def answer(accepted, data=ANSWER, **members):
    return records.build("wwap.answer", **{
        **about(accepted), "issuer": PROVIDER, "audience": CALLER, "content": content(data), "sources": [],
        "limits": [], "issued_at": at(30), **members})


def lookup(accepted, seconds=30, **members):
    return records.build("wwap.lookup", **{
        **about(accepted), "caller": CALLER, "audience": PROVIDER, "nonce": f"lookup-{seconds}",
        "issued_at": at(seconds), **members})


def order(**members):
    """The parts of an order that matter here. Its other rules belong to WWAP Trade."""
    parts = [{"slice_id": "table", "payee": PROVIDER, "event_by": CALLER},
             {"slice_id": "wood", "payee": SOURCE, "event_by": who("witness")}]
    return {"type": "wwap.order", "version": 1, "order_id": "order-1", "issuer": PROVIDER, "caller": CALLER,
            "record_keeper": KEEPER, "arbiter": who("arbiter"), "slices": parts, "goods": content(b"One oak table"),
            **members}


def sells(order_):
    """The members of a quote that sells this order."""
    return {"extensions": {"order/1": {"order_digest": digest(order_)}}, "critical_extensions": ["order/1"]}


def close(accepted, seconds=30, **members):
    return records.build("wwap.close", **{
        **about(accepted), "caller": CALLER, "audience": PROVIDER, "nonce": f"close-{seconds}",
        "issued_at": at(seconds), **members})


def open_question(seconds=30, **members):
    return records.build("wwap.open-operations", **{
        "caller": CALLER, "audience": PROVIDER, "since": None, "after": None, "nonce": f"open-{seconds}",
        "issued_at": at(seconds), **members})


def row(name, state="accepted", still=0, **members):
    """One line of a list of open operations."""
    return {"acceptance_digest": who(name), "operation_key": name, "caller": CALLER, "provider": PROVIDER,
            "record_keeper": PROVIDER, "order_digest": None, "state": state, "still_chargeable": money(still),
            "delegation": None, **members}


def open_list(question, **members):
    return records.build("wwap.open-operations-list", **{
        "issuer": question["audience"], "caller": question["caller"], "nonce": question["nonce"],
        "identity_sequence": "0", "revocations": [], "operations": [], "other": [], "balances": [], "more": False,
        "recorded_at": question["issued_at"], **members})
