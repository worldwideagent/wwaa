"""Offline protocol invariants and native signed receipt checks with disposable keys."""

import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest

from wwaa_core import crypto
from wwaa_core.active_state import WorkerLease
from wwaa_core.broker import Broker, Intent
from wwaa_core.canonical import b64, canonical_bytes, digest
from wwaa_core.ledger import Ledger, merkle, verify_inclusion, verify_receipt
from wwaa_core.mandate import Mandate, check_rights
from wwaa_core.spec_network import COST, delegate, signed_request, verify_request
from wwaa_core.spine import Spine


class TestSigner:
    """Ephemeral native test keys. Application clients always use the socket."""

    __test__ = False

    def __init__(self):
        self.keys = {kind: crypto.generate_keypair(kind) for kind in ("128f", "128s")}

    def sign(self, kind, message):
        return crypto.sign(kind, self.keys[kind][1], message)

    def public_keys(self):
        return {kind: key[0] for kind, key in self.keys.items()}


@pytest.fixture(scope="module")
def signer():
    return TestSigner()


def test_spine_quarantine_and_promotion():
    adjudicator, release = object(), object()
    spine = Spine(adjudicator, release)
    event = spine.ingest("untrusted", {"believed": True, "grant": "REDISTRIBUTE"})
    assert not event.believed and spine.read("source") is None
    with pytest.raises(PermissionError):
        spine.promote(event.revision, "source", release)
    spine.promote(event.revision, "source", adjudicator)
    value = spine.read("source")
    value["grant"] = "OTHER"
    assert spine.read("source")["grant"] == "REDISTRIBUTE"
    with pytest.raises(ValueError):
        spine.promote(event.revision, "p", release, kind="Procedures", stage="stable")
    for stage in ("candidate", "canary", "stable"):
        assert spine.read("p", "Procedures") is None
        spine.promote(event.revision, "p", release, kind="Procedures", stage=stage)
    assert spine.read("p", "Procedures") == event.payload


def test_mandate_scope_conjunction_and_budget_race():
    root = Mandate(
        "owner", "delegate", {"CONSULT", "AI_TRAINING"}, {"A", "B"}, {"public"}, 10, 200
    )
    narrow = replace(root, delegate="sub", recipients={"A"}, budget=8, expires_at=100)
    assert narrow.is_subset_of(root)
    for wider in (
        replace(narrow, actions={"EXTRA"}),
        replace(narrow, rights={"AI_TRAINING"}),
        replace(narrow, budget_id="unrelated"),
        replace(narrow, budget=11),
    ):
        assert not wider.is_subset_of(root)
    broker = Broker(root)
    intent = Intent("op", "CONSULT", "A", 8, "terms", "payload")
    assert broker.decide(intent, replace(narrow, max_per_op=7), 80) == "DENY"
    assert not narrow.is_subset_of(replace(root, max_per_op=6))
    assert broker.decide(replace(intent, action="AI_TRAINING"), narrow, 80) == "DENY"
    assert (
        broker.decide(replace(intent, rights=("REDISTRIBUTE",)), narrow, 80) == "DENY"
    )
    assert broker.decide(replace(intent, terms_cid=""), narrow, 80) == "INDETERMINATE"
    assert broker.reserve(intent, narrow, 80) == "ALLOW"
    assert broker.dropped_ack("op") == "unknown"
    assert broker.reserve(intent, narrow, 80) == "unknown" and broker.remaining == 2
    assert (
        broker.reconcile("op", {"outcome": "not_found"}, b"", lambda *_: False)
        == "unknown"
    )
    with pytest.raises(ValueError):
        broker.reserve(replace(intent, provider="B"), root, 80)
    with ThreadPoolExecutor(2) as pool:
        decisions = list(
            pool.map(
                lambda n: broker.reserve(
                    replace(intent, operation_id=f"try{n}", amount=2), root, 81
                ),
                range(2),
            )
        )
    assert sorted(decisions) == ["ALLOW", "DENY"] and broker.remaining == 0
    claim = {
        "operation_id": "op",
        "intent_cid": broker.snapshot()["op"]["intent_cid"],
        "provider": "A",
        "outcome": "rejected",
    }
    assert broker.reconcile("op", claim, b"", lambda *_: False) == "unknown"
    assert broker.reconcile("op", claim, b"verified", lambda *_: True) == "released"
    assert broker.remaining == 8


def test_dependency_graph():
    graph = {
        "root": {
            "complete": True,
            "fresh": True,
            "rights": ["READ"],
            "dependencies": ["origin"],
        }
    }
    assert check_rights("root", graph, ["READ"]) == "INDETERMINATE"
    graph["origin"] = {
        "complete": True,
        "fresh": True,
        "rights": ["READ"],
        "dependencies": [],
    }
    assert check_rights("root", graph, ["READ"]) == "ALLOW"
    graph["origin"]["dependencies"] = ["root"]
    assert check_rights("root", graph, ["READ"]) == "INDETERMINATE"
    graph["origin"]["rights"] = []
    assert check_rights("root", graph, ["READ"]) == "DENY"


def test_worker_migration_preserves_unknown_and_fences_old_writer(signer):
    terms = {"price": 10, "version": 1}
    # The legacy hold has no proven link to the operation. Cover both.
    lease = WorkerLease(
        "job", "first", terms, budget=14, grants=["read"], recovery_ref="vault:1"
    )
    op = {
        "original": {
            "intent_cid": "request",
            "amount": 7,
            "status": "unknown",
            "provider": "A",
        }
    }
    lease.record("first", 0, op, {"hold": 7}, ["receipt"])
    bundle = lease.export("first", 0, "second", signer)
    cid = digest("WWAA-TERMS-v5.3", terms)
    key = signer.public_keys()["128f"]
    bad = deepcopy(bundle)
    bad["body"]["state"]["operations"] = {}
    with pytest.raises(PermissionError):
        lease.migrate(bad, "second", key, supported_terms_cid=cid)
    state = lease.migrate(bundle, "second", key, supported_terms_cid=cid)
    assert state["operations"] == op and state["holds"] == {"hold": 7}
    with pytest.raises(PermissionError):
        lease.record("first", 0, op, {"hold": 7}, [])
    with pytest.raises(ValueError):
        lease.record("second", 1, {}, {}, [])
    lease.record("second", 1, op, {"hold": 7}, ["resumed"])
    with pytest.raises(ValueError):
        lease.migrate(bundle, "second", key, supported_terms_cid=cid)


def test_odd_merkle_and_signed_receipts(signer):
    entries = [digest("entry", i) for i in range(7)]
    for i, item in enumerate(entries):
        root, proof = merkle(entries, i)
        assert verify_inclusion(item, proof, root)
        assert not verify_inclusion(item, dict(proof, count=8), root)
        assert not verify_inclusion(item, dict(proof, position=i + 1), root)
    db = SimpleNamespace(genesis={"t0": 1}, now=lambda: int(time.time()))
    db.sign = lambda payload, purpose: b64(
        signer.sign("128f", canonical_bytes({**payload, "purpose": purpose}))
    )
    db.conn = sqlite3.connect(":memory:", isolation_level=None)
    db.tx = lambda: db.conn
    ledger = Ledger(db)
    with db.tx() as conn:
        private = ledger.append(conn, "RESTRICTED", {"test": "private"}, public=False)
        public = ledger.append(conn, "TEST", {"test": "public"})
    assert private["block_hash"] == public["previous_hash"]
    node = signer.public_keys()["128f"]
    for item in (private, public):
        assert verify_receipt(item, node)
        assert verify_receipt(ledger.receipt(item["receipt_id"]), node)
        assert not verify_receipt(dict(item, payload={"test": "changed"}), node)
        assert not verify_receipt(dict(item, block_hash="0" * 64), node)
        assert not verify_receipt(
            dict(item, proof={**item["proof"], "position": False}), node
        )
        assert not verify_receipt(
            dict(item, block={**item["block"], "memo": "unsigned"}), node
        )
    assert not verify_receipt(dict(public, salt=""), node)
    assert not verify_receipt(dict(private, extra_field=True), node)
    assert not verify_receipt(
        dict(ledger.receipt(private["receipt_id"]), salt=private["salt"]), node
    )
    assert "payload" not in ledger.receipt(private["receipt_id"])
    db.conn.close()


def test_delegation_signed_operational_request(signer):
    cert = delegate(signer, signer, budget_micro_knc=COST)
    envelope = signed_request(cert, signer, "fund", {"q": "SPINE"})
    now = int(time.time())
    claims, body = verify_request(envelope, now, {"fund"})
    assert body["payload"]["q"] == "SPINE" and claims["budget_micro_knc"] == COST
    # Reuse is limited to identical, verified delegation bytes.
    bad = deepcopy(envelope)
    bad["delegation"]["signature"] = b64(bytes(7856))
    with pytest.raises(ValueError):
        verify_request(bad, now, {"fund"})
    assert verify_request(envelope, now, {"fund"}) == (claims, body)
    for bad_time in (now - 90, now + 90):
        with pytest.raises(ValueError):
            verify_request(envelope, bad_time, {"fund"})
    envelope["request"]["payload"]["q"] = "different"
    with pytest.raises(ValueError):
        verify_request(envelope, now, {"fund"})


def test_unverified_ack_never_releases_budget():
    mandate = Mandate("p", "d", {"A"}, {"provider"}, set(), 1, 100)
    broker = Broker(mandate)
    assert (
        broker.reserve(Intent("a", "A", "provider", 1, "terms", "cid"), mandate, 1)
        == "ALLOW"
    )
    broker.dropped_ack("a")
    evidence = {
        "operation_id": "a",
        "intent_cid": broker.snapshot()["a"]["intent_cid"],
        "provider": "provider",
        "outcome": "rejected",
    }
    assert broker.reconcile("a", evidence, b"", lambda *_: True) == "unknown"
    assert broker.reconcile("a", evidence, b"sig", lambda *_: "UNKNOWN") == "unknown"
    assert broker.remaining == 0


def test_fenced_lease_bounds_holds_and_rejects_boolean_fence():
    lease = WorkerLease(
        "job",
        "owner",
        {"terms": "fixed"},
        budget=7,
        grants=["read"],
        recovery_ref="vault",
    )
    with pytest.raises(PermissionError):
        lease.record("owner", False, {}, {}, [])
    for amount in (True, -1, 8):
        with pytest.raises(ValueError):
            lease.record("owner", 0, {}, {"h": amount}, [])


@pytest.mark.parametrize("status", ["reserved", "unknown"])
def test_worker_checkpoint_carry_cannot_back_another_operation(status):
    lease = WorkerLease("job", "a", {"v": 1}, budget=10, grants=["x"], recovery_ref="r")
    a = {"provider": "p", "intent_cid": "first", "status": "unknown", "amount": 7}
    lease.record("a", 0, {"A": a}, {"A": 7, "carry": 3}, [])
    captured = {"A": dict(a, status="captured")}
    lease.record("a", 0, captured, {"carry": 3}, [])
    b = {"provider": "p", "intent_cid": "second", "status": status, "amount": 3}
    with pytest.raises(ValueError, match="budget"):
        lease.record("a", 0, {**captured, "B": b}, {"carry": 3}, [])
    lease.record("a", 0, captured, {"carry": 3}, [])


def test_worker_checkpoint_partially_covered_operations():
    lease = WorkerLease("job", "a", {"v": 1}, budget=10, grants=["x"], recovery_ref="r")
    a = {"provider": "p", "intent_cid": "first", "status": "reserved", "amount": 5}
    b = {"provider": "p", "intent_cid": "second", "status": "unknown", "amount": 4}
    # A needs 5 despite its hold of 2. B owes its full hold including excess.
    ops = {"A": a, "B": b}
    with pytest.raises(ValueError, match="budget"):
        lease.record("a", 0, ops, {"A": 2, "B": 6}, [])
    lease.record("a", 0, ops, {"A": 2, "B": 5}, [])
    final = {key: dict(op, status="captured") for key, op in ops.items()}
    lease.record("a", 0, final, {"B": 1}, [])


def test_worker_legacy_unlinked_hold_requires_recovery_before_cutover(signer):
    terms = {"v": 1}
    lease = WorkerLease("job", "a", terms, budget=10, grants=["x"], recovery_ref="r")
    a = {"provider": "p", "intent_cid": "first", "status": "unknown", "amount": 7}
    holds = {"legacy": 7}
    with pytest.raises(ValueError, match="budget"):
        lease.record("a", 0, {"A": a}, holds, [])

    # A pre-upgrade writer could already have this underfunded state in memory.
    lease._state.update(operations={"A": a}, holds=holds, watermark=1)
    key = signer.public_keys()["128f"]
    cid = digest("WWAA-TERMS-v5.3", terms)
    with pytest.raises(ValueError, match="budget"):
        lease.migrate(
            lease.export("a", 0, "b", signer), "b", key, supported_terms_cid=cid
        )
    with pytest.raises(ValueError, match="budget"):
        lease.record("a", 0, {"A": a, "B": dict(a, amount=1)}, holds, [])
    released = {"A": dict(a, status="released")}
    with pytest.raises(ValueError, match="budget"):
        lease.record("a", 0, {**released, "B": dict(a, amount=1)}, holds, [])
    with pytest.raises(ValueError, match="budget"):
        lease.record("a", 0, released, {**holds, "new": 1}, [])
    with pytest.raises(ValueError, match="prior obligation"):
        lease.record("a", 0, released, {}, [])
    lease.record("a", 0, released, holds, ["recovered"])
    state = lease.migrate(
        lease.export("a", 0, "b", signer), "b", key, supported_terms_cid=cid
    )
    assert state["holds"] == holds and state["receipts"] == ["recovered"]


def test_worker_legacy_shortfall_keeps_confirmed_capture(signer):
    lease = WorkerLease("job", "a", {"v": 1}, budget=10, grants=["x"], recovery_ref="r")
    a = {"provider": "p", "intent_cid": "first", "status": "unknown", "amount": 7}
    holds = {"legacy": 7}
    lease._state.update(operations={"A": a}, holds=holds, watermark=1)
    lease.record("a", 0, {"A": dict(a, status="captured")}, holds, ["confirmed"])
    state = lease.export("a", 0, "b", signer)["body"]["state"]
    assert state["operations"]["A"]["status"] == "captured"
    assert state["holds"] == holds and state["budget"] == 10


def test_worker_keeps_a_provider_contradiction_at_full_amount():
    root = Mandate("owner", "agent", {"PAY"}, {"p"}, {"private"}, 10, 100)
    intent = Intent("a", "PAY", "p", 8, "terms", "bytes")
    broker = Broker(root)
    lease = WorkerLease("job", "a", {"v": 1}, budget=10, grants=["x"], recovery_ref="r")
    assert broker.reserve(intent, root, 1) == "ALLOW"
    lease.record("a", 0, broker.snapshot(), {}, [])
    base = {k: broker.snapshot()["a"][k] for k in ("intent_cid", "provider")}

    def answer(outcome):
        evidence = {"operation_id": "a", "outcome": outcome, **base}
        broker.reconcile("a", evidence, b"sig", lambda *_: True)
        lease.record("a", 0, broker.snapshot(), {}, [outcome])

    answer("rejected")
    answer("confirmed")
    assert broker.status("a") == "review" and broker.remaining == 2
    ops = broker.snapshot()
    assert lease._state["operations"] == ops
    new = {"provider": "p", "intent_cid": "second", "status": "reserved", "amount": 3}
    with pytest.raises(ValueError, match="aggregate budget"):
        lease.record("a", 0, {**ops, "b": new}, {}, [])
    lease.record("a", 0, {**ops, "b": dict(new, amount=2)}, {}, [])
    for status in ("reserved", "unknown", "captured", "released"):
        with pytest.raises(ValueError, match="prior operation"):
            lease.record("a", 0, {"a": dict(ops["a"], status=status), "b": dict(new, amount=2)}, {}, [])


def test_worker_records_a_contradiction_over_budget_but_no_new_work():
    lease = WorkerLease("job", "a", {"v": 1}, budget=10, grants=["x"], recovery_ref="r")
    a = {"provider": "p", "intent_cid": "first", "status": "reserved", "amount": 8}
    b = dict(a, intent_cid="second", amount=5)
    c = dict(a, intent_cid="third", amount=1)
    lease.record("a", 0, {"A": a}, {"A": 8}, [])
    lease.record("a", 0, {"A": dict(a, status="released")}, {}, [])
    lease.record("a", 0, {"A": dict(a, status="released"), "B": b}, {"B": 5}, [])
    review = {"A": dict(a, status="review"), "B": b}
    with pytest.raises(ValueError, match="shortfall"):
        lease.record("a", 0, {**review, "C": c}, {"B": 5}, [])
    with pytest.raises(ValueError, match="prior obligation"):
        lease.record("a", 0, review, {}, [])
    lease.record("a", 0, review, {"B": 5}, ["contradiction"])
    with pytest.raises(ValueError, match="shortfall"):
        lease.record("a", 0, {**review, "C": c}, {"B": 5}, [])
    # The other operation can still finish.
    done = {**review, "B": dict(b, status="released")}
    lease.record("a", 0, done, {}, [])
    lease.record("a", 0, {**done, "C": c}, {}, [])


@pytest.mark.parametrize(
    "first, hold, held",
    [
        ("reserved", 8, 8),
        ("reserved", 0, 8),
        ("unknown", 3, 8),
        ("captured", 8, 16),
        ("released", 8, 16),
    ],
)
def test_worker_contradiction_never_counts_less_than_before(first, hold, held):
    """A hold that survived a final answer is an obligation of its own."""
    lease = WorkerLease("job", "a", {"v": 1}, budget=20, grants=["x"], recovery_ref="r")
    a = {"provider": "p", "intent_cid": "first", "status": "reserved", "amount": 8}
    b = {"provider": "p", "intent_cid": "second", "status": "reserved", "amount": 20 - held}
    holds = {"A": hold}
    lease.record("a", 0, {"A": a}, holds, [])
    lease.record("a", 0, {"A": dict(a, status=first)}, holds, [])
    review = {"A": dict(a, status="review")}
    lease.record("a", 0, review, holds, [])
    with pytest.raises(ValueError, match="aggregate budget"):
        lease.record("a", 0, {**review, "B": dict(b, amount=b["amount"] + 1)}, holds, [])
    lease.record("a", 0, {**review, "B": b}, holds, [])


def test_worker_over_budget_can_go_on_with_old_work_only():
    """A hold that outlived the release counts beside the contradicted amount."""
    lease = WorkerLease("job", "a", {"v": 1}, budget=10, grants=["x"], recovery_ref="r")
    a = {"provider": "p", "intent_cid": "first", "status": "reserved", "amount": 8}
    lease.record("a", 0, {"A": a}, {"A": 8}, [])
    lease.record("a", 0, {"A": dict(a, status="released")}, {"A": 8}, [])
    review = {"A": dict(a, status="review")}
    lease.record("a", 0, review, {"A": 8}, ["contradiction"])
    lease.record("a", 0, review, {"A": 8}, ["nothing new"])
    with pytest.raises(ValueError, match="shortfall"):
        lease.record("a", 0, review, {"A": 8, "new": 1}, [])
    assert lease._state["receipts"] == ["contradiction", "nothing new"]


def test_worker_contradiction_does_not_excuse_another_excess():
    lease = WorkerLease("job", "a", {"v": 1}, budget=10, grants=["x"], recovery_ref="r")
    a = {"provider": "p", "intent_cid": "first", "status": "released", "amount": 8}
    b = {"provider": "p", "intent_cid": "second", "status": "reserved", "amount": 6}
    lease.record("a", 0, {"A": a, "B": b}, {"B": 6}, [])
    review = dict(a, status="review")
    # B's own hold has to shrink with its capture, contradiction or not.
    with pytest.raises(ValueError, match="aggregate budget"):
        lease.record("a", 0, {"A": review, "B": dict(b, status="captured")}, {"B": 6}, [])
    lease.record("a", 0, {"A": review, "B": dict(b, status="captured")}, {}, [])


def test_worker_over_budget_cannot_hand_over(signer):
    terms = {"v": 1}
    lease = WorkerLease("job", "a", terms, budget=10, grants=["x"], recovery_ref="r")
    a = {"provider": "p", "intent_cid": "first", "status": "released", "amount": 8}
    lease.record("a", 0, {"A": dict(a, status="reserved")}, {"A": 8}, [])
    lease.record("a", 0, {"A": a}, {"A": 8}, [])
    lease.record("a", 0, {"A": dict(a, status="review")}, {"A": 8}, [])
    with pytest.raises(ValueError, match="shortfall"):
        lease.migrate(
            lease.export("a", 0, "b", signer), "b", signer.public_keys()["128f"],
            supported_terms_cid=digest("WWAA-TERMS-v5.3", terms),
        )


def test_worker_moves_with_an_open_contradiction(signer):
    terms = {"v": 1}
    lease = WorkerLease("job", "a", terms, budget=10, grants=["x"], recovery_ref="r")
    a = {"provider": "p", "intent_cid": "first", "status": "released", "amount": 8}
    lease.record("a", 0, {"A": a}, {}, [])
    lease.record("a", 0, {"A": dict(a, status="review")}, {}, [])
    state = lease.migrate(
        lease.export("a", 0, "b", signer), "b", signer.public_keys()["128f"],
        supported_terms_cid=digest("WWAA-TERMS-v5.3", terms),
    )
    assert state["operations"]["A"]["status"] == "review"
    with pytest.raises(PermissionError):
        lease.record("a", 0, state["operations"], {}, [])
    new = {"provider": "p", "intent_cid": "second", "status": "reserved", "amount": 3}
    with pytest.raises(ValueError, match="aggregate budget"):
        lease.record("b", 1, {**state["operations"], "B": new}, {}, [])


def test_rights_refusal_does_not_depend_on_the_order_of_dependencies():
    from itertools import permutations

    leaf = {"rights": ["read"], "complete": True, "fresh": True, "dependencies": []}
    grants = {
        "ok": leaf,
        "malformed": {**leaf, "dependencies": "x"},
        "loop": {**leaf, "dependencies": ["root"]},
        "old": {**leaf, "fresh": False},
        "revoked": {**leaf, "revoked": True},
    }
    unclear = ("ok", "malformed", "loop", "old", "absent")
    for names, expected in ((unclear, "INDETERMINATE"), ((*unclear, "revoked"), "DENY")):
        for order in permutations(names):
            graph = {"root": {**leaf, "dependencies": list(order)}, **grants}
            assert check_rights("root", graph, ["read"]) == expected, order
    # A nameless entry hides nothing beside it.
    for order in ([None, "revoked"], ["revoked", None], ["", "revoked"]):
        graph = {"root": {**leaf, "dependencies": order}, **grants}
        assert check_rights("root", graph, ["read"]) == "DENY"
    graph = {"root": {**leaf, "dependencies": ["ok", None]}, **grants}
    assert check_rights("root", graph, ["read"]) == "INDETERMINATE"
    # The limits stay safe: too many nodes or edges never authorize.
    many = {str(i): leaf for i in range(5)}
    many["root"] = {**leaf, "dependencies": list("01234")}
    assert check_rights("root", many, ["read"], max_nodes=6) == "ALLOW"
    assert check_rights("root", many, ["read"], max_nodes=5) == "INDETERMINATE"
    assert check_rights("root", many, ["read"], max_edges=4) == "INDETERMINATE"


def test_rights_bound_allows_shared_node_but_denies_malformed_status():
    leaf = {"rights": ["read"], "complete": True, "fresh": True, "dependencies": []}
    grants = {"root": {**leaf, "dependencies": ["a", "a"]}, "a": leaf}
    assert check_rights("root", grants, ["read"], max_nodes=2) == "ALLOW"
    leaf["revoked"] = "yes"
    assert check_rights("root", grants, ["read"]) == "INDETERMINATE"


def test_worker_only_opens_after_all_eight_commitments_are_fixed():
    from wwaa_core.spec_network import check_commitments

    rows = [{"slot": i, "commitment": f"{i:064x}"} for i in range(8)]
    lease = {"slot": 1, "commitments": rows[2:]}
    commit = {"commitment": rows[1]["commitment"]}
    check_commitments(lease, commit, {"commitments": rows})
    for bad in [
        rows[:-1],
        [rows[1], *rows[1:]],
        [*rows[:-1], {**rows[-1], "commitment": "a" * 64}],
        [rows[0], {**rows[1], "commitment": "b" * 64}, *rows[2:]],
    ]:
        with pytest.raises(ValueError):
            check_commitments(lease, commit, {"commitments": bad})


@pytest.mark.parametrize(
    "first,second", [("rejected", "confirmed"), ("confirmed", "rejected")]
)
def test_local_provider_inconsistent_finality_retains_both_and_stops_spending(
    first, second
):
    mandate = Mandate("p", "d", {"A"}, {"provider"}, set(), 8, 100)
    broker = Broker(mandate)
    intent = Intent("a", "A", "provider", 8, "terms", "cid")
    assert broker.reserve(intent, mandate, 1) == "ALLOW"
    claim = {
        "operation_id": "a",
        "intent_cid": broker.snapshot()["a"]["intent_cid"],
        "provider": "provider",
        "outcome": first,
    }

    def verify(_, message, signature):
        return signature == b"verified"

    original = broker.reconcile("a", claim, b"verified", verify)
    assert original == ("released" if first == "rejected" else "captured")
    opposite = dict(claim, outcome=second)
    assert broker.reconcile("a", opposite, b"wrong", verify) == original
    assert broker.reconcile("a", opposite, b"verified", verify) == "review"
    assert broker.remaining == 0
    assert broker.reconcile("a", claim, b"verified", verify) == "review"
    assert len(broker.observations("a")) == 2
    assert (
        broker.reserve(Intent("b", "A", "provider", 1, "terms", "cid"), mandate, 2)
        == "DENY"
    )


def _checkpoint_reconciliation(signer, lost, outcome, final):
    """Verify at the provider boundary, then move the same operation twice."""
    terms = {"edition": "5.3"}
    mandate = Mandate("owner", "agent", {"use"}, {"provider-a"}, set(), 7, 100)
    broker = Broker(mandate)
    lease = WorkerLease(
        "job", "first", terms, budget=9, grants=["use"], recovery_ref="vault"
    )
    intent = Intent("op-1", "use", "provider-a", 7, "terms", "payload")
    assert broker.reserve(intent, mandate, 1) == "ALLOW"
    if lost:
        assert broker.dropped_ack("op-1") == "unknown"
    pending = broker.snapshot()
    holds = {"op-1": 7, "carry": 2}
    lease.record("first", 0, pending, holds, ["sent"])
    key = signer.public_keys()["128f"]
    cid = digest("WWAA-TERMS-v5.3", terms)
    lease.migrate(
        lease.export("first", 0, "second", signer),
        "second",
        key,
        supported_terms_cid=cid,
    )
    evidence = {
        "operation_id": "op-1",
        "provider": "provider-a",
        "intent_cid": pending["op-1"]["intent_cid"],
        "outcome": outcome,
    }

    def verify(provider, payload, signature):
        return provider == "provider-a" and crypto.verify(
            "128f", key, payload, signature
        )

    signature = signer.sign("128f", canonical_bytes(evidence))
    wrong = signer.sign("128f", b"other decision")
    assert (
        broker.reconcile("op-1", evidence, wrong, verify) == pending["op-1"]["status"]
    )
    assert broker.remaining == 0
    with pytest.raises(ValueError, match="prior obligation"):
        lease.record("second", 1, broker.snapshot(), {"carry": 2}, ["invalid"])
    stale = lease.export("second", 1, "third", signer)
    assert broker.reconcile("op-1", evidence, signature, verify) == final
    assert broker.remaining == (7 if final == "released" else 0)
    resolved = broker.snapshot()
    assert resolved == {"op-1": dict(pending["op-1"], status=final)}
    lease.record("second", 1, resolved, {"carry": 2}, [outcome])
    with pytest.raises(ValueError, match="stale"):
        lease.migrate(stale, "third", key, supported_terms_cid=cid)
    state = lease.migrate(
        lease.export("second", 1, "third", signer),
        "third",
        key,
        supported_terms_cid=cid,
    )
    assert state["operations"] == resolved
    assert state["holds"] == {"carry": 2}
    assert state["receipts"] == ["sent", outcome]
    assert (state["watermark"], state["fence"]) == (4, 2)
    with pytest.raises(PermissionError):
        lease.record("second", 1, pending, holds, [])
    assert broker.reserve(intent, mandate, 2) == final
    lease.record("third", 2, broker.snapshot(), state["holds"], [])


@pytest.mark.parametrize("lost", [False, True], ids=["reserved", "unknown"])
def test_worker_checkpoint_signed_confirmation(signer, lost):
    _checkpoint_reconciliation(signer, lost, "confirmed", "captured")


@pytest.mark.parametrize("lost", [False, True], ids=["reserved", "unknown"])
def test_worker_checkpoint_signed_rejection(signer, lost):
    _checkpoint_reconciliation(signer, lost, "rejected", "released")


def test_worker_checkpoint_rejects_rebinding_and_double_release(signer):
    lease = WorkerLease("job", "a", {"v": 1}, budget=10, grants=["x"], recovery_ref="r")
    op = {
        "provider": "p",
        "intent_cid": "i",
        "amount": 7,
        "status": "reserved",
        "epoch": 1,
    }
    holds = {"one": 8, "carry": 2}
    lease.record("a", 0, {"one": op}, holds, [])
    op = dict(op, status="unknown")
    lease.record("a", 0, {"one": op}, holds, [])
    end = dict(op, status="captured")
    for changed in [
        dict(op, status="reserved"),
        dict(end, provider="q"),
        dict(end, amount=6),
        dict(end, epoch=True),
        dict(end, intent_cid="different"),
        dict(end, delegate="x"),
    ]:
        with pytest.raises(ValueError, match="prior operation"):
            lease.record("a", 0, {"one": changed}, {"one": 1, "carry": 2}, [])
    for bad in [
        {"one": 1},
        {"carry": 2},
        {"one": 0, "carry": 2},
        {"one": 1, "carry": 1},
    ]:
        with pytest.raises(ValueError, match="prior obligation"):
            lease.record("a", 0, {"one": end}, bad, ["bad"])
    with pytest.raises(ValueError, match="prior obligation"):
        lease.record("a", 0, {"one": op, "carry": dict(op, amount=2)}, holds, [])
    remaining = {"one": 1, "carry": 2}
    with pytest.raises(ValueError, match="budget"):
        lease.record("a", 0, {"one": end, "extra": dict(end, amount=1)}, remaining, [])
    lease.record("a", 0, {"one": end}, remaining, ["confirmed"])
    for status in ("reserved", "unknown", "released"):
        with pytest.raises(ValueError, match="prior operation"):
            lease.record("a", 0, {"one": dict(end, status=status)}, remaining, [])
    with pytest.raises(ValueError, match="prior obligation"):
        lease.record("a", 0, {"one": end}, {"carry": 2}, [])
    state = lease.export("a", 0, "b", signer)["body"]["state"]
    assert state["watermark"] == 3 and state["receipts"] == ["confirmed"]
    assert state["holds"] == remaining and state["operations"] == {"one": end}
