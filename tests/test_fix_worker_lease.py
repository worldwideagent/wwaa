"""A dispute at one provider blocks nothing else, and a restart keeps the fence."""

import os
import signal
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from test_protocol_invariants import TestSigner

from wwaa_core.active_state import StoredLease, WorkerLease
from wwaa_core.broker import Broker, Intent
from wwaa_core.canonical import canonical_bytes, digest, unb64
from wwaa_core.mandate import Mandate

ROOT = Path(__file__).resolve().parents[1]
TERMS = {"v": 1}
CID = digest("WWAA-TERMS-v5.3", TERMS)
OPTIONS = {"budget": 10, "grants": ["x"], "recovery_ref": "r"}


@pytest.fixture(scope="module")
def signer():
    return TestSigner()


@pytest.fixture(params=["memory", "stored"])
def lease(request, tmp_path):
    if request.param == "memory":
        return WorkerLease("job", "a", TERMS, **OPTIONS)
    return StoredLease.create(tmp_path / "leases", "job", "a", TERMS, **OPTIONS)


def op(status, amount=7, provider="p"):
    return {"provider": provider, "intent_cid": "i", "status": status, "amount": amount}


def signed(name):
    return [(name.encode() + b" confirmed", b"s1"), (name.encode() + b" rejected", b"s2")]


def move(lease, signer, target="b"):
    state = lease.snapshot()
    bundle = lease.export(state["owner"], state["fence"], target, signer)
    key = signer.public_keys()["128f"]
    return lease.migrate(bundle, target, key, supported_terms_cid=CID)


def test_dispute_travels_with_both_results_beside_healthy_work(lease, signer):
    mandate = Mandate("p", "d", {"A"}, {"one", "two"}, set(), 10, 100)
    broker = Broker(mandate)
    for name, provider, amount in (("x", "one", 7), ("y", "two", 3)):
        intent = Intent(name, "A", provider, amount, "terms", "cid")
        assert broker.reserve(intent, mandate, 1) == "ALLOW"
    lease.record("a", 0, broker.snapshot(), {"x": 7}, [])
    claim = {
        "operation_id": "x",
        "intent_cid": broker.snapshot()["x"]["intent_cid"],
        "provider": "one",
    }
    with pytest.warns(DeprecationWarning):
        for outcome in ("confirmed", "rejected"):
            broker.reconcile("x", dict(claim, outcome=outcome), b"ok", lambda *_: True)
    operations = broker.snapshot()
    assert (operations["x"]["status"], operations["y"]["status"]) == ("review", "reserved")
    with pytest.raises(ValueError, match="broker.observations"):
        lease.record("a", 0, operations, {"x": 7}, [])
    evidence = {"x": broker.observations("x")}
    lease.record("a", 0, operations, {"x": 7}, ["dispute"], disputes=evidence)
    state = move(lease, signer)
    kept = state["disputes"]["x"]
    assert kept["from"] == "reserved"
    assert [unb64(row["payload"]) for row in kept["observations"]] == [
        payload for payload, _ in broker.observations("x")
    ]
    # Later checkpoints keep the evidence without passing it again.
    operations["y"]["status"] = "captured"
    lease.record("b", 1, operations, {"x": 7}, [])
    assert lease.snapshot()["disputes"] == state["disputes"]


def test_review_is_final_and_keeps_the_money_encumbered(lease):
    lease.record("a", 0, {"A": op("unknown")}, {"A": 7}, [])
    review = {"A": op("review")}
    with pytest.raises(ValueError, match="prior obligation"):
        lease.record("a", 0, review, {}, [], disputes={"A": signed("A")})
    lease.record("a", 0, review, {"A": 7}, [], disputes={"A": signed("A")})
    for status in ("captured", "released", "unknown", "reserved"):
        with pytest.raises(ValueError, match="altered"):
            lease.record("a", 0, {"A": op(status)}, {"A": 7}, [])
    with pytest.raises(ValueError, match="budget"):
        lease.record("a", 0, {**review, "B": op("reserved", 4)}, {"A": 7}, [])
    lease.record("a", 0, {**review, "B": op("reserved", 3)}, {"A": 7}, [])
    with pytest.raises(ValueError, match="dispute was altered"):
        lease.record(
            "a", 0, {**review, "B": op("reserved", 3)}, {"A": 7}, [],
            disputes={"A": signed("other")},
        )  # fmt: skip


@pytest.mark.parametrize(
    "evidence",
    [None, {}, {"A": signed("A")[:1]}, {"A": signed("A")[:1] * 2}, {"A": [(b"x", b"")] * 2}],
)
def test_a_dispute_needs_two_different_signed_results(lease, evidence):
    with pytest.raises(ValueError):
        lease.record("a", 0, {"A": op("review")}, {}, [], disputes=evidence)
    with pytest.raises(ValueError, match="not under review"):
        lease.record("a", 0, {"A": op("unknown")}, {}, [], disputes={"A": signed("A")})


def test_a_withdrawn_release_neither_blocks_the_checkpoint_nor_the_cutover(lease, signer):
    lease.record("a", 0, {"A": op("unknown")}, {"A": 7}, [])
    lease.record("a", 0, {"A": op("released")}, {}, [])
    reused = {"A": op("released"), "B": op("captured", 10, "q")}
    lease.record("a", 0, reused, {}, [])
    disputed = {**reused, "A": op("review")}
    with pytest.raises(ValueError, match="budget"):
        lease.record("a", 0, disputed, {"extra": 1}, [], disputes={"A": signed("A")})
    lease.record("a", 0, disputed, {}, [], disputes={"A": signed("A")})
    state = move(lease, signer)
    assert state["disputes"]["A"]["from"] == "released"
    with pytest.raises(ValueError, match="shortfall"):
        lease.record("b", 1, {**disputed, "C": op("reserved", 1)}, {}, [])
    lease.record("b", 1, disputed, {}, ["still works"])


def test_new_work_beside_a_dispute_needs_free_budget(lease, signer):
    lease.record("a", 0, {"A": op("released")}, {}, [])
    disputed = {"A": op("review")}
    lease.record("a", 0, disputed, {}, [], disputes={"A": signed("A")})
    move(lease, signer)
    with pytest.raises(ValueError, match="budget"):
        lease.record("b", 1, {**disputed, "B": op("reserved", 4)}, {}, [])
    lease.record("b", 1, {**disputed, "B": op("reserved", 3)}, {}, [])


def test_captured_operation_under_review_keeps_its_residual_hold(lease):
    lease.record("a", 0, {"A": op("unknown", 5)}, {"A": 8}, [])
    lease.record("a", 0, {"A": op("captured", 5)}, {"A": 3}, [])
    disputed = {"A": op("review", 5)}
    lease.record("a", 0, disputed, {"A": 3}, [], disputes={"A": signed("A")})
    with pytest.raises(ValueError, match="budget"):
        lease.record("a", 0, {**disputed, "B": op("reserved", 3)}, {"A": 3}, [])
    lease.record("a", 0, {**disputed, "B": op("reserved", 2)}, {"A": 3}, [])


def test_state_without_a_dispute_keeps_its_published_fields(lease):
    lease.record("a", 0, {"A": op("unknown")}, {"A": 7}, ["r"])
    assert set(lease.snapshot()) == set(
        """profile job_id owner terms grants recovery_ref budget fence watermark
        operations holds receipts""".split()
    )


def test_late_hold_reduction_explains_the_rule(lease):
    lease.record("a", 0, {"A": op("unknown")}, {"A": 7}, [])
    lease.record("a", 0, {"A": op("released")}, {"A": 7}, [])
    with pytest.raises(ValueError, match="only in the checkpoint that first records"):
        lease.record("a", 0, {"A": op("released")}, {}, [])


def test_restart_keeps_the_fence_the_operations_and_the_budget(tmp_path, signer):
    path = tmp_path / "leases"
    StoredLease.create(path, "job", "a", TERMS, **OPTIONS)
    with pytest.raises(ValueError, match="already has a lease"):
        StoredLease.create(path, "job", "a", TERMS, **OPTIONS)
    pending = {"A": op("unknown")}
    StoredLease.open(path, "job").record("a", 0, pending, {"A": 7}, [])
    move(StoredLease.open(path, "job"), signer)
    lease = StoredLease.open(path, "job")
    with pytest.raises(PermissionError, match="stale"):
        lease.record("a", 0, pending, {"A": 7}, [])
    with pytest.raises(ValueError, match="budget"):
        lease.record("b", 1, {**pending, "B": op("reserved")}, {"A": 7}, [])
    state = lease.snapshot()
    assert (state["owner"], state["fence"], state["operations"]) == ("b", 1, pending)
    StoredLease.create(path, "second", "a", TERMS, **OPTIONS)
    assert lease.snapshot() == state
    with pytest.raises(ValueError, match="no lease"):
        StoredLease.open(path, "third")
    with pytest.raises(FileNotFoundError):
        StoredLease.open(tmp_path / "missing", "job")
    assert not (tmp_path / "missing").exists()


CHILD = """
import os, signal, sys
sys.path[:0] = [{root!r}, {root!r} + "/tests"]
from test_fix_worker_lease import StoredLease, TestSigner, move, op
path, stage = sys.argv[1:]
lease = StoredLease.open(path, "job")
lease.record("a", 0, {{"A": op("reserved")}}, {{"A": 7}}, ["sent"])
if stage != "reserve":
    lease.record("a", 0, {{"A": op("unknown")}}, {{"A": 7}}, [])
if stage == "migrate":
    move(lease, TestSigner())
if stage == "inside":
    with lease._authority():
        lease._state["operations"] = {{}}
        os.kill(os.getpid(), signal.SIGKILL)
os.kill(os.getpid(), signal.SIGKILL)
"""


@pytest.mark.parametrize(
    "stage,status,owner",
    [
        ("reserve", "reserved", "a"),
        ("dropped_ack", "unknown", "a"),
        ("migrate", "unknown", "b"),
        ("inside", "unknown", "a"),
    ],
)
def test_killed_process_loses_no_committed_state(tmp_path, stage, status, owner):
    path = tmp_path / "leases"
    StoredLease.create(path, "job", "a", TERMS, **OPTIONS)
    result = subprocess.run(
        [sys.executable, "-c", CHILD.format(root=str(ROOT)), str(path), stage],
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        timeout=60,
        check=False,
    )
    assert result.returncode == -signal.SIGKILL
    state = StoredLease.open(path, "job").snapshot()
    assert state["operations"]["A"]["status"] == status
    assert (state["owner"], state["holds"]) == (owner, {"A": 7})


def test_two_processes_cannot_both_use_the_last_budget(tmp_path):
    path = tmp_path / "leases"
    StoredLease.create(path, "job", "a", TERMS, **OPTIONS)
    leases = [StoredLease.open(path, "job") for _ in range(2)]

    def reserve(index):
        try:
            leases[index].record("a", 0, {f"op{index}": op("reserved")}, {}, [])
        except ValueError:
            return 0
        return 1

    with ThreadPoolExecutor(2) as pool:
        assert sum(pool.map(reserve, range(2))) == 1


def test_stored_state_is_canonical(tmp_path):
    lease = StoredLease.create(tmp_path / "leases", "job", "a", TERMS, **OPTIONS)
    assert canonical_bytes(lease.snapshot()) == canonical_bytes(
        WorkerLease("job", "a", TERMS, **OPTIONS).snapshot()
    )
