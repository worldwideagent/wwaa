"""A local writer keeps its operation identities and fence across process restarts."""

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from test_protocol_invariants import TestSigner
from wwaa_core.active_state import StoredLease, WorkerLease
from wwaa_core.canonical import canonical_bytes, digest

ROOT = Path(__file__).resolve().parents[1]
TERMS = {"v": 1}
CID = digest("WWAA-TERMS-v5.3", TERMS)
OPTIONS = {"budget": 10, "grants": ["x"], "recovery_ref": "r"}


@pytest.fixture(scope="module")
def signer():
    return TestSigner()


def op(status, amount=7, provider="p"):
    return {"provider": provider, "intent_cid": "i", "status": status, "amount": amount}


def move(lease, signer, target="b"):
    state = lease.snapshot()
    bundle = lease.export(state["owner"], state["fence"], target, signer)
    key = signer.public_keys()["128f"]
    return lease.migrate(bundle, target, key, supported_terms_cid=CID)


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
import os, sys
sys.path[:0] = [{root!r}, {root!r} + "/tests"]
from test_stored_lease import StoredLease, TestSigner, move, op
path, stage = sys.argv[1:]
lease = StoredLease.open(path, "job")
lease.record("a", 0, {{"A": op("reserved")}}, {{"A": 7}}, ["sent"])
if stage != "reserve":
    lease.record("a", 0, {{"A": op("unknown")}}, {{"A": 7}}, [])
if stage == "migrate":
    move(lease, TestSigner())
if stage == "inside":
    import wwaa_core.active_state as active
    from contextlib import contextmanager

    begin = active._transaction

    @contextmanager
    def until_write(path):
        with begin(path) as db:
            yield db
            assert db.in_transaction and db.total_changes == 1
            os._exit(73)

    active._transaction = until_write
    lease.record("a", 0, {{"A": op("released")}}, {{}}, ["uncommitted"])
    raise AssertionError("the process should have stopped after UPDATE")
os._exit(73)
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
def test_abrupt_exit_preserves_only_committed_state(tmp_path, stage, status, owner):
    path = tmp_path / "leases"
    StoredLease.create(path, "job", "a", TERMS, **OPTIONS)
    result = subprocess.run(
        [sys.executable, "-c", CHILD.format(root=str(ROOT)), str(path), stage],
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        timeout=60,
        check=False,
    )
    assert result.returncode == 73
    state = StoredLease.open(path, "job").snapshot()
    assert state["operations"]["A"]["status"] == status
    assert (state["owner"], state["holds"]) == (owner, {"A": 7})
    assert state["receipts"] == ["sent"]
    assert state["fence"] == int(owner == "b")
    assert state["watermark"] == {"reserve": 1, "dropped_ack": 2, "migrate": 3, "inside": 2}[stage]


def test_independent_processes_preserve_each_others_receipts(tmp_path):
    path = tmp_path / "leases"
    handle = StoredLease.create(path, "job", "a", TERMS, **OPTIONS)
    script = """
import sys
from wwaa_core.active_state import StoredLease
lease = StoredLease.open(sys.argv[1], "job")
for i in range(10):
    lease.record("a", 0, {}, {}, [sys.argv[2] + str(i)])
"""

    def append(name):
        subprocess.run(
            [sys.executable, "-c", script, str(path), name],
            cwd=ROOT,
            check=True,
            timeout=60,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(append, ["x", "y"]))
    state = handle.snapshot()
    assert state["watermark"] == 20
    assert sorted(state["receipts"]) == [p + str(i) for p in "xy" for i in range(10)]


def test_old_handle_and_its_signed_handoff_cannot_undo_a_decision(tmp_path, signer):
    path = tmp_path / "leases"
    first = StoredLease.create(path, "job", "a", TERMS, **OPTIONS)
    other = StoredLease.open(path, "job")
    bundle = first.export("a", 0, "b", signer)
    pending = {"A": op("unknown")}
    other.record("a", 0, pending, {}, ["waiting"])
    with pytest.raises(ValueError, match="stale"):
        first.migrate(bundle, "b", signer.public_keys()["128f"], supported_terms_cid=CID)
    state = move(other, signer)
    with pytest.raises(PermissionError, match="stale"):
        first.record("a", 0, pending, {}, ["obsolete"])
    assert first.snapshot() == state
    state["operations"].clear()
    assert other.snapshot()["operations"] == pending


def test_review_and_shortfall_survive_a_restart(tmp_path, signer):
    path = tmp_path / "leases"
    first = StoredLease.create(path, "job", "a", TERMS, **OPTIONS)
    first.record("a", 0, {"A": op("reserved")}, {"A": 7}, [])
    first.record("a", 0, {"A": op("released")}, {"A": 7}, ["released"])
    review = {"A": op("review")}
    first.record("a", 0, review, {"A": 7}, ["contradiction"])
    again = StoredLease.open(path, "job")
    with pytest.raises(ValueError, match="shortfall"):
        again.record("a", 0, review, {"A": 7, "new": 1}, [])
    with pytest.raises(ValueError, match="shortfall"):
        move(again, signer)
    again.record("a", 0, review, {"A": 7}, ["investigating"])
    state = first.snapshot()
    assert state["owner"] == "a" and state["fence"] == 0 and state["watermark"] == 4
    assert state["reopened"] == ["A"]
    assert state["receipts"] == ["released", "contradiction", "investigating"]


def test_two_handles_cannot_discard_pending_work(tmp_path):
    path = tmp_path / "leases"
    first = StoredLease.create(path, "job", "a", TERMS, **OPTIONS)
    second = StoredLease.open(path, "job")
    first.record("a", 0, {"A": op("unknown")}, {}, [])
    with pytest.raises(ValueError, match="prior operation"):
        second.record("a", 0, {"B": op("reserved")}, {}, [])
    assert second.snapshot()["operations"] == {"A": op("unknown")}


def test_stored_state_is_canonical(tmp_path):
    lease = StoredLease.create(tmp_path / "leases", "job", "a", TERMS, **OPTIONS)
    assert canonical_bytes(lease.snapshot()) == canonical_bytes(
        WorkerLease("job", "a", TERMS, **OPTIONS).snapshot()
    )
