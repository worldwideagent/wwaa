"""JNY-02. Schedule stale evaluations outside the writer and inspect real durable state."""

import shutil
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from wwaa_core.canonical import canonical_bytes, digest
from wwaa_core.spine_journal import StaleRevision, StateJournal


def assert_supported(path, expected):
    # Independent oracle over durable rows, never calls the admission checker.
    with sqlite3.connect(path) as db:
        heads = dict(db.execute("SELECT name,revision FROM head"))
        assert heads == expected
        for child, parent in db.execute("SELECT child,parent FROM edge"):
            assert child not in heads.values() or parent in heads.values()


@pytest.mark.parametrize("withdraw_first", [True, False])
def test_spine_dependency_retraction(tmp_path, withdraw_first):
    key = object()
    path, cache, backup = [tmp_path / name for name in ("authority", "index", "backup")]
    a, b = [StateJournal(path, "local", key) for _ in range(2)]
    a1 = a.stage("source", "version one")
    safe = a.stage("other", 17)
    a.decide("original", a1, key)
    a.decide("independent", safe, key)
    b1 = b.stage("answer", "old", depends=[a1])
    with pytest.raises(PermissionError):
        b.decide("use", b1, object())
    a.advance(cache, 1)
    a.advance(cache, 2)
    assert b.projected(cache, "source") == ("CURRENT", a1)
    shutil.copyfile(cache, backup)
    ready, resume = Event(), Event()

    def promote():
        b.evaluate(b1)
        ready.set()
        assert resume.wait(10)
        return b.decide("use", b1, key)

    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(promote)
        assert ready.wait(10)
        if withdraw_first:
            a.decide("withdraw", a1, key, retract=True)
            assert b.projected(cache, "source") == ("UNCERTAIN", None)
            resume.set()
            with pytest.raises(StaleRevision):
                future.result(10)
        else:
            resume.set()
            assert future.result(10) == 3
            assert b.read("answer") == "old"
            c1 = b.stage("worker", "queued", depends=[b1])
            b.decide("queue", c1, key)
            assert_supported(path, {"source": a1, "other": safe, "answer": b1, "worker": c1})
            a.decide("withdraw", a1, key, retract=True)
            assert b.decide("use", b1, key) == 3  # replay returns history, no resurrection
            assert {a1, b1, c1} == set(b.history()[-1][-1])
    b = StateJournal(path, "local", key)
    assert b.read("answer") is None and b.read("worker") is None
    assert b.read("other") == 17
    assert_supported(path, {"other": safe})
    assert ("use" in [row[1] for row in b.history()]) == (not withdraw_first)
    # Negative control: a cache-only acceptance would violate the durable oracle.
    with sqlite3.connect(cache) as stale:
        assert stale.execute("SELECT revision FROM projection WHERE name='source'").fetchone() == (a1,)
    with pytest.raises(AssertionError):
        assert_supported(path, {"source": a1, "other": safe})
    with pytest.raises(StaleRevision):
        b.decide("replay", b1, key)
    a2 = a.stage("source", "corrected")
    a.decide("correct", a2, key)
    with pytest.raises(ValueError):
        b.decide("original", a2, key)
    b2 = b.stage("answer", "new", depends=[a2])
    end = b.decide("resume", b2, key)
    assert b.advance(cache, 1) == 2
    with pytest.raises(StaleRevision):
        b.advance(cache, end)
    for i in range(3, end + 1):
        b.advance(cache, i)
    assert b.projected(cache, "answer") == ("CURRENT", b2)
    shutil.copyfile(backup, cache)
    assert b.projected(cache, "answer") == ("UNCERTAIN", None)
    for i in range(3, end + 1):
        b.advance(cache, i)
    assert b.projected(cache, "source") == ("CURRENT", a2)
    assert b.read("answer") == "new"
    assert_supported(path, {"source": a2, "other": safe, "answer": b2})


def test_correction_invalidating_own_support_is_atomic(tmp_path):
    key = object()
    path = tmp_path / "local"
    j = StateJournal(path, "tenant", key)
    a = j.stage("A", 1)
    j.decide("a", a, key)
    b = j.stage("B", 2, depends=[a])
    j.decide("b", b, key)
    cycle = j.stage("A", 3, depends=[b], expected=a)
    with pytest.raises(StaleRevision):
        j.decide("cycle", cycle, key)
    with pytest.raises(PermissionError):
        StateJournal(path, "other", key)
    assert_supported(path, {"A": a, "B": b})
    correction = j.stage("A", 4, expected=a)
    j.decide("c", correction, key)
    assert_supported(path, {"A": correction})


def test_projection_requires_a_tenant_bound_prefix_including_zero(tmp_path):
    key = object()
    source, cache = tmp_path / "journal", tmp_path / "cache"
    owner = StateJournal(source, "tenant", key)
    other = StateJournal(tmp_path / "other", "other", key)
    assert owner.projected(cache, "A") == ("UNCERTAIN", None)
    assert not cache.exists()
    cache.touch()
    assert owner.projected(cache, "A") == ("UNCERTAIN", None)
    with sqlite3.connect(cache) as db:
        # The original advance(0) created the tables but left cursor empty.
        db.execute("CREATE TABLE cursor(tenant TEXT PRIMARY KEY, seq INTEGER)")
        db.execute("CREATE TABLE projection(name TEXT PRIMARY KEY, revision TEXT)")
    assert owner.projected(cache, "A") == ("UNCERTAIN", None)
    assert owner.advance(cache, 0) == 0
    assert owner.projected(cache, "A") == ("ABSENT", None)
    with pytest.raises(PermissionError):
        other.advance(cache, 0)
    with pytest.raises(PermissionError):
        other.projected(cache, "A")
    rev = owner.stage("A", "first")
    owner.decide("one", rev, key)
    assert owner.projected(cache, "A") == ("UNCERTAIN", None)
    assert owner.advance(cache, 1) == 1
    assert owner.advance(cache, 0) == 1
    assert owner.projected(cache, "A") == ("CURRENT", rev)
    with sqlite3.connect(cache) as db:
        db.execute("DELETE FROM cursor")
    assert owner.projected(cache, "A") == ("UNCERTAIN", None)
    with pytest.raises(StaleRevision):
        owner.advance(cache, 0)


@pytest.mark.parametrize("cascade", [False, True])
def test_absence_is_fenced_across_create_and_withdraw(tmp_path, cascade):
    key = object()
    path = tmp_path / "authority"
    a, b = [StateJournal(path, "tenant", key) for _ in range(2)]
    staged = b.stage("K", "pending")
    safe = b.stage("independent", "payload")
    b.evaluate(staged)
    parent = a.stage("source", "active")
    a.decide("publish", parent, key)
    other = a.stage("K", "intervening", depends=[parent])
    a.decide("other", other, key)
    with pytest.raises(StaleRevision):
        b.stage("K", "premature")
    a.decide("withdraw", parent if cascade else other, key, retract=True)
    b = StateJournal(path, "tenant", key)
    assert b.read_head("K") is None
    before = b.history()
    with pytest.raises(StaleRevision):
        b.evaluate(staged)
    with pytest.raises(StaleRevision):
        b.decide("stale", staged, key)
    with pytest.raises(StaleRevision):
        b.stage("K", "correction", expected=other)
    assert b.history() == before
    assert b.decide("safe", safe, key) == 4
    fresh = a.stage("K", "pending")
    assert fresh != staged
    assert b.stage("K", "pending") == fresh
    assert a.decide("current", fresh, key) == 5
    assert b.decide("other", other, key) == 2
    assert b.read_head("K") == (fresh, "pending")
    expected = {"K": fresh, "independent": safe}
    if not cascade:
        expected["source"] = parent
    assert_supported(path, expected)


def test_identical_payload_after_retraction_never_reactivates_old_dependents(tmp_path):
    key = object()
    path = tmp_path / "journal"
    j = StateJournal(path, "tenant", key)
    rev = j.stage("A", None)
    j.decide("create", rev, key)
    assert j.read_head("A") == (rev, None)
    assert j.read_head("absent") is None
    assert j.read("A") is j.read("absent") is None
    answer = j.stage("answer", "prior", depends=[rev])
    j.decide("answer", answer, key)
    j.decide("withdraw", rev, key, retract=True)
    second = j.stage("A", None)
    assert rev != second
    j.decide("fresh", second, key)
    assert j.decide("create", rev, key) == 1
    assert j.read_head("A") == (second, None)
    with pytest.raises(StaleRevision):
        j.stage("dependent", "old support", depends=[rev])
    correction = j.stage("A", "known", expected=second)
    j.decide("correct", correction, key)
    assert_supported(path, {"A": correction})


def test_upgrade_preserves_history_but_requires_restaging_ambiguous_absence(tmp_path):
    key = object()
    path = tmp_path / "journal"
    j = StateJournal(path, "tenant", key)
    retired = j.stage("K", "previous")
    j.decide("previous", retired, key)
    j.decide("withdraw", retired, key, retract=True)
    current = j.stage("live", "current")
    j.decide("current", current, key)
    before = j.history()
    # Existing candidate bodies carried only the literal expected revision.
    with sqlite3.connect(path) as db:
        def legacy(name, expected):
            body = {"name": name, "payload": 3, "parents": [], "expected": expected}
            token = digest("spine.state.candidate", ["tenant", body])
            db.execute("INSERT INTO revision VALUES(?,?,?)", (token, name, canonical_bytes(body)))
            return token

        ambiguous = legacy("K", None)
        first = legacy("unused", None)
        exact = legacy("live", current)
    reopened = StateJournal(path, "tenant", key)
    assert reopened.decide("current", current, key) == 3
    with pytest.raises(StaleRevision):
        reopened.decide("ambiguous", ambiguous, key)
    assert reopened.history() == before
    assert reopened.decide("first", first, key) == 4
    assert reopened.decide("replace", exact, key) == 5
    restaged = reopened.stage("K", 3)
    assert restaged != ambiguous
    assert reopened.decide("restaged", restaged, key) == 6
    assert_supported(path, {"K": restaged, "unused": first, "live": exact})
