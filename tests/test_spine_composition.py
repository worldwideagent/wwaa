"""JNY-02. Schedule stale evaluations outside the writer and inspect real durable state."""

import shutil
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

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
