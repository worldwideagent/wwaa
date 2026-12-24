"""Outside claims stay evidence, and State falls when its evidence is withdrawn."""

import sqlite3
import warnings
from concurrent.futures import ThreadPoolExecutor

import pytest

from wwaa_core import spine_journal
from wwaa_core.canonical import canonical_bytes, digest
from wwaa_core.spine import Spine
from wwaa_core.spine_journal import StaleRevision, StateJournal


@pytest.fixture
def key():
    return object()


@pytest.fixture
def journal(tmp_path, key):
    return StateJournal(tmp_path / "journal", "tenant", key)


def test_withdrawn_source_takes_down_all_state_built_on_it(journal, tmp_path, key):
    cache = tmp_path / "cache"
    claim = journal.observe("https://peer.invalid", {"boil": 100})
    other = journal.observe("https://second.invalid", {"boil": 100})
    assert journal.read("recipe") is None  # Observing approves nothing.
    recipe = journal.stage("recipe", "boil", evidence=[claim, other])
    journal.decide("approve", recipe, key)
    menu = journal.stage("menu", "soup", depends=[recipe])
    journal.decide("publish", menu, key)
    safe = journal.stage("note", 1, evidence=[other])
    journal.decide("note", safe, key)
    pending = journal.stage("late", 1, evidence=[claim])
    assert {row[1] for row in journal.evidence(recipe)} == {
        "https://peer.invalid",
        "https://second.invalid",
    }
    with pytest.raises(PermissionError):
        journal.withdraw_evidence("withdraw", claim, "corrected", object())
    seq = journal.withdraw_evidence("withdraw", claim, "source corrected itself", key)
    assert seq == 4 and journal.history()[-1] == (
        4, "withdraw", claim, "withdraw_evidence", sorted([recipe, menu]),
    )  # fmt: skip
    assert journal.read("recipe") is None and journal.read("menu") is None
    assert journal.read("note") == 1
    # A retry returns the first result, and the operation name is bound to it.
    assert journal.withdraw_evidence("withdraw", claim, "source corrected itself", key) == 4
    with pytest.raises(ValueError, match="reused"):
        journal.withdraw_evidence("withdraw", claim, "another reason", key)
    with pytest.raises(StaleRevision):
        journal.withdraw_evidence("again", claim, "twice", key)
    with pytest.raises(StaleRevision, match="evidence"):
        journal.evaluate(pending)
    with pytest.raises(StaleRevision, match="evidence"):
        journal.decide("late", pending, key)
    with pytest.raises(StaleRevision, match="evidence"):
        journal.stage("recipe", "boil", evidence=[claim])
    notices = {row[0]: row[3] for row in journal.evidence(recipe)}
    assert notices == {claim: "source corrected itself", other: None}
    for number in range(1, seq + 1):
        journal.advance(cache, number)
    assert journal.projected(cache, "recipe") == ("ABSENT", None)
    assert journal.projected(cache, "note") == ("CURRENT", safe)


def test_a_repeated_claim_is_one_episode_until_it_is_withdrawn(journal, key):
    first = journal.observe("peer", [1])
    assert journal.observe("peer", [1]) == first
    assert len({first, journal.observe("peer", [2]), journal.observe("other", [1])}) == 3
    journal.withdraw_evidence("w", first, "wrong", key)
    again = journal.observe("peer", [1])
    assert again != first and journal.observe("peer", [1]) == again
    for bad in ("", None, 3):
        with pytest.raises(ValueError):
            journal.observe(bad, 1)


def test_unknown_evidence_is_refused_before_and_after_the_upgrade(journal, key):
    with pytest.raises(StaleRevision):
        journal.stage("a", 1, evidence=["0" * 64])
    with pytest.raises(StaleRevision):
        journal.withdraw_evidence("w", "0" * 64, "why", key)
    episode = journal.observe("peer", 1)
    with pytest.raises(StaleRevision):
        journal.stage("a", 1, evidence=["0" * 64])
    with pytest.raises(StaleRevision):  # Evidence is not State.
        journal.stage("a", 1, depends=[episode])
    with pytest.raises(ValueError):
        journal.stage("a", 1, evidence=[episode, episode])


def test_existing_files_and_identities_stay_the_same_without_evidence(journal, key):
    revision = journal.stage("fact", "good")
    body = {"name": "fact", "payload": "good", "parents": [], "expected": None}
    assert revision == digest("spine.state.candidate", ["tenant", body])
    journal.decide("one", revision, key)
    with sqlite3.connect(journal.path) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert tables == {"domain", "revision", "edge", "head", "decision"}
        assert db.execute("PRAGMA user_version").fetchone() == (0,)
    before = journal.history()
    journal.observe("peer", 1)
    assert journal.history() == before and journal.read("fact") == "good"


def test_writers_that_ignore_evidence_cannot_decide(journal, tmp_path, key):
    episode = journal.observe("peer", 1)
    revision = journal.stage("fact", 1, evidence=[episode])
    # The statement of the earlier release.
    old = "INSERT INTO decision(op,fingerprint,revision,action,withdrawn) VALUES(?,?,?,?,?)"
    with sqlite3.connect(journal.path) as db, pytest.raises(sqlite3.IntegrityError, match="upgrade"):
        db.execute(old, ("op", "f", revision, "promote", b"[]"))
    assert journal.history() == []
    assert journal.decide("op", revision, key) == 1
    with sqlite3.connect(journal.path) as db:
        db.execute("PRAGMA user_version=3")
    with pytest.raises(ValueError, match="newer SDK"):
        StateJournal(journal.path, "tenant", key)
    with pytest.raises(ValueError, match="newer SDK"):
        journal.observe("peer", 2)


def test_promotion_and_withdrawal_at_the_same_time_never_leave_unsupported_state(tmp_path, key):
    for round_number in range(6):
        path = tmp_path / f"journal-{round_number}"
        writers = [StateJournal(path, "tenant", key) for _ in range(2)]
        episode = writers[0].observe("peer", 1)
        revision = writers[0].stage("fact", 1, evidence=[episode])

        def promote(journal=writers[0], revision=revision):
            try:
                journal.decide("promote", revision, key)
            except StaleRevision:
                pass

        with ThreadPoolExecutor(2) as pool:
            done = pool.submit(promote)
            pool.submit(writers[1].withdraw_evidence, "w", episode, "wrong", key).result(10)
            done.result(10)
        assert writers[0].read_head("fact") is None


def test_a_failed_withdrawal_changes_nothing(journal, key, monkeypatch):
    episode = journal.observe("peer", 1)
    revision = journal.stage("fact", 1, evidence=[episode])
    journal.decide("promote", revision, key)

    def crash(*_):
        raise RuntimeError("stopped")

    with monkeypatch.context() as patch:
        patch.setattr(journal, "_record", crash)
        with pytest.raises(RuntimeError):
            journal.withdraw_evidence("w", episode, "wrong", key)
    assert journal.read_head("fact") == (revision, 1)
    assert journal.withdraw_evidence("w", episode, "wrong", key) == 2


def test_journal_commits_survive_a_power_cut(tmp_path):
    with spine_journal.connection(tmp_path / "file", write=True) as db:
        assert db.execute("PRAGMA synchronous").fetchone() == (3,)
        assert db.execute("PRAGMA fullfsync").fetchone() == (1,)


@pytest.fixture
def spine():
    return Spine("adjudicator", "releaser")


def test_two_promotions_from_one_head_cannot_both_win(spine):
    rows = [spine.ingest("s", {"rate": n}).revision for n in (1, 2, 3)]
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        spine.promote(rows[0], "rate", "adjudicator", expected=None)
        spine.promote(rows[1], "rate", "adjudicator", expected=rows[0])
    with pytest.raises(StaleRevision):
        spine.promote(rows[2], "rate", "adjudicator", expected=rows[0])
    assert spine.read("rate") == {"rate": 2} and spine.head("rate") == rows[1]
    with pytest.warns(DeprecationWarning, match="expected="):
        spine.promote(rows[2], "rate", "adjudicator")
    assert len(spine.history) == 3


def test_state_can_be_retracted(spine):
    row = spine.ingest("s", 1).revision
    spine.promote(row, "fact", "adjudicator")
    with pytest.raises(PermissionError):
        spine.retract(row, "releaser")
    spine.retract(row, "adjudicator")
    assert spine.read("fact") is None and spine.head("fact") is None
    assert [entry["stage"] for entry in spine.history] == ["approved", "retracted"]
    with pytest.raises(StaleRevision):
        spine.retract(row, "adjudicator")


def test_procedure_can_return_to_an_earlier_stable_revision(spine):
    versions = [spine.ingest("s", n).revision for n in (1, 2, 3)]
    for before, row in zip((None, versions[0]), versions, strict=False):
        for stage in ("candidate", "canary", "stable"):
            spine.promote(
                row, "deploy", "releaser", kind="Procedures", stage=stage, expected=before
            )
    spine.promote(versions[2], "deploy", "releaser", kind="Procedures", stage="candidate")
    with pytest.raises(PermissionError):
        spine.rollback("deploy", versions[0], "adjudicator")
    for never_stable in (versions[1], versions[2], "0" * 64):
        with pytest.raises(ValueError):
            spine.rollback("deploy", never_stable, "releaser")
    spine.rollback("deploy", versions[0], "releaser")
    assert spine.read("deploy", "Procedures") == 1
    assert spine.history[-1]["stage"] == "rolled_back"
    spine.rollback("deploy", versions[1], "releaser")
    assert spine.read("deploy", "Procedures") == 2


def test_old_evidence_body_is_canonical(journal):
    episode = journal.observe("peer", {"b": 1, "a": 2})
    with sqlite3.connect(journal.path) as db:
        content = db.execute("SELECT content FROM episode WHERE episode=?", (episode,)).fetchone()
    assert content == (canonical_bytes({"a": 2, "b": 1}),)
