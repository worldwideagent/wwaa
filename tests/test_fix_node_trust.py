"""The client notices when a node changes its identity or its signed history."""

import json
import logging
import sqlite3
import stat
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from wwaa_client import cli, nodes, receipts, remote, worker
from wwaa_client.remote import Remote

HOST = "node.invalid"
ORIGIN = "https://" + HOST


def identity(founder="1", genesis="a"):
    return {"founder_root_pk_shake256": founder * 64, "genesis_id": genesis * 64}


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("WWAA_HOME", str(tmp_path))
    monkeypatch.delenv(nodes.FOUNDER_ENV, raising=False)
    return tmp_path


def record(home):
    return receipts.read_json(home / "nodes.json")["nodes"][HOST]


def test_first_use_is_named_and_a_change_is_refused(home, caplog):
    with caplog.at_level(logging.WARNING):
        assert nodes.accept(HOST, identity(), None) == "FIRST_USE"
    assert "1" * 64 in caplog.text and "First contact" in caplog.text
    caplog.clear()
    assert nodes.accept(HOST, identity(), None) == "FIRST_USE"
    assert not caplog.text
    before = (home / "nodes.json").read_bytes()
    with pytest.raises(nodes.IdentityChanged, match="founder identity changed"):
        nodes.accept(HOST, identity("2"), None)
    with pytest.raises(nodes.IdentityChanged, match="genesis identity changed"):
        nodes.accept(HOST, identity("1", "b"), None)
    assert (home / "nodes.json").read_bytes() == before
    assert stat.S_IMODE((home / "nodes.json").stat().st_mode) == 0o600


def test_a_pin_confirms_the_record(home):
    nodes.accept(HOST, identity(), None)
    assert nodes.accept(HOST, identity(), "1" * 64) == "PINNED"
    # The confirmation remains after the variable is gone.
    assert nodes.accept(HOST, identity(), None) == "PINNED"
    assert record(home)["source"] == "ENV"


def test_a_pin_wins_over_a_different_record_without_changing_it(home, caplog):
    nodes.accept(HOST, identity(), None)
    assert nodes.accept(HOST, identity("2"), "2" * 64) == "PINNED"
    assert "--replace" in caplog.text
    assert record(home)["founder_fp"] == "1" * 64


def test_shipped_pin_applies_to_the_first_contact(home, monkeypatch):
    monkeypatch.setitem(nodes.SHIPPED, HOST, "1" * 64)
    with pytest.raises(nodes.IdentityChanged):
        nodes.accept(HOST, identity("2"), None)
    assert nodes.accept(HOST, identity(), None) == "PINNED"
    assert record(home)["source"] == "SHIPPED"


def test_replacement_is_explicit_and_keeps_the_earlier_record(home, capsys):
    nodes.accept(HOST, identity(), None)
    assert cli.main(["trust", "--remote", ORIGIN, "--replace", "nonsense"]) == 1
    assert record(home)["founder_fp"] == "1" * 64
    assert cli.main(["trust", "--remote", ORIGIN, "--replace", "2" * 64]) == 0
    with pytest.raises(nodes.IdentityChanged):
        nodes.accept(HOST, identity(), None)
    assert nodes.accept(HOST, identity("2", "b"), None) == "PINNED"
    assert record(home)["genesis_id"] == "b" * 64
    assert record(home)["replaced"][0]["founder_fp"] == "1" * 64
    capsys.readouterr()
    assert cli.main(["trust", "--remote", ORIGIN]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["host"] == HOST and shown["record"]["source"] == "CONFIRMED"


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_local_nodes_are_not_recorded(home, host):
    assert nodes.accept(host, identity(), None) == "FIRST_USE"
    assert nodes.accept(host, identity("2"), "2" * 64) == "PINNED"
    assert not (home / "nodes.json").exists()


def test_parallel_first_contacts_agree_on_one_record(home):
    def contact(founder):
        try:
            return nodes.accept(HOST, identity(founder), None)
        except nodes.IdentityChanged:
            return "REFUSED"

    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(contact, "12" * 8))
    kept = record(home)["founder_fp"][0]
    expected = ["FIRST_USE" if f == kept else "REFUSED" for f in "12" * 8]
    assert results == expected


def test_damaged_store_is_not_replaced_silently(home):
    (home / "nodes.json").write_text('{"nodes": []}')
    with pytest.raises(ValueError, match="damaged"):
        nodes.accept(HOST, identity(), None)


def test_remote_reports_the_change_between_two_runs(monkeypatch, capsys):
    served = [identity(), identity(), identity("2")]
    monkeypatch.setattr(
        Remote, "_genesis_document", lambda self, expected=None: (served.pop(0), None)
    )
    monkeypatch.setattr(remote, "verify_genesis", lambda *_, **__: b"key")
    with Remote(ORIGIN) as node:
        node.genesis()
        assert node.trust == "FIRST_USE"
        node.trust = None
        node.current_genesis("1" * 64, now=lambda: 0)
        assert node.trust == "FIRST_USE"
    with Remote(ORIGIN) as node, pytest.raises(nodes.IdentityChanged):
        node.genesis()


def block(height=7, block_hash="c", public=True, **extra):
    return {
        "receipt_id": block_hash * 64,
        "block_hash": block_hash * 64,
        "block": {"height": height},
        "public": public,
        "payload": {"private": "text"},
        "salt": "salt",
        **extra,
    }


def test_two_signed_blocks_at_one_height_are_kept_and_refused(home):
    nodes.check_block("a" * 64, block())
    nodes.check_block("a" * 64, block())
    # Another chain has its own heights.
    nodes.check_block("b" * 64, block(block_hash="d"))
    for _ in range(2):
        with pytest.raises(nodes.ConflictingBlocks, match="height 7"):
            nodes.check_block("a" * 64, block(block_hash="d"))
    # The first block stays the reference, and both receipts are kept.
    nodes.check_block("a" * 64, block())
    with closing(sqlite3.connect(home / "checkpoints.sqlite")) as db:
        ((first, second),) = db.execute("SELECT first_receipt, receipt FROM conflicts")
    assert json.loads(first)["block_hash"] == "c" * 64
    assert json.loads(second)["block_hash"] == "d" * 64
    assert stat.S_IMODE((home / "checkpoints.sqlite").stat().st_mode) == 0o600


def test_private_opening_is_not_copied(home):
    nodes.check_block("a" * 64, block(public=False))
    with closing(sqlite3.connect(home / "checkpoints.sqlite")) as db:
        ((kept,),) = db.execute("SELECT receipt FROM blocks")
    assert "text" not in kept and "salt" not in kept


def test_old_receipts_are_dropped_but_their_hash_still_counts(home, monkeypatch):
    monkeypatch.setattr(nodes, "KEPT_RECEIPTS", 3)
    for height in range(1, 7):
        nodes.check_block("a" * 64, block(height))
    with closing(sqlite3.connect(home / "checkpoints.sqlite")) as db:
        rows = db.execute("SELECT height FROM blocks WHERE receipt IS NOT NULL")
        assert sorted(rows) == [(4,), (5,), (6,)]
    with pytest.raises(nodes.ConflictingBlocks):
        nodes.check_block("a" * 64, block(1, "d"))


def test_verified_receipts_pass_through_the_memory(monkeypatch):
    seen = []
    receipt = {
        **block(),
        "block": {"height": 7, "signing_epoch": 1},
        "kind": "SPEC_CONSULTATION",
        "timestamp": 5,
        "receipt_id": "d" * 64,
    }
    anchor = {
        "genesis_id": "a" * 64,
        "domain": HOST,
        "active_policy_epoch": 1,
        "node_delegation_cert": {
            "active_policy_epoch": 1,
            "revoked": False,
            "issued_at": 0,
            "expires_at": 10,
        },
    }
    node = SimpleNamespace(
        genesis=lambda: (anchor, b"key"),
        remember_block=lambda *args: seen.append(args),
    )
    monkeypatch.setattr(receipts, "verify_receipt", lambda *_: True)
    receipts.verify_portable(node, receipt)
    assert seen == [("a" * 64, receipt)]
    monkeypatch.setattr(receipts, "verify_receipt", lambda *_: False)
    with pytest.raises(ValueError):
        receipts.verify_portable(node, receipt)
    assert len(seen) == 1


def test_worker_result_names_the_level_of_trust(monkeypatch):
    monkeypatch.setattr(worker, "verify_portable", lambda *_, **__: None)
    receipt = {
        "receipt_id": "a",
        "kind": "SPEC_CONSULTATION",
        "payload": {
            "job_id": "f" * 48,
            "decision": "INDETERMINATE",
            "evidence": [{"worker": "e" * 64, "commitment": "c" * 64}],
            "winners": [],
            "settlement_mode": "QUORUM_FAILED_REFUNDED",
            "charged_micro_knc": 0,
        },
    }
    node = SimpleNamespace(
        trust="PINNED", call=lambda _: {"status": "REFUNDED", "receipt": receipt}
    )
    result = worker.lookup_result(node, "f" * 48, "e" * 64, "c" * 64)
    assert result["verified"] and result["trust"] == "PINNED"


def test_first_contact_cannot_weaken_a_record_confirmed_meanwhile(home, monkeypatch):
    locked = nodes._locked

    def confirmed_meanwhile():
        # The user confirms the founder after the lookup and before the write.
        monkeypatch.setattr(nodes, "_locked", locked)
        nodes.replace(HOST, "1" * 64)
        return locked()

    monkeypatch.setattr(nodes, "_locked", confirmed_meanwhile)
    assert nodes.accept(HOST, identity(), None) == "PINNED"
    assert record(home)["source"] == "CONFIRMED"
    assert record(home)["genesis_id"] == "a" * 64


def test_changed_genesis_is_named(home):
    nodes.accept(HOST, identity(), None)
    with pytest.raises(nodes.IdentityChanged) as change:
        nodes.accept(HOST, identity("1", "b"), None)
    assert "a" * 64 in str(change.value) and "b" * 64 in str(change.value)


def test_damaged_checkpoints_are_named(home):
    (home / "checkpoints.sqlite").write_bytes(b"not a database" * 100)
    with pytest.raises(ValueError, match="checkpoints.sqlite.*move it aside"):
        nodes.check_block("a" * 64, block())


def test_longest_host_name_still_gets_the_whole_message(home):
    host = ".".join(["n" * 63] * 3 + ["n" * 61])
    nodes.accept(host, identity(), None)
    with pytest.raises(nodes.IdentityChanged) as change:
        nodes.accept(host, identity("2"), None)
    assert "--replace" in cli._message(change.value)
