"""The host object that Vouch and Ledger need."""

import re
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from wwaa_core.book import LocalBook
from wwaa_core.ledger import Ledger
from wwaa_core.liquidity_book import read_book
from wwaa_core.vouch import MICRO, Vouch


def test_a_wrong_host_is_named_at_construction(tmp_path):
    raw = sqlite3.connect(":memory:")
    for host in (str(tmp_path / "book.db"), raw):
        for owner in (Vouch, Ledger):
            with pytest.raises(TypeError, match="genesis.*LocalBook"):
                owner(host)
    partial = SimpleNamespace(genesis={"t0": 1}, conn=raw, tx=None)
    with pytest.raises(TypeError, match="has no now"):
        Vouch(partial)
    partial.now = lambda: 1
    with pytest.raises(TypeError, match="row_factory"):
        Vouch(partial)
    raw.close()


def test_ledger_names_a_missing_signer_before_it_writes(tmp_path):
    with LocalBook(tmp_path / "book.db") as book:
        ledger = Ledger(book)
        with pytest.raises(TypeError, match="Ledger.append.*sign"), book.tx() as conn:
            ledger.append(conn, "JOB", {})
        assert len(ledger.blocks()) == 1


def test_newcomer_path(tmp_path):
    path = tmp_path / "book.db"
    with LocalBook(path, clock=lambda: 1000) as book:
        assert book.faucet("buyer", 5 * MICRO, "gift") == book.faucet(
            "buyer", 5 * MICRO, "gift"
        )
        book.faucet("buyer", MICRO)
        with book.tx() as conn:
            book.vouch.open_hold(conn, "order", "buyer", "seller", MICRO, 1600)
            assert book.vouch.balance("buyer")["shares"] > 0
    with LocalBook(path, clock=lambda: 1300) as book:
        assert book.genesis == {"t0": 1000}
        shares = Vouch(book)
        with book.tx() as conn:
            assert shares.settle(conn, "order")["coverage"] == "FULL"
        with pytest.raises(RuntimeError), book.tx() as conn:
            book.vouch.transfer(conn, "buyer", "seller", MICRO, "lost")
            raise RuntimeError("before commit")
        assert book.vouch.balance("seller")["micro_knc"] == MICRO
    cut = read_book(path, genesis_stamp=1000, operating=["buyer", "seller"])
    assert cut["stop_reasons"] == []


def test_genesis_cannot_change_or_be_guessed(tmp_path):
    path = tmp_path / "book.db"
    LocalBook(path, genesis={"t0": 7}).close()
    with pytest.raises(ValueError, match="different genesis"):
        LocalBook(path, genesis={"t0": 8})
    LocalBook(path, genesis={"t0": 7}).close()
    with sqlite3.connect(path) as raw:
        raw.execute("DROP TABLE local_book")
    with pytest.raises(ValueError, match="another host"):
        LocalBook(path)
    LocalBook(path, genesis={"t0": 7}).close()


def test_documented_example_runs(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    text = (root / "ECONOMIC-COMPOSITION.md").read_text()
    (example,) = re.findall(r"```python\n(.*?)```", text, re.S)
    monkeypatch.chdir(tmp_path)
    exec(compile(example, "ECONOMIC-COMPOSITION.md", "exec"), {})
    assert (tmp_path / "book.db").exists()
