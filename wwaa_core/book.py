"""What Vouch and Ledger need from the program that hosts them, and a small local host.

A host owns the SQLite connection, the transactions, the clock and, for Ledger,
the signing key. BookHost lists the members. LocalBook is a complete host for
tests, examples and one-machine experiments. Its credits have no value.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import time
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager, contextmanager
from typing import Any, Protocol

from .canonical import canonical_bytes


class BookHost(Protocol):
    """The members that Vouch uses.

    genesis: a mapping with t0, the integer second at which the book starts.
        It must stay the same for the life of the file.
    conn: the open connection, with row_factory set to sqlite3.Row.
    tx(): a context manager that yields conn inside one write transaction,
        commits on success and rolls back on an exception. Use BEGIN IMMEDIATE.
    now(): the current time in whole seconds. It must come from a clock the
        host trusts. A wrong reading decays every balance for good.
    """

    genesis: Mapping[str, Any]
    conn: sqlite3.Connection

    def tx(self) -> AbstractContextManager[sqlite3.Connection]: ...

    def now(self) -> int: ...


class SigningBookHost(BookHost, Protocol):
    """Ledger.append also needs sign.

    sign(payload, purpose) returns the unpadded base64url signature over
    canonical_bytes({**payload, "purpose": purpose}).
    """

    def sign(self, payload: dict, purpose: str) -> str: ...


def require_host(db, owner: str, *members: str) -> None:
    """Name what is missing instead of failing later with an unrelated error."""
    missing = [name for name in members if not hasattr(db, name)]
    if missing:
        raise TypeError(
            f"{owner} needs a book host, and {type(db).__name__} has no "
            f"{', '.join(missing)}. For local use pass "
            "wwaa_core.book.LocalBook(path). BookHost lists every member"
        )


def add_table(conn: sqlite3.Connection, statement: str) -> None:
    """Create a table that files of earlier SDKs lack.

    Balances and receipts are readable without it, so a read-only connection
    goes on when it cannot create the table.
    """
    try:
        conn.execute(statement)
    except sqlite3.OperationalError as error:
        if error.sqlite_errorcode & 0xFF != sqlite3.SQLITE_READONLY:
            raise


class LocalBook:
    """One SQLite file with a VOUCH book, for tests and local experiments.

    with LocalBook("book.db") as book:
        book.faucet("buyer", 5_000_000)
        with book.tx() as conn:
            book.vouch.transfer(conn, "buyer", "seller", 1_000_000, "order-1")
    """

    def __init__(
        self,
        path,
        *,
        clock: Callable[[], float] = time.time,
        genesis: Mapping[str, Any] | None = None,
        sign: Callable[[dict, str], str] | None = None,
        max_step_seconds: int | None = None,
    ):
        from .vouch import Vouch

        self.clock = clock
        if sign is not None:
            self.sign = sign
        self.conn = sqlite3.connect(path, isolation_level=None, timeout=5)
        try:
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA foreign_keys=ON")
            # A receipt leaves right after the commit. EXTRA also syncs the folder
            # after the rollback journal is removed. With FULL, a power loss can
            # take the last commit back.
            self.conn.execute("PRAGMA synchronous=EXTRA")
            if self.conn.execute("PRAGMA synchronous").fetchone()[0] != 3:
                raise ValueError("this SQLite cannot keep a commit through a power loss")
            self.genesis = self._genesis(genesis)
            self.vouch = Vouch(self, max_step_seconds=max_step_seconds)
        except BaseException:
            self.conn.close()
            raise

    def _genesis(self, given):
        """Save the start of the book once, because it can never change."""
        from .vouch import SUPPLY

        if given is not None:
            given = json.loads(canonical_bytes(dict(given)))
            start = given.get("t0")
            if type(start) is not int or start < 0:
                raise ValueError("genesis needs t0, the start in whole seconds")
            if given.get("genesis_supply", SUPPLY) != SUPPLY:
                raise ValueError("invalid genesis supply")
        with self.tx() as conn:
            known = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name IN ('local_book','vouch_clock')"
            ).fetchall()
            names = {row[0] for row in known}
            if "local_book" not in names:
                if "vouch_clock" in names and given is None:
                    raise ValueError(
                        "another host created this book. Pass the genesis it used"
                    )
                conn.execute(
                    "CREATE TABLE local_book "
                    "(id INTEGER PRIMARY KEY CHECK(id=1), genesis TEXT NOT NULL)"
                )
                start = {"t0": self.now()} if given is None else given
                conn.execute(
                    "INSERT INTO local_book VALUES (1,?)",
                    (canonical_bytes(start).decode(),),
                )
            saved = json.loads(
                conn.execute("SELECT genesis FROM local_book").fetchone()[0]
            )
        if given is not None and given != saved:
            raise ValueError("this book was created with a different genesis")
        return saved

    def now(self) -> int:
        return int(self.clock())

    @contextmanager
    def tx(self):
        # A nested block joins the open transaction. The outer block commits.
        if self.conn.in_transaction:
            yield self.conn
            return
        self.conn.execute("BEGIN IMMEDIATE")
        with self.conn:
            yield self.conn

    def faucet(self, account: str, amount: int, op_id: str | None = None) -> dict:
        """Give an account test credits from the commons pool of this local book."""
        from .vouch import SPEC_POOL

        key = "faucet:" + (secrets.token_hex(16) if op_id is None else op_id)
        with self.tx() as conn:
            return self.vouch.transfer(conn, SPEC_POOL, account, amount, key)

    def close(self) -> None:
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
