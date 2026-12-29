"""Selling: services, quotes, one durable decision for each purchase, answers and receipts.

    desk = Service(name="survey-desk", store=store, signer=signer, endpoints={"https": ["https://desk.example"]})

    @desk.service("survey-check", price=Money("2.00", "test:credit"), rights=["read"])
    def check(question: str, ctx: Context) -> str:
        ctx.limit("Only the drawings of 2024 were read.")
        return "Section 4 names the north wall."

A server gives every message to `desk.handle` and calls `desk.tick` at least every 20 seconds.

What a buyer can rely on, whatever happens to this process:

- An acceptance is decided once and stored before anything else happens (WIR-033).
- The answer is stored before it is charged, and shown only after it was charged (WIR-034, WIR-035).
- The same message sent again gets the same result and never costs twice.
- After a crash the work goes on. A handler that answers a question runs again. One that acts
  outside (`kind="action"`) runs at most once, and the operation waits for you as `unknown`.

`RecordKeeper` is the other role: a separate party that keeps the money of callers and pays
providers for signed answers (WIR-041). One identity has one of the two roles.
"""
import asyncio
import inspect
import json
import logging
import sqlite3
import threading
import typing
from abc import ABC, abstractmethod
from collections.abc import Callable, Collection, Coroutine, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timedelta, timezone
from typing import Any, NamedTuple, TypeVar

from .errors import NoReply, Unreachable
from .net import Transport, locators
from .rails import (Accounts, ChargeRefused, Clearing, OutsideRail, Payment, Prepaid, Rail, TestCredit, checked_terms,
                    reversible_until)
from .signing import KeysError, Signer, SignerUnreachable
from .standard import bodies, data, exchange, records, suites, trade
from .standard.encoding import (DIGEST_ALGORITHM, MAX_MESSAGE_BYTES, b64, canonical, digest, format_time,
                                new_identifier, other_digest_algorithms, parse, parse_time, raw_digest, unb64)
from .standard.errors import Contradiction, Refused
from .standard.exchange import Entry
from .standard.identity import Evidence, check_signer
from .standard.records import DAY, MAX_CONTENT_BYTES, Record, asset_of, counter
from .store import (SELLING, EvidenceStore, KeeperClock, Message, NoteNotWritten, Pause, Store, StoreError, Transaction,
                    Verified)
from .wallet import Money

__all__ = ["Context", "CouldNotComplete", "Rebuilt", "RecordKeeper", "Sale", "Service", "Source"]

T = TypeVar("T")
Handler = TypeVar("Handler", bound=Callable[..., Any])

TEXT, JSON, BYTES = "text/plain; charset=utf-8", "application/json", "application/octet-stream"
_log = logging.getLogger("wwaa.service")

_FINAL = exchange.FINAL_STATES
_BALANCES = frozenset({"prepaid", "test-credit", "clearing"})
_QUOTE_EXTENSIONS = frozenset({"subject-to-availability/1"})
_MANIFEST_DAYS = 30
_PAYMENT_DAYS = 30
_LONGEST_WAIT = 3_600
_MAX_NONCES = 4_096
_LOST = "sales records lost"  # The name of the setting

_TABLES = ((
    """CREATE TABLE sales_quotes (
        digest TEXT PRIMARY KEY, request TEXT NOT NULL UNIQUE, caller TEXT NOT NULL, service_id TEXT NOT NULL,
        record BLOB NOT NULL, size INTEGER NOT NULL, expires_at TEXT NOT NULL) STRICT""",
    "CREATE INDEX sales_quotes_caller ON sales_quotes (caller, expires_at)",
    "CREATE INDEX sales_quotes_end ON sales_quotes (expires_at)",
    "CREATE TABLE sales_inputs (quote TEXT PRIMARY KEY, data BLOB NOT NULL) STRICT",
    # `quote`, `acceptance`, `answer`, `operation` and `receipt` hold records. The own ones have no signatures.
    """CREATE TABLE sales_operations (
        id INTEGER PRIMARY KEY, provider TEXT NOT NULL, caller TEXT NOT NULL, operation_key TEXT NOT NULL,
        acceptance_digest TEXT NOT NULL, quote_digest TEXT, order_digest TEXT, service_id TEXT,
        state TEXT NOT NULL, held INTEGER NOT NULL, todo INTEGER NOT NULL, entry TEXT NOT NULL,
        operation_id TEXT NOT NULL, receipt_id TEXT NOT NULL,
        quote BLOB, acceptance BLOB, answer BLOB, operation BLOB, receipt BLOB,
        settled INTEGER NOT NULL DEFAULT 0, reversible TEXT, give_back TEXT NOT NULL DEFAULT '0',
        attempts INTEGER NOT NULL DEFAULT 0, tries INTEGER NOT NULL DEFAULT 0, try_after TEXT, keep_until TEXT,
        UNIQUE (provider, caller, operation_key)) STRICT""",
    "CREATE INDEX sales_acceptance ON sales_operations (acceptance_digest)",
    "CREATE INDEX sales_quote ON sales_operations (quote_digest)",
    "CREATE INDEX sales_order ON sales_operations (order_digest) WHERE order_digest IS NOT NULL",
    "CREATE INDEX sales_caller ON sales_operations (caller)",
    "CREATE INDEX sales_todo ON sales_operations (id) WHERE todo = 1",
    "CREATE INDEX sales_held ON sales_operations (id) WHERE held = 1",
    "CREATE INDEX sales_service ON sales_operations (service_id, state)",
    "CREATE INDEX sales_barred ON sales_operations (caller) WHERE quote IS NULL",
    "CREATE INDEX sales_kept ON sales_operations (keep_until) WHERE keep_until IS NOT NULL",
    """CREATE TABLE sales_parties (
        identity TEXT NOT NULL, operation INTEGER NOT NULL REFERENCES sales_operations (id),
        PRIMARY KEY (identity, operation)) STRICT""",
    """CREATE TABLE sales_contents (
        operation INTEGER PRIMARY KEY REFERENCES sales_operations (id), data BLOB NOT NULL, until TEXT) STRICT""",
    "CREATE TABLE sales_receipts (digest TEXT PRIMARY KEY, operation INTEGER NOT NULL) STRICT",
    """CREATE TABLE sales_signed (
        about TEXT NOT NULL, kind TEXT NOT NULL, digest TEXT NOT NULL, record BLOB NOT NULL,
        PRIMARY KEY (about, kind)) STRICT""",
    """CREATE TABLE sales_nonces (
        caller TEXT NOT NULL, nonce TEXT NOT NULL, until TEXT NOT NULL, PRIMARY KEY (caller, nonce)) STRICT""",
    """CREATE TABLE sales_payments (
        issuer TEXT NOT NULL, payment_id TEXT NOT NULL, digest TEXT NOT NULL, working_key TEXT,
        asset_id TEXT NOT NULL, exponent INTEGER NOT NULL, amount TEXT NOT NULL, purchase INTEGER,
        result BLOB NOT NULL, PRIMARY KEY (issuer, payment_id)) STRICT""",
),)


class CouldNotComplete(Exception):
    """Raise it in a handler when there will be no answer. The caller pays nothing.

    For an action it also says that nothing happened outside. After any other exception of an
    action the operation is `unknown`, because nobody can tell.
    """


class _SignedTooLate(Exception):
    """The delivery time passed while the answer was being signed."""


# What an application sees

@dataclass(frozen=True)
class Source:
    """Work of somebody else that an answer depends on.

    With `identity` and `share` that person gets a part of the price each time an answer uses
    the work. List it in `Service.service(sources=[...])`, and call `ctx.source(source)` in the
    handler when you used it. An answer that did not use it costs that much less (WIR-041).
    """

    title: str
    digest: str
    """The digest of the record or file, such as `shake256-512:...`."""
    identity: str | None = None
    share: Money | None = None
    role: str = "source"


class Context:
    """What a handler knows about the purchase, and what it says about its answer."""

    def __init__(self, caller: str, service_id: str, rights: Sequence[str], operation_key: str, attempt: int,
                 output_types: Sequence[str], paid: Sequence[Source]):
        self.caller = caller
        """The identity that asked. It is the name of a key and says nothing about a person."""
        self.service_id = service_id
        self.rights = tuple(rights)
        """What the caller may do with the answer."""
        self.operation_key = operation_key
        """The same for every attempt. Give it to other systems, so that they act once."""
        self.attempt = attempt
        """1 for the first time. It is higher when the process ended during an earlier attempt."""
        self.output_types = tuple(output_types)
        self.media_type = self.output_types[0]
        """The media type of the answer. Set it when the service has several output types."""
        self._paid = {item.digest: item for item in paid}
        self._sources: dict[str, Source] = {}
        self._limits: list[str] = []

    def source(self, source: Source | str, digest: str | None = None, *, role: str = "source") -> None:
        """Name something that this answer depends on: a `Source`, or a title and the digest of a record or file."""
        if not isinstance(source, Source):
            if digest is None:
                raise ValueError("Give the digest of the source too, so that a reader can check it")
            source = self._paid.get(digest) or Source(source, digest, role=role)
        if source.share and source.digest not in self._paid:
            raise ValueError("A source with a share has to be listed in the service, because the quote names it")
        self._sources[source.digest] = source

    def limit(self, text: str) -> None:
        """Say in at most 1000 characters what this answer does not establish. The caller sees it with the answer."""
        if not text or len(text) > 1000 or len(self._limits) >= 64:
            raise ValueError("An answer can state 64 limits with 1 to 1000 characters each")
        self._limits.append(text)

    def _used_sources(self) -> list[Source]:
        return list(self._sources.values())

    def _stated_type(self) -> str:
        if self.media_type not in self.output_types:
            raise ValueError(f"The service does not offer answers of the type {self.media_type}")
        return self.media_type

    def __repr__(self) -> str:
        return f"<Context {self.service_id} attempt {self.attempt}>"


@dataclass(frozen=True)
class Sale:
    """One purchase as the provider or the record keeper has it now."""

    provider: str
    caller: str
    operation_key: str
    service_id: str | None
    state: str
    code: str | None
    decided_at: datetime
    price: Money | None
    """None for an operation that was refused before it was accepted."""
    charged: Money | None
    returned: Money | None
    still_chargeable: Money | None
    to_return: Money | None
    """What still has to go back to the caller."""
    reversible_until: datetime | None
    """Until when the money that was set aside or charged can still be taken back, or None (WIR-036)."""
    receipt: Record | None = field(repr=False, default=None)
    """The newest receipt, without signatures when this party issued it."""


@dataclass(frozen=True)
class Rebuilt:
    """What `Service.recover` found out."""

    found: int
    """How many operations came back from the record keepers."""
    silent: tuple[str, ...]
    """Record keepers that did not answer. Ask again later."""
    complete: bool
    """Whether every decision is here again. If not, read `Service.problems()`."""


@dataclass(frozen=True)
class _Offer:
    """A service as it was registered."""

    service_id: str
    handler: Callable[..., Any]
    takes: str
    context: str | None
    price: Money | Callable[[Any], Money] | None
    entry: Record
    terms: Record
    files: tuple[bytes, ...]
    sources: tuple[Source, ...]
    stock: int | None
    at_once: int | None
    available: Callable[[], bool] | None
    quote_seconds: int
    background: bool
    repeatable: bool


class _Papers(NamedTuple):
    quote: Record
    acceptance: Record
    service_id: str | None
    keeper_receipt: Record | None = None


# Storage

_TUPLES = frozenset({"parties", "asset", "agreed", "charged_to", "to_charge", "shown_by", "acceptance_names",
                     "answer_names", "working_keys"})
_DATES = frozenset({"decided_at", "recorded_at", "booked_at", "deliver_until", "keep_until", "pause_ended",
                    "pause_hour"})


def _write_entry(entry: Entry) -> str:
    values = {item.name: getattr(entry, item.name) for item in fields(entry)}
    return json.dumps({name: format_time(value) if name in _DATES and value else value
                       for name, value in values.items()}, separators=(",", ":"))


def _read_entry(row: sqlite3.Row) -> Entry:
    values = json.loads(row["entry"])
    for name, value in values.items():
        if value is not None and name in _TUPLES:
            values[name] = tuple(value)
        elif value is not None and name in _DATES:
            values[name] = parse_time(value)
    return Entry(**values)


def _load(raw: bytes | None) -> Record | None:
    return None if raw is None else parse(raw, max_bytes=MAX_MESSAGE_BYTES)


def _unsigned(record: Mapping[str, Any]) -> Record:
    return {name: value for name, value in record.items() if name != "signatures"}


def _revised(operation: Record, revision: int, receipt: Record) -> Record:
    """Same state with a newer receipt. A restored provider can have only the digest of the answer."""
    return {**_unsigned(operation), "revision": counter(revision), "receipt_digest": digest(receipt)}


class _Book:
    """The `exchange.Book` of one party in its store. Make one for each decision.

    `save` also makes the operation record and the receipt that state the new entry, and books
    the money, all in the transaction of the decision. The records are stored without
    signatures: a signature is slow, and it can be made again without a change of the digest.
    """

    def __init__(self, party: "_Party", papers: _Papers | None = None, *, covered: int = 0,
                 given: Iterable[Mapping[str, Any]] = (), answer: Record | None = None):
        self.store, self.accounts, self.owner = party.store, party.accounts, party.identity
        self.papers, self.covered, self.answer = papers, covered, answer
        # Own records that came back after a loss. They count as they are and are not made again.
        self.given = {record["type"]: _unsigned(record) for record in given}
        self._others = party.other_money

    def row(self, provider: str, caller: str, operation_key: str) -> sqlite3.Row | None:
        return self.store.row("SELECT * FROM sales_operations WHERE provider = ? AND caller = ? AND operation_key = ?",
                              (provider, caller, operation_key))

    def _entries(self, where: str, *values: Any) -> list[Entry]:
        return [_read_entry(row) for row in
                self.store.rows(f"SELECT entry FROM sales_operations WHERE {where} ORDER BY id", values)]

    @staticmethod
    def _with_names(row: sqlite3.Row) -> Entry:
        """A reader can learn to use another name after the sale (WIR-013)."""
        entry = _read_entry(row)
        if row["acceptance"] is not None and other_digest_algorithms():
            return replace(entry, acceptance_names=exchange._names(_load(row["acceptance"])))
        return entry

    def find(self, provider: str, caller: str, operation_key: str) -> Entry | None:
        row = self.row(provider, caller, operation_key)
        if row is None:
            return None
        entry = self._with_names(row)
        if row["answer"] is not None and (not entry.answer_names or other_digest_algorithms()):
            return replace(entry, answer_names=exchange._names(_load(row["answer"])))
        return entry

    def stored_digest(self, entry: Entry, kind: str) -> str | None:
        row = self.row(entry.provider, entry.caller, entry.operation_key)
        if row is None:
            return None
        record = _load(row[kind.removeprefix("wwap.")])
        return digest(record) if record is not None else None

    def about(self, name: str) -> list[Entry]:
        rows = self.store.rows("SELECT entry, acceptance FROM sales_operations WHERE "
                               "acceptance_digest = ? OR order_digest = ? ORDER BY id", (name, name))
        if rows or name.partition(":")[0] not in other_digest_algorithms():
            return [self._with_names(row) for row in rows]
        rows = self.store.rows("SELECT entry, acceptance FROM sales_operations ORDER BY id")
        return [entry for entry in map(self._with_names, rows) if name in entry.acceptance_names]

    def accepted(self, quote_digest: str) -> Entry | None:
        return next(iter(self._entries("quote_digest = ? AND state != 'refused'", quote_digest)), None)

    def of_party(self, identity: str) -> list[Entry]:
        return self._entries("caller = ? OR provider = ? OR id IN (SELECT operation FROM sales_parties "
                             "WHERE identity = ?)", identity, identity, identity)

    def set_aside(self) -> list[Entry]:
        return self._entries("held = 1")

    def quote(self, quote_digest: str) -> Record | None:
        row = self.store.row("SELECT record FROM sales_quotes WHERE digest = ?", (quote_digest,))
        if row is None:
            # A sale keeps its terms after the offer expires. A late receipt must still match its payees.
            row = self.store.row("SELECT quote AS record FROM sales_operations WHERE quote_digest = ? "
                                 "AND state != 'refused' AND quote IS NOT NULL LIMIT 1", (quote_digest,))
        if row is not None:
            return _load(row["record"])
        if quote_digest.partition(":")[0] not in other_digest_algorithms():
            return None
        return next((quote for quote in (_load(item["record"]) for item in self.store.rows(
            "SELECT record FROM sales_quotes")) if exchange._named(quote_digest, quote)), None)

    def last_quote_end(self, caller: str) -> datetime | None:
        row = self.store.row("SELECT MAX(expires_at) AS last FROM sales_quotes WHERE caller = ?", (caller,))
        return parse_time(row["last"]) if row["last"] else None

    def available(self, caller: str, asset_id: str, exponent: int) -> int:
        return max(0, self.accounts.free(caller, (asset_id, exponent))) + self.covered

    def balances(self, identity: str) -> list[tuple[str, int, int]]:
        return [(*balance.free.asset, balance.free.amount) for balance in self.accounts.balances(identity)]

    def other(self, identity: str) -> list[Record]:
        return [row for ask in self._others for row, _ in ask(identity)]

    def payments(self, identity: str, since: datetime) -> list[Record]:
        found = []
        for row in self.store.rows("SELECT * FROM sales_payments WHERE issuer = ? AND amount != '0'", (identity,)):
            result = _load(row["result"])
            if result["result"] == "booked" and parse_time(result["recorded_at"]) >= since:
                found.append({"type": "wwap.payment", "digest": row["digest"],
                              "open": records.money(row["asset_id"], row["exponent"], 0)})
        return found

    def use_nonce(self, caller: str, nonce: str, until: datetime, at: datetime) -> bool:
        with self.store.within() as tx:
            tx.execute("DELETE FROM sales_nonces WHERE caller = ? AND until < ?", (caller, format_time(at)))
            rows = self.store.rows("SELECT nonce FROM sales_nonces WHERE caller = ?", (caller,))
            held = {row["nonce"] for row in rows}
            if nonce in held:
                return False
            if len(held) >= _MAX_NONCES:
                raise Refused("BUSY", "Too many questions from this identity", retry_after_seconds=60)
            tx.execute("INSERT INTO sales_nonces VALUES (?, ?, ?)", (caller, nonce, format_time(until)))
            return True

    def save(self, entry: Entry) -> None:
        with self.store.within() as tx:
            scope = entry.provider, entry.caller, entry.operation_key
            row = self.row(*scope)
            before = None if row is None else _read_entry(row)
            if row is None:
                tx.execute("INSERT INTO sales_operations (provider, caller, operation_key, acceptance_digest, state, "
                           "held, todo, entry, operation_id, receipt_id) VALUES (?, ?, ?, ?, ?, 0, 0, '', ?, ?)",
                           (*scope, entry.acceptance_digest, entry.state, new_identifier(), new_identifier()))
                row = self.row(*scope)
            if entry.quote_digest is not None and row["quote"] is None:
                self._keep_papers(tx, row["id"], entry)
                row = self.row(*scope)
            if self.answer is not None and row["answer"] is None and entry.answer_stored:
                tx.execute("UPDATE sales_operations SET answer = ? WHERE id = ?", (canonical(self.answer), row["id"]))
                row = self.row(*scope)
            receipt = self._receipt(tx, row, before, entry)
            operation = self._operation(row, entry, receipt)
            # A provider also has something to do after the end when another party holds the money, and while money
            # has to go back.
            open_ = entry.provider == self.owner and (entry.state not in _FINAL or not entry.kept_here and entry.price
                                                      or int(row["give_back"]) > entry.returned)
            tx.execute("UPDATE sales_operations SET state = ?, held = ?, todo = ?, entry = ?, operation = ?, "
                       "receipt = ?, keep_until = ? WHERE id = ?",
                       (entry.state, int(entry.still_chargeable > 0), int(bool(open_)), _write_entry(entry),
                        operation and canonical(operation), receipt and canonical(receipt),
                        entry.keep_until and format_time(entry.keep_until), row["id"]))
            if entry.state in _FINAL:
                tx.execute("DELETE FROM sales_inputs WHERE quote = ?", (entry.quote_digest,))
                tx.execute("UPDATE sales_contents SET until = ? WHERE operation = ? AND until IS NULL",
                           (format_time(entry.recorded_at + timedelta(seconds=entry.retain_seconds))
                            if entry.state == "ready" else "", row["id"]))

    def _keep_papers(self, tx: Transaction, number: int, entry: Entry) -> None:
        if self.papers is None:
            raise StoreError("An operation was stored without its quote.", "Report this: it is a mistake here.")
        quote, acceptance, service_id, receipt = self.papers
        tx.execute("UPDATE sales_operations SET quote_digest = ?, order_digest = ?, service_id = ?, quote = ?, "
                   "acceptance = ?, receipt = COALESCE(receipt, ?) WHERE id = ?",
                   (entry.quote_digest, entry.order_digest, service_id, canonical(quote), canonical(acceptance),
                    canonical(receipt) if receipt is not None else None, number))
        for identity in entry.parties:
            tx.execute("INSERT INTO sales_parties VALUES (?, ?) ON CONFLICT DO NOTHING", (identity, number))

    def _receipt(self, tx: Transaction, row: sqlite3.Row, before: Entry | None, entry: Entry) -> Record | None:
        """The receipt that states these amounts. One of another record keeper stays as it came."""
        held = _load(row["receipt"])
        if not entry.kept_here:
            return held
        quote, now = _load(row["quote"]), self.store.clock.now()
        if quote["rail"] in _BALANCES:
            self.accounts.follow(before, entry, [payee["identity"] for payee in quote["terms"]["payees"]], now,
                                 overdraw=bool(self.given))
        given = self.given.get("wwap.receipt")
        if given is not None and (held is None or int(given["revision"]) > int(held["revision"])):
            held = given
            self._note_receipt(tx, given, row["id"])
        if entry.receipt_revision == (int(held["revision"]) if held else 0):
            return held
        if entry.receipt_revision != (int(held["revision"]) if held else 0) + 1:
            raise StoreError("A receipt is missing.", "Report this: it is a mistake here.")
        record = self._new_receipt(row, entry, quote, held)
        self._note_receipt(tx, record, row["id"])
        return record

    @staticmethod
    def _note_receipt(tx: Transaction, receipt: Record, number: int) -> None:
        tx.execute("INSERT INTO sales_receipts VALUES (?, ?) ON CONFLICT DO NOTHING", (digest(receipt), number))

    def _new_receipt(self, row: sqlite3.Row, entry: Entry, quote: Record, held: Record | None) -> Record:
        def amount(value: int) -> Record:
            return records.money(*entry.asset, value)
        charged = entry.charged > 0
        status = "reversed" if charged and entry.returned == entry.charged else \
            "settled" if charged and row["settled"] else "booked"
        extensions = {}
        if entry.charge_until is not None:
            extensions["charge-until/1"] = format_time(entry.charge_until)
        until = parse_time(row["reversible"]) if row["reversible"] else \
            self.accounts.purchase_reversible_until(entry.acceptance_digest, entry.booked_at)
        if until is not None and status == "booked" and (charged or entry.still_chargeable):
            # Also while the money is only set aside: whoever begins the work now has to know it.
            extensions["reversible-until/1"] = format_time(until)
        # A keeper can recover a receipt without recovering the answer itself.
        answer_digest = held["answer_digest"] if held else None
        if row["answer"] is not None and (charged or entry.state == "ready" or entry.provider != self.owner):
            answer_digest = digest(_load(row["answer"]))
        booked_at = max(entry.booked_at, parse_time(held["recorded_at"]) if held else entry.booked_at)
        return records.build(
            "wwap.receipt", receipt_id=held["receipt_id"] if held else row["receipt_id"],
            revision=counter(entry.receipt_revision), previous=digest(held) if held else None, issuer=self.owner,
            caller=entry.caller, provider=entry.provider, operation_key=entry.operation_key,
            acceptance_digest=entry.acceptance_digest, answer_digest=answer_digest,
            rail=quote["rail"], charged=amount(entry.charged), returned=amount(entry.returned),
            still_chargeable=amount(entry.still_chargeable),
            payees=[{**payee, "amount": counter(value)} for payee, value in
                    zip(quote["terms"]["payees"], entry.charged_to)],
            status=status, recorded_at=format_time(booked_at), **({"extensions": extensions} if extensions else {}))

    def _operation(self, row: sqlite3.Row, entry: Entry, receipt: Record | None) -> Record | None:
        """The operation record for this state. A record keeper signs one only for a refusal."""
        if entry.provider != self.owner and entry.state != "refused":
            return None
        held, given = _load(row["operation"]), self.given.get("wwap.operation")
        if given is not None and (held is None or int(given["revision"]) > int(held["revision"])):
            held = given
        if held is not None and held["state"] == entry.state:
            if held["revision"] == counter(entry.revision):
                return held
            if entry.state in ("ready", "failed") and receipt is not None:
                return _revised(held, entry.revision, receipt)
        answer = _load(row["answer"]) if entry.state == "ready" else None
        if receipt is not None and entry.state in _FINAL and int(receipt["still_chargeable"]["amount"]):
            receipt = None  # The separate record keeper still has to free the amount (WIR-034)
        return operation_record(self.owner, entry, held["operation_id"] if held else row["operation_id"],
                                answer and digest(answer), receipt and digest(receipt))


def operation_record(issuer: str, entry: Entry, operation_id: str, answer_digest: str | None = None,
                     receipt_digest: str | None = None) -> Record:
    """The record that states an entry (WIR-034), without signatures."""
    return records.build(
        "wwap.operation", operation_id=operation_id, operation_key=entry.operation_key, issuer=issuer,
        caller=entry.caller, acceptance_digest=entry.acceptance_digest, state=entry.state,
        revision=counter(entry.revision), recorded_at=format_time(entry.recorded_at), answer_digest=answer_digest,
        receipt_digest=receipt_digest, code=entry.code)


# What both roles do in the same way

class _Party(ABC):
    """An endpoint (`wwaa.net.Endpoint`) of one identity, with its operations and accounts in one store."""

    profiles: tuple[str, ...] = ()
    MAX_BARRED = 100_000
    """How many refusals without a purchase are kept for closes of strangers, and `MAX_BARRED_OF_ONE` for one caller."""
    MAX_BARRED_OF_ONE = 10_000

    def __init__(self, *, name: str, store: Store, signer: Signer, endpoints: Mapping[str, Sequence[str]] | None = None,
                 transport: Transport | None = None, description: str = ""):
        self.name, self.store, self.signer, self.transport = name, store, signer, transport
        self.identity = signer.identity
        self.description = description or name
        self.endpoints = {binding: list(items) for binding, items in (endpoints or {}).items()}
        store.component("sales", _TABLES)
        owner = store.setting("sales owner")
        if owner not in (None, self.identity):
            raise StoreError("This store has the sales of another identity.", "Give each identity a store of its own.")
        if owner is None:
            store.set_setting("sales owner", self.identity)
        self.accounts = Accounts(store, self.identity)
        self.other_money: list[Callable[[str], Iterable[tuple[Record, Record]]]] = []
        """Functions that say what else is held for an identity or owed to it (WIR-055). Each gives pairs of the row
        for `other` (`type`, `digest`, `open`) and the signed record that it names."""
        self._answers: dict[str, Callable[[Record], Record]] = {
            "manifest": lambda body: self.manifest(), "quote": self._quote, "accept": self._accept,
            "lookup": self._lookup, "close": self._close, "open-operations": self._open_operations,
            "submit": self._submit}
        self._takes: dict[str, Callable[[Record], Iterable[Record]]] = {
            "wwap.operation": self._take_record, "wwap.receipt": self._take_record, "wwap.payment": self._pay}
        self._manifest_turn = threading.Lock()

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.name} {self.identity[:24]}>"

    # Messages

    def handle(self, operation: str, body: dict[str, Any]) -> dict[str, Any]:
        """Answer one message. This is the method of `wwaa.net.Endpoint`.

        Raises `Refused` with a code of the standard, `BUSY` also when the restart note cannot be
        replaced, because another copy of the store runs. Another exception is a mistake or a
        missing key: the other side then gets no readable reply and looks the operation up.
        """
        bodies.check_request(operation, body)
        try:
            return self._answers[operation](body)
        except NoteNotWritten as error:
            # A competing note undoes the change. A temporary outage can leave it pending.
            # In both cases nothing signed may leave yet (WIR-053).
            _log.error("The message %s got no result: %s", operation, error)
            raise Refused("BUSY", "The restart note could not be replaced", retry_after_seconds=60) from error

    def accepts(self, record_type: str, act: Callable[[Record], Iterable[Record]]) -> None:
        """Take another type of record with Submit (WIR-043).

        `act` gets the whole body. The signature is not checked yet: use `store.evidence.verify`.
        It returns the signed records that state the result. The same record can arrive again,
        and must then get the current result without a second effect.
        """
        self._takes[record_type] = act

    def _submit(self, body: Record) -> Record:
        kind, _ = records.label(body["record"])
        act = self._takes.get(kind)
        if act is None:
            raise Refused("UNSUPPORTED_RECORD", f"This party has no rule for {kind[:80]}")
        found = list(act(body))
        return {"records": found, "objects": [], "evidence": self._evidence(item.get("issuer") for item in found)}

    @abstractmethod
    def _quote(self, body: Record) -> Record: ...

    @abstractmethod
    def _accept(self, body: Record) -> Record: ...

    @abstractmethod
    def _lookup(self, body: Record) -> Record: ...

    @abstractmethod
    def _close(self, body: Record) -> Record: ...

    @abstractmethod
    def _rules(self, papers: _Papers | None = None, *, covered: int = 0,
               given: Iterable[Mapping[str, Any]] = ()) -> Any: ...

    # Decisions

    def _at(self) -> datetime:
        """The usual clock. Records state whole seconds, so nothing here is decided with a finer one."""
        return self.store.clock.now().replace(microsecond=0)

    def _decide(self, act: Callable[[Transaction], T]) -> T:
        """Run one decision as one durable step.

        A `Refused` can come after something was saved that has to last, such as the nonce of a
        question or the end of a delivery time. So the step is kept, and the refusal goes on.
        """
        refusal = None
        with self.store.transaction() as tx:
            try:
                return act(tx)
            except Refused as error:
                refusal = error
        raise refusal

    def _verify(self, record: Mapping[str, Any], kind: str, evidence: Mapping[str, Any] | None = None,
                extensions: Collection[str] = ()) -> Verified:
        verified = self.store.evidence.verify(record, kind, evidence=evidence, known_extensions=extensions)
        if verified.delegation is None and self.store.losses:
            # The identity keys themselves signed, so what they show now is the present state (WIR-021).
            self.store.evidence.confirm(verified.signer)
        return verified

    def _check_total(self, quote: Mapping[str, Any], acceptance: Mapping[str, Any], delegation: Any) -> None:
        """Count what a working key has paid here directly as well. The rules count its purchases (WIR-022)."""
        price = quote["price"]
        if delegation is None or quote["record_keeper"] != self.identity or not int(price["amount"]) or self.store.row(
                "SELECT 1 FROM sales_payments WHERE issuer = ? AND working_key = ? LIMIT 1",
                (acceptance["caller"], delegation.key_id)) is None:
            return
        if _Book(self).find(quote["issuer"], acceptance["caller"], acceptance["operation_key"]) is None:
            used = self._used(acceptance["caller"], delegation.key_id, asset_of(price))
            delegation.check_total(price, self.identity, used)

    def _room_to_bar(self, provider: str, question: Mapping[str, Any]) -> None:
        """Bound the refusals that a stranger can make this party store with a close (WIR-040, WIR-054)."""
        caller = question["caller"]
        if _Book(self).find(provider, caller, question["operation_key"]) is not None:
            return
        count = self.store.row("SELECT COUNT(*) AS n, COALESCE(SUM(caller = ?), 0) AS own FROM sales_operations "
                               "WHERE quote IS NULL", (caller,))
        if count["own"] >= self.MAX_BARRED_OF_ONE or (count["n"] >= self.MAX_BARRED
                                                      and not self.accounts.balances(caller)):
            raise Refused("BUSY", "This party keeps too many closed operations", retry_after_seconds=600)

    def _row(self, entry: Entry) -> sqlite3.Row | None:
        return self.store.row("SELECT * FROM sales_operations WHERE provider = ? AND caller = ? AND operation_key = ?",
                              (entry.provider, entry.caller, entry.operation_key))

    # Signatures

    def _signed(self, about: str, kind: str, record: Mapping[str, Any], purpose: str,
                evidence: Evidence | None = None) -> Record:
        """The own record with a signature of a current key. After a change of keys it is signed again (WIR-041)."""
        name = digest(record)
        row = self.store.row("SELECT digest, record FROM sales_signed WHERE about = ? AND kind = ?", (about, kind))
        if row is not None and row["digest"] == name:
            signed = _load(row["record"])
            if self._stands(signed, purpose, evidence or self.signer.evidence()):
                return signed
        signed = self.signer.sign(_unsigned(record), purpose)
        with self.store.within() as tx:
            tx.execute("INSERT INTO sales_signed VALUES (?, ?, ?, ?) ON CONFLICT (about, kind) DO UPDATE SET "
                       "digest = excluded.digest, record = excluded.record", (about, kind, name, canonical(signed)))
        return signed

    @staticmethod
    def _stands(signed: Mapping[str, Any], purpose: str, evidence: Evidence) -> bool:
        current = {key["key_id"] for key in evidence.identity_records[-1].get("keys", ())}
        current |= {item["key"]["key_id"] for item in evidence.delegations if purpose in item["purposes"]}
        return all(item["key_id"] in current for item in signed["signatures"])

    def _evidence(self, others: Iterable[str | None] = (), own: Evidence | None = None) -> Record:
        """What a receiver needs to check the own signatures and those of `others` (WIR-024)."""
        own = own or self.signer.evidence()
        more = self.store.evidence.evidence_of(*sorted({name for name in others if name} - {self.identity}))
        return Evidence(own.identity_records + more.identity_records, own.delegations + more.delegations,
                        own.revocations + more.revocations).body()

    # The manifest

    def manifest(self) -> Record:
        """The signed manifest (WIR-025). A new one is made when something changed or half its time is over."""
        with self._manifest_turn:
            evidence, now = self.signer.evidence(), self._at()
            members = self._manifest_members(evidence)
            row = self.store.row("SELECT record FROM sales_signed WHERE about = 'manifest'")
            held = row and _load(row["record"])
            if held is not None:
                same = {name: held.get(name) for name in members} == members and held.keys() - members.keys() <= {
                    "type", "version", "revision", "issued_at", "expires_at", "signatures"}
                begins, ends = parse_time(held["issued_at"]), parse_time(held["expires_at"])
                if same and now < begins + (ends - begins) / 2 and self._stands(held, "offer", evidence):
                    return held
            # Two changes in one second still get two revisions. The second one begins a moment ahead.
            revision = max(int(now.timestamp()), int(held["revision"]) + 1 if held else 0)
            issued = datetime.fromtimestamp(revision, timezone.utc)
            if issued - now > records.CLOCK_DIFFERENCE / 2:
                raise StoreError("The clock of this computer is behind the last manifest.",
                                 "Set the clock. A manifest never gets a lower revision than the one before it.")
            made = records.build("wwap.manifest", **members, revision=counter(revision), issued_at=format_time(issued),
                                 expires_at=format_time(issued + timedelta(days=_MANIFEST_DAYS)))
            return self._signed("manifest", "manifest", made, "offer", evidence)

    def _manifest_members(self, evidence: Evidence) -> Record:
        services, seconds, assets, payment = self._offered()
        lost = self.store.setting(_LOST)
        return {
            "issuer": self.identity, "identity_records": list(evidence.identity_records),
            "delegations": list(evidence.delegations), "revocations": list(evidence.revocations),
            "profiles": sorted(self.profiles), "services": services, "endpoints": self.endpoints,
            "suites": sorted([*filter(suites.supports, data.registry("suites")), DIGEST_ALGORITHM]),
            "limits": {"max_body_bytes": str(MAX_MESSAGE_BYTES), "max_operation_seconds": seconds},
            "assets": assets, "payment": payment, **({"extensions": {"records-lost/1": lost["since"]}} if lost else {})}

    @abstractmethod
    def _offered(self) -> tuple[list[Record], int, list[Record], list[Record]]:
        """Services, the longest delivery time, assets and ways to pay, for the manifest."""

    def _account_service(self, terms: str, title: str) -> Record:
        """The entry that says how money comes in and goes out (WIR-025). Nobody can buy it."""
        return {"service_id": "account", "kind": "action", "title": title, "description": terms,
                "input_types": [TEXT], "output_types": [TEXT], "rights": []}

    # Records that were lost (WIR-053)

    def _announced(self) -> datetime | None:
        lost = self.store.setting(_LOST)
        return lost and parse_time(lost["announced_at"])

    def announce_loss(self) -> Record:
        """Say to everybody that records are gone for good, and return the new manifest.

        Use it after a restart from a copy, when nothing else can bring the records back. The
        other parties then send what they hold, and each operation goes on as soon as all of its
        parties have done so. After 90 days the rest counts as never accepted.
        """
        restart = self.store.restart
        if not restart.pending(SELLING):
            raise StoreError("No records of sales are missing here.")
        if self._announced() is None:
            first = self.signer.evidence().identity_records[0]["issued_at"]
            since = format_time(restart.last_change) if restart.last_change else first
            self.store.set_setting(_LOST, {"since": since, "announced_at": format_time(self._at())})
        return self.manifest()

    def rebuilt(self) -> None:
        """Say that every missing record is here again. You take responsibility for this.

        Until then the answer is `BUSY` wherever a missing record could matter.
        """
        self.store.record_loss()  # The first thing after a restart can be this call
        with self.store.transaction():
            self.store.finish_rebuild(SELLING)
            self.store.set_setting(_LOST, None)

    def _take_record(self, body: Record) -> list[Record]:
        """An operation or a receipt that came with Submit."""
        if body["record"].get("issuer") != self.identity:
            raise Refused("BINDING_MISMATCH", "This record is by another issuer")
        return self._take_back(body)

    def _take_back(self, body: Record) -> list[Record]:
        """Own records that a party of the operation still has. The signature of this party decides."""
        shown = [body["record"], *(item for item in body["with"] if item.get("issuer") == self.identity
                                   and item.get("type") in ("wwap.operation", "wwap.receipt"))]
        self.store.evidence.learn(self.signer.evidence())
        for record in shown:
            self.store.evidence.verify(record, record["type"])
        quote = records.check(_beside(body, "wwap.quote"), "wwap.quote", self._quote_extensions())
        acceptance = records.check(_beside(body, "wwap.acceptance"), "wwap.acceptance")
        question = self._verify(_beside(body, "wwap.lookup"), "wwap.lookup", body["evidence"]).record
        sequence, delegation = self._signer_then(acceptance)
        papers = _Papers(quote, acceptance, quote["service_id"])
        entry = self._decide(lambda tx: self._rules(papers, given=shown).take_back(
            question, shown, quote, acceptance, self._at(), identity_sequence=sequence, delegation=delegation))
        return self._statements(entry)

    def _signer_then(self, acceptance: Record) -> tuple[int, Any]:
        """With which identity record the acceptance was signed, and its delegation. The digest is proven already."""
        known = self.store.evidence.known((acceptance["caller"],))
        if acceptance["caller"] not in known.states:
            return 0, None
        state, at = known.state(acceptance["caller"]), parse_time(acceptance["issued_at"])
        for sequence in range(state.sequence, -1, -1):
            try:
                return sequence, check_signer(acceptance, state.at_sequence(sequence), at, known.delegations)
            except Refused:
                continue
        return state.sequence, None

    def _quote_extensions(self) -> frozenset[str]:
        return _QUOTE_EXTENSIONS

    @abstractmethod
    def _statements(self, entry: Entry) -> list[Record]:
        """The own signed records that state this entry."""

    # Open operations

    def _open_operations(self, body: Record) -> Record:
        question = body["record"]
        self._verify(question, "wwap.open-operations", body["evidence"])
        known = self.store.evidence.known((question["caller"],))
        found = self._decide(lambda tx: self._rules().open_operations(question, self._at(), known))
        stated, evidence = self.signer.sign(found, "serve"), self._evidence()
        listed, beside = {row["digest"] for row in found["other"]}, []
        room = MAX_MESSAGE_BYTES - len(canonical([stated, evidence])) - 1_000
        for ask in self.other_money if listed else ():
            for row, record in ask(question["caller"]):
                room -= len(canonical(record)) + 1
                if row["digest"] in listed and room >= 0:
                    beside.append(record)
        return {"record": stated, "with": beside, "evidence": evidence}

    # Payments between accounts here (TRD-042)

    def _pay(self, body: Record) -> list[Record]:
        payment = self._verify(body["record"], "wwap.payment", body["evidence"])
        number, result = self._decide(lambda tx: self._book_payment(tx, payment))
        found = [self._signed(payment.digest, "payment-result", result, "record-payment")]
        if number is not None:
            row = self.store.row("SELECT * FROM sales_operations WHERE id = ?", (number,))
            found.append(self._signed(row["acceptance_digest"], "receipt", _load(row["receipt"]), "record-payment"))
        if result["result"] == "booked":
            self._tell(payment.record["payee"], f"paid:{payment.digest}", payment.record, found, payment.digest)
        return found

    def _book_payment(self, tx: Transaction, verified: Verified) -> tuple[int | None, Record]:
        payment, at = verified.record, self._at()
        issuer, amount = payment["issuer"], Money.from_record(payment["amount"])
        earlier = self.store.row("SELECT * FROM sales_payments WHERE issuer = ? AND payment_id = ?",
                                 (issuer, payment["payment_id"]))
        if self.store.restart.pending(SELLING):
            raise Refused("BUSY", "Records are missing after a restart", retry_after_seconds=60)
        found = self.store.row("SELECT o.* FROM sales_operations o JOIN sales_receipts r ON r.operation = o.id "
                               "WHERE r.digest = ?", (payment["for"],))
        key = verified.delegation and verified.delegation.key_id
        result = trade.decide_payment(
            payment, record_keeper=self.identity, at=at, free=max(0, self.accounts.free(issuer, amount.asset)),
            pays=found and trade.payable_receipt(_load(found["receipt"])),
            earlier=earlier and (earlier["digest"], _load(earlier["result"])["result"]),
            delegation=verified.delegation, used=self._used(issuer, key, amount.asset) if key else None)
        if earlier is not None:
            return earlier["purchase"], _load(earlier["result"])
        stated = records.build("wwap.payment-result", payment_digest=verified.digest, issuer=self.identity,
                               result=result, recorded_at=format_time(at))
        number = found["id"] if found is not None and result == "booked" else None
        if number is not None:
            self._give_back(_read_entry(found), amount.amount, at)
        elif result == "booked":
            self.accounts.pay(issuer, payment["payee"], amount, verified.digest, at)
        tx.execute("INSERT INTO sales_payments VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (issuer, payment["payment_id"], verified.digest, key, *amount.asset,
                    str(amount.amount if result == "booked" else 0), number, canonical(stated)))
        return number, stated

    def _used(self, identity: str, key: str, asset: tuple[str, int]) -> int:
        """What a working key has used of its total here, with its payments (WIR-022)."""
        bought = sum(entry.used for entry in _Book(self).of_party(identity) if entry.caller == identity
                     and entry.asset == asset and key in (entry.working_key, *entry.working_keys))
        return bought + sum(int(row["amount"]) for row in self.store.rows(
            "SELECT amount FROM sales_payments WHERE issuer = ? AND working_key = ? AND asset_id = ? AND exponent = ?",
            (identity, key, *asset)))

    @abstractmethod
    def _give_back(self, entry: Entry, amount: int, at: datetime) -> Entry: ...

    # Messages to others

    def _tell(self, party: str, name: str, record: Record, beside: Sequence[Record], about: str) -> None:
        """Send a record once to somebody whose address is known. Whoever has none asks with a lookup."""
        manifest = self.store.evidence.manifest(party)
        if party == self.identity or self.transport is None or manifest is None or not manifest["endpoints"]:
            return
        body = {"record": record, "with": list(beside), "objects": [],
                "evidence": self._evidence([record.get("issuer")])}
        with self.store.transaction():
            if not any(message.name == name for message in self.store.outbox.about(about)):
                self.store.outbox.add(name, party, "submit", body, about=about)

    def _call(self, party: str, operation: str, body: Mapping[str, Any]) -> Record:
        """One message to another party. Raises `Unreachable`, `NoReply` or `Refused`."""
        manifest = self._manifest_of(party)
        failed: Exception | None = None
        for locator in locators(manifest["endpoints"]):
            try:
                return self.transport.send(locator, operation, body)
            except Unreachable as error:  # Nothing left, so the next address can be tried
                failed = error
        raise failed or Unreachable("The manifest of this party has no address that can be used here.")

    def _manifest_of(self, party: str) -> Record:
        if self.transport is None:
            raise Unreachable("This service has no transport.", "Pass transport=... to reach other parties.")
        manifest = self.store.evidence.manifest(party)
        if manifest is None:
            raise Unreachable("The manifest of this party is not known here.")
        return manifest

    def _post(self, message: Message) -> Record:
        """Send one message of the outbox. The attempt is stored before it leaves (WIR-032)."""
        return self.store.outbox.send(message.id, lambda item: self._call(item.recipient, item.operation, item.body))

    def _send_waiting(self) -> None:
        for message in self.store.outbox.waiting():
            if message.name.startswith("paid:"):
                try:
                    self._post(message)
                except (Unreachable, NoReply):
                    self._later(message)
                    continue
                except Refused as error:
                    if error.code == "BUSY":
                        self._later(message)
                        continue
                self.store.outbox.finish(message.id)

    def _later(self, message: Message) -> None:
        wait = min(_LONGEST_WAIT, 20 * 2 ** min(message.attempts, 10))
        self.store.outbox.postpone(message.id, self._at() + timedelta(seconds=wait))

    # Time

    def tick(self) -> None:
        """Do what is due: go on with open work, send what waits and delete what may be deleted.

        Call it at least every 20 seconds. It never waits for anything but the network.
        """
        lost = self._announced()
        if lost is not None and self._at() >= lost + exchange.LOST_RECORDS_WAIT:
            self.rebuilt()
        self._go_on_everywhere()
        if self.transport is not None:
            self._send_waiting()
        self._clean_up()

    @abstractmethod
    def _go_on_everywhere(self) -> None: ...

    def _clean_up(self) -> None:
        now = format_time(self._at())
        ended = format_time(self._at() - exchange.REFUSAL_KEPT)
        with self.store.transaction() as tx:
            tx.execute("DELETE FROM sales_contents WHERE until <= ?", (now,))
            tx.execute("DELETE FROM sales_nonces WHERE until < ?", (now,))
            tx.execute("DELETE FROM sales_signed WHERE kind = 'quote' AND about IN "
                       "(SELECT digest FROM sales_quotes WHERE expires_at < ?)", (ended,))
            tx.execute("DELETE FROM sales_inputs WHERE quote IN "
                       "(SELECT digest FROM sales_quotes WHERE expires_at <= ?) AND NOT EXISTS "
                       "(SELECT 1 FROM sales_operations o WHERE o.quote_digest = sales_inputs.quote "
                       "AND o.state IN ('accepted', 'unknown'))", (now,))
            tx.execute("DELETE FROM sales_quotes WHERE expires_at < ?", (ended,))
            for row in self.store.rows("SELECT id, acceptance_digest FROM sales_operations WHERE keep_until < ? "
                                       "AND state = 'refused' AND quote IS NULL", (now,)):
                tx.execute("DELETE FROM sales_signed WHERE about = ?", (row["acceptance_digest"],))
                tx.execute("DELETE FROM sales_operations WHERE id = ?", (row["id"],))

    # For the owner

    def sales(self, state: str | None = None, *, limit: int = 100) -> list[Sale]:
        """The newest operations, the newest first. `state` picks one, such as `unknown`."""
        where, values = ("WHERE state = ?", (state,)) if state else ("", ())
        return [self._sale(row) for row in self.store.rows(
            f"SELECT * FROM sales_operations {where} ORDER BY id DESC LIMIT ?", (*values, limit))]

    def _sale(self, row: sqlite3.Row) -> Sale:
        entry, receipt = _read_entry(row), _load(row["receipt"])

        def money(amount: int) -> Money | None:
            return entry.asset and Money.units(amount, entry.asset[0], exponent=entry.asset[1])
        return Sale(entry.provider, entry.caller, entry.operation_key, row["service_id"], entry.state, entry.code,
                    entry.decided_at, money(entry.price), money(entry.charged), money(entry.returned),
                    money(entry.still_chargeable), money(max(0, int(row["give_back"]) - entry.returned)),
                    receipt and reversible_until(receipt, self._at()), receipt)

    def problems(self) -> list[str]:
        """What the owner should do, in plain sentences. An empty list means that all is well."""
        found = []
        if self.store.restart.pending(SELLING):
            found.append("Records of sales are missing after a restart. Bring them back, or call announce_loss().")
        return found + self.accounts.problems()

    def close(self) -> None:
        """Wait for the work that is running. The store stays open."""

    def __enter__(self: T) -> T:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _beside(body: Mapping[str, Any], kind: str, name: str | None = None) -> Record:
    """The record of this type in `with`, and the one with this digest when a name is given."""
    for item in body["with"]:
        if item.get("type") == kind and (name is None or digest(item) == name):
            return item
    raise Refused("BINDING_MISMATCH", f"The {kind} has to be in `with`")


# The provider

class Service(_Party):
    """The provider side of one identity: it offers functions as services and sells their answers.

    `rails` are the ways to pay, the preferred one first (see `wwaa.rails`). Without any, a
    service with a price in `test:` units gives every new caller test credit, and a price in
    anything else is an error. `transport` is needed to reach a separate record keeper.
    """

    profiles = ("wwap:provider/1", "wwap:verify/1")
    MAX_QUOTES = 10_000
    """How many quotes can be open at once, and `MAX_QUOTES_OF_ONE` for one caller. Beyond that the answer is BUSY."""
    MAX_QUOTES_OF_ONE = 100
    MAX_WAITING_BYTES = 268_435_456
    """How many bytes of inputs can wait for an acceptance."""
    MAX_PAGES = 10_000
    """How long the list of a record keeper can be in `recover`. One page has up to 1,024 operations."""

    def __init__(self, *, name: str, store: Store, signer: Signer, endpoints: Mapping[str, Sequence[str]] | None = None,
                 transport: Transport | None = None, rails: Iterable[Rail] | None = None, description: str = ""):
        super().__init__(name=name, store=store, signer=signer, endpoints=endpoints, transport=transport,
                         description=description)
        self._offers: dict[str, _Offer] = {}
        self._rails: list[Rail] = []
        self._chosen = rails is not None
        for rail in rails or ():
            self.add_rail(rail)
        self._takes["wwap.quote"] = self._sign_again
        self._working: set[str] = set()
        self._queued: set[str] = set()
        self._guard = threading.Lock()
        self._helpers: ThreadPoolExecutor | None = None

    # What is offered

    def add_rail(self, rail: Rail) -> None:
        """Accept one more way to pay."""
        if any(known.name == rail.name and known.record_keeper(self.identity) == rail.record_keeper(self.identity)
               for known in self._rails):
            raise ValueError(f"The rail {rail.name} is here already")
        if (rail.record_keeper(self.identity) == self.identity
                and any(not asset.startswith("test:") for asset in rail.assets)):
            _need_separate_note(self.store)
        self._chosen = True
        self._rails.append(rail)

    def service(self, service_id: str, *, price: Money | Callable[[Any], Money] | None = None,
                rights: Iterable[str] = ("read",), title: str | None = None, description: str | None = None,
                kind: str = "answer", input_types: Sequence[str] | None = None,
                output_types: Sequence[str] | None = None, deliver_within: int = 300, retain: int = 7 * DAY,
                refund: str = "full-if-undelivered",
                documents: Mapping[str, str | bytes | tuple[str, bytes]] | None = None, sources: Iterable[Source] = (),
                stock: int | None = None, at_once: int | None = None,
                available: Callable[[], bool] | None = None, quote_seconds: int = 600, background: bool = False,
                repeatable: bool | None = None) -> Callable[[Handler], Handler]:
        """Offer the decorated function under this name.

        The function takes `str`, `bytes` or `dict` (JSON), as its first parameter says, and may
        take a `Context`. It returns `str`, `bytes`, or a `dict` or `list` that is sent as JSON.
        It can be `async`.

        - `price` is an amount, a function of the input that returns one, or None when it is free.
          The function raises `CouldNotComplete` when you make no offer for this input.
        - `rights` are the uses that every buyer gets. No use includes another.
        - `kind="action"` is for an effect outside, such as an order or a message. It runs once.
          `repeatable` changes that: say True only when a second run does no harm.
        - `deliver_within` and `retain` are seconds. The buyer can fetch the answer again for the
          second time, and gets the money back when it is gone earlier.
        - `documents` are further terms by title. The buyer gets them with the quote.
        - `sources` get a share of the price when an answer uses them.
        - `stock` is how many times this can be sold, and `at_once` how many can be open at the
          same time. Each quote sets one unit aside until it expires (WIR-029).
        - `available` is asked when a quote is accepted. With it every quote says that you can
          still decline (`subject-to-availability/1`).
        - `background=True` answers "accepted" at once and works in a thread. Use it when the
          work takes longer than the callers of a server wait.
        """
        def register(handler: Handler) -> Handler:
            takes, context, returns = _signature(handler)
            files = [_document(title_, item) for title_, item in (documents or {}).items()]
            paid = tuple(sources)
            self._check_price(price, paid)
            entry = {
                "service_id": service_id, "kind": kind, "title": title or service_id,
                "description": description or inspect.getdoc(handler) or title or service_id,
                "input_types": list(input_types or [_TYPES[takes]]),
                "output_types": list(output_types or [_TYPES[returns]]), "rights": sorted(set(rights)),
                **({"price_hint": price.record()} if isinstance(price, Money) else {})}
            terms = {"rights": entry["rights"], "deliver_within_seconds": deliver_within,
                     "retain_seconds": max(retain, DAY) if price is not None else retain, "refund": refund,
                     "documents": sorted((item for item, _ in files), key=lambda item: item["content"]["digest"])}
            offer = _Offer(service_id, handler, takes, context, price, entry, terms, tuple(raw for _, raw in files),
                           paid, stock, at_once, available, quote_seconds, background,
                           kind != "action" if repeatable is None else repeatable)
            self._check_offer(offer)
            self._offers[service_id] = offer
            return handler
        return register

    def _check_offer(self, offer: _Offer) -> None:
        """Find every mistake now and not when the first caller asks: the standard checks a manifest and a quote."""
        if offer.service_id in self._offers:
            raise ValueError(f"There is a service {offer.service_id} already")
        if offer.stock is not None and offer.stock < 0 or offer.at_once is not None and offer.at_once < 1:
            raise ValueError("stock and at_once are numbers of units")
        known = data.registry("service-kinds"), data.registry("refund-rules")
        if offer.entry["kind"] not in known[0] or offer.terms["refund"] not in known[1]:
            raise ValueError("The kind of the service or the refund rule is not in the registry of the standard")
        now, evidence = self._at(), self.signer.evidence()
        price = offer.price if isinstance(offer.price, Money) else Money.units(0, "test:credit", exponent=2)
        self._offers[offer.service_id] = offer
        try:
            records.build("wwap.manifest", **self._manifest_members(evidence), revision="1", issued_at=format_time(now),
                          expires_at=format_time(now + timedelta(days=1)))
            records.build(
                "wwap.quote", quote_id=new_identifier(), issuer=self.identity, caller=self.identity,
                request_digest=raw_digest(b""), service_id=offer.service_id, price=price.record(),
                terms={**offer.terms, "payees": _payees(self.identity, price, offer.sources if price else ())},
                rail="prepaid" if price else "none", record_keeper=self.identity, selected_profiles=[],
                issued_at=format_time(now), expires_at=format_time(now + timedelta(seconds=offer.quote_seconds)))
        except Refused as error:
            raise ValueError(f"This service does not fit the standard. {error}") from error
        finally:
            del self._offers[offer.service_id]

    def _check_price(self, price: Money | Callable[[Any], Money] | None, sources: Sequence[Source]) -> None:
        for source in sources:
            if source.identity is None or source.share is None:
                raise ValueError("A source in this list needs an identity and a share. Name others with "
                                 "ctx.source(...)")
        if not isinstance(price, Money):
            if price is not None and not callable(price):
                raise TypeError('The price is Money, such as Money("2.00", "test:credit"), or a function of the input')
            if price is None and sources:
                raise ValueError("A free service has no shares to pay")
            return
        if not price:
            raise ValueError("Leave the price out when the service is free")
        if not self._chosen and not self._rails and price.asset_id.startswith("test:"):
            grant = Money.units(100 * 10**price.exponent, price.asset_id, exponent=price.exponent)
            self._rails.append(TestCredit(grant))
        usable = [rail for rail in self._rails if rail.takes(price)]
        if not usable:
            raise ValueError(f"Say how {price} is paid, for example with "
                             f"add_rail(Prepaid(terms, [{price.asset_id!r}])) before this service")
        if sources and not any(self._pays_shares(rail) for rail in usable):
            raise ValueError("This way to pay cannot pay several people, so the sources would get nothing")
        _payees(self.identity, price, sources)

    @staticmethod
    def _pays_shares(rail: Rail) -> bool:
        return not isinstance(rail, OutsideRail) or rail.splits

    def _offered(self) -> tuple[list[Record], int, list[Record], list[Record]]:
        services = [offer.entry for _, offer in sorted(self._offers.items())]
        prices = [offer.price for offer in self._offers.values() if offer.price is not None]
        exponents = {price.asset_id: price.exponent for price in prices if isinstance(price, Money)}
        for rail in self._rails:
            for asset in rail.assets:
                known = data.registry("assets").get(asset)
                if asset not in exponents and known is not None:
                    exponents[asset] = known["exponent"]
        terms = [rail.terms for rail in self._rails if rail.terms]
        if terms and prices and "account" not in self._offers:
            services.append(self._account_service("\n\n".join(terms)[:2000], "Balance with this provider"))
        payment = [{"rail": rail.name, "record_keeper": rail.record_keeper(self.identity)} for rail in self._rails]
        if not prices or not payment:
            payment = [{"rail": "none", "record_keeper": self.identity}]
        seconds = max([offer.terms["deliver_within_seconds"] for offer in self._offers.values()], default=300)
        # A free quote still carries money with an asset and exponent (WIR-007, WIR-050).
        # Do not advertise an unused payment rail's assets on a free-only provider.
        if not prices or not exponents:
            exponents = {"test:credit": 2} if services else {}
        assets = [{"asset_id": name, "exponent": exponent} for name, exponent in sorted(exponents.items())]
        return services, seconds, assets, payment

    # Quotes

    def _quote(self, body: Record) -> Record:
        request = self._verify(body["record"], "wwap.request", body["evidence"]).record
        given, at = unb64(body["input"]), self._at()
        earlier = self.store.row("SELECT record FROM sales_quotes WHERE request = ? AND expires_at > ?",
                                 (digest(request), format_time(at)))
        if earlier is not None:
            return self._quoted(_load(earlier["record"]))
        offer = self._offers.get(request["service_id"])
        kinds = {item.entry["kind"] for item in self._offers.values()}
        manifest = self.manifest()
        free = offer is None or offer.price is None
        exchange.check_request(request, manifest, given, at, free=free, implemented=kinds)
        if offer is None:
            raise Refused("NOT_AVAILABLE", "This entry states terms and cannot be bought")
        value = _read_input(offer.takes, given)
        try:
            price = offer.price(value) if callable(offer.price) else offer.price
        except CouldNotComplete as error:
            _log.info("No quote for the service %s: %s", offer.service_id, error)
            raise Refused("NOT_AVAILABLE", "The provider makes no offer for this input") from None
        quote = self._new_quote(request, manifest, offer, price, at)
        return self._quoted(self._decide(lambda tx: self._keep_quote(tx, quote, given, offer, at)))

    def _new_quote(self, request: Record, manifest: Record, offer: _Offer, price: Money | None, at: datetime) -> Record:
        if price is None:
            asset, exponent = asset_of(manifest["assets"][0])
            price = Money.units(0, asset, exponent=exponent)
        if price.asset not in map(asset_of, manifest["assets"]):
            raise ValueError(f"The price of {offer.service_id} is in {price.asset_id} with the exponent "
                             f"{price.exponent}. The manifest does not list that, so no caller could accept it")
        if not price:
            rail, keeper = "none", self.identity
        else:
            way = self._choose_rail(price, request["payment"], offer.sources)
            rail, keeper = way.name, way.record_keeper(self.identity)
            if keeper == self.identity and self.store.restart.pending(SELLING):
                raise Refused("BUSY", "Records are missing after a restart, so only free services are sold",
                              retry_after_seconds=60)
        wished = {*request["required_profiles"], *request["optional_profiles"]}
        flagged = {"extensions": {"subject-to-availability/1": True},
                   "critical_extensions": ["subject-to-availability/1"]} if offer.available else {}
        return records.build(
            "wwap.quote", quote_id=new_identifier(), issuer=self.identity, caller=request["caller"],
            request_digest=digest(request), service_id=offer.service_id,
            terms={**offer.terms, "payees": _payees(self.identity, price, offer.sources)}, price=price.record(),
            rail=rail, record_keeper=keeper, selected_profiles=sorted(wished & set(manifest["profiles"])),
            issued_at=format_time(at), expires_at=format_time(at + timedelta(seconds=offer.quote_seconds)), **flagged)

    def _choose_rail(self, price: Money, wished: Iterable[Mapping[str, Any]], sources: Sequence[Source]) -> Rail:
        """The first own way to pay that fits the price and the request."""
        named = {(way["rail"], way["record_keeper"]) for way in wished}
        for rail in self._rails:
            if rail.takes(price) and (not named or (rail.name, rail.record_keeper(self.identity)) in named) \
                    and (not sources or self._pays_shares(rail)):
                return rail
        raise Refused("NOT_AVAILABLE", f"No way to pay {price.asset_id} here fits the request")

    def _keep_quote(self, tx: Transaction, quote: Record, given: bytes, offer: _Offer, at: datetime) -> Record:
        """Store the quote and set one unit of the stock aside (WIR-029), or return the one that is here."""
        now, caller = format_time(at), quote["caller"]
        earlier = self.store.row("SELECT digest, record, expires_at FROM sales_quotes WHERE request = ?",
                                 (quote["request_digest"],))
        if earlier is not None:
            if earlier["expires_at"] > now:
                return _load(earlier["record"])
            raise Refused("NOT_CURRENT", "This request was answered before, and that quote has expired. Make a new one",
                          provider_time=now)
        waiting = self.store.row("SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS size, COALESCE(SUM(caller = ?), 0) "
                                 "AS own FROM sales_quotes WHERE expires_at > ?", (caller, now))
        if waiting["n"] >= self.MAX_QUOTES or waiting["own"] >= self.MAX_QUOTES_OF_ONE \
                or waiting["size"] + len(given) > self.MAX_WAITING_BYTES:
            raise Refused("BUSY", "Too many quotes are open", retry_after_seconds=60)
        self._check_stock(offer, now)
        for document in offer.files:
            self.store.keep_file(document)
        name = digest(quote)
        tx.execute("INSERT INTO sales_quotes VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (name, quote["request_digest"], caller, offer.service_id, canonical(quote), len(given),
                    quote["expires_at"]))
        tx.execute("INSERT INTO sales_inputs VALUES (?, ?)", (name, given))
        return quote

    def _check_stock(self, offer: _Offer, now: str) -> None:
        """Count each unit once: for an open quote, or for the operation that took it."""
        open_ = self.store.row("SELECT COUNT(*) AS n FROM sales_quotes q WHERE service_id = ? AND expires_at > ? "
                               "AND NOT EXISTS (SELECT 1 FROM sales_operations o WHERE o.quote_digest = q.digest)",
                               (offer.service_id, now))
        counts = {row["state"]: row["n"] for row in self.store.rows(
            "SELECT state, COUNT(*) AS n FROM sales_operations WHERE service_id = ? GROUP BY state",
            (offer.service_id,))}
        working = counts.get("accepted", 0) + counts.get("unknown", 0)
        if offer.stock is not None and open_["n"] + working + counts.get("ready", 0) >= offer.stock:
            raise Refused("NOT_AVAILABLE", "Everything is sold or set aside")
        if offer.at_once is not None and open_["n"] + working >= offer.at_once:
            raise Refused("BUSY", "Every place is taken", retry_after_seconds=30)

    def _quoted(self, quote: Record) -> Record:
        evidence = self.signer.evidence()
        return {"record": self._signed(digest(quote), "quote", quote, "offer", evidence), "with": [],
                "objects": self._documents(quote), "evidence": self._evidence(own=evidence)}

    def _documents(self, quote: Record) -> list[str]:
        names = [item["content"]["digest"] for item in quote["terms"]["documents"]]
        return [b64(found) for name in names if (found := self.store.file(name)) is not None]

    # Decisions

    def _rules(self, papers: _Papers | None = None, *, covered: int = 0,
               given: Iterable[Mapping[str, Any]] = ()) -> exchange.OperationRules:
        store = self.store
        return exchange.OperationRules(
            self.identity, _Book(self, papers, covered=covered, given=given), restored_at=store.last_loss,
            complete=not store.restart.pending(SELLING), announced_at=self._announced())

    def _accept(self, body: Record) -> Record:
        acceptance = records.check(body["record"], "wwap.acceptance")
        self.store.evidence.learn(body["evidence"])
        known = self.store.evidence.known((acceptance["caller"],))
        entry = self._decide(lambda tx: self._rules().decided(acceptance, known, self._at()))
        first = entry is None
        if first:
            entry = self._accept_new(acceptance)
        self._take_papers(entry, body)
        entry = self._go_on(entry)
        # Somebody else can hold a copy of the acceptance, so the answer goes out once and then with a lookup only.
        return self._outcome(entry, answer=first)

    def _accept_new(self, acceptance: Record) -> Entry:
        verified = self._verify(acceptance, "wwap.acceptance")
        quote = _Book(self).quote(acceptance["quote_digest"])
        papers, rail, covered, declined = None, None, 0, False
        if quote is not None:
            papers = _Papers(quote, verified.record, quote["service_id"])
            rail = self._rail_of(quote)
            if quote["caller"] == acceptance["caller"]:
                covered = self._covered(quote, acceptance, rail)
                offer = self._offers.get(quote["service_id"])
                flagged = "subject-to-availability/1" in quote.get("critical_extensions", ())
                declined = flagged and (offer is None or offer.available is not None and not offer.available())

        def decide(tx: Transaction) -> Entry:
            rules = self._rules(papers, covered=covered)
            if declined:
                return rules.decline(acceptance, self._at())
            if isinstance(rail, TestCredit) and not self.store.restart.pending(SELLING):
                self.accounts.pay_in(acceptance["caller"], rail.grant, name=f"test credit for {acceptance['caller']}")
            if quote is not None:
                self._check_total(quote, acceptance, verified.delegation)
            return rules.accept(acceptance, self._at(), verified.delegation, identity_sequence=verified.sequence)
        return self._decide(decide)

    def _rail_of(self, quote: Mapping[str, Any]) -> Rail | None:
        return next((rail for rail in self._rails if rail.name == quote["rail"]
                     and rail.record_keeper(self.identity) == quote["record_keeper"]), None)

    def _covered(self, quote: Record, acceptance: Record, rail: Rail | None) -> int:
        """Ask a payment service whether the caller can pay. A balance here is counted by the rules instead."""
        price = int(quote["price"]["amount"])
        if not price or not isinstance(rail, OutsideRail):
            return 0
        exchange.check_acceptance(quote, acceptance, self._at())
        amounts = [int(payee["amount"]) for payee in quote["terms"]["payees"]]
        return price if rail.covers(self._payment(quote, acceptance, amounts)) else 0

    def _payment(self, quote: Record, acceptance: Record, amounts: Sequence[int]) -> Payment:
        asset_id, exponent = asset_of(quote["price"])

        def money(amount: int) -> Money:
            return Money.units(amount, asset_id, exponent=exponent)
        scope = [quote["issuer"], quote["caller"], acceptance["operation_key"], digest(acceptance)]
        return Payment(raw_digest(canonical(scope)), quote["caller"], money(sum(amounts)),
                       tuple((payee["identity"], payee["role"], money(amount))
                             for payee, amount in zip(quote["terms"]["payees"], amounts) if amount),
                       acceptance["operation_key"], digest(acceptance))

    def _current(self, entry: Entry) -> Entry:
        """The entry after everything that the clock decided until now."""
        row = self._row(entry)
        if row is None or row["acceptance"] is None:
            return entry
        return self._decide(lambda tx: self._rules().accept(
            _load(row["acceptance"]), self._at(), identity_sequence=entry.identity_sequence))

    # From the decision to the end

    @contextmanager
    def _alone(self, entry: Entry) -> Iterator[bool]:
        """Whether this thread may work on the operation. Another one that has begun goes on alone."""
        name = entry.acceptance_digest
        with self._guard:
            free = name not in self._working
            self._working.add(name)
        try:
            yield free
        finally:
            if free:
                with self._guard:
                    self._working.discard(name)

    def _go_on(self, entry: Entry, *, asked: bool = True) -> Entry:
        """Take the next steps of an operation, as far as they are possible now.

        `asked` says that the caller has just asked for it. An error of the program or of the
        network leaves the operation as it was, and `tick` tries again.
        """
        offer = self._offers.get(self._service_of(entry))
        if offer is not None and offer.background and entry.state == "accepted" and not entry.answer_stored:
            self._in_background(entry)
            return entry
        return self._steps(entry, asked)

    def _service_of(self, entry: Entry) -> str | None:
        row = self._row(entry)
        return row and row["service_id"]

    def _in_background(self, entry: Entry) -> None:
        name = entry.acceptance_digest

        def work() -> None:
            try:
                self._steps(entry, False)
            except Exception:
                _log.exception("The work on operation %s stopped. It is tried again", entry.operation_key)
            finally:
                with self._guard:
                    self._queued.discard(name)
        with self._guard:
            if name in self._queued or name in self._working:
                return
            if self._helpers is None:
                self._helpers = ThreadPoolExecutor(8, thread_name_prefix="wwaa-service")
            self._helpers.submit(work)
            self._queued.add(name)

    def _steps(self, entry: Entry, asked: bool) -> Entry:
        row = self._row(entry)
        if row is None or not row["todo"]:
            return entry
        with self._alone(entry) as free:
            if not free:
                return entry
            entry = self._current(entry)
            if not self._rules().may_change(entry, self._at()):
                return entry
            if entry.state not in _FINAL and not entry.answer_stored:
                entry = self._make_answer(entry, asked)
            if entry.state not in _FINAL and entry.answer_stored:
                entry = self._collect(entry)
            if entry.state in _FINAL:
                entry = self._settle_up(entry)
            return entry

    def _make_answer(self, entry: Entry, asked: bool) -> Entry:
        row = self._row(entry)
        quote, acceptance = _load(row["quote"]), _load(row["acceptance"])
        if not entry.kept_here and entry.price:
            entry, held = self._money_is_held(entry, asked)
            if not held:
                with self.store.transaction() as tx:
                    self._try_later(tx, entry)
                return entry
        offer = self._offers.get(row["service_id"])
        if offer is None or entry.state == "unknown" and not offer.repeatable:
            # Nobody here can do it now, or an action has begun and its owner has to say how it ended.
            return entry
        given = self.store.row("SELECT data FROM sales_inputs WHERE quote = ?", (entry.quote_digest,))
        if given is None:  # It was lost with other records (WIR-053)
            return self._finish(entry, "failed", code="COULD_NOT_COMPLETE")
        with self.store.transaction() as tx:
            tx.execute("UPDATE sales_operations SET attempts = attempts + 1 WHERE id = ?", (row["id"],))
        if not offer.repeatable:
            entry = self._finish(entry, "unknown")
        context = Context(entry.caller, offer.service_id, quote["terms"]["rights"], entry.operation_key,
                          row["attempts"] + 1, offer.entry["output_types"], offer.sources)
        try:
            content = _run(offer, given["data"], context)
            answer = self._new_answer(entry, quote, content, context)
        except CouldNotComplete as error:
            _log.info("No answer for operation %s: %s", entry.operation_key, error)
            return self._finish(entry, "failed", code="COULD_NOT_COMPLETE")
        except Exception:
            _log.exception("The service %s failed for operation %s", offer.service_id, entry.operation_key)
            return self._finish(entry, "failed", code="COULD_NOT_COMPLETE") if offer.repeatable else entry
        return self._keep_answer(entry, content, answer)

    def _new_answer(self, entry: Entry, quote: Record, content: bytes, context: Context) -> Record:
        """The answer record without signatures. It asks for less when a paid source was not used (WIR-041)."""
        if len(content) > MAX_CONTENT_BYTES:
            raise CouldNotComplete(f"The answer is larger than {MAX_CONTENT_BYTES} bytes. Offer it in parts (WIR-035)")
        used = context._used_sources()
        amounts = _charges(quote, used)
        lower = {"extensions": {"charge/1": [counter(amount) for amount in amounts]},
                 "critical_extensions": ["charge/1"]} if amounts != entry.agreed else {}
        return records.build(
            "wwap.answer", operation_key=entry.operation_key, issuer=self.identity, audience=entry.caller,
            acceptance_digest=entry.acceptance_digest,
            content={"media_type": context._stated_type(), "size": str(len(content)), "digest": raw_digest(content)},
            sources=[{"digest": item.digest, "title": item.title, "role": item.role} for item in used],
            limits=list(context._limits), issued_at=format_time(self._at()), **lower)

    def _keep_answer(self, entry: Entry, content: bytes, answer: Record) -> Entry:
        """Store the answer before anything is charged for it (WIR-035).

        After the delivery time no charge may begin (WIR-034). The record keeper cannot know that, because it
        counts from the end of the acceptance. So a late answer asks for nothing there. That happens to an
        action that took place: its caller has to learn of it, and an operation in state `accepted` has failed.
        """
        elsewhere = entry.price and not entry.kept_here
        late = bool(entry.price) and self._is_late(entry)
        if late:
            answer = {**answer, "extensions": {"charge/1": ["0"] * len(entry.agreed)},
                      "critical_extensions": ["charge/1"]}
        # A separate record keeper needs the signed answer, and nothing is signed inside a transaction.
        signed = self._signed(entry.acceptance_digest, "answer", answer, "serve") if elsewhere else None
        body = signed and self._answer_body(signed)

        def store(tx: Transaction) -> Entry:
            kept = self._rules().store_answer(entry.caller, entry.operation_key, self._at(), answer)
            if kept.state in _FINAL and kept.state != "ready":
                return kept
            if elsewhere and not late and self._is_late(entry):
                raise _SignedTooLate
            number = self._row(entry)["id"]
            tx.execute("UPDATE sales_operations SET answer = ?, tries = 0 WHERE id = ?", (canonical(answer), number))
            tx.execute("INSERT INTO sales_contents VALUES (?, ?, NULL) ON CONFLICT (operation) DO UPDATE SET "
                       "data = excluded.data", (number, content))
            if body is not None:
                self.store.outbox.add(f"answer:{entry.acceptance_digest}", entry.record_keeper, "submit", body,
                                      about=entry.acceptance_digest)
            return kept
        try:
            return self._decide(store)
        except _SignedTooLate:
            return self._keep_answer(entry, content, answer)
        except Refused as error:
            _log.info("The answer for operation %s came too late: %s", entry.operation_key, error)
            return self._current(entry)

    def _is_late(self, entry: Entry) -> bool:
        """Whether the time of this provider has passed. No outage of somebody else moves it (WIR-057)."""
        return entry.deliver_until is not None and self._at() >= entry.deliver_until

    def _finish(self, entry: Entry, state: str, *, code: str | None = None, receipt: Record | None = None,
                refusal: Record | None = None) -> Entry:
        """Record a new state. When the clock or another thread was faster, their state counts."""
        def decide(tx: Transaction) -> Entry:
            if receipt is not None:
                tx.execute("UPDATE sales_operations SET receipt = ? WHERE id = ?",
                           (canonical(receipt), self._row(entry)["id"]))
            return self._rules().finish(entry.caller, entry.operation_key, state, self._at(), code=code,
                                        receipt=receipt, refusal=refusal)
        try:
            return self._decide(decide)
        except Refused as error:
            found = _Book(self).find(entry.provider, entry.caller, entry.operation_key)
            if found.state == entry.state and found.state != state:
                raise error
            return found

    # Charging

    def _collect(self, entry: Entry) -> Entry:
        """Charge for the stored answer, and record `ready` when that is certain."""
        # Nothing is left to charge when the owner delivers an action after the delivery time (WIR-034).
        if not entry.price or entry.kept_here and not (entry.still_chargeable and sum(self._asked(entry))):
            return self._finish(entry, "ready")
        if not entry.kept_here:
            return self._charge_elsewhere(entry)
        row = self._row(entry)
        quote = _load(row["quote"])
        if quote["rail"] in _BALANCES:
            return self._finish(entry, "ready")
        rail = self._rail_of(quote)
        if not isinstance(rail, OutsideRail):
            _log.error("The rail %s of operation %s is not configured any more", quote["rail"], entry.operation_key)
            return self._wait(entry)
        try:
            done = rail.charge(self._payment(quote, _load(row["acceptance"]), self._asked(entry)))
        except ChargeRefused:
            return self._finish(entry, "failed", code="CHARGE_REFUSED")
        except Exception:
            _log.exception("Nobody knows whether operation %s was charged. It is tried again", entry.operation_key)
            return self._wait(entry)
        with self.store.transaction() as tx:
            tx.execute("UPDATE sales_operations SET settled = ?, reversible = ? WHERE id = ?",
                       (int(done.settled), done.reversible_until and format_time(done.reversible_until), row["id"]))
        return self._finish(entry, "ready")

    @staticmethod
    def _asked(entry: Entry) -> tuple[int, ...]:
        return entry.agreed if entry.to_charge is None else entry.to_charge

    def _wait(self, entry: Entry) -> Entry:
        """The outcome of the charge is not known. Say so, and try again later."""
        with self.store.transaction() as tx:
            self._try_later(tx, entry)
        if entry.state == "unknown":
            return entry
        return self._finish(entry, "unknown", code="WAITING_FOR_RECORD_KEEPER")

    def _try_later(self, tx: Transaction, entry: Entry) -> None:
        """Leave the operation alone for a while, longer after each try. A question of the caller comes sooner."""
        row = self._row(entry)
        wait = min(_LONGEST_WAIT, 20 * 2 ** min(row["tries"], 10))
        tx.execute("UPDATE sales_operations SET tries = tries + 1, try_after = ? WHERE id = ?",
                   (format_time(self._at() + timedelta(seconds=wait)), row["id"]))

    # A separate record keeper

    def _take_papers(self, entry: Entry, body: Record) -> None:
        """Keep the receipt of a separate record keeper that came beside the acceptance (WIR-033)."""
        for item in body["with"]:
            if item.get("type") == "wwap.receipt" and item.get("issuer") == entry.record_keeper and not entry.kept_here:
                try:
                    self._keep_receipt(entry, item)
                except Refused as error:
                    # The provider asks the record keeper itself.
                    _log.info("The receipt beside an acceptance does not count: %s", error.code)

    def _keep_receipt(self, entry: Entry, receipt: Record) -> Record:
        """Verify a receipt of the record keeper and keep the newest revision. Returns that one."""
        record = self._verify(receipt, "wwap.receipt").record
        row = self._row(entry)
        answer = _load(row["answer"]) if record["answer_digest"] or int(record["charged"]["amount"]) else None
        exchange.check_reply(_load(row["quote"]), _load(row["acceptance"]), record, at=self._at(), answer=answer)
        try:
            with self.store.transaction() as tx:
                row = self._row(entry)
                held = _load(row["receipt"])
                if held is not None and digest(held) != digest(record):
                    older = int(held["revision"]) > int(record["revision"])
                    exchange.check_receipt_change(*((record, held) if older else (held, record)))
                    if older:
                        return held
                tx.execute("UPDATE sales_operations SET receipt = ? WHERE id = ?", (canonical(record), row["id"]))
                # A later receipt from a separate keeper and the operation naming it
                # must become visible together, including after a crash (WIR-034, 053).
                current = _read_entry(row)
                if current.state in ("ready", "failed") and not int(record["still_chargeable"]["amount"]):
                    operation = _load(row["operation"])
                    # A failure that needed no receipt stays valid on its own.
                    if operation["receipt_digest"] not in (None, digest(record)):
                        current = replace(current, revision=current.revision + 1)
                        updated = _revised(operation, current.revision, record)
                        tx.execute("UPDATE sales_operations SET operation = ?, entry = ? WHERE id = ?",
                                   (canonical(updated), _write_entry(current), row["id"]))
                return record
        except Contradiction as error:
            self._report(entry, *error.records)
            raise

    def _report(self, entry: Entry, first: Record, second: Record) -> None:
        """Keep two records with which the record keeper contradicts itself. `store.faults()` shows them."""
        self.store.report_fault("contradiction", entry.record_keeper, entry.acceptance_digest, first, second)

    def _ask_keeper(self, entry: Entry) -> tuple[Record | None, Record | None]:
        """The newest receipt and the signed refusal of the record keeper, as far as they exist (WIR-038)."""
        question = self.signer.sign(records.build(
            "wwap.lookup", caller=self.identity, audience=entry.record_keeper, operation_key=entry.operation_key,
            acceptance_digest=entry.acceptance_digest, nonce=new_identifier(), issued_at=format_time(self._at())),
            "ask")
        self._learn_keeper(entry.record_keeper)
        reply = self._call(entry.record_keeper, "lookup", {"record": question, "evidence": self._evidence()})
        return self._read_keeper(entry, [reply["receipt"], reply["operation"]], reply["evidence"])

    def _read_keeper(self, entry: Entry, found: Iterable[Record | None],
                     evidence: Mapping[str, Any]) -> tuple[Record | None, Record | None]:
        self.store.evidence.learn(evidence)
        receipt = refusal = None
        for item in found:
            if item is None or item.get("issuer") != entry.record_keeper:
                continue
            if item.get("type") == "wwap.receipt":
                receipt = self._keep_receipt(entry, item)
            elif item.get("type") == "wwap.operation" and item.get("state") == "refused":
                refusal = self._verify(item, "wwap.operation").record
                row = self._row(entry)
                exchange.check_reply(_load(row["quote"]), _load(row["acceptance"]), refusal, at=self._at())
                with self.store.within() as tx:
                    tx.execute("INSERT INTO sales_signed VALUES (?, 'keeper-refusal', ?, ?) ON CONFLICT DO NOTHING",
                               (entry.acceptance_digest, digest(refusal), canonical(refusal)))
        booked = _load(self._row(entry)["receipt"])
        if booked is not None and int(booked["charged"]["amount"]):
            stated = self._keeper_refusal(entry)
            if stated is not None:
                # Nobody can refuse what they have charged (WIR-041).
                self._report(entry, stated, booked)
        return receipt, refusal

    def _keeper_refusal(self, entry: Entry) -> Record | None:
        row = self.store.row("SELECT record FROM sales_signed WHERE about = ? AND kind = 'keeper-refusal'",
                             (entry.acceptance_digest,))
        return _load(row["record"]) if row else None

    def _learn_keeper(self, keeper: str) -> None:
        """Make sure that a current manifest of the record keeper is here. Its identity decides, not its address."""
        held = self.store.evidence.manifest(keeper)
        if held is not None and parse_time(held["expires_at"]) > self._at():
            return
        address = next((rail.address for rail in self._rails
                        if isinstance(rail, Clearing) and rail.keeper == keeper), None)
        if self.transport is None or address is None:
            return
        self.store.evidence.take_manifest(self.transport.send(address, "manifest", {}), expected=keeper)

    def _money_is_held(self, entry: Entry, asked: bool) -> tuple[Entry, bool]:
        """Whether the record keeper holds the whole price. Without that no work begins (WIR-033)."""
        row = self._row(entry)
        quote, acceptance, receipt = _load(row["quote"]), _load(row["acceptance"]), _load(row["receipt"])
        refusal = None
        if receipt is None or receipt["still_chargeable"] != quote["price"] or self._can_be_older(entry):
            try:
                receipt, refusal = self._ask_keeper(entry)
            except (Refused, Unreachable, NoReply) as error:
                _log.info("The money for operation %s is not confirmed yet: %s", entry.operation_key, error)
                return entry, False
        if receipt is not None and int(receipt["charged"]["amount"]):
            # This is an answer from before a loss. The caller may have it, and otherwise it gets the money back.
            if asked:
                entry = self._finish(entry, "failed", code="COULD_NOT_COMPLETE", receipt=receipt)
            return entry, False
        if refusal is not None:
            return self._finish(entry, "failed", code="CHARGE_REFUSED", refusal=refusal, receipt=receipt), False
        try:
            if receipt is not None:
                exchange.check_money_is_held(quote, acceptance, receipt)
                return entry, True
        except Refused as error:
            _log.info("The money for operation %s is not held: %s", entry.operation_key, error)
        return entry, False

    def _answer_body(self, signed: Record) -> Record:
        return {"record": signed, "with": [], "objects": [], "evidence": self._evidence()}

    def _messages(self, entry: Entry, kind: str) -> list[Message]:
        return [message for message in self.store.outbox.about(entry.acceptance_digest)
                if message.name.startswith(f"{kind}:")]

    def _release_only(self, entry: Entry, receipt: Record | None, refusal: Record | None) -> bool:
        """A released hold and an accepted zero charge have the same amounts (WIR-034, 054)."""
        return (refusal is None and receipt is not None and not int(receipt["still_chargeable"]["amount"])
                and receipt["answer_digest"] is None and not any(self._asked(entry)))

    def _charge_elsewhere(self, entry: Entry) -> Entry:
        """Send the signed answer, without its content, and take the receipt for the charge (WIR-041).

        One that was stored in time is sent also later, because the time can have moved there (WIR-057).
        """
        refresh = self._can_be_older(entry)
        try:
            if not refresh:
                # A signed decision may have arrived by Submit or just before a restart (WIR-034).
                receipt, refusal = _load(self._row(entry)["receipt"]), self._keeper_refusal(entry)
            if refresh or self._release_only(entry, receipt, refusal):
                receipt, refusal = self._ask_keeper(entry)
            if refusal is not None or receipt is not None and not int(receipt["still_chargeable"]["amount"]):
                return self._after_charge(entry, receipt, refusal)
            if refresh:
                self._rules().before_money(entry, self._at(), receipt)
        except (Refused, Unreachable, NoReply):
            return self._wait(entry)
        try:
            self._learn_keeper(entry.record_keeper)
            reply = self._post(self._with_current_keys(entry))
            receipt, refusal = self._read_keeper(entry, reply["records"], reply["evidence"])
        except (Unreachable, NoReply):
            return self._wait(entry)
        except Refused as error:
            if error.code == "BUSY":
                return self._wait(entry)
            # An error is not signed and proves nothing. The signed refusal comes with a lookup.
            _log.info("The record keeper refused the answer of operation %s: %s", entry.operation_key, error.code)
            try:
                receipt, refusal = self._ask_keeper(entry)
            except (Refused, Unreachable, NoReply):
                return self._wait(entry)
        return self._after_charge(entry, receipt, refusal)

    def _after_charge(self, entry: Entry, receipt: Record | None, refusal: Record | None) -> Entry:
        if refusal is not None:
            receipt = _load(self._row(entry)["receipt"]) or receipt
        refused = exchange.OperationRules.charge_refused(entry, receipt, refusal)
        if self._release_only(entry, receipt, refusal):
            return self._wait(entry)
        if receipt is not None and int(receipt["still_chargeable"]["amount"]) == 0:
            paid = not refused and int(receipt["charged"]["amount"]) >= sum(self._asked(entry))
            entry = self._finish(entry, "ready" if paid else "failed", code=None if paid else "CHARGE_REFUSED",
                                 receipt=receipt)
        elif refused:
            entry = self._finish(entry, "failed", code="CHARGE_REFUSED", refusal=refusal)
        else:
            return self._wait(entry)
        with self.store.transaction():
            for message in self._messages(entry, "answer"):
                self.store.outbox.finish(message.id)
        return entry

    def _with_current_keys(self, entry: Entry) -> Message:
        """The message with the answer. After a change of keys it is signed again and gets a new message."""
        messages = self._messages(entry, "answer")
        last, evidence = messages[-1], self.signer.evidence()
        if not last.finished and self._stands(last.body["record"], "serve", evidence):
            return last
        answer = _load(self._row(entry)["answer"])
        body = self._answer_body(self._signed(entry.acceptance_digest, "answer", answer, "serve", evidence))
        with self.store.transaction():
            self.store.outbox.finish(last.id, "signed again")
            number = self.store.outbox.add(f"answer:{entry.acceptance_digest}:{len(messages)}", entry.record_keeper,
                                           "submit", body, about=entry.acceptance_digest)
        return self.store.outbox.get(number)

    # After the end

    def _settle_up(self, entry: Entry) -> Entry:
        """What is left after the end: free the money elsewhere, and bring back what has to go back."""
        free = known = True
        if entry.price and not entry.kept_here:
            if self._can_be_older(entry):
                try:
                    receipt, refusal = self._ask_keeper(entry)
                    if refusal is None or entry.charged:
                        self._rules().before_money(entry, self._at(), receipt)
                except (Refused, Unreachable, NoReply) as error:
                    _log.info("The amounts of operation %s are not confirmed yet: %s", entry.operation_key, error)
                    known = False  # The same money could go back twice
            if entry.state == "failed":
                free = self._free_elsewhere(entry)
            entry = self._learn_amounts(entry)
            if entry.state == "failed" and entry.charged > entry.returned:
                self._owe(entry, entry.charged)  # After a signed `failed` everything goes back (WIR-034)
        total = int(self._row(entry)["give_back"])
        if known and total > entry.returned:
            entry = self._bring_back(entry, total)
        with self.store.transaction() as tx:
            row = self._row(entry)  # Somebody can have asked for more while the money was on its way
            open_ = not free or int(row["give_back"]) > entry.returned
            tx.execute("UPDATE sales_operations SET todo = ?, try_after = NULL WHERE id = ?", (int(open_), row["id"]))
            if open_:
                self._try_later(tx, entry)
        return entry

    def _can_be_older(self, entry: Entry) -> bool:
        """Whether a loss came after this sale, so that its record keeper can have a later receipt than this store."""
        return self._rules().needs_keeper(entry)

    def _learn_amounts(self, entry: Entry) -> Entry:
        """Take over what the newest receipt of the record keeper says about the money."""
        with self.store.within():
            row = self._row(entry)
            entry, receipt = _read_entry(row), _load(row["receipt"])
            if receipt is None:
                return entry
            charged, returned = int(receipt["charged"]["amount"]), int(receipt["returned"]["amount"])
            if (charged, returned) != (entry.charged, entry.returned):
                entry = replace(entry, charged=charged, returned=returned,
                                charged_to=tuple(int(payee["amount"]) for payee in receipt["payees"]))
                _Book(self).save(entry)
            return entry

    def _free_elsewhere(self, entry: Entry) -> bool:
        """Send the signed `failed` to the record keeper, which frees the amount there (WIR-034)."""
        row = self._row(entry)
        receipt = _load(row["receipt"])
        if receipt is not None and not int(receipt["still_chargeable"]["amount"]):
            return True
        signed = self._signed(entry.acceptance_digest, "operation", _load(row["operation"]), "serve")
        body = {"record": signed, "with": [], "objects": [], "evidence": self._evidence()}
        try:
            self._learn_keeper(entry.record_keeper)
            # It frees nothing twice, so it needs no message in the outbox. The operation stays on the list instead.
            reply = self._call(entry.record_keeper, "submit", body)
            receipt, refusal = self._read_keeper(entry, reply["records"], reply["evidence"])
        except (Refused, Unreachable, NoReply) as error:
            _log.info("The record keeper has not freed operation %s yet: %s", entry.operation_key, error)
            return False
        # A record keeper that never got the acceptance bars it with a refusal alone.
        return refusal is not None or receipt is not None and not int(receipt["still_chargeable"]["amount"])

    def _owe(self, entry: Entry, total: int) -> None:
        """Note durably that this much goes back to the caller in total, before anything moves."""
        with self.store.transaction() as tx:
            row = self._row(entry)
            if total > int(row["give_back"]):  # Otherwise it is under way already and keeps its time
                tx.execute("UPDATE sales_operations SET give_back = ?, todo = 1, tries = 0, try_after = NULL "
                           "WHERE id = ?", (str(total), row["id"]))

    def _bring_back(self, entry: Entry, total: int) -> Entry:
        row = self._row(entry)
        quote, amount = _load(row["quote"]), entry.refund_due(total)
        if not entry.kept_here:
            return self._pay_back(entry, amount)
        if quote["rail"] not in _BALANCES:
            rail = self._rail_of(quote)
            try:
                if not isinstance(rail, OutsideRail):
                    raise LookupError(f"The rail {quote['rail']} is not configured any more")
                rail.give_back(self._payment(quote, _load(row["acceptance"]), entry.charged_to),
                               Money.units(total, entry.asset[0], exponent=entry.asset[1]))
            except Exception:
                _log.exception("The money of operation %s has not gone back yet", entry.operation_key)
                return entry
        return self._decide(lambda tx: self._give_back(entry, amount, self._at()))

    def _give_back(self, entry: Entry, amount: int, at: datetime) -> Entry:
        return self._rules().give_back(entry.caller, entry.operation_key, amount, at)

    def _pay_back(self, entry: Entry, amount: int) -> Entry:
        """Order a return at the separate record keeper with a signed payment (TRD-042)."""
        message = self._refund_message(entry, amount)
        if message is None:
            return entry
        payment = message.body["record"]
        try:
            self._learn_keeper(entry.record_keeper)
            reply = self._post(message)
            self.store.evidence.learn(reply["evidence"])
            result = self._verify(_first(reply["records"], "wwap.payment-result"), "wwap.payment-result").record
            if result["issuer"] != entry.record_keeper or result["payment_digest"] != digest(payment):
                raise Refused("BINDING_MISMATCH", "The result is about another payment")
            self._read_keeper(entry, reply["records"], reply["evidence"])
        except (Refused, Unreachable, NoReply) as error:
            _log.warning("The money of operation %s has not gone back yet: %s", entry.operation_key, error)
            return entry
        if result["result"] == "booked" and not self._counts(entry, message):
            # The new receipt comes with the result (TRD-042). Until it is here, the same payment is sent again.
            # Another payment would return the same money twice.
            _log.warning("The record keeper booked the refund of %s without a receipt for it", entry.operation_key)
            return entry
        settle = getattr(self.signer, "settle_promise", None)
        if settle is not None:
            try:
                settle(payment, result, self.store.evidence.evidence_of(entry.record_keeper))
            except SignerUnreachable:
                if result["result"] == "refused":
                    _log.warning("The signer has not freed the refused refund of %s yet", entry.operation_key)
                    return entry
            except (Refused, KeysError, StoreError):
                pass
        self.store.outbox.finish(message.id, result["result"])
        return self._learn_amounts(entry)

    def _counts(self, entry: Entry, message: Message) -> bool:
        """Whether the receipt that is here includes this refund. The name of the message ends with the new total."""
        receipt = _load(self._row(entry)["receipt"])
        return int(receipt["returned"]["amount"]) >= int(message.name.rsplit(":", 1)[1])

    def _refund_message(self, entry: Entry, amount: int) -> Message | None:
        """The payment that is on its way, or a new one when the last one has its result."""
        messages, evidence = self._messages(entry, "refund"), self.signer.evidence()
        last = messages[-1] if messages and not messages[-1].finished else None
        if last is not None and self._stands(last.body["record"], "spend", evidence):
            return last
        slot = f"sales.refund:{entry.acceptance_digest}"
        if last is not None:
            payment, total = _unsigned(last.body["record"]), last.name.rsplit(":", 1)[1]
        else:
            payment = self.store.setting(slot)
            if payment is None:
                at = self._at()
                payment = records.build(
                    "wwap.payment", payment_id=new_identifier(), issuer=self.identity,
                    record_keeper=entry.record_keeper, payee=entry.caller,
                    amount=records.money(*entry.asset, amount), issued_at=format_time(at),
                    expires_at=format_time(at + timedelta(days=_PAYMENT_DAYS)),
                    **{"for": digest(_load(self._row(entry)["receipt"]))})
                self.store.set_setting(slot, payment)
            total = entry.returned + int(payment["amount"]["amount"])
        try:
            signed = self.signer.sign(payment, "spend")
        except Refused as error:
            _log.error("The key of this service may not return money at %s: %s", entry.record_keeper[:24], error)
            return None
        body = {"record": signed, "with": [], "objects": [], "evidence": self._evidence()}
        with self.store.transaction() as tx:
            if last is not None:
                self.store.outbox.finish(last.id, "signed again")
            else:
                tx.execute("DELETE FROM settings WHERE name = ?", (slot,))
            number = self.store.outbox.add(f"refund:{entry.acceptance_digest}:{len(messages)}:{total}",
                                           entry.record_keeper, "submit", body, about=entry.acceptance_digest)
        return self.store.outbox.get(number)

    # Questions about an operation

    def _lookup(self, body: Record) -> Record:
        question = self._verify(body["record"], "wwap.lookup", body["evidence"]).record
        entry = self._go_on(self._decide(lambda tx: self._rules().lookup(question, self._at())))
        if entry.content_available(self._at()) and entry.charged > entry.returned and self._content(entry) is None:
            # The answer cannot be fetched any more, so its price goes back whatever the refund rule says (WIR-035).
            self._owe(entry, entry.charged)
            entry = self._steps(entry, True)
        return self._outcome(entry, answer=question["caller"] == entry.caller, papers=True)

    def _close(self, body: Record) -> Record:
        question = self._verify(body["record"], "wwap.close", body["evidence"]).record

        def decide(tx: Transaction) -> Entry:
            self._room_to_bar(self.identity, question)
            return self._rules().close(question, self._at())
        entry = self._decide(decide)
        if entry.state in _FINAL:
            entry = self._steps(entry, False)
        return self._outcome(entry, answer=False)

    def _content(self, entry: Entry) -> bytes | None:
        row = self.store.row("SELECT c.data FROM sales_contents c JOIN sales_operations o ON o.id = c.operation "
                             "WHERE o.provider = ? AND o.caller = ? AND o.operation_key = ?",
                             (entry.provider, entry.caller, entry.operation_key))
        return row and row["data"]

    def _outcome(self, entry: Entry, *, answer: bool, papers: bool = False) -> Record:
        """The reply to accept, lookup and close. An answer that is not charged yet is never in it (WIR-038)."""
        row, own = self._row(entry), self.signer.evidence()
        if row is None:  # A close that did not have to be stored (WIR-040)
            operation = self.signer.sign(operation_record(self.identity, entry, new_identifier()), "serve")
            return _outcome_body(operation, None, None, None, [], [], self._evidence(own=own))
        entry, name = _read_entry(row), entry.acceptance_digest
        operation = self._signed(name, "operation", _load(row["operation"]), "serve", own)
        receipt = _load(row["receipt"])
        if receipt is not None and entry.kept_here:
            receipt = self._signed(name, "receipt", receipt, "record-payment", own)
        stated = content = None
        if answer and entry.state == "ready" and row["answer"] is not None:
            stated = self._signed(name, "answer", _load(row["answer"]), "serve", own)
            content = self._content(entry) if entry.content_available(self._at()) else None
        beside, objects = [], []
        if papers and row["quote"] is not None:
            quote = _load(row["quote"])
            beside = [self._signed(entry.quote_digest, "quote", quote, "offer", own), _load(row["acceptance"])]
            objects = [] if entry.state in _FINAL else self._documents(quote)
        others = [] if entry.kept_here or receipt is None else [entry.record_keeper]
        return _outcome_body(operation, stated, content, receipt, beside, objects, self._evidence(others, own))

    def _statements(self, entry: Entry) -> list[Record]:
        found = self._outcome(entry, answer=False)
        return [item for item in (found["operation"], found["receipt"])
                if item is not None and item["issuer"] == self.identity]

    # Submit

    def _sign_again(self, body: Record) -> list[Record]:
        """The own quote that its holder sent back after a change of keys (WIR-029)."""
        records.check(body["record"], "wwap.quote", self._quote_extensions())
        quote = self._decide(lambda tx: self._rules().sign_again(body["record"], self._at()))
        return [self._signed(digest(quote), "quote", quote, "offer")]

    def _take_record(self, body: Record) -> list[Record]:
        record = body["record"]
        if record.get("issuer") == self.identity:
            return self._take_back(body)
        entry = _Book(self).find(self.identity, str(record.get("caller")), str(record.get("operation_key")))
        if (entry is None or entry.quote_digest is None or entry.kept_here or entry.record_keeper != record.get("issuer")
                or not entry.matches_acceptance(record.get("acceptance_digest"))):
            raise Refused("BINDING_MISMATCH", "This record belongs to no operation here")
        self._read_keeper(entry, [record], body["evidence"])
        return self._statements(self._go_on(entry))

    # After a loss of records (WIR-053, WIR-055)

    def recover(self, *, prior_quotes: EvidenceStore | None = None) -> Rebuilt:
        """Ask every separate record keeper what this provider has sold, after records were lost.

        After a key change, prior_quotes may be a trusted independent store that
        verified and remembered outgoing quotes when their keys were current.
        Only a sale listed by the configured keeper can use that history (WIR-021).

        The working key needs the purpose `recover`. An operation that comes back goes on. When
        this provider kept balances itself, nobody else can give those records back in one step:
        then the answer stays `BUSY` until you call `rebuilt` or `announce_loss`.
        """
        if not self.store.restart.pending(SELLING):
            return Rebuilt(0, (), True)
        keepers = [rail for rail in self._rails if isinstance(rail, Clearing)]
        found, silent = 0, []
        for rail in keepers:
            try:
                self._learn_keeper(rail.keeper)
                for row in self._list_of(rail.keeper):
                    found += self._take_from_list(rail.keeper, row, prior_quotes)
            except (Unreachable, NoReply, Refused) as error:
                _log.warning("The record keeper %s gave no complete list: %s", rail.keeper[:24], error)
                silent.append(rail.keeper)
        own = any(not isinstance(rail, Clearing) for rail in self._rails)
        if not silent and not own:
            self.rebuilt()
        return Rebuilt(found, tuple(silent), not silent and not own)

    def _list_of(self, keeper: str) -> Iterator[Record]:
        """The rows of every page of the list of open operations."""
        last, after = self.store.restart.last_change, None
        since = format_time(last) if last else self.signer.evidence().identity_records[0]["issued_at"]
        for _ in range(self.MAX_PAGES):
            question = self.signer.sign(records.build(
                "wwap.open-operations", caller=self.identity, audience=keeper, since=since, after=after,
                nonce=new_identifier(), issued_at=format_time(self._at())), "recover")
            reply = self._call(keeper, "open-operations", {"record": question, "evidence": self._evidence()})
            stated = self._verify(reply["record"], "wwap.open-operations-list", reply["evidence"]).record
            checked = exchange.check_open_operations(question, stated)
            yield from stated["operations"]
            if checked.ask_after is None:
                return
            after = checked.ask_after
        raise Refused("TOO_LARGE", "The list of this record keeper does not end")

    def _take_from_list(self, keeper: str, listed: Record, prior_quotes: EvidenceStore | None) -> int:
        """Store an operation that only the record keeper still knows. Its quote and acceptance come with a lookup."""
        scope = self.identity, listed["caller"], listed["operation_key"]
        if listed["provider"] != self.identity or _Book(self).find(*scope) is not None:
            return 0
        question = self.signer.sign(records.build(
            "wwap.lookup", caller=self.identity, audience=keeper, operation_key=listed["operation_key"],
            acceptance_digest=listed["acceptance_digest"], nonce=new_identifier(), issued_at=format_time(self._at())),
            "ask")
        reply = self._call(keeper, "lookup", {"record": question, "evidence": self._evidence()})
        acceptance = records.check(_beside(reply, "wwap.acceptance", listed["acceptance_digest"]), "wwap.acceptance")
        quote = records.check(_beside(reply, "wwap.quote", acceptance["quote_digest"]),
                              "wwap.quote", self._quote_extensions())
        if ((quote["issuer"], acceptance["caller"], acceptance["operation_key"]) != scope
                or quote["record_keeper"] != keeper or listed["record_keeper"] != keeper):
            raise Refused("BINDING_MISMATCH", "The listed sale and its papers must agree")
        self.store.evidence.learn(self.signer.evidence())
        self.store.evidence.learn(reply["evidence"])
        try:
            self._verify(quote, "wwap.quote", extensions=self._quote_extensions())
        except Refused:
            if prior_quotes is None:
                raise
            prior_quotes.verify_remembered(quote, "wwap.quote", known_extensions=self._quote_extensions())
        sequence, delegation = self._signer_then(acceptance)
        # The rules of an acceptance make the entry, as they did the first time. The revision is a later one than the
        # record that was lost, and the caller is still missing among those who have shown what they hold.
        again = exchange.OperationRules(self.identity, exchange.MemoryBook([quote])).accept(
            acceptance, parse_time(acceptance["issued_at"]), delegation, identity_sequence=sequence)
        entry = replace(again, state="unknown", revision=again.revision + 1, code="WAITING_FOR_RECORD_KEEPER",
                        recorded_at=self._at(), shown_by=(keeper,))
        # A retry will skip a sale already on disk. Check the keeper's answer
        # before saving and commit the papers and receipt together.
        receipt = self._verify(reply["receipt"], "wwap.receipt").record
        exchange.check_reply(quote, acceptance, receipt, at=self._at())
        book = _Book(self, _Papers(quote, acceptance, quote["service_id"], receipt))
        with self.store.transaction():
            if book.find(*scope) is not None:
                return 0
            book.save(entry)
        return 1

    # Time

    def _go_on_everywhere(self) -> None:
        pending = self.store.restart.pending(SELLING)
        for row in self.store.rows("SELECT entry FROM sales_operations WHERE todo = 1 AND (try_after IS NULL OR "
                                   "try_after <= ?) ORDER BY id", (format_time(self._at()),)):
            entry = _read_entry(row)
            if pending and not self._rules().may_change(entry, self._at()):
                continue
            try:
                self._go_on(entry, asked=False)
            except Exception:  # One operation never stops the others
                _log.exception("Operation %s cannot go on now. It is tried again", entry.operation_key)

    def close(self) -> None:
        """Wait for the work that runs in the background. The store stays open."""
        with self._guard:
            helpers, self._helpers = self._helpers, None
        if helpers is not None:
            helpers.shutdown(wait=True)

    # For the owner

    def _own(self, caller: str, operation_key: str) -> Entry:
        entry = _Book(self).find(self.identity, caller, operation_key)
        if entry is None or entry.quote_digest is None:
            raise StoreError("There is no such purchase.", "service.sales() lists them.")
        return entry

    def _shown_sale(self, entry: Entry) -> Sale:
        return self._sale(self._row(entry))

    def _must_be_known(self, entry: Entry) -> None:
        if not self._rules().may_change(entry, self._at()):
            raise StoreError("Records are missing after a restart, so this operation can have ended already.",
                             "Call recover() when another party keeps the payment records, and announce_loss() otherwise: "
                             "then the callers send what they hold. rebuilt() says that nothing is missing.")

    def deliver(self, caller: str, operation_key: str, content: str | bytes | dict[str, Any] | list[Any], *,
                media_type: str | None = None, limits: Iterable[str] = (), sources: Iterable[Source] = ()) -> Sale:
        """Give the answer of an operation that waits for you, and charge for it.

        Use it for an action that was interrupted, after you have checked that it took place. When
        the delivery time has passed, the caller gets the answer and pays nothing (WIR-034).
        """
        entry = self._current(self._own(caller, operation_key))
        self._must_be_known(entry)
        row = self._row(entry)
        offer = self._offers.get(row["service_id"])
        if offer is None or entry.state in _FINAL or entry.answer_stored:
            raise StoreError(f"This operation does not wait for an answer. Its state is {entry.state}.")
        quote = _load(row["quote"])
        context = Context(caller, offer.service_id, quote["terms"]["rights"], operation_key, row["attempts"],
                          offer.entry["output_types"], offer.sources)
        context.media_type = media_type or context.media_type
        for source in sources:
            context.source(source)
        for text in limits:
            context.limit(text)
        data = _write_output(content)
        answer = self._new_answer(entry, quote, data, context)
        with self._alone(entry) as free:
            if not free:
                raise StoreError("The work on this operation is still running.", "Wait until it ends.")
            self._keep_answer(entry, data, answer)
        return self._shown_sale(self._steps(self._own(caller, operation_key), False))

    def fail(self, caller: str, operation_key: str) -> Sale:
        """Say that no answer will come for an operation that waits for you. The caller pays nothing.

        For an action, check first that nothing can still happen (WIR-034).
        """
        entry = self._current(self._own(caller, operation_key))
        self._must_be_known(entry)
        if entry.state in _FINAL or entry.answer_stored:
            raise StoreError(f"This operation cannot fail any more. Its state is {entry.state}.",
                             "Use refund to give the money back.")
        with self._alone(entry) as free:
            if not free:
                raise StoreError("The work on this operation is still running.", "Wait until it ends.")
            self._finish(entry, "failed", code="COULD_NOT_COMPLETE")
        return self._shown_sale(self._steps(self._own(caller, operation_key), False))

    def refund(self, caller: str, operation_key: str, total: Money | None = None) -> Sale:
        """Give money back after a sale. `total` counts what was returned before, and None means everything.

        So calling this twice returns the money once. What does not get through now is tried
        again by `tick`: see `to_return` in the result.
        """
        entry = self._own(caller, operation_key)
        self._must_be_known(entry)
        wished = entry.charged if total is None else total.amount
        if total is not None and total.asset != entry.asset:
            raise ValueError(f"The price was in {entry.asset[0]}")
        if not 0 <= wished <= entry.charged:
            raise ValueError("Nobody can return more than was charged")
        if wished > entry.returned:
            self._owe(entry, wished)
            entry = self._steps(entry, False)
        return self._shown_sale(entry)

    def problems(self) -> list[str]:
        found = super().problems()
        for row in self.store.rows("SELECT service_id, entry FROM sales_operations WHERE state = 'unknown' "
                                   "ORDER BY id"):
            entry = _read_entry(row)
            if not entry.answer_stored:
                found.append(f"The service {row['service_id']} was interrupted at operation {entry.operation_key}. "
                             "Find out what happened, and call deliver(...) or fail(...).")
        for row in self.store.rows("SELECT * FROM sales_operations WHERE todo = 1 AND give_back != '0'"):
            sale = self._sale(row)
            if sale.to_return:
                found.append(f"{sale.to_return} for operation {sale.operation_key} has not gone back to the caller "
                             "yet.")
        return found


# A separate record keeper

class RecordKeeper(_Party):
    """A party that keeps the balances of callers and pays providers for signed answers (WIR-041).

        keeper = RecordKeeper(name="keeper", store=store, signer=signer, assets={"test:credit": 2},
                              terms="Test units without value. Ask by mail to get some.")
        keeper.accounts.pay_in(caller, Money("20.00", "test:credit"), name="transfer 4711")

    Callers send it their acceptance with Submit before the provider gets it, and providers
    send it the signed answer. It never sees the content of an answer. It decides by its own
    clock, so it has to be reachable all the time: `tick` calls its own public address when it
    is quiet, and after an outage the dates of the others move (WIR-057). The server tells it
    with `reached` which messages came from outside the own network.
    """

    profiles = ("wwap:verify/1",)
    MAX_BARRED_OF_ONE = 100_000

    def __init__(self, *, name: str, store: Store, signer: Signer, terms: str, assets: Mapping[str, int],
                 endpoints: Mapping[str, Sequence[str]] | None = None, transport: Transport | None = None,
                 description: str = "", last_note: datetime | None = None):
        """`terms` say how money comes in and goes out (see `rails.Prepaid`), and `assets` gives each its exponent.

        `last_note` is needed only after a loss of the whole store: see `store.KeeperClock`.
        """
        super().__init__(name=name, store=store, signer=signer, endpoints=endpoints, transport=transport,
                         description=description)
        if not assets:
            raise ValueError('Name at least one asset with its exponent, such as {"test:credit": 2}')
        self.terms, self.assets = checked_terms(terms), dict(assets)
        if any(not asset.startswith("test:") for asset in self.assets):
            _need_separate_note(store)
        self._takes |= {"wwap.acceptance": self._reserve, "wwap.answer": self._charge}
        self.clock = KeeperClock(store, last_note=last_note)
        self.clock.part("sales", self._move_dates)

    def reached(self) -> None:
        """Note that a message arrived from outside the own network (WIR-057).

        The servers in `wwaa.net` call this before they look at such a message. They leave out what
        comes from the own network and every request for the manifest: neither proves anything. A
        server of your own has to do the same.
        """
        try:
            self.clock.note()
        except NoteNotWritten as error:  # `handle` meets the same and answers BUSY, so the sender gets a reply
            _log.error("The restart note could not be replaced: %s", error)

    def _rules(self, papers: _Papers | None = None, *, covered: int = 0, given: Iterable[Mapping[str, Any]] = (),
               answer: Record | None = None) -> exchange.RecordKeeperRules:
        return exchange.RecordKeeperRules(
            self.identity, _Book(self, papers, given=given, answer=answer), announced_at=self._announced(),
            complete=not self.store.restart.pending(SELLING))

    def _offered(self) -> tuple[list[Record], int, list[Record], list[Record]]:
        return ([self._account_service(self.terms, "Balance with this record keeper")], 300,
                [{"asset_id": name, "exponent": exponent} for name, exponent in sorted(self.assets.items())],
                [{"rail": "none", "record_keeper": self.identity}])

    # The clock (WIR-057)

    def _move_dates(self, tx: Transaction, pause: Pause) -> None:
        self._rules().pause(pause.begins, pause.ends)

    def _deciding_at(self, provider: str, caller: str, operation_key: str) -> datetime:
        """The instant that decides about the delivery time of an operation.

        It is the present one. But a time that passed after the last note can still move, when this
        turns out to be a pause. So it has not passed for a message from the own network, or while
        records are missing, until the next note says so.
        """
        now, reached = self._at(), self.clock.now()
        entry = _Book(self).find(provider, caller, operation_key)
        stands = entry is not None and entry.deliver_until is not None and reached < entry.deliver_until <= now
        return reached if stands else now

    def _go_on_everywhere(self) -> None:
        """Test the own public address when nothing arrived for a while (WIR-057)."""
        if self.transport is None or not self.clock.test_due:
            return
        own = self.manifest()
        for locator in locators(own["endpoints"]):
            try:
                if digest(self.transport.send(locator, "manifest", {})) == digest(own):
                    self.clock.note()
                    return
            except (Unreachable, NoReply, Refused) as error:
                _log.warning("The own public address does not answer: %s", error)

    # Money for one purchase

    def _reserve(self, body: Record) -> list[Record]:
        """Set the price of an accepted quote aside, once (WIR-041)."""
        acceptance = records.check(body["record"], "wwap.acceptance")
        self.store.evidence.learn(body["evidence"])
        known = self.store.evidence.known((acceptance["caller"],))
        entry = self._decide(lambda tx: self._rules().decided(acceptance, known, self._at()))
        if entry is None:
            quote = _beside(body, "wwap.quote", acceptance["quote_digest"])
            if quote.get("record_keeper") != self.identity:
                raise Refused("BINDING_MISMATCH", "The quote names another record keeper")
            if quote.get("rail") != Clearing.name:  # Its money would not be taken from the accounts here
                raise Refused("UNSUPPORTED_CRITICAL", "This record keeper implements the rail clearing alone")
            verified = self._verify(acceptance, "wwap.acceptance")
            self._verify(quote, "wwap.quote", extensions=self._quote_extensions())
            if self.assets.get(quote["price"]["asset_id"]) != quote["price"]["exponent"]:
                raise Refused("ASSET_MISMATCH", "This record keeper has no accounts in this asset")

            def decide(tx: Transaction) -> Entry:
                self._check_total(quote, acceptance, verified.delegation)
                return self._rules(_Papers(quote, verified.record, quote["service_id"])).reserve(
                    quote, acceptance, self._at(), verified.delegation, identity_sequence=verified.sequence)
            entry = self._decide(decide)
        return self._statements(entry)

    def _charge(self, body: Record) -> list[Record]:
        """Charge once for the signed answer of the provider (WIR-041)."""
        answer = self._verify(body["record"], "wwap.answer", body["evidence"]).record
        scope = answer["issuer"], answer["audience"], answer["operation_key"]
        return self._statements(self._decide(
            lambda tx: self._rules(answer=answer).charge(answer, self._deciding_at(*scope))))

    def _take_record(self, body: Record) -> list[Record]:
        """Own records that come back, or the signed end of an operation by its provider (WIR-034)."""
        if body["record"].get("issuer") == self.identity or body["record"]["type"] != "wwap.operation":
            return super()._take_record(body)
        ended = self._verify(body["record"], "wwap.operation", body["evidence"]).record

        def decide(tx: Transaction) -> Entry:
            self._room_to_bar(ended["issuer"], ended)
            return self._rules().provider_ended(ended, self._at())
        return self._statements(self._decide(decide))

    def _close(self, body: Record) -> Record:
        """Free the amount when nobody can deliver any more (WIR-054). The audience of the close is the provider."""
        question = self._verify(body["record"], "wwap.close", body["evidence"]).record
        ended = self._end_beside(body, question)
        records.check_start(question["issued_at"], self._at())

        def decide(tx: Transaction) -> Entry:
            self._room_to_bar(question["audience"], question)
            at = self._deciding_at(question["audience"], question["caller"], question["operation_key"])
            # The date of the question is checked above, by the present time.
            return self._rules().close({**question, "issued_at": format_time(at)}, at, ended)
        return self._outcome(self._decide(decide))

    def _end_beside(self, body: Record, question: Record) -> Record | None:
        """The signed `failed` or `refused` of the provider in `with`. One that does not verify is not needed."""
        for item in body["with"]:
            if item.get("type") == "wwap.operation" and item.get("issuer") == question["audience"] \
                    and item.get("state") in ("failed", "refused") \
                    and item.get("acceptance_digest") == question["acceptance_digest"]:
                try:
                    return self._verify(item, "wwap.operation").record
                except Refused as error:
                    _log.info("The operation beside a close does not count: %s", error)
        return None

    def _lookup(self, body: Record) -> Record:
        question = self._verify(body["record"], "wwap.lookup", body["evidence"]).record
        def decide(tx: Transaction) -> Entry:
            return self._rules().lookup(question, self._at(), reached_at=self.clock.now())

        return self._outcome(self._decide(decide), papers=True)

    def _outcome(self, entry: Entry, *, papers: bool = False) -> Record:
        """The reply to a lookup or a close: the receipt and the own refusal, and never the answer (WIR-038)."""
        row, found = self._row(entry), {item["type"]: item for item in self._statements(entry)}
        beside: list[Record] = []
        if papers and row["quote"] is not None:
            beside = [_load(row["quote"]), _load(row["acceptance"])]
        return _outcome_body(found.get("wwap.operation"), None, None, found.get("wwap.receipt"), beside, [],
                             self._evidence([entry.provider, entry.caller] if beside else []))

    def _statements(self, entry: Entry) -> list[Record]:
        row, name, own = self._row(entry), entry.acceptance_digest, self.signer.evidence()
        stated = [(kind, _load(row[kind]), purpose) for kind, purpose in
                  (("operation", "serve"), ("receipt", "record-payment")) if row[kind] is not None]
        return [self._signed(name, kind, record, purpose, own) for kind, record, purpose in stated]

    def _give_back(self, entry: Entry, amount: int, at: datetime) -> Entry:
        return self._rules().give_back(entry.provider, entry.caller, entry.operation_key, amount, at)

    # It sells nothing itself

    def _quote(self, body: Record) -> Record:
        raise Refused("NOT_AVAILABLE", "This party keeps payment records and sells nothing")

    def _accept(self, body: Record) -> Record:
        raise Refused("BINDING_MISMATCH", "The acceptance is for another provider. Send it here with Submit")


# Small helpers

_TYPES = {"text": TEXT, "json": JSON, "bytes": BYTES}


def _kind(hint: Any, what: str) -> str:
    """How a handler takes its input or gives its answer: as text, as JSON or as bytes."""
    plain = typing.get_origin(hint) or hint
    if hint is inspect.Parameter.empty or plain is str:
        return "text"
    if plain is bytes:
        return "bytes"
    if isinstance(plain, type) and issubclass(plain, (dict, list, Mapping)):
        return "json"
    raise TypeError(f"{what} is str, bytes, dict or list, and not {hint!r}")


def _signature(handler: Callable[..., Any]) -> tuple[str, str | None, str]:
    """What the function takes, the name of its parameter for the `Context`, and what it returns."""
    if not callable(handler):
        raise TypeError("Put the decorator on a function")
    shape = inspect.signature(handler)
    hints = typing.get_type_hints(handler if inspect.isroutine(handler) else type(handler).__call__)
    hints = {name: hints.get(name, inspect.Parameter.empty) for name in (*shape.parameters, "return")}
    context = next((name for name in shape.parameters if hints[name] is Context), None)
    asked = [name for name, item in shape.parameters.items() if name != context and item.default is item.empty
             and item.kind not in (item.VAR_POSITIONAL, item.VAR_KEYWORD)]
    if len(asked) != 1:
        raise TypeError("A service takes one input, and a parameter with the type Context when it needs one")
    answer = hints["return"]
    if inspect.iscoroutinefunction(handler) and typing.get_origin(answer) is Coroutine:
        answer = typing.get_args(answer)[2]
    return _kind(hints[asked[0]], "The input of a service"), context, _kind(answer, "The answer of a service")


def _read_input(takes: str, given: bytes) -> Any:
    try:
        return given if takes == "bytes" else given.decode("utf-8") if takes == "text" else json.loads(given)
    except (ValueError, RecursionError):
        raise Refused("MALFORMED", "The input is not text in UTF-8" if takes == "text"
                      else "The input is not JSON") from None


def _write_output(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    raise TypeError(f"A service returns str, bytes, dict or list, and not {type(value).__name__}")


def _run(offer: _Offer, given: bytes, context: Context) -> bytes:
    """Call the function of a service. An `async` one gets an event loop of its own."""
    known = {offer.context: context} if offer.context else {}
    parameter = next(name for name in inspect.signature(offer.handler).parameters if name != offer.context)
    value = offer.handler(**{parameter: _read_input(offer.takes, given)}, **known)
    if inspect.isawaitable(value):
        waiting = value

        async def wait() -> Any:
            return await waiting
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            value = asyncio.run(wait())
        else:  # The server has a loop in this thread already, and it cannot run another one.
            with ThreadPoolExecutor(1) as helper:
                value = helper.submit(asyncio.run, wait()).result()
    return _write_output(value)


def _document(title: str, item: str | bytes | tuple[str, bytes]) -> tuple[Record, bytes]:
    """A document of the terms: its entry in the quote, and its bytes."""
    media_type, raw = item if isinstance(item, tuple) else (TEXT, item.encode("utf-8")) if isinstance(item, str) \
        else (BYTES, item)
    content = {"media_type": media_type, "size": str(len(raw)), "digest": raw_digest(raw)}
    return {"title": title, "content": content}, raw


def _payees(provider: str, price: Money, sources: Sequence[Source]) -> list[Record]:
    """Who gets which part of the price. The provider gets what the sources leave (WIR-030)."""
    if not price:
        return []
    shares = [source.share for source in sources if source.share is not None]
    if any(share.asset != price.asset for share in shares):
        raise ValueError("The shares of the sources are in the asset of the price")
    left = price.amount - sum(share.amount for share in shares)
    if left < 0:
        raise ValueError(f"The shares of the sources are above the price of {price}")
    return [{"identity": provider, "role": "provider", "amount": counter(left)},
            *({"identity": source.identity, "role": source.role, "amount": counter(source.share.amount)}
              for source in sources if source.identity and source.share)]


def _charges(quote: Record, used: Iterable[Source]) -> tuple[int, ...]:
    """What the answer costs for each payee of its quote. A source that was not used gets nothing (WIR-041)."""
    shares = [(source.identity, source.role, source.share.amount) for source in used if source.share]
    amounts = []
    for place, payee in enumerate(quote["terms"]["payees"]):
        share = payee["identity"], payee["role"], int(payee["amount"])
        if place and share not in shares:
            amounts.append(0)
            continue
        if place:
            shares.remove(share)
        amounts.append(share[2])
    return tuple(amounts)


def _outcome_body(operation: Record | None, answer: Record | None, content: bytes | None, receipt: Record | None,
                  beside: list[Record], objects: list[str], evidence: Record) -> Record:
    """The reply to accept, lookup and close (WIR-043). What does not exist, or may not be shown yet, is null."""
    return {"operation": operation, "answer": answer, "content": None if content is None else b64(content),
            "receipt": receipt, "with": beside, "objects": objects, "evidence": evidence}


def _first(found: Iterable[Record], kind: str) -> Record:
    for item in found:
        if item.get("type") == kind:
            return item
    raise Refused("BINDING_MISMATCH", f"The reply has no {kind}")


def _need_separate_note(store: Store) -> None:
    if not store.note_is_atomic():
        raise StoreError(
            "This restart note cannot compare and replace in one step.",
            "Use a note with atomic replace(expected, text) for the record keeper (WIR-053).")
    if not store.note_is_separate():
        raise StoreError(
            "This party would keep money for others, and its restart note lies beside its records.",
            "Put the note on another disk: Store.open(..., note=FileNote(...)). After a restart from a backup it shows "
            "that records are missing (WIR-053).")
