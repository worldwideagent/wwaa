"""The agent of an owner: it asks, buys once, remembers what it bought, and recovers.

    with Agent.create("my-agent", "me", passphrase=..., limit=Money("5.00", "test:credit")) as me:
        result = me.ask("https://desk.example", "survey-check", "Which wall can carry the beam?")
        print(result.text, result.paid)

What you can rely on:

- The same question is one purchase. Ask it again after a lost reply, a crash or a restart, and
  the agent goes on with the purchase that it has stored: the same operation key, the same bytes
  and one charge. This also holds when the price is zero. Only `new=True` buys again.
- An error never says that a purchase failed. The agent looks the purchase up or closes it
  before it raises, and `error.operation` shows what is still set aside (WIR-037).
- Nothing is bought without a limit that the owner has set, or their yes to the exact offer.

Only one process can have an agent open. Its threads can share it.
"""
import asyncio
import json
import os
import threading
import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, TypeVar

from . import errors, net, wallet as wallets
from .errors import (ApprovalNeeded, Declined, KeyProblem, LimitTooLow, NoReply, NotAvailable, NotDelivered,
                     OutcomeUnknown, PaidNotAnswered, StillOpen, StillWorking, Unreachable, WWAPError)
from .keys import COST, KeyFolder, KeyLimit, KeyMissing
from .policy import Policy, Purchase
from .rails import reversible_until
from .signing import KeysError, Signer, SystemClock, authority
from .standard import bodies, encoding, exchange, records
from .standard.encoding import b64, digest, format_time, new_identifier, parse_time, unb64
from .standard.errors import Refused
from .standard.identity import Evidence
from .store import BUYING, Clock, Fault, OwnerLog, RestartNote, Store, StoreInUse, Verified
from .wallet import Amounts, Money, Operation, Wallet

if TYPE_CHECKING:
    from .model_view import ModelView

__all__ = ["Agent", "AsyncAgent", "Balance", "Document", "Quote", "Recovered", "Result", "ReversiblePayment",
           "Source"]

PURPOSES = ("ask", "offer", "record-payment", "serve", "spend")
"""What the working key of a new agent may sign: everything for buying and for selling."""
WAIT = 60.0
"""Seconds that a question waits for its answer, when the caller names no other number."""

_REQUEST_LASTS, _ACCEPTANCE_LASTS = timedelta(minutes=10), timedelta(hours=1)
_MANIFEST_IS_NEW, _HARDLY_LEFT = timedelta(minutes=10), timedelta(seconds=10)
_MOST_FAILURES = 6
_FIRST_PAUSE, _LONGEST_PAUSE = 0.5, 15.0
_MOST_PAGES = 1000
_MOST_NAMED = 10
_TEXT = ("text/plain; charset=utf-8", "text/plain;charset=utf-8", "text/plain")
_JSON = ("application/json",)
_WORTHLESS = "test:credit"
_BINDINGS = {"https": "https", "wss": "frame-websocket", "tls": "frame-stream"}
_FINAL = ("ready", "failed", "refused")
_KNOWN_TERMS = ("subject-to-availability/1",)
"""The critical extensions of a quote whose effect this module shows to the owner before they accept."""
_T = TypeVar("_T")
# After one of these codes, new papers for the same operation can help.
_NEW_PAPERS = frozenset({"QUOTE_EXPIRED", "NOT_CURRENT"})
# With one of these the purchase stays open, because asking again can bring it to its outcome.
_KEEP_OPEN = (OutcomeUnknown, StillWorking, Unreachable, NoReply, errors.Busy, ApprovalNeeded, errors.FundsNotAvailable)

_TABLES = [[
    """CREATE TABLE agent_questions (
        id INTEGER PRIMARY KEY, need TEXT NOT NULL, provider TEXT NOT NULL, service_id TEXT NOT NULL,
        operation_key TEXT NOT NULL UNIQUE, use TEXT NOT NULL, media_type TEXT NOT NULL, input BLOB,
        request BLOB, asked_at TEXT NOT NULL) STRICT""",
    "CREATE INDEX agent_questions_need ON agent_questions (need, provider, service_id)",
    """CREATE TABLE agent_quotes (
        id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE, question INTEGER NOT NULL REFERENCES agent_questions (id),
        request BLOB NOT NULL, quote BLOB NOT NULL, expires_at TEXT NOT NULL,
        declined INTEGER NOT NULL DEFAULT 0) STRICT""",
    "CREATE INDEX agent_quotes_question ON agent_quotes (question)",
    """CREATE TABLE agent_addresses (
        address TEXT PRIMARY KEY, identity TEXT NOT NULL, seen_at TEXT NOT NULL) STRICT, WITHOUT ROWID""",
    "CREATE TABLE agent_providers (identity TEXT PRIMARY KEY, seen_at TEXT NOT NULL) STRICT, WITHOUT ROWID",
]]


# What people read

class Document(NamedTuple):
    """Further terms of a quote. A member of the quote applies when both say something (WIR-030)."""

    title: str
    media_type: str
    content: bytes

    @property
    def text(self) -> str:
        return _as_text(self.media_type, self.content)


class Source(NamedTuple):
    """Something that the answer is built on, as the provider states it."""

    title: str
    role: str
    digest: str


class ReversiblePayment(NamedTuple):
    """A payment that its rail can still take back until this instant (WIR-036)."""

    amount: Money
    until: datetime
    operation: Operation


@dataclass(frozen=True)
class Quote:
    """An offer with a price, checked against your question. It is an offer until you accept it."""

    id: str
    """Its digest. `agent.accept` takes this as well, for example after a restart."""
    provider: str
    service_id: str
    price: Money
    """The most that you can be charged, with every fee."""
    use: tuple[str, ...]
    """What you asked for."""
    rights: tuple[str, ...]
    """What you may do with the answer."""
    expires_at: datetime
    deliver_within: timedelta
    refund: str
    rail: str
    record_keeper: str
    """Who holds the money. Only this party can release an amount that is set aside."""
    documents: tuple[Document, ...] = field(repr=False)
    notes: tuple[str, ...] = field(repr=False)
    """What people should know before they accept, in plain sentences."""
    operation_key: str = field(repr=False)
    """The purchase that this quote belongs to. It is the same for every quote for the same question."""
    record: dict[str, Any] = field(repr=False, compare=False)


@dataclass(frozen=True)
class Result:
    """An answer with its checked papers."""

    content: bytes = field(repr=False)
    media_type: str
    sources: tuple[Source, ...] = field(repr=False)
    limits: tuple[str, ...]
    """What the answer does not establish, in the words of the provider."""
    rights: tuple[str, ...]
    """What you may do with the answer. Nothing else is granted."""
    paid: Money
    """What it has cost: charged, less returned."""
    receipt: dict[str, Any] | None = field(repr=False, compare=False)
    operation: Operation
    provider: str
    documents: tuple[Document, ...] = field(repr=False)
    continued: bool = False
    """True when this call bought nothing: it went on with an earlier purchase for the same question.
    `operation.created_at` says when that was. Ask with `new=True` for a new answer."""
    reversible_until: datetime | None = None
    """Until this instant the rail can take the payment back. A booked payment is not always final (WIR-036)."""
    notes: tuple[str, ...] = ()
    """What people should know about this answer or its payment, in plain sentences."""

    @property
    def text(self) -> str:
        """The answer as text. For another kind of answer use `content`."""
        return _as_text(self.media_type, self.content)


@dataclass(frozen=True)
class Balance:
    """The money of the agent in one asset."""

    available: Money
    """What is left for new purchases."""
    set_aside: Money
    spent: Money
    reversible: tuple[ReversiblePayment, ...] = ()
    """What is booked and can still be taken back, each with its last instant."""


class Recovered(list[Operation]):
    """The purchases that were open or came back, as they are now, and what else the partners said."""

    def __init__(self, operations: Iterable[Operation] = (), *, silent: Iterable[str] = (),
                 balances: Mapping[str, Amounts] | None = None, other: Mapping[str, Sequence[Any]] | None = None,
                 notes: Iterable[str] = ()):
        super().__init__(operations)
        self.silent = tuple(silent)
        """Partners that have not said what is open there. Until all have, the agent buys nothing."""
        self.balances = dict(balances or {})
        """What this agent owns and can use at each partner, as that partner signed it."""
        self.other = {name: tuple(items) for name, items in (other or {}).items()}
        """Everything else that is open at each partner, such as a pledge: `type`, `digest` and `open`."""
        self.notes = tuple(notes)


@dataclass(frozen=True)
class _Wish:
    """What the caller of `ask` allows. None of it changes what the question is."""

    limit: Money | None = None
    approve: Callable[[Quote], bool] | None = None
    new: bool = False
    accept_both: bool = False
    from_model: bool = False
    reason: str = ""
    wait: float = WAIT


@dataclass(frozen=True)
class _Question:
    """What somebody wants to know. Two with the same `need` are the same question."""

    need: str
    to: Any
    provider: str | None
    """The identity that it goes to, or None while the agent does not know who that is."""
    service_id: str
    use: tuple[str, ...]
    kinds: tuple[str, ...]
    """The media types that fit, the best one first. Empty: any one that the service takes alone."""
    content: bytes = field(repr=False)
    media_type: str = ""
    """What the service takes. Empty until its manifest was read."""


def _as_text(media_type: str, content: bytes) -> str:
    kind = media_type.partition(";")[0].strip().lower()
    if not kind.startswith("text/") and kind != "application/json" and not kind.endswith("+json"):
        raise TypeError(f"This is {media_type} and not text. Use content.")
    return content.decode("utf-8")


def _need(use: Sequence[str], content: bytes, tag: str) -> str:
    """The name of a need, out of what the caller says and nothing else.

    It leaves the provider out, because the same question elsewhere is a replacement (WIR-037), and
    the media type, because the provider can change what it takes between two calls.
    """
    return encoding.raw_digest(encoding.canonical(
        {"use": list(use), "input": encoding.raw_digest(content), "tag": tag}))


def _paid_not_answered(operation: Operation) -> bool:
    """Whether it was charged and the provider has not signed what became of it (WIR-034)."""
    charged = operation.settled or not operation.written_off  # What was only written off counts as spent as well
    return bool(operation.spent) and charged and operation.state not in _FINAL


def _over(operation: Operation) -> bool:
    """Whether nothing can change any more: every amount is settled, and no answer is missing."""
    return operation.settled and operation.state not in ("accepted", "unknown") and not _paid_not_answered(operation)


def _newest(receipts: Sequence[dict[str, Any]]) -> dict[str, Any] | None:
    """The receipt that counts: the newest one of each line, and of these the one that frees less (WIR-041)."""
    def not_free(receipt: Mapping[str, Any]) -> tuple[int, int]:
        spent = int(receipt["charged"]["amount"]) - int(receipt["returned"]["amount"])
        return spent + int(receipt["still_chargeable"]["amount"]), spent
    return max(wallets._newest_receipts(receipts), key=not_free, default=None)  # type: ignore[return-value]


class _Patience:
    """How long to go on with one thing: some seconds in all, and a few failures in a row."""

    def __init__(self, sleep: Callable[[float], None], wait: float):
        self._sleep, self._left = sleep, wait
        self._pause, self._failures = _FIRST_PAUSE, 0

    def good(self) -> None:
        self._failures = 0

    def failed(self) -> None:
        self._failures += 1

    def pause(self, at_least: float = 0.0) -> bool:
        """Wait before the next try. False when it is time to stop."""
        seconds = max(self._pause, at_least)
        if self._failures >= _MOST_FAILURES or seconds > self._left:
            return False
        self._sleep(seconds)
        self._left -= seconds
        self._pause = min(2 * self._pause, _LONGEST_PAUSE)
        return True


# The agent

class Agent:
    """An agent on disk. Make one with `create`, open it again with `open`, and close it at the end.

    `wallet` shows its money, `store` its records and `keys` its identity. A program for a language
    model gets `model_view()` and nothing else (WIR-032).
    """

    def __init__(self, folder: Path, keys: KeyFolder, store: Store, signer: Signer, *, clock: Clock,
                 transport: "net.Transport | None" = None, policy: Policy | None = None):
        """Use `create` or `open`. This only puts the parts together, for example with a `RemoteSigner`."""
        self.folder, self.keys, self.store, self.signer, self.clock = folder, keys, store, signer, clock
        self.transport = transport if transport is not None else net.Internet()
        self.policy = policy if policy is not None else Policy()
        """The rules of the owner. See `wwaa.policy`."""
        store.component("agent", _TABLES)
        self.wallet = Wallet(store, keys.identity)
        self.endpoints: dict[str, list[str]] = store.setting("agent.endpoints", {})
        """Where others can reach this agent, as in its manifest. Empty for an agent that only asks."""
        self.aio = AsyncAgent(self)
        """The same methods for programs with `asyncio`."""
        self._guard, self._making = threading.Lock(), threading.RLock()
        self._signer_lock = threading.RLock()
        self._signer_changed: list[Callable[[], Any]] = []
        self._busy: dict[str, tuple[threading.Lock, int]] = {}
        self._desk: Any = None
        self._learn_own_keys()
        if store.restart.pending(BUYING):
            # The lost copy may have accepted an offer that this one only knows as a question (WIR-055).
            for row in store.rows("SELECT DISTINCT provider FROM agent_questions"):
                self.wallet.add_partner(row["provider"])
        else:
            self._tidy()

    # On disk

    @classmethod
    def create(cls, path: str | os.PathLike[str], name: str, *, passphrase: str, limit: Money | None = None,
               in_total: Money | None = None, key_limits: Iterable[KeyLimit] | None = None,
               purposes: Iterable[str] = PURPOSES, clock: Clock | None = None,
               transport: "net.Transport | None" = None, locator: str | Iterable[str] = (),
               policy: Policy | None = None, note: RestartNote | None = None, owner_log: OwnerLog | None = None,
               own_host: bool = True, quick: bool = False) -> "Agent":
        """Make a new agent with a new identity in the folder `path`.

        `limit` is what it may spend on one question without asking you, and `in_total` on all of
        them together, by default the same amount. Without a limit it asks you about every price.
        `key_limits` are the limits of its working key. They follow `limit` when you name none, so
        a thief of that key can spend no more than that (WIR-022).

        `locator` is the address where others reach this agent when it sells, such as
        `https://desk.example`, or a list of them.

        On a computer that is not yours, say `own_host=False` and give an `owner_log` that you can
        read without that computer (WIR-032). Export the identity to another place soon with
        `agent.keys.export(folder)`. `quick=True` is for tests and demos only.
        """
        clock, folder, endpoints = clock or SystemClock(), Path(path).absolute(), _endpoints(locator)
        with errors.explained():
            if limit is not None:
                in_total = limit if in_total is None else in_total
                in_total._same(limit)
            keys = KeyFolder.create(folder / "keys", passphrase, clock=clock, cost=10 if quick else COST)
            keys.add_working_key(passphrase, purposes, limits=_key_limits(limit, in_total, key_limits))
            store = Store.create(folder / "store", clock=clock, note=note, owner_log=owner_log, own_host=own_host,
                                 flush_disk=not quick)
            try:
                store.set_setting("agent.name", name)
                store.set_setting("agent.endpoints", endpoints)
                agent = cls(folder, keys, store, keys.signer(passphrase), clock=clock, transport=transport,
                            policy=policy)
                if limit is not None and in_total is not None:
                    agent.wallet.set_limit(limit, in_total)
            except BaseException:
                store.close()
                raise
            return agent

    @classmethod
    def open(cls, path: str | os.PathLike[str], *, passphrase: str, clock: Clock | None = None,
             transport: "net.Transport | None" = None, locator: str | Iterable[str] | None = None,
             policy: Policy | None = None, note: RestartNote | None = None, owner_log: OwnerLog | None = None,
             own_host: bool = True, wait: float = 0.0, renew_key: bool = False, quick: bool = False) -> "Agent":
        """Open an agent that exists. Only one process can have it open.

        When another one has it, this waits up to `wait` seconds and then raises `AgentInUse`.
        Call `recover()` next when the last run ended in the middle of something. Asking the same
        questions again does the same.

        A working key lasts 90 days. `problems()` says so in time, and `renew_key=True` makes a new
        one with the present limits, also when the old one has ended. The other arguments are those
        of `create`. Without a `locator` the last one counts.
        """
        clock, folder = clock or SystemClock(), Path(path).absolute()
        end = time.monotonic() + wait
        with errors.explained():
            keys = KeyFolder.open(folder / "keys", clock=clock, cost=10 if quick else COST)
            while True:
                try:
                    store = Store.open(folder / "store", clock=clock, note=note, owner_log=owner_log,
                                       own_host=own_host, flush_disk=not quick)
                    break
                except StoreInUse:
                    if time.monotonic() >= end:
                        raise
                    time.sleep(0.02)
            try:
                if locator is not None:
                    store.set_setting("agent.endpoints", _endpoints(locator))
                try:
                    signer: Signer = keys.signer(passphrase)
                except KeyMissing as error:
                    # While records are missing the agent buys nothing, and `recover` makes a new key.
                    if not renew_key and not store.restart.pending(BUYING):
                        raise KeyProblem(error.what_happened, "Open it with renew_key=True to make a new one.") \
                            from error
                    signer = keys.identity_signer(passphrase)
                agent = cls(folder, keys, store, signer, clock=clock, transport=transport, policy=policy)
                if renew_key:
                    agent.renew_key(passphrase)
                return agent
            except BaseException:
                store.close()
                raise

    def close(self) -> None:
        """Close the files and let go of the keys. What was stored goes on after the next `open`."""
        if self._desk is not None:
            self._desk.close()
        self.store.close()
        with self._signer_lock:
            close = getattr(self.signer, "close", None)
            if close is not None:
                close()

    def __enter__(self) -> "Agent":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"<Agent {self.name!r}>"

    @property
    def name(self) -> str:
        """What you call it. Others know it by its `identity`."""
        return str(self.store.setting("agent.name", ""))

    @property
    def identity(self) -> str:
        """The name by which others know this agent. It never changes."""
        return self.keys.identity

    def _own_evidence(self) -> Evidence:
        with self._signer_lock:
            return self.signer.evidence()

    def _learn_own_keys(self) -> None:
        with errors.explained():
            self.store.evidence.learn(self._own_evidence())

    def _tidy(self) -> None:
        """Forget old questions that were never bought. A question that was bought is kept for good, so that
        asking it again finds the purchase. While records are missing, nobody knows which ones were bought."""
        old = format_time(self.clock.now() - timedelta(days=1))
        bought = "(SELECT 1 FROM operations o JOIN agent_questions n ON n.operation_key = o.operation_key WHERE n.id = "
        with errors.explained(), self.store.within() as tx:
            if self.store.row("SELECT 1 FROM agent_questions WHERE asked_at < ? AND NOT EXISTS "
                              f"{bought} agent_questions.id) LIMIT 1", (old,)):
                tx.execute(f"DELETE FROM agent_quotes WHERE expires_at < ? AND NOT EXISTS {bought} question)", (old,))
                tx.execute("DELETE FROM agent_questions WHERE asked_at < ? AND NOT EXISTS "
                           f"{bought} agent_questions.id) AND NOT EXISTS "
                           "(SELECT 1 FROM agent_quotes q WHERE q.question = agent_questions.id)", (old,))

    # The limits of the owner

    def set_limit(self, per_operation: Money, in_total: Money | None = None, *, record_keeper: str | None = None,
                  without_end: Money | None = None, passphrase: str | None = None) -> None:
        """Allow this much without asking you again. See `Wallet.set_limit`.

        A model or another party can never do this. When the working key may not spend that much,
        give the passphrase: the agent then makes a new key with the new limits and ends the old
        one after an hour, when nothing that it has signed can still be on its way.
        """
        total = per_operation if in_total is None else in_total
        with errors.explained():
            if per_operation and not self._key_covers(per_operation, total, record_keeper):
                if passphrase is None:
                    raise KeyProblem("The working key of this agent may not spend that much.",
                                     "Call set_limit again with passphrase=..., so that it can make a new key.")
                wanted = [KeyLimit(limit.per_operation, limit.in_total, limit.record_keeper)
                          for limit in self.wallet.limits
                          if limit.per_operation and (limit.per_operation.asset, limit.record_keeper) !=
                          (per_operation.asset, record_keeper)]
                self._replace_key(passphrase, [*wanted, KeyLimit(per_operation, total, record_keeper)])
            self.wallet.set_limit(per_operation, total, record_keeper=record_keeper, without_end=without_end)

    def _key_covers(self, amount: Money, total: Money, record_keeper: str | None) -> bool:
        known, at = self.store.evidence.known((self.identity,)), self.clock.now()
        for key in self._own_evidence().delegations:
            try:
                entry = authority(known, self.identity, key["key"]["key_id"], "spend", at).limit(
                    amount.asset_id, amount.exponent, record_keeper)
            except Refused:
                continue
            if entry is not None and entry.per_operation >= amount.amount and entry.total >= total.amount:
                return True
        return False

    def renew_key(self, passphrase: str) -> None:
        """Replace the working key before it ends, with the present limits. Their totals begin again."""
        with errors.explained():
            self._replace_key(passphrase, [KeyLimit(limit.per_operation, limit.in_total, limit.record_keeper)
                                           for limit in self.wallet.limits if limit.per_operation])

    def _replace_key(self, passphrase: str, limits: Iterable[KeyLimit]) -> None:
        with self._signer_lock:
            earlier = self.keys.working_keys
            old = [key for key in earlier if key.refusal is None]
            purposes = sorted({name for key in old or earlier for name in key.purposes} - {"recover"}) or PURPOSES
            self.keys.add_working_key(passphrase, purposes, limits=_key_limits(None, None, limits))
            if old:
                self.keys.revoke(passphrase, [key.delegation_id for key in old], "It was replaced by a new key",
                                 effective_at=self.clock.now() + _ACCEPTANCE_LASTS)
            self._use_signer(self.keys.signer(passphrase))

    def _use_signer(self, signer: Signer) -> None:
        with self._signer_lock:
            earlier, self.signer = self.signer, signer
            if self._desk is not None:
                self._desk.signer = signer
            self._learn_own_keys()
            if hasattr(earlier, "close"):
                earlier.close()
            listeners = list(self._signer_changed)
        for tell in listeners:
            tell()

    # Other parties

    def add_provider(self, to: Any) -> str:
        """Get to know a provider, for example by its address, and return its identity.

        `ask` does this by itself. The agent remembers who answered at an address and refuses
        anybody else there later. When you know that an address has a new owner, call this again.
        """
        with errors.explained():
            if isinstance(to, str) and "://" in to:
                with self.store.within() as tx:
                    tx.execute("DELETE FROM agent_addresses WHERE address = ?", (to.rstrip("/"),))
            return str(self._manifest_of(to, newest=True)["issuer"])

    def providers(self) -> list[dict[str, Any]]:
        """The newest manifest of every provider that this agent has got to know."""
        rows = self.store.rows("SELECT identity FROM agent_providers WHERE identity != ? ORDER BY identity",
                               (self.identity,))
        found = [self.store.evidence.manifest(row["identity"]) for row in rows]
        return [manifest for manifest in found if manifest is not None]

    def add_account(self, to: Any, *, rail: str = "clearing") -> str | None:
        """Say that this agent has an account at a record keeper, so that it can pay there.

        Returns the terms for paying in and out, or None when the record keeper does not state
        them. Read them before you pay money in (WIR-025). Record a payment to it with
        `agent.wallet.fund(..., record_keeper=...)`.
        """
        with errors.explained():
            manifest = self._manifest_of(to)
            pair = {"rail": rail, "record_keeper": manifest["issuer"]}
            exchange._implemented("rails", rail, ())
            with self.store.within():
                accounts = self.accounts
                if pair not in accounts:
                    self.store.set_setting("agent.accounts", [*accounts, pair])
            return exchange.account_terms(manifest)

    @property
    def accounts(self) -> list[dict[str, str]]:
        """Where this agent has an account: `rail` and `record_keeper`."""
        return list(self.store.setting("agent.accounts", []))

    def _manifest_of(self, to: Any, *, newest: bool = False) -> dict[str, Any]:
        """The verified manifest of `to`: an address, an identity, a manifest, an agent or a service."""
        if isinstance(to, Mapping):
            manifest = self.store.evidence.take_manifest(to)
            self._note(manifest, None)
            return manifest
        if isinstance(to, str) and "://" in to:
            address = to.rstrip("/")
            net.parse_address(address)  # A wrong address does not become right by waiting
            return self._manifest_at(address, self._identity_of(address), newest=newest)
        if isinstance(to, str):
            endpoints = self.wallet.address_of(to)
            if not endpoints:
                raise Unreachable(f"This agent does not know {to[:80]!r}.", "Give the address of the provider, such as "
                                                                            "https://desk.example, or its manifest.")
            return self._manifest_from(to, endpoints, newest=newest)
        name, endpoints = getattr(to, "identity", None), getattr(to, "endpoints", None)
        if not isinstance(name, str) or not isinstance(endpoints, Mapping):
            raise TypeError("Name the provider by its address, its identity, its manifest or its agent")
        return self._manifest_from(name, endpoints, newest=newest)

    def _manifest_from(self, identity: str, endpoints: Mapping[str, Sequence[str]], *,
                       newest: bool = False) -> dict[str, Any]:
        failed: WWAPError = Unreachable("This party has not published an address.",
                                        "An agent that sells needs a locator, so that others can reach it.")
        for address in net.locators(endpoints):
            try:
                return self._manifest_at(address, identity, newest=newest)
            except (Unreachable, NoReply, errors.BindingMismatch) as error:
                failed = error
        raise failed

    def _manifest_at(self, address: str, expected: str | None, *, newest: bool = False) -> dict[str, Any]:
        """The manifest at an address. Only `expected` may answer there, once its name is known (WIR-044)."""
        known, now = self.store.evidence.manifest(expected) if expected else None, self.clock.now()
        current = known is not None and parse_time(known["expires_at"]) > now
        if known is not None and current and not newest:
            seen = self.store.row("SELECT seen_at FROM agent_addresses WHERE address = ? AND identity = ?",
                                  (address, expected))
            if seen and parse_time(seen["seen_at"]) > now - _MANIFEST_IS_NEW:
                return known
        try:
            received = self._repeat(lambda: self._send_to([address], "manifest", {}), 1.0 if current else 10.0)
        except (Unreachable, NoReply):
            if known is not None and current:
                return known  # Its period is not over, so its statements still count
            raise
        if expected is not None and received.get("issuer") != expected:
            raise errors.BindingMismatch(
                f"Somebody else answers at {address} than before.", "Stop, and ask the provider in another way. If you "
                "know that this address has a new owner, call agent.add_provider with it.")
        manifest = self.store.evidence.take_manifest(received)
        self._note(manifest, address)
        return manifest

    def _note(self, manifest: Mapping[str, Any], address: str | None) -> None:
        """Remember who answered at an address. What a manifest says about addresses is only a claim."""
        name, now = manifest["issuer"], format_time(self.clock.now())
        with self.store.within() as tx:
            tx.execute("INSERT INTO agent_providers VALUES (?, ?) ON CONFLICT DO UPDATE SET seen_at = excluded.seen_at",
                       (name, now))
            if address is not None:
                tx.execute("INSERT INTO agent_addresses VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET "
                           "identity = excluded.identity, seen_at = excluded.seen_at", (address, name, now))

    def _current(self, party: str) -> dict[str, Any]:
        """The manifest of a party that is known, inside its period."""
        manifest = self.store.evidence.manifest(party)
        if manifest is not None and parse_time(manifest["expires_at"]) > self.clock.now():
            return manifest
        return self._manifest_from(party, self.wallet.address_of(party), newest=True)

    # Messages

    def _sleep(self, seconds: float) -> None:
        getattr(self.clock, "sleep", time.sleep)(seconds)

    def _send_to(self, addresses: Sequence[str], operation: str, body: Mapping[str, Any]) -> dict[str, Any]:
        """Send one message once. Another address is tried only when it certainly did not leave."""
        failed: WWAPError = Unreachable("There is no address of this party that this package can use.")
        for address in addresses:
            try:
                return self.transport.send(address, operation, dict(body), timeout=net.TIMEOUT)
            except Unreachable as error:
                failed = error
        raise failed

    def _send(self, party: str, operation: str, body: Mapping[str, Any]) -> dict[str, Any]:
        return self._send_to(net.locators(self.wallet.address_of(party)), operation, body)

    def _repeat(self, send: Callable[[], _T], wait: float = 10.0) -> _T:
        """Do something without an effect until a reply comes, and only for a while."""
        patience = _Patience(self._sleep, wait)
        while True:
            hold = 0.0
            try:
                return send()
            except (Unreachable, NoReply) as error:
                patience.failed()
                failed: Exception = error
            except Refused as error:
                if error.code != "BUSY":
                    raise
                failed, hold = error, float(error.members.get("retry_after_seconds", 0))
            if not patience.pause(hold):
                raise failed

    def _ask_now(self, send: Callable[[datetime], _T]) -> _T:
        """Send a question that carries the time. When the clocks differ, use the other one once (WIR-038)."""
        try:
            return send(self.clock.now())
        except Refused as error:
            if error.code != "NOT_CURRENT" or "provider_time" not in error.members:
                raise
            return send(parse_time(error.members["provider_time"]))

    def _sign(self, type_name: str, purpose: str, beside: Sequence[dict[str, Any]] = (),
              **members: Any) -> dict[str, Any]:
        with self._signer_lock:
            return self.signer.sign(records.build(type_name, **members), purpose, beside)

    def _evidence(self, *others: str) -> dict[str, Any]:
        """What the receiver needs to check the signatures of this agent, and of these others (WIR-024)."""
        own, more = self._own_evidence(), self.store.evidence.evidence_of(*(set(others) - {self.identity}))
        return Evidence((*own.identity_records, *more.identity_records), (*own.delegations, *more.delegations),
                        (*own.revocations, *more.revocations)).body()

    # Questions

    @contextmanager
    def _alone(self, need: str) -> Iterator[None]:
        """One thread at a time for one need. The others wait, and then find what the first one has bought."""
        with self._guard:
            lock, users = self._busy.get(need, (threading.Lock(), 0))
            self._busy[need] = lock, users + 1
        try:
            with lock:
                yield
        finally:
            with self._guard:
                lock, users = self._busy.pop(need)
                if users > 1:
                    self._busy[need] = lock, users - 1

    def _question(self, to: Any, service: Any, given: Any, media_type: str | None, use: Iterable[str],
                  tag: str) -> _Question:
        """The question as the caller put it. Nothing is sent, so an earlier purchase is found in any case."""
        if isinstance(use, str):
            raise TypeError('Give the uses as a list, such as use=["read"]')
        name = service if isinstance(service, str) else getattr(service, "service_id", None)
        if not isinstance(name, str):
            raise TypeError("Name the service by its service_id")
        kinds, content = _input(given)
        used = tuple(sorted(set(use)))
        return _Question(_need(used, content, tag), to, self._identity_of(to), name, used,
                         (media_type,) if media_type else kinds, content)

    def _identity_of(self, to: Any) -> str | None:
        """Who `to` is, as far as this agent knows it without asking."""
        if isinstance(to, str) and "://" in to:
            row = self.store.row("SELECT identity FROM agent_addresses WHERE address = ?", (to.rstrip("/"),))
            return row and str(row["identity"])
        name = to.get("issuer") if isinstance(to, Mapping) else getattr(to, "identity", to)
        return name if isinstance(name, str) else None

    def _placed(self, question: _Question) -> _Question:
        """The question with what the manifest of the provider says about its service."""
        if question.media_type:
            return question
        manifest = self._manifest_of(question.to)
        if all(entry["service_id"] != question.service_id for entry in manifest["services"]):
            manifest = self._manifest_of(question.to, newest=True)
        try:
            entry = exchange.find_service(manifest, question.service_id)
        except Refused as error:
            if error.code != "BINDING_MISMATCH":
                raise
            offered = ", ".join(item["service_id"] for item in manifest["services"][:20]) or "nothing"
            raise errors.BindingMismatch(f"This provider does not offer {question.service_id!r}.",
                                         f"It offers {offered}.") from error
        return replace(question, provider=manifest["issuer"],
                       media_type=_media_type(question.kinds, entry["input_types"]))

    def _row_of(self, question: _Question) -> Any:
        """The newest thing that was begun for this question at this service, or None."""
        return self.store.row("SELECT * FROM agent_questions WHERE need = ? AND provider = ? AND service_id = ? "
                              "ORDER BY id DESC LIMIT 1", (question.need, question.provider, question.service_id))

    def _earlier(self, question: _Question) -> Operation | None:
        """The newest purchase for this question at this service. An offer that nobody accepted is none."""
        row = self.store.row("SELECT q.operation_key FROM agent_questions q JOIN operations o ON "
                             "o.operation_key = q.operation_key AND o.provider = q.provider WHERE q.need = ? AND "
                             "q.provider = ? AND q.service_id = ? ORDER BY q.id DESC LIMIT 1",
                             (question.need, question.provider, question.service_id))
        return row and self.wallet.operation(row["operation_key"], question.provider)

    def _begin_new(self, question: _Question) -> None:
        """A new operation key for a new purchase, unless one is here that nothing was bought with."""
        row = self._row_of(question)
        if row is None or self.wallet.operation(row["operation_key"], question.provider) is not None:
            self._begin(question)

    def _begin(self, question: _Question) -> Any:
        """Give the question a new operation key, before anything about it leaves (WIR-032)."""
        with self.store.within() as tx:
            number = tx.execute(
                "INSERT INTO agent_questions (need, provider, service_id, operation_key, use, media_type, input, "
                "asked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (question.need, question.provider, question.service_id, new_identifier(), json.dumps(question.use),
                 question.media_type, question.content, format_time(self.clock.now()))).lastrowid
        return self.store.row("SELECT * FROM agent_questions WHERE id = ?", (number,))

    def ask(self, to: Any, service: Any, input: Any, *, use: Iterable[str] = ("read",), limit: Money | None = None,
            approve: Callable[[Quote], bool] | None = None, media_type: str | None = None, tag: str = "",
            new: bool = False, accept_both: bool = False, wait: float = WAIT) -> Result:
        """Ask a service, pay for the answer when it has a price, and return it.

        `to` is an address, an identity, a manifest or another agent. `input` is text, bytes, or a
        dict or list that is sent as JSON. `use` says what you want to do with the answer.

        A price of zero is fine. A price above zero needs a `limit` for this question or a standing
        limit of the owner. Otherwise `approve(quote)` is asked, and without it this raises
        `ApprovalNeeded` with the exact offer, and nothing is bought.

        The same question is the same purchase, also after a lost reply, a crash or a restart. The
        agent then goes on with the purchase that it has stored, `result.continued` is true, and
        nothing is paid again. `new=True` says that you want to buy a new answer. An earlier
        purchase that is still open is finished first, also with `new=True`. When the same text is
        asked regularly, give each time a `tag`, such as the date: every tag is one purchase, and a
        crash cannot make two of it.

        While a purchase of the same question from another provider is open, this raises
        `StillOpen` with both amounts. `accept_both=True` says that the owner agrees to pay both.

        `wait` is how many seconds to wait for the answer. After that it raises `StillWorking`, and
        asking again goes on.
        """
        return self._ask(to, service, input, media_type, use, tag,
                         _Wish(limit, approve, new, accept_both, wait=wait))

    def _propose(self, to: str, service: str, given: Any, use: Sequence[str], reason: str) -> Result:
        """A question that a language model proposes. It counts as the same question when the owner asks it."""
        return self._ask(to, service, given, None, use, "", _Wish(from_model=True, reason=reason))

    def _ask(self, to: Any, service: Any, given: Any, media_type: str | None, use: Iterable[str], tag: str,
             wish: _Wish) -> Result:
        with errors.explained():
            question = self._question(to, service, given, media_type, use, tag)
            with self._alone(question.need):
                earlier = self._earlier(question)
                if earlier is None:
                    question = self._placed(question)  # This says who answers at an address that is new
                    earlier = self._earlier(question)
                if earlier is not None and not (wish.new and (_over(earlier) or wish.accept_both)):
                    return self._go_on(earlier, wish.wait, question, wish)
                question = self._placed(question)
                if earlier is not None:
                    self._begin_new(question)
                self._require_known_past(question, wish)
                operation = self._decide_and_buy(self._offer(question), wish)
                return self._finish(operation, wish.wait, question, wish)

    def quote(self, to: Any, service: Any, input: Any, *, use: Iterable[str] = ("read",),
              media_type: str | None = None, tag: str = "", new: bool = False) -> Quote:
        """Ask what an answer would cost. It buys nothing. `accept` does.

        The same question reuses a saved quote while there is time to accept it. After a lost
        reply, the agent repeats the signed request. If the provider says it is out of date
        and the clocks agree, the agent asks once with a new request for the same purchase.
        Check the price and terms again. `new=True` asks for another quote, for a purchase
        of its own when the question was bought before.
        """
        with errors.explained():
            question = self._placed(self._question(to, service, input, media_type, use, tag))
            with self._alone(question.need):
                earlier = self._earlier(question)
                if new and earlier is not None and _over(earlier):
                    self._begin_new(question)
                return self._offer(question, fresh=new)

    def accept(self, quote: Quote | str, *, limit: Money | None = None, accept_both: bool = False,
               wait: float = WAIT) -> Result:
        """Say yes to this exact offer, pay for it and return the answer.

        This is the decision of the owner, so it stands in the place of their limits. Call it only
        for them. `limit` refuses an offer above it. Accepting the same offer twice pays once.
        """
        with errors.explained():
            offer = self._stored(quote)
            need = self.store.row("SELECT need FROM agent_questions WHERE operation_key = ?",
                                  (offer.operation_key,))["need"]
            with self._alone(need):
                operation = self.wallet.operation(offer.operation_key, offer.provider)
                if operation is not None and (self._accepted(offer, operation) or not self._can_replace(operation)):
                    return self._go_on(operation, wait)
                if limit is not None and not _within(offer.price, limit):
                    raise LimitTooLow(f"The price of {offer.price} is above the limit of {limit}.",
                                      "Nothing was bought. Accept it with a higher limit, or decline it.")
                decision = self.policy.decide(self._purchase_question(offer, _Wish(offer.price)))
                if decision.verdict == "no":
                    raise Declined(" ".join(decision.reasons))
                return self._finish(self._buy(offer, offer.price, accept_both), wait)

    def decline(self, quote: Quote | str) -> None:
        """Say no to an offer. It costs nothing, and the provider gets no message."""
        with errors.explained():
            offer = self._stored(quote)
            with self.store.within() as tx:
                tx.execute("UPDATE agent_quotes SET declined = 1 WHERE digest = ?", (offer.id,))

    def quotes(self) -> list[Quote]:
        """Every offer that you can still accept, the newest first."""
        with errors.explained():
            rows = self.store.rows("SELECT digest FROM agent_quotes WHERE declined = 0 AND expires_at > ? "
                                   "ORDER BY id DESC", (format_time(self.clock.now()),))
            found = [self._stored(row["digest"]) for row in rows]
            return [quote for quote in found
                    if self.wallet.operation(quote.operation_key, quote.provider) is None]

    def _require_known_past(self, question: _Question, wish: _Wish) -> None:
        """After a loss of records, a purchase can be here whose question is not known (WIR-055)."""
        if self.store.restart.pending(BUYING):
            raise errors.RecoverFirst()
        if wish.new or wish.accept_both or not self.store.losses:
            return
        row = self.store.row("SELECT a.digest FROM operations o JOIN acceptances a ON a.operation = o.id WHERE "
                             "o.need IS NULL AND ifnull(o.provider, ?1) = ?1 AND ifnull(o.service_id, ?2) = ?2 "
                             "ORDER BY o.id LIMIT 1", (question.provider, question.service_id))
        operation = row and self.wallet.for_acceptance(row["digest"])
        if operation is not None:
            raise StillOpen("A purchase from before the loss of records can be the same question. It was found at "
                            f"this provider, and {operation.spent} was paid for it.",
                            "Look at agent.result(error.operation). If this is another question, ask it with new=True. "
                            "When you have seen the old purchase, give it a name, and it does not stop a question any "
                            "more: agent.wallet.name_need(error.operation, 'seen').",
                            operation=operation, earlier=operation.held + operation.spent)

    # Offers

    def _offer(self, question: _Question, *, fresh: bool = False) -> Quote:
        """The offer for a question: the one that is here and still counts, or a new one."""
        row = self._row_of(question) or self._begin(question)
        if not fresh:
            held = self.store.row("SELECT digest FROM agent_quotes WHERE question = ? AND declined = 0 AND "
                                  "expires_at > ? ORDER BY id DESC LIMIT 1",
                                  (row["id"], format_time(self.clock.now() + _HARDLY_LEFT)))
            if held is not None:
                return self._stored(held["digest"])

        def send(request: dict[str, Any]) -> dict[str, Any]:
            body = {"record": request, "with": [], "input": b64(question.content), "evidence": self._evidence()}
            return self._repeat(lambda: self._send(question.provider, "quote", body))

        manifest = self._current(question.provider)
        if row["request"] is not None and not fresh:
            stored = encoding.parse(row["request"])
            if parse_time(stored["expires_at"]) > self.clock.now() + _HARDLY_LEFT:
                try:
                    reply = send(stored)
                except Refused as error:
                    # A lost quote can expire before the request. Compare the
                    # clocks in whole seconds before asking afresh (WIR-046).
                    if error.code != "NOT_CURRENT" or "provider_time" not in error.members:
                        raise
                    now = self.clock.now().replace(microsecond=0)
                    if abs(parse_time(error.members["provider_time"]) - now) > records.CLOCK_DIFFERENCE:
                        raise
                else:
                    return self._take_quote(question, row["id"], stored, reply, manifest)
        request = self._request(question, row, manifest)
        return self._take_quote(question, row["id"], request, send(request), manifest)

    def _request(self, question: _Question, row: Any, manifest: Mapping[str, Any]) -> dict[str, Any]:
        """Sign and save a new request for this purchase before sending it."""
        now = self.clock.now()
        with self._signer_lock:
            exchange.usable_suites(manifest, [key["key"]["suite"] for key in self.signer.evidence().delegations])
            request = self._sign(
                "wwap.request", "ask", request_id=new_identifier(), caller=self.identity, audience=question.provider,
                service_id=question.service_id, usage=list(question.use), payment=self._ways_to_pay(manifest),
                input={"media_type": question.media_type, "size": str(len(question.content)),
                       "digest": encoding.raw_digest(question.content)},
                required_profiles=[], optional_profiles=[], issued_at=format_time(now),
                expires_at=format_time(now + _REQUEST_LASTS))
        with self.store.within() as tx:
            tx.execute("UPDATE agent_questions SET request = ?, input = ? WHERE id = ?",
                       (encoding.canonical(request), question.content, row["id"]))
        return request

    def _ways_to_pay(self, manifest: Mapping[str, Any]) -> list[dict[str, str]]:
        """The pairs of this provider with which this agent can pay, its own accounts first."""
        accounts = self.accounts
        offered = [pair for pair in manifest["payment"] if pair["rail"] != "none"]
        own = [pair for pair in offered if pair in accounts]
        there = [pair for pair in offered if pair["record_keeper"] == manifest["issuer"] and pair not in own]
        return (own + [pair for pair in there if pair["rail"] == "test-credit"]) or there

    def _take_quote(self, question: _Question, number: int, request: dict[str, Any], reply: Mapping[str, Any],
                    manifest: Mapping[str, Any]) -> Quote:
        try:
            verified = self.store.evidence.verify(reply["record"], "wwap.quote", evidence=reply["evidence"],
                                                  known_extensions=(*_KNOWN_TERMS, "order/1"))
        except Refused as error:
            raise errors.of_code(error.code, f"The provider sent a quote that cannot be used. {error.detail}") \
                from error
        quote = verified.record
        exchange.check_quote(request, quote, self.clock.now(), manifest["assets"])
        if "order/1" in quote.get("extensions", {}):
            raise errors.UnsupportedCritical("This offer is an order whose money is held until something was "
                                             "delivered.", "agent.ask buys answers only.")
        self._require_way_to_pay(quote, manifest)
        files = {encoding.raw_digest(data): data for data in bodies.read_objects(dict(reply)).values()}
        with self.store.within() as tx:
            for document in quote["terms"]["documents"]:
                self.store.keep_file(files[document["content"]["digest"]])
            self.store.evidence.remember(verified)
            tx.execute("INSERT INTO agent_quotes (digest, question, request, quote, expires_at) "
                       "VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                       (verified.digest, number, encoding.canonical(request), verified.raw, quote["expires_at"]))
            tx.execute("UPDATE agent_questions SET request = NULL WHERE id = ?", (number,))
        return self._stored(verified.digest)

    def _require_way_to_pay(self, quote: Mapping[str, Any], manifest: Mapping[str, Any]) -> None:
        keeper = quote["record_keeper"]
        pair = {"rail": quote["rail"], "record_keeper": keeper}
        if not int(quote["price"]["amount"]) or keeper == quote["issuer"] or pair in self.accounts:
            return
        ways = "; ".join(f"{way['rail']} at {way['record_keeper']}" for way in manifest["payment"])
        raise NotAvailable(f"This service costs {Money.from_record(quote['price'])}, and this agent has no account "
                           "with which it can pay.", f"Open an account at one of these and name it with "
                                                     f"agent.add_account: {ways}.")

    def _stored(self, quote: Quote | str) -> Quote:
        """The offer with this id, out of the own store, so that nobody can change what is accepted."""
        name = quote if isinstance(quote, str) else quote.id
        row = self.store.row("SELECT q.*, n.operation_key, n.use FROM agent_quotes q JOIN agent_questions n "
                             "ON n.id = q.question WHERE q.digest = ?", (name,))
        if row is None:
            raise errors.BindingMismatch("This agent has no such offer.", "Ask for a new quote.")
        record = encoding.parse(row["quote"])
        terms = record["terms"]
        return Quote(id=name, provider=record["issuer"], service_id=record["service_id"],
                     price=Money.from_record(record["price"]), use=tuple(json.loads(row["use"])),
                     rights=tuple(terms["rights"]), expires_at=parse_time(record["expires_at"]),
                     deliver_within=timedelta(seconds=terms["deliver_within_seconds"]), refund=terms["refund"],
                     rail=record["rail"], record_keeper=record["record_keeper"], documents=self._documents(record),
                     notes=self._notes_about(record), operation_key=row["operation_key"], record=record)

    def _documents(self, quote: Mapping[str, Any]) -> tuple[Document, ...]:
        return tuple(Document(item["title"], item["content"]["media_type"], data)
                     for item in quote["terms"]["documents"]
                     if (data := self.store.file(item["content"]["digest"])) is not None)

    def _notes_about(self, quote: Mapping[str, Any]) -> tuple[str, ...]:
        notes = []
        if quote.get("extensions", {}).get("subject-to-availability/1"):
            notes.append("The provider has not reserved this. It may still say no after you accept.")
        if quote["terms"]["documents"]:
            notes.append("There are further terms. Read quote.documents before you accept.")
        if int(quote["price"]["amount"]):
            if quote["record_keeper"] == quote["issuer"]:
                notes.append("The provider holds the money itself. If it disappears, nobody else can release it.")
            manifest = self.store.evidence.manifest(quote["record_keeper"])
            if quote["rail"] in ("prepaid", "clearing") and manifest and exchange.account_terms(manifest) is None:
                notes.append("The record keeper does not say how money comes in and out of an account there.")
        return tuple(notes)

    # The decision

    def _purchase_question(self, quote: Quote, wish: _Wish) -> Purchase:
        manifest = self.store.evidence.manifest(quote.provider) or {"services": []}
        kind = next((entry["kind"] for entry in manifest["services"] if entry["service_id"] == quote.service_id), "")
        return Purchase(provider=quote.provider, service_id=quote.service_id, kind=kind, use=quote.use,
                        price=quote.price, record_keeper=quote.record_keeper, allowed=wish.limit,
                        from_model=wish.from_model, reason=wish.reason, expires_at=quote.expires_at,
                        notes=quote.notes)

    def _decide_and_buy(self, quote: Quote, wish: _Wish) -> Operation:
        """Buy when the rules of the owner allow it. Otherwise ask them, or raise `ApprovalNeeded`."""
        why = self._objection(quote, wish)
        if why is None:
            try:
                return self._buy(quote, None if wish.limit is None else quote.price, wish.accept_both, wish.new)
            except (wallets.NoLimit, wallets.OverLimit) as error:
                why = f"The price is {quote.price}. {error.detail}."
        if wish.approve is None or not wish.approve(quote):
            raise ApprovalNeeded(quote, why)
        return self._buy(quote, quote.price, wish.accept_both, wish.new)

    def _objection(self, quote: Quote, wish: _Wish) -> str | None:
        """Why the owner has to decide themselves, or None. Raises `Declined` when their rules say no."""
        decision = self.policy.decide(self._purchase_question(quote, wish))
        if decision.verdict == "no":
            raise Declined(" ".join(decision.reasons))
        if decision.verdict == "ask":
            return f"The price is {quote.price}. {' '.join(decision.reasons)}"
        if wish.limit is not None:
            return None if _within(quote.price, wish.limit) else \
                f"The price of {quote.price} is above the limit of {wish.limit} for this question."
        if quote.price and self.wallet.limit_at(quote.price.asset, quote.record_keeper) is None:
            return f"The price is {quote.price}, and the owner has set no limit for {quote.price.asset_id}."
        return None

    def _buy(self, quote: Quote, approved: Money | None, accept_both: bool, new: bool = False) -> Operation:
        """Sign the acceptance and store everything about it (WIR-032, WIR-050). Nothing leaves here."""
        if self.store.restart.pending(BUYING):
            raise errors.RecoverFirst()
        now = self.clock.now()
        row = self.store.row("SELECT q.request, n.need, n.input, n.id FROM agent_quotes q JOIN agent_questions n "
                             "ON n.id = q.question WHERE q.digest = ?", (quote.id,))
        request, provider, keeper = encoding.parse(row["request"]), quote.provider, quote.record_keeper
        manifest = self._current(provider)
        exchange.check_quote(request, quote.record, now, manifest["assets"])
        if keeper != provider:
            exchange.check_record_keeper(quote.record, self._current(keeper))
        offer = self._signed_now(quote)
        papers = offer.record
        earlier = self.wallet.operation(quote.operation_key, provider)
        if earlier is None and not accept_both:
            for other in self.wallet.open_operations():
                if other.need == row["need"] and _paid_not_answered(other):
                    raise StillOpen(f"The same question was bought before. {self._charged(other)} The new purchase "
                                    f"costs {quote.price}.", "agent.recover() asks for the first answer again. "
                                                             "Accept both if the owner agrees to pay twice.",
                                    operation=other, earlier=other.held + other.spent, new=quote.price)
                # With new=True the owner says that no purchase from before a loss is this one. Every other one counts.
                if new and other.need == row["need"] and not other.settled:
                    raise wallets.StillOpen(other, quote.price)
        try:
            with self._signer_lock:
                acceptance = self._sign(
                    "wwap.acceptance", "spend", [papers], operation_key=quote.operation_key, caller=self.identity,
                    audience=provider, quote_digest=quote.id, max_total=quote.price.record(),
                    issued_at=format_time(now),
                    expires_at=format_time(min(quote.expires_at, now + _ACCEPTANCE_LASTS)))
                own_evidence = self.signer.evidence()
            accepted = self.store.evidence.verify(acceptance, "wwap.acceptance", evidence=own_evidence)
        except Refused as error:
            raise KeyProblem(f"The working key of this agent may not accept this price of {quote.price}. "
                             f"{error.detail}.", "Set a limit that covers it with agent.set_limit(..., "
                                                 "passphrase=...). Nothing was bought.") from error
        own = self._evidence()
        send = [(provider, "accept", {"record": acceptance, "with": [], "evidence": own})]
        if keeper != provider:
            send.insert(0, (keeper, "submit", {"record": acceptance, "with": [papers], "objects": [],
                                               "evidence": self._evidence(provider)}))
        documents = [document.content for document in quote.documents]
        with self.store.within() as tx:
            try:
                operation = self.wallet.purchase(offer, accepted, send, need=row["need"], approved=approved,
                                                 accept_both=accept_both or new, request=request,
                                                 files=[row["input"] or b"", *documents])
            except Refused as error:
                if error.code != "NOT_AUTHORIZED":
                    raise
                raise KeyProblem(f"{error.detail}. Nothing was bought.", "agent.renew_key(passphrase) makes a new "
                                 "working key, whose total begins again.") from error
            if earlier is not None:
                for name in operation.earlier_acceptances:
                    for message in self.store.outbox.about(name):
                        self.store.outbox.finish(message.id, "replaced")
            tx.execute("UPDATE agent_questions SET input = NULL WHERE id = ?", (row["id"],))
        return operation

    def _signed_now(self, quote: Quote) -> Verified:
        """The quote with a signature that counts now. Its issuer signs it again after a change of keys (WIR-029)."""
        try:
            return self.store.evidence.verify(quote.record, "wwap.quote", known_extensions=_KNOWN_TERMS)
        except Refused as error:
            if error.code not in ("SIGNATURE_INVALID", "NOT_AUTHORIZED"):
                raise
        body = {"record": quote.record, "with": [], "objects": [], "evidence": self._evidence(quote.provider)}
        reply = self._repeat(lambda: self._send(quote.provider, "submit", body))
        for record in reply["records"]:
            if record.get("type") == "wwap.quote" and digest(record) == quote.id:
                verified = self.store.evidence.verify(record, "wwap.quote", evidence=reply["evidence"],
                                                      known_extensions=_KNOWN_TERMS)
                with self.store.within() as tx:
                    tx.execute("UPDATE agent_quotes SET quote = ? WHERE digest = ?", (verified.raw, quote.id))
                return verified
        raise Refused("SIGNATURE_INVALID", "The provider has changed its keys and did not sign its quote again")

    def _accepted(self, quote: Quote, operation: Operation) -> bool:
        papers = [self._paper(name) for name in (operation.acceptance_digest, *operation.earlier_acceptances)]
        return any(paper is not None and paper["quote_digest"] == quote.id for paper in papers)

    def _paper(self, acceptance: str) -> dict[str, Any] | None:
        row = self.store.row("SELECT record FROM acceptances WHERE digest = ?", (acceptance,))
        return None if row is None or row["record"] is None else encoding.parse(row["record"])

    def _taken_papers(self, operation: Operation) -> dict[str, Any]:
        """The quote and the acceptance that took effect (WIR-041), or the newest ones while nobody has said which."""
        for reply in reversed(self.wallet.replies(operation)):
            if reply.get("state") != "refused":
                # The wallet already matched this signed reply to one stored acceptance (WIR-013).
                row = self.store.row("SELECT a.record, a.quote FROM replies r JOIN acceptances a "
                                     "ON r.acceptance = a.digest WHERE r.digest = ? AND a.operation = ?",
                                     (digest(reply), operation.id))
                return {name: None if row[column] is None else encoding.parse(row[column])
                        for name, column in (("quote", "quote"), ("acceptance", "record"))}
        return self.wallet.papers(operation)

    # From the acceptance to its outcome

    def _go_on(self, operation: Operation, wait: float, question: _Question | None = None,
               wish: _Wish | None = None) -> Result:
        """Go on with a purchase for the same question that is here already. It buys nothing new."""
        if _over(operation) and self._has_all(operation):
            return self._result(operation, continued=True)
        return self._finish(operation, wait, question, wish, continued=True)

    def _finish(self, operation: Operation, wait: float, question: _Question | None = None,
                wish: _Wish | None = None, continued: bool = False) -> Result:
        """Bring a purchase to its outcome, or raise what is known about it."""
        operation, problem = self._pursue(operation, wait)
        if problem is not None and problem.code in _NEW_PAPERS and question is not None and wish is not None \
                and self._can_replace(operation):
            operation, problem = self._with_new_papers(operation, question, wish)
        if problem is not None and not isinstance(problem, _KEEP_OPEN):
            operation = self._close(operation)
            if operation.state in ("accepted", "unknown", "ready"):
                operation, problem = self._pursue(operation, wait)  # It was decided after all, so it goes on
        if problem is not None:
            if _paid_not_answered(operation):
                raise self._no_answer(operation) from problem
            raise self._described(problem, operation)
        return self._result(operation, continued=continued)

    def _with_new_papers(self, operation: Operation, question: _Question,
                         wish: _Wish) -> tuple[Operation, WWAPError | None]:
        """A new quote and acceptance for a purchase whose papers expired before anybody decided about it.

        They get the same operation key, so at most one acceptance can ever take effect, and the
        largest amount is set aside once (WIR-041).
        """
        try:
            offer = self._offer(self._placed(question), fresh=True)
            return self._pursue(self._decide_and_buy(offer, wish), wish.wait)
        except (Refused, KeysError, WWAPError) as error:
            return self._now(operation), errors.explain(error, self._now(operation))

    def _can_replace(self, operation: Operation) -> bool:
        """Whether nobody has signed anything about it yet."""
        return not (operation.closing or operation.settled or operation.adopted or self.wallet.replies(operation))

    def _now(self, operation: Operation) -> Operation:
        found = self.wallet.for_acceptance(operation.acceptance_digest)
        assert found is not None
        return found

    def _next_message(self, operation: Operation) -> Any:
        """The acceptance that has to leave next, first to the record keeper and then to the provider."""
        waiting = [message for message in self.store.outbox.about(operation.acceptance_digest)
                   if message.name.startswith("accept:") and not message.finished]
        return waiting[0] if waiting else None

    def _pursue(self, operation: Operation, wait: float) -> tuple[Operation, WWAPError | None]:
        """Take the next step until the outcome is here, in the order of WIR-037 to WIR-039.

        An acceptance leaves once. After that the agent asks what became of it, and sends the same
        bytes again only when the other side has no record of it. Returns the purchase, and why it
        goes no further when there is no outcome.
        """
        patience = _Patience(self._sleep, wait)
        first = self._next_message(operation)
        never_left = first is not None and first.attempts == 0
        said: Refused | None = None
        send_again = False
        while True:
            operation = self._now(operation)
            if operation.state in _FINAL and self._has_all(operation):
                return self._settle(operation), None
            message = self._next_message(operation)
            posting = message is not None and (message.attempts == 0 or send_again)
            problem: Exception | None = None
            hold, send_again = 0.0, False
            if posting and self._too_late(operation):
                return operation, errors.QuoteExpired("The time for this purchase ran out before anybody confirmed it.")
            try:
                if posting:
                    self._post(message)
                    never_left = False
                else:
                    self._look_up(operation, self._whom_to_ask(operation, message))
                patience.good()
                operation = self._now(operation)
                if operation.state in _FINAL and not posting:
                    return self._settle(operation), None  # Complete, or its content is gone for good
                following = self._next_message(operation)
                if operation.state in _FINAL or following is not None and following.attempts == 0:
                    continue
            except Unreachable as error:
                problem, send_again = error, posting  # It certainly did not leave
                patience.failed()
            except NoReply as error:
                problem, never_left = error, False
                patience.failed()
            except Refused as error:
                problem, never_left = error, False
                if error.code == "BUSY":
                    hold, send_again = float(error.members.get("retry_after_seconds", 0)), posting
                elif posting:
                    said = error  # It proves nothing, so the question what became of it comes first (WIR-037)
                    continue
                elif error.code != "OPERATION_NOT_FOUND":
                    return operation, self._no_outcome(operation, error, False)
                elif message is not None and said is not None:
                    return operation, errors.explain(said)
                elif message is not None:
                    send_again = True
            if not patience.pause(hold):
                if problem is not None and not never_left:
                    self._ask_record_keeper(operation)
                return self._now(operation), self._no_outcome(self._now(operation), problem, never_left)

    def _ask_record_keeper(self, operation: Operation) -> None:
        """The provider is silent. Another party that keeps the payment record knows whether it was charged."""
        keeper = operation.record_keeper
        if keeper in (None, operation.provider):
            return
        try:
            self._look_up(operation, keeper)
        except (Refused, Unreachable, NoReply):
            pass  # Then nobody has said anything new

    def _too_late(self, operation: Operation) -> bool:
        paper = self._paper(operation.acceptance_digest)
        return paper is not None and parse_time(paper["expires_at"]) <= self.clock.now()

    def _has_all(self, operation: Operation) -> bool:
        """Whether the outcome is complete: in state ready with the answer and its bytes."""
        if operation.state != "ready":
            return True
        answer = self.wallet.answer(operation)
        return answer is not None and answer[1] is not None

    @staticmethod
    def _whom_to_ask(operation: Operation, message: Any) -> str:
        party = message.recipient if message is not None else operation.provider or operation.record_keeper
        assert party is not None
        return str(party)

    @staticmethod
    def _no_outcome(operation: Operation, problem: Exception | None, never_left: bool) -> WWAPError:
        if operation.state == "ready" and problem is not None:
            return NoReply(f"The answer is ready, and {operation.spent} was charged, but the answer has not arrived. "
                           f"{errors.explain(problem).what_happened}",
                           "Ask the same question again: it fetches the answer and never pays twice.")
        if isinstance(problem, Refused) and problem.code == "BUSY":
            return errors.Busy("The other party is busy, so the outcome of this purchase is not known yet.",
                               "Wait a moment and ask the same question again. It never pays twice.")
        if isinstance(problem, Unreachable) and never_left:
            return Unreachable(f"{problem.what_happened} Nothing was sent, and {operation.held} stays set aside for "
                               "this purchase.", "Ask the same question again later: it goes on with this purchase. "
                                                 "To give it up, use agent.close_operation(error.operation).")
        if problem is None and operation.state == "accepted":
            return StillWorking()
        why = "" if problem is None else f" {errors.explain(problem).what_happened}"
        return OutcomeUnknown(OutcomeUnknown.happened + why)

    def _post(self, message: Any) -> None:
        """Send a stored message, and take what comes back."""
        reply = self.store.outbox.send(message.id, lambda item: self._send(item.recipient, item.operation, item.body))
        self._take(message.operation, reply)

    def _look_up(self, operation: Operation, party: str) -> None:
        """Ask what became of a purchase, with a new nonce each time (WIR-038)."""
        names = [operation.acceptance_digest, *reversed(operation.earlier_acceptances)]
        for place, name in enumerate(names):
            try:
                self._look_up_one(operation, party, name)
                return
            except Refused as error:
                # Only one of several acceptances was decided, and the other party knows only that one.
                if error.code != "OPERATION_KEY_CONFLICT" or place == len(names) - 1:
                    raise

    def _look_up_one(self, operation: Operation, party: str, name: str) -> None:
        def send(at: datetime) -> dict[str, Any]:
            record = self._sign("wwap.lookup", "ask", caller=self.identity, audience=party,
                                operation_key=operation.operation_key, acceptance_digest=name, nonce=new_identifier(),
                                issued_at=format_time(at))
            return self._send(party, "lookup", {"record": record, "evidence": self._evidence()})
        reply = self._ask_now(send)
        # A later reply may supply documents missing from the first one (WIR-038).
        recovered = self._beside(reply, "wwap.acceptance", name)
        for kind in ("operation", "receipt", "answer"):
            record = reply.get(kind)
            if record is not None and record.get("acceptance_digest") != name:
                # Two attempts can share the operation key. Compare with this exact attempt (WIR-013).
                paper = self._paper(name) or recovered
                if paper is None or record.get("acceptance_digest") not in exchange._names(paper):
                    raise NoReply("The lookup returned records for a different acceptance.")
        self._take("lookup", reply, recovered=recovered)

    @staticmethod
    def _beside(reply: Mapping[str, Any], kind: str, name: str) -> dict[str, Any] | None:
        return next((r for r in reply["with"] if r.get("type") == kind and exchange._named(name, r)), None)

    def _take(self, operation: str, reply: Mapping[str, Any], *,
              recovered: Mapping[str, Any] | None = None) -> Operation:
        """Verify every record of a reply, and give it to the wallet. Nothing else changes an amount."""
        if operation == "submit":
            items = [record for record in reply["records"] if record.get("type") in ("wwap.operation", "wwap.receipt")]
            content = None
        else:
            items = [reply[name] for name in ("operation", "receipt", "answer") if reply[name] is not None]
            content = None if reply["content"] is None else unb64(reply["content"])
        verified, refused = [], []
        try:
            self.store.evidence.learn(reply["evidence"])
            if recovered is not None and items:
                quote = self._beside(reply, "wwap.quote", str(recovered.get("quote_digest")))
                if quote is not None:
                    self.wallet.take_papers(quote, recovered, files=bodies.read_objects(dict(reply)).values(),
                                            known_extensions=_KNOWN_TERMS)
        except Refused as error:
            raise NoReply(f"The reply cannot be used. {error.detail}.") from error
        for record in items:
            try:
                verified.append(self.store.evidence.verify(record, str(record.get("type"))))
            except Refused as error:
                refused.append(error)
        if not verified:
            raise NoReply("The reply has no record that can be used." + "".join(f" {one.detail}." for one in refused))
        applied = self.wallet.apply(*verified, content=content)
        self._tell_signer(applied.operation, verified, reply["evidence"])
        if refused or applied.refused:
            raise NoReply("A part of the reply cannot be used. " +
                          " ".join(f"{one.detail}." for one in (*refused, *applied.refused)))
        return applied.operation

    def _tell_signer(self, operation: Operation, replies: Sequence[Verified], evidence: Mapping[str, Any]) -> None:
        """A signer that counts for itself has to see what the record keeper signed."""
        settle, papers = getattr(self.signer, "settle", None), self.wallet.papers(operation)
        records_of_keeper = [reply.record for reply in replies if reply.signer == operation.record_keeper
                             and reply.type != "wwap.answer"]
        if settle is None or not records_of_keeper or papers["quote"] is None or papers["acceptance"] is None:
            return
        try:
            settle(papers["quote"], papers["acceptance"], records_of_keeper, Evidence.from_body(evidence))
        except (Refused, KeysError):
            pass  # Its count then stays too high, which is the safe side, until the next reply

    def _settle(self, operation: Operation) -> Operation:
        """The outcome is known. Get the record that settles the money as well, if it is missing (WIR-041).

        A failure here changes nothing about the outcome. The amount stays set aside, and the next
        call tries again.
        """
        for _ in range(2):
            operation = self._now(operation)
            if operation.settled or operation.record_keeper is None:
                break
            try:
                if operation.state == "ready" or operation.record_keeper == operation.provider:
                    self._look_up(operation, operation.record_keeper)
                else:
                    self._close_at(operation, operation.record_keeper)
            except (Refused, KeysError, Unreachable, NoReply):
                self._sleep(_FIRST_PAUSE)
        return self._now(operation)

    def _described(self, problem: WWAPError, operation: Operation) -> WWAPError:
        """The error with the purchase that it is about, and with the next step for its money."""
        if problem.operation is None:
            problem.operation = operation
        if problem.code == "FUNDS_NOT_AVAILABLE":
            problem.what_to_do = "Pay money in, and then ask the same question again: it repeats this purchase. " \
                                 "To give it up, use agent.close_operation(error.operation)."
        elif not isinstance(problem, _KEEP_OPEN):
            problem.what_to_do = "It is closed, and nothing was charged. Ask with new=True to buy it again." \
                if operation.settled and not operation.spent else \
                f"The agent has asked to close it. {operation.held} stays set aside until that is confirmed: use " \
                "agent.recover()."
        return problem

    # Results

    def _result(self, operation: Operation, *, continued: bool = False) -> Result:
        """The answer of a purchase, or the error that says why there is none."""
        papers, answer = self._taken_papers(operation), self.wallet.answer(operation)
        if operation.state != "ready" or answer is None or answer[1] is None:
            raise self._no_answer(operation)
        (record, content), quote = answer, papers["quote"]
        assert content is not None
        receipt = _newest(self.wallet.replies(operation, "wwap.receipt"))
        until = None if receipt is None else reversible_until(receipt, self.clock.now())
        notes = self._notes_on(operation, until)
        if continued:
            notes.insert(0, "Nothing was bought now. This is the purchase for the same question that began at "
                            f"{format_time(operation.created_at)}.")
        return Result(content=content, media_type=record["content"]["media_type"],
                      sources=tuple(Source(item["title"], item["role"], item["digest"]) for item in record["sources"]),
                      limits=tuple(record["limits"]), rights=() if quote is None else tuple(quote["terms"]["rights"]),
                      paid=operation.spent, receipt=receipt, operation=operation, provider=record["issuer"],
                      documents=() if quote is None else self._documents(quote), continued=continued,
                      reversible_until=until, notes=tuple(notes))

    def _notes_on(self, operation: Operation, until: datetime | None) -> list[str]:
        notes = []
        if until is not None:
            notes.append(f"The payment is booked, and it can still be taken back until {format_time(until)}.")
        if operation.held:
            notes.append(f"{operation.held} stays set aside, because the record keeper has not settled the payment. "
                         "agent.recover() asks for it.")
        names = {operation.acceptance_digest, *operation.earlier_acceptances}
        if any(fault.about in names for fault in self.store.faults()):
            notes.append("Somebody signed two records about this purchase that contradict each other. "
                         "See agent.faults().")
        return notes

    def explain(self, operation: Operation | str) -> WWAPError | None:
        """Why a purchase has no answer yet, what it has cost, and what you can do. None: the answer is here.

            for operation in agent.open_operations():
                print(agent.explain(operation))

        This is the error that `result` raises, with the same plain sentences. Nothing is sent.
        """
        with errors.explained():
            found = self._find(operation)
            return None if found.state == "ready" and self._has_all(found) else self._no_answer(found)

    @staticmethod
    def _charged(operation: Operation) -> str:
        return f"{operation.spent} was charged for it, and the provider has not said that the answer is ready."

    def _paid_only(self, operation: Operation) -> WWAPError:
        """It was charged, and the provider is silent. Only the provider can deliver or give it back (WIR-034)."""
        owed, ends = self.owed(operation), self.wallet.charge_ends(operation)
        if owed:
            return PaidNotAnswered(
                f"{self._charged(operation)} Its time is over, so the provider has to deliver the answer or return "
                f"{owed}.", "agent.recover() asks the provider once more. If it stays silent, ask it for the money in "
                            "another way, and show the signed receipt of the charge: agent.wallet.replies("
                            "error.operation, 'wwap.receipt'). To buy the answer from somebody else and pay twice, use "
                            "accept_both=True.", operation=operation)
        until = "" if ends is None or ends <= self.clock.now() else f" It has time until {format_time(ends)}."
        return PaidNotAnswered(f"{self._charged(operation)}{until}", operation=operation)

    def _who_releases(self, operation: Operation) -> str:
        """Who can free the amount of a purchase whose provider is silent, and from when on (WIR-054)."""
        if not operation.held or operation.record_keeper is None:
            return ""
        if operation.record_keeper == operation.provider:
            return f" Only the provider can release {operation.held}. If it is gone for good, " \
                   "agent.wallet.write_off(error.operation) counts this amount as spent."
        ends = self.wallet.charge_ends(operation)
        when = "now" if ends is not None and ends <= self.clock.now() else \
            "after the time for the delivery" if ends is None else f"from {format_time(ends)} on"
        return f" The record keeper can release {operation.held} {when}, and agent.recover() asks for it."

    def _no_answer(self, operation: Operation) -> WWAPError:
        if _paid_not_answered(operation):
            return self._paid_only(operation)
        owed = self.owed(operation)
        money = [f"{operation.spent} was charged." if operation.spent else "Nothing was charged."]
        if owed:
            money.append(f"The provider has to return {owed}.")
        if operation.held:
            money.append(f"{operation.held} stays set aside until the record keeper releases it.")
        if operation.state not in _FINAL and operation.written_off:
            return OutcomeUnknown(f"The outcome of this purchase is not known. You have written {operation.spent} off.",
                                  "agent.recover() asks again. A receipt that comes later corrects the amount.",
                                  operation=operation)
        if operation.state not in _FINAL:
            kind = StillWorking if operation.state == "accepted" else OutcomeUnknown
            return kind(" ".join([kind.happened, *money[0 if operation.spent else 1:]]),
                        kind.todo + self._who_releases(operation), operation=operation)
        if operation.state == "ready":
            why = "The provider says that the answer is ready, but its content is not here."
        elif operation.code == "CLOSED_BY_CALLER":
            why = "This purchase was closed before there was an answer."
        else:
            why = "The provider has not delivered an answer" + (f" ({operation.code})." if operation.code else ".")
        return NotDelivered(f"{why} {' '.join(money)}", operation=operation)

    def result(self, operation: Operation | str) -> Result:
        """The answer of an earlier purchase, from the own store.

        Only an answer that is paid and has not arrived is asked for once more. Raises
        `NotDelivered` when there will be none, and `StillWorking` or `OutcomeUnknown` while the
        purchase is open.
        """
        with errors.explained():
            found = self._find(operation)
            if not self._has_all(found):
                with self._alone(found.need or found.acceptance_digest):
                    return self._finish(found, 5.0, continued=True)
            return self._result(found, continued=True)

    def refresh_payment(self, operation: Operation | str) -> Operation:
        """Ask for the latest signed receipt, even after a purchase has settled (WIR-038).

        Use this after a refund. The request goes to the record keeper, which can
        be the provider itself. It only sends a lookup. A lost reply raises an
        error and the caller can try again. Use result() to read the answer and
        the net amount paid from the wallet.
        """
        with errors.explained():
            found = self._find(operation)
            with self._alone(found.need or found.acceptance_digest):
                current = self._now(found)
                self._look_up(current, current.record_keeper or self._whom_to_ask(current, None))
                return self._now(current)

    def owed(self, operation: Operation) -> Money:
        """What the provider still has to return of what it has charged (WIR-034, WIR-035)."""
        papers = self._taken_papers(operation)
        if papers["quote"] is None or papers["acceptance"] is None or operation.settled and not operation.spent:
            return operation.spent - operation.spent
        answer = self.wallet.answer(operation)
        amount = exchange.owed_by_provider(
            papers["quote"], papers["acceptance"],
            [record for record in self.wallet.replies(operation) if record["type"] != "wwap.answer"],
            asked_at=self.clock.now(), has_content=answer is not None and answer[1] is not None)
        return Money.units(amount, operation.spent.asset_id, exponent=operation.spent.exponent)

    # Purchases

    def _find(self, operation: Operation | str) -> Operation:
        found = self.wallet.operation(operation) if isinstance(operation, str) else \
            self.wallet.for_acceptance(operation.acceptance_digest)
        if found is None:
            raise errors.OperationNotFound("This agent has no purchase with this key.",
                                           "agent.history() lists its purchases.")
        return found

    def operation(self, key: str) -> Operation | None:
        """A purchase by its operation key, as this agent knows it now. Nothing is sent."""
        return self.wallet.operation(key)

    def history(self, limit: int = 50) -> list[Operation]:
        """Past and open purchases, the newest first."""
        return self.wallet.history(limit)

    def open_operations(self) -> list[Operation]:
        """Every purchase whose outcome or payment is not settled, the oldest first."""
        return self.wallet.open_operations()

    def close_operation(self, operation: Operation | str) -> Operation:
        """Ask the provider not to begin with a purchase, and return it as it is then.

        When it was not decided yet, the provider signs a refusal and the amount is free. When it
        was accepted before, it continues under its terms. An amount becomes free only by a signed
        record and never because time passes. If nobody could be reached, `settled` is false, and
        `recover()` sends the same message again.
        """
        with errors.explained():
            found = self._find(operation)
            with self._alone(found.need or found.acceptance_digest):
                return self._close(found)

    def _close(self, operation: Operation) -> Operation:
        operation = self._now(operation)
        for party in dict.fromkeys(filter(None, (operation.provider, operation.record_keeper))):
            operation = self._now(operation)
            ends = self.wallet.charge_ends(operation)
            # Without a date the record keeper decides: a close that comes too early changes nothing there (WIR-054).
            goes_on = operation.state in ("accepted", "unknown", "ready") and ends is not None \
                and ends > self.clock.now()
            if _over(operation) or party != operation.provider and (operation.settled or goes_on):
                break  # The record keeper has nothing to release, or not yet (WIR-054)
            try:
                self._close_at(operation, party)
            except (Refused, Unreachable, NoReply):
                pass  # It is stored, and recover() sends it again
        return self._now(operation)

    def _close_at(self, operation: Operation, party: str) -> None:
        """Send a close to one party, for each acceptance. The record keeper gets the papers as well (WIR-054)."""
        provider = operation.provider or party
        failed: Exception | None = None
        for name in (operation.acceptance_digest, *operation.earlier_acceptances):
            beside = [] if party == provider else self._papers_for_close(operation, name)
            message = self._waiting_close(name, party)
            if message is None or message.body["with"] != beside:
                self._store_close(operation, name, party, provider, beside)
                if message is not None:
                    self.store.outbox.finish(message.id, "replaced")
                message = self._waiting_close(name, party)
            try:
                self._send_close(message)
            except (Refused, Unreachable, NoReply) as error:
                failed = error
        if failed is not None:
            raise failed

    def _waiting_close(self, name: str, party: str) -> Any:
        """The newest stored close that this party has not answered. It counts at any age, so it is sent again."""
        found = [message for message in self.store.outbox.about(name)
                 if message.name.startswith("close:") and message.recipient == party and not message.finished]
        return found[-1] if found else None

    def _store_close(self, operation: Operation, name: str, party: str, provider: str,
                     beside: list[dict[str, Any]]) -> None:
        with self._signer_lock:
            record = self._sign("wwap.close", "spend", caller=self.identity, audience=provider,
                                operation_key=operation.operation_key, acceptance_digest=name, nonce=new_identifier(),
                                issued_at=format_time(self.clock.now()))
            own_evidence = self.signer.evidence()
            body = {"record": record, "with": beside, "evidence": self._evidence(*([provider] if beside else []))}
        self.store.evidence.learn(own_evidence)
        self.store.evidence.confirm(self.identity)  # The own keys are own knowledge. Purchases still wait for all partners
        closing = self.store.evidence.verify(record, "wwap.close", evidence=own_evidence)
        self.wallet.close(operation, closing, [(party, "close", body)])

    def _papers_for_close(self, operation: Operation, name: str) -> list[dict[str, Any]]:
        row = self.store.row("SELECT record, quote FROM acceptances WHERE digest = ?", (name,))
        ended = [reply for reply in self.wallet.replies(operation, "wwap.operation")
                 if reply["issuer"] == operation.provider and reply["acceptance_digest"] == name
                 and reply["state"] in ("failed", "refused")]
        return [encoding.parse(raw) for raw in (row["quote"], row["record"]) if raw is not None] + ended[-1:]

    def _send_close(self, message: Any) -> None:
        try:
            self._post(message)
        except Refused as error:
            if error.code != "BUSY":
                # It was understood and refused. The same bytes would be refused again.
                self.store.outbox.finish(message.id, f"refused: {error.code}")
            raise
        if not self.store.outbox.get(message.id).finished:
            self.store.outbox.finish(message.id)

    # Recovery

    def recover(self, passphrase: str | None = None, *, next_from: str | os.PathLike[str] | None = None,
                give_up_on: Collection[str] = (), wait: float = 5.0) -> Recovered:
        """Find out what became of every open purchase, and return them as they are now.

        Call it after a crash, or when an error names it. It repeats stored messages with the same
        bytes and buys nothing new. If a seller lost the keeper's answer, recovery can
        show the seller the signed receipt and ask for the original result again.

        After a loss of records, or when the agent starts from a backup, it first ends every
        working key that the lost copy had, and for that it needs the passphrase. Then it asks each
        partner what is still open there (WIR-055). The agent buys nothing until all have answered:
        `silent` names the others. Only when the owner accepts that something can still be open at
        one of them, name it in `give_up_on`. The owner then sets the limits again with
        `set_limit`. `next_from` is the folder with the next identity keys, if they are replaced.
        """
        with errors.explained():
            report = Recovered()
            if self.store.restart.pending(BUYING):
                report = self._recover_records(passphrase, next_from, give_up_on)
            seen = {operation.id for operation in report}
            for operation in self.wallet.open_operations():
                if operation.id not in seen:
                    report.append(self._recover_one(operation, wait))
            report[:] = [self._now(operation) for operation in report]
            return report

    def _forward_receipt(self, operation: Operation) -> bool:
        """Help a waiting seller after it lost the keeper's reply (WIR-034, 038, 041)."""
        keeper, seller = operation.record_keeper, operation.provider
        if not operation.settled or operation.adopted or seller is None or keeper is None or keeper == seller:
            return False
        latest = exchange.newest_receipts(self.wallet.replies(operation, "wwap.receipt"))
        if len(latest) != 1:
            return False  # No receipt, or the keeper contradicted itself.
        receipt = latest[0]
        if (receipt["issuer"] != keeper or receipt["provider"] != seller or not receipt["answer_digest"]
                or int(receipt["still_chargeable"]["amount"])):
            return False
        try:
            evidence = self.store.evidence.evidence_of(keeper).body()
            self._send(seller, "submit", {"record": receipt, "with": [], "objects": [], "evidence": evidence})
        except (Refused, Unreachable):
            return False
        except NoReply:
            pass
        # Submit cannot carry the content. Ask for the seller's signed outcome even if its reply was lost.
        return True

    def _recover_one(self, operation: Operation, wait: float) -> Operation:
        with self._alone(operation.need or operation.acceptance_digest):
            operation = self._now(operation)
            if _over(operation):
                return operation
            if operation.closing and operation.state is None:
                operation = self._close(operation)
                if self._has_all(operation):
                    return operation
            operation, problem = self._pursue(operation, wait)
            if operation.state == "unknown":
                # An action can already be unknown before the seller asks for payment.
                if not operation.settled:
                    self._ask_record_keeper(operation)
                    operation = self._now(operation)
                if self._forward_receipt(operation):
                    operation, problem = self._pursue(operation, 0)
            ends = self.wallet.charge_ends(operation)
            if problem is not None and not isinstance(problem, _KEEP_OPEN) or \
                    not operation.settled and (ends is None or ends <= self.clock.now()):
                return self._close(operation)  # It can no longer begin, or nobody charges for it any more
            return operation

    def _recover_records(self, passphrase: str | None, next_from: str | os.PathLike[str] | None,
                         give_up_on: Collection[str]) -> Recovered:
        self._end_old_keys(passphrase, next_from)
        if self.store.owner_log is not None:
            self.wallet.take_log(self.store.owner_log.entries())
        found: dict[int, Operation] = {operation.id: operation for operation in self.wallet.open_operations()
                                       if operation.adopted}
        balances: dict[str, Amounts] = {}
        other: dict[str, list[Any]] = {}
        asked: set[str] = set()
        refusing: list[str] = []
        # A list can name partners that nobody knew.
        while waiting := [name for name in self.wallet.partners_to_ask() if name not in asked]:
            for partner in waiting:
                asked.add(partner)
                try:
                    listed = self._ask_partner(partner, refusing)
                except (Refused, Unreachable, NoReply):
                    continue
                for page in listed:
                    found.update((operation.id, operation) for operation in page.purchases)
                    balances[partner] = page.balances
                    other.setdefault(partner, []).extend(page.other)
        for operation in list(found.values()):
            self._fetch(operation)
            self._name(operation)
        silent = [name for name in self.wallet.partners_to_ask() if name not in give_up_on]
        self.store.set_setting("agent.keys-refused", {"loss": self.store.losses, "partners": len(refusing)})
        notes = [f"{_many(len(silent), 'partner has', 'partners have')} not said what is open there. The agent buys "
                 "nothing until all have."] \
            if silent else ["Set the limits again with agent.set_limit, because what was spent under the old ones is "
                            "not known for certain."]
        if not silent:
            self.wallet.finish_recovery(except_for=give_up_on)
        return Recovered(found.values(), silent=silent, balances=balances, other=other,
                         notes=[*notes, *self._keys_refused()])

    def _keys_refused(self) -> list[str]:
        """What the owner has to know when partners refused the own keys in the last recovery.

        A refusal has no signature, so it proves nothing. It usually means that the folder is older than the last
        change of the keys, and then no recovery succeeds with it.
        """
        last = self.store.setting("agent.keys-refused", {})
        if not last.get("partners") or last["loss"] != self.store.losses:
            return []
        return [f"{_many(last['partners'], 'partner refuses', 'partners refuse')} the keys of this agent. They were "
                "probably changed after this backup was made. Put a newer copy of its folder keys in place, and then "
                "call agent.recover(passphrase=...) again."]

    def _end_old_keys(self, passphrase: str | None, next_from: str | os.PathLike[str] | None) -> None:
        """The first step after a loss. Otherwise the lost copy could still buy something (WIR-055)."""
        with self._signer_lock:
            done = self.store.setting("agent.keys-after-loss", {})
            fresh = done.get("keys", []) if done.get("loss") == self.store.losses else []
            old = [key for key in self.keys.working_keys if key.delegation_id not in fresh
                   and (key.refusal is None or key.refusal.code == "NOT_CURRENT" and key.ends > self.clock.now())]
            move = self.store.setting("agent.move")
            rotate = move is not None and move["sequence"] == self.keys.state.sequence
            if not old and not rotate and fresh:
                self._learn_own_keys()
                return
            if passphrase is None:
                raise errors.RecoverFirst("Records of this agent are missing, and its old working keys could still be "
                                          "used by the lost copy.", "Call agent.recover(passphrase=...). It ends these "
                                                                    "keys and makes a new one, before it asks anybody.")
            purposes = sorted({name for key in old for name in key.purposes} - {"recover"}) or list(PURPOSES)
            limits = _key_limits(None, None, move and [_read_key_limit(item) for item in move["limits"]])
            if rotate:
                self.keys.rotate(passphrase, next_from=next_from)
            elif old:
                self.keys.revoke(passphrase, [key.delegation_id for key in old], "Records of this agent were lost")
            self.store.record_loss()
            daily = self.keys.add_working_key(passphrase, purposes, limits=limits)
            # This one may only ask what is open, so later calls work without the passphrase for some days.
            asking = self.keys.add_working_key(passphrase, ("recover",))
            self.store.set_setting("agent.keys-after-loss",
                                   {"loss": self.store.losses, "keys": [daily.delegation_id, asking.delegation_id]})
            self._use_signer(self.keys.signer(passphrase))

    def _ask_partner(self, partner: str, refusing: list[str]) -> list[wallets.Listed]:
        """The list of everything that is open at one partner, over all its pages (WIR-055).

        A partner that refuses the question because of its signature is added to `refusing`.
        """
        pages: list[wallets.Listed] = []
        after, refusals = None, 0
        while len(pages) < _MOST_PAGES:
            try:
                question, reply = self._ask_page(partner, after)
            except Refused as error:
                if error.code == "NOT_AUTHORIZED":
                    refusing.append(partner)
                raise
            verified = self.store.evidence.verify(reply["record"], "wwap.open-operations-list",
                                                  evidence=reply["evidence"])
            listed = self.wallet.take_list(question, verified)
            pages.append(listed)
            after = listed.ask_after
            if not listed.applied:
                # An acceptance with a lost key could still take effect there, so ask again from the beginning.
                refusals, after = refusals + 1, None
                begins = listed.ask_again_at
                seconds = 1.0 if begins is None else (begins - self.clock.now()).total_seconds() + 1
                if refusals > 3 or seconds > 60:
                    break
                self._sleep(max(seconds, 1.0))
            elif after is None:
                break
        return pages

    def _ask_page(self, partner: str, after: str | None) -> tuple[dict[str, Any], dict[str, Any]]:
        def send(at: datetime) -> tuple[dict[str, Any], dict[str, Any]]:
            question = self._sign("wwap.open-operations", "recover", caller=self.identity, audience=partner,
                                  since=format_time(self.wallet.ask_since), after=after, nonce=new_identifier(),
                                  issued_at=format_time(at))
            return question, self._send(partner, "open-operations", {"record": question, "evidence": self._evidence()})
        return self._repeat(lambda: self._ask_now(send))

    def _fetch(self, operation: Operation) -> None:
        """Get the papers, the state and the answer of a purchase that came back."""
        for party in dict.fromkeys(filter(None, (operation.provider, operation.record_keeper))):
            try:
                self._look_up(self._now(operation), party)
            except (Refused, Unreachable, NoReply):
                continue

    def _name(self, operation: Operation) -> None:
        """Say again what a purchase was for, when this copy still knows the question."""
        row = self.store.row("SELECT need FROM agent_questions WHERE operation_key = ?", (operation.operation_key,))
        if row is not None and operation.need is None:
            self.wallet.name_need(operation, row["need"])

    @classmethod
    def move_from_lost_host(cls, path: str | os.PathLike[str], name: str, export: str | os.PathLike[str], *,
                            passphrase: str, next_from: str | os.PathLike[str] | None = None,
                            host_had_identity_keys: bool = True, partners: Iterable[Mapping[str, Any]] = (),
                            key_limits: Iterable[KeyLimit] | None = None, owner_log: OwnerLog | None = None,
                            clock: Clock | None = None, transport: "net.Transport | None" = None,
                            locator: str | Iterable[str] = (), policy: Policy | None = None,
                            note: RestartNote | None = None, own_host: bool = True, quick: bool = False) -> "Agent":
        """Go on with the same identity on this computer, after the other one was lost or stolen.

        `export` is the folder that `agent.keys.export` has written. This ends the keys of the lost
        computer first and then asks every partner what is still open. The partners come from the
        `owner_log`, and from `partners`: manifests of parties that the agent used.

        It replaces the identity keys, because a normal agent has them on its computer. The next
        keys come from the export or from the folder `next_from`. If the lost computer had only
        working keys (`KeyFolder.copy_for_host`), say `host_had_identity_keys=False`, and those keys
        are revoked.

        The new agent buys nothing until every partner has answered. Look at `agent.missing()`, and
        call `agent.recover()` again later when somebody was silent. Then set the limits again and
        renew the export. After a crash in here, use `Agent.open` and `agent.recover(passphrase)`.
        """
        clock, folder, endpoints = clock or SystemClock(), Path(path).absolute(), _endpoints(locator)
        with errors.explained():
            keys = KeyFolder.restore(folder / "keys", export, clock=clock, cost=10 if quick else COST)
            store = Store.create(folder / "store", clock=clock, note=note, owner_log=owner_log, own_host=own_host,
                                 after_loss=True, flush_disk=not quick)
            try:
                store.set_setting("agent.name", name)
                store.set_setting("agent.endpoints", endpoints)
                store.set_setting("agent.move", {
                    "sequence": keys.state.sequence if host_had_identity_keys else -1,
                    "limits": [_write_key_limit(item) for item in key_limits or ()]})
                agent = cls(folder, keys, store, keys.identity_signer(passphrase), clock=clock, transport=transport,
                            policy=policy)
                for manifest in partners:
                    known = store.evidence.take_manifest(manifest)
                    agent._note(known, None)
                    agent.wallet.add_partner(known["issuer"], known["endpoints"])
                agent.recover(passphrase, next_from=next_from)
            except BaseException:
                store.close()
                raise
            return agent

    def missing(self) -> list[str]:
        """The partners that have not said what is open there since records were lost. Empty: nothing is missing."""
        return self.wallet.partners_to_ask() if self.store.restart.pending(BUYING) else []

    # What to show to the owner

    def balances(self) -> list[Balance]:
        """The money of this agent, one entry for each asset, with what can still be taken back."""
        available, reserved, spent = self.wallet.available, self.wallet.reserved, self.wallet.spent
        reversible = self.reversible()
        found = {money.asset: money for amounts in (available, reserved, spent) for money in amounts}

        def of(amounts: Amounts, asset: tuple[str, int]) -> Money:
            return next((money for money in amounts if money.asset == asset),
                        Money.units(0, asset[0], exponent=asset[1]))
        return [Balance(of(available, asset), of(reserved, asset), of(spent, asset),
                        tuple(item for item in reversible if item.amount.asset == asset)) for asset in sorted(found)]

    def reversible(self) -> list[ReversiblePayment]:
        """Payments that are booked but can still be taken back by the rules of their rail (WIR-036)."""
        found, now = [], self.clock.now()
        rows = self.store.rows("SELECT DISTINCT a.digest FROM replies r JOIN acceptances a ON a.digest = r.acceptance "
                               "WHERE r.type = 'wwap.receipt' AND instr(r.record, CAST('reversible-until/1' AS BLOB))")
        for row in rows:
            operation = self.wallet.for_acceptance(row["digest"])
            assert operation is not None
            newest = _newest(self.wallet.replies(operation, "wwap.receipt"))
            until = None if newest is None else reversible_until(newest, now)
            if until is not None and operation.spent:
                found.append(ReversiblePayment(operation.spent, until, operation))
        return sorted(found, key=lambda item: item.until)

    def faults(self) -> list[Fault]:
        """Where a party has contradicted itself, with both signed records. Show it to the owner."""
        return self.store.faults()

    def problems(self) -> list[str]:
        """What the owner should do, in plain sentences. An empty list means that all is well."""
        found = list(self.keys.problems())
        if self.store.restart.pending(BUYING):
            found.append("Records of this agent are missing. Call agent.recover(passphrase=...).")
            found.extend(self._keys_refused())
        else:
            still_open = self.wallet.open_operations()
            paid = [operation for operation in still_open if _paid_not_answered(operation)]
            if count := len(still_open) - len(paid):
                found.append(f"{_many(count, 'purchase is', 'purchases are')} open. agent.recover() finds out more.")
            for operation in paid[:_MOST_NAMED]:
                service = operation.service_id or "an unknown service"
                found.append(f"A purchase of {service}: {self._charged(operation)} Call agent.recover(), and see "
                             "agent.explain(operation) for what else you can do.")
            if len(paid) > _MOST_NAMED:
                more = _many(len(paid) - _MOST_NAMED, "more purchase was", "more purchases were")
                found.append(f"{more} charged without an answer.")
        if faults := self.store.faults(untold=True):
            found.append(f"A party has contradicted itself: {_many(len(faults), 'case', 'cases')}. See agent.faults().")
        return found

    # Selling, and the view for a model

    def service(self, *args: Any, **details: Any) -> Any:
        """Offer a function as a service. See `wwaa.service.Service.service` for every argument.

            @agent.service("survey-check", price=Money("2.00", "test:credit"), rights=["read"])
            def check(question: str) -> str: ...
        """
        return self.desk.service(*args, **details)

    @property
    def desk(self) -> Any:
        """The provider side of this agent, a `wwaa.service.Service`. It is made when it is first used."""
        with self._making:
            if self._desk is None:
                from .service import Service
                with self._signer_lock:
                    signer = self.signer
                self._desk = Service(name=self.name, store=self.store, signer=signer, endpoints=self.endpoints,
                                     transport=self.transport)
            return self._desk

    def handle(self, operation: str, body: dict[str, Any]) -> dict[str, Any]:
        """Answer one message from outside. An agent is an `Endpoint`, so a server or a network can call this."""
        reply: dict[str, Any] = self.desk.handle(operation, body)
        return reply

    def tick(self) -> None:
        """What a provider has to do regularly. A server calls it at least every 20 seconds."""
        self.desk.tick()

    def model_view(self) -> "ModelView":
        """What a language model gets: it can look, propose and decline, and never decide (WIR-032)."""
        from .model_view import ModelView
        return ModelView.of(self)


class AsyncAgent:
    """The methods of `Agent` that can take a while, for programs with `asyncio`.

    Each call runs in a thread. When the task is cancelled, the thread goes on, and a purchase
    stays stored. Asking the same question again goes on with it.
    """

    def __init__(self, agent: Agent):
        self._agent = agent

    async def ask(self, *args: Any, **details: Any) -> Result:
        """See `Agent.ask`."""
        return await asyncio.to_thread(self._agent.ask, *args, **details)

    async def quote(self, *args: Any, **details: Any) -> Quote:
        """See `Agent.quote`."""
        return await asyncio.to_thread(self._agent.quote, *args, **details)

    async def accept(self, *args: Any, **details: Any) -> Result:
        """See `Agent.accept`."""
        return await asyncio.to_thread(self._agent.accept, *args, **details)

    async def result(self, operation: Operation | str) -> Result:
        """See `Agent.result`."""
        return await asyncio.to_thread(self._agent.result, operation)

    async def refresh_payment(self, operation: Operation | str) -> Operation:
        """See `Agent.refresh_payment`."""
        return await asyncio.to_thread(self._agent.refresh_payment, operation)

    async def add_provider(self, to: Any) -> str:
        """See `Agent.add_provider`."""
        return await asyncio.to_thread(self._agent.add_provider, to)

    async def add_account(self, to: Any, *, rail: str = "clearing") -> str | None:
        """See `Agent.add_account`."""
        return await asyncio.to_thread(lambda: self._agent.add_account(to, rail=rail))

    async def close_operation(self, operation: Operation | str) -> Operation:
        """See `Agent.close_operation`."""
        return await asyncio.to_thread(self._agent.close_operation, operation)

    async def recover(self, *args: Any, **details: Any) -> Recovered:
        """See `Agent.recover`."""
        return await asyncio.to_thread(self._agent.recover, *args, **details)


# Helpers

def _many(count: int, one: str, more: str) -> str:
    return f"{count} {one if count == 1 else more}"


def _within(price: Money, limit: Money) -> bool:
    return price.asset == limit.asset and price <= limit


def _key_limits(limit: Money | None, in_total: Money | None, given: Iterable[KeyLimit] | None) -> list[KeyLimit]:
    """What a working key may spend. Test credit has no value, so only the wallet limits it."""
    if given is None:
        given = () if limit is None or in_total is None else (KeyLimit(limit, in_total),)
    own = [item for item in given if item.per_operation.asset_id != _WORTHLESS or item.record_keeper is not None]
    return [*own, KeyLimit(Money("1000000.00", _WORTHLESS), Money("1000000000.00", _WORTHLESS))]


def _write_key_limit(limit: KeyLimit) -> dict[str, Any]:
    return {"per_operation": limit.per_operation.record(), "in_total": limit.in_total.record(),
            "record_keeper": limit.record_keeper}


def _read_key_limit(item: Mapping[str, Any]) -> KeyLimit:
    return KeyLimit(Money.from_record(item["per_operation"]), Money.from_record(item["in_total"]),
                    item["record_keeper"])


def _input(given: Any) -> tuple[tuple[str, ...], bytes]:
    """The bytes of an input, and the media types that fit its Python type."""
    if isinstance(given, str):
        return _TEXT, given.encode("utf-8")
    if isinstance(given, (bytes, bytearray)):
        return (), bytes(given)
    if isinstance(given, (dict, list)):
        return _JSON, json.dumps(given, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                                 allow_nan=False).encode("utf-8")
    raise TypeError("The input is text, bytes, or a dict or list that is sent as JSON")


def _media_type(kinds: Sequence[str], offered: Sequence[str]) -> str:
    """The media type for an input, by what fits it and by what the service takes."""
    kinds = kinds or (offered if len(offered) == 1 else ("application/octet-stream",))
    kind = next((name for name in kinds if name in offered), None)
    if kind is None:
        raise errors.BindingMismatch(f"This service does not take {kinds[0]}.",
                                     f"It takes {', '.join(offered)}. Name one with media_type.")
    return kind


def _endpoints(locator: str | Iterable[str]) -> dict[str, list[str]]:
    """The `endpoints` of a manifest for these addresses, by the scheme of each one (WIR-025)."""
    found: dict[str, list[str]] = {}
    for address in [locator] if isinstance(locator, str) else locator:
        scheme = address.partition("://")[0]
        if scheme not in _BINDINGS:
            raise ValueError("An address begins with https://, wss:// or tls://")
        found.setdefault(_BINDINGS[scheme], []).append(address.rstrip("/"))
    return found
