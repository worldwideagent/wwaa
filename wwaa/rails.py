"""How a service is paid, and the money that one party keeps for others.

A rail is one way to pay. `TestCredit` and `Prepaid` are balances that callers hold with the
provider itself. `Clearing` names another party that keeps the money. For a card, a bank or
another payment service, write a class of your own on top of `OutsideRail`.

This package never moves real money. `Accounts` is a book: it records what a person has
checked elsewhere, for example that a bank transfer arrived. Every change of it is one row
that says from whom to whom, and nothing is ever deleted from it.

Money that comes in through a bank can sometimes be taken back later. Say so with
`reversible_until` when you pay it in. The mark follows the money: the balance shows it, each
receipt that is paid with it carries `reversible-until/1` (WIR-036), and so does the balance of
whoever received it.
"""
import re
from abc import ABC, abstractmethod
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .standard import data
from .standard.encoding import canonical, format_time, parse_time, raw_digest
from .standard.errors import Refused
from .standard.exchange import Entry
from .store import SELLING, Store, StoreError, Transaction
from .wallet import Money

__all__ = ["Accounts", "Balance", "ChargeRefused", "Charged", "Clearing", "Move", "OutsideRail", "Payment",
           "Prepaid", "Rail", "Reversible", "TestCredit", "reversible_until"]

OUTSIDE = "outside"
"""The other side of a payment in or out, in `Move`. It stands for the bank or the cash box."""

_IDENTITY = re.compile(r"[a-z0-9-]+:[0-9a-f]{64,}")
_URI = re.compile(r"[a-z][a-z0-9+.-]*:\S+")
_FIRM = ""  # The date of money that nobody can take back
_LARGEST = 10**38

_TABLES = ((
    # Money of `owner`. `purchase` is the digest of the acceptance for which it is set aside, or "" when it is free.
    """CREATE TABLE accounts_parts (
        owner TEXT NOT NULL, purchase TEXT NOT NULL, asset_id TEXT NOT NULL, exponent INTEGER NOT NULL,
        until TEXT NOT NULL, amount TEXT NOT NULL, PRIMARY KEY (owner, purchase, asset_id, exponent, until)) STRICT""",
    "CREATE INDEX accounts_purchase ON accounts_parts (purchase) WHERE purchase != ''",
    """CREATE TABLE accounts_moves (
        id INTEGER PRIMARY KEY, kind TEXT NOT NULL, giver TEXT NOT NULL, taker TEXT NOT NULL,
        asset_id TEXT NOT NULL, exponent INTEGER NOT NULL, amount TEXT NOT NULL, until TEXT NOT NULL,
        about TEXT, note TEXT NOT NULL, at TEXT NOT NULL) STRICT""",
    "CREATE INDEX accounts_about ON accounts_moves (about)",
    "CREATE INDEX accounts_giver ON accounts_moves (giver)",
    "CREATE INDEX accounts_taker ON accounts_moves (taker)",
    "CREATE TABLE accounts_names (name TEXT PRIMARY KEY, content TEXT NOT NULL) STRICT",
),)


def reversible_until(receipt: Mapping[str, Any], at: datetime) -> datetime | None:
    """Until when the money of a receipt can still be taken back, or None when it cannot.

    None also when the issuer states nothing. A receipt says what its issuer recorded, and it
    does not prove that money reached a bank (WIR-036). Show the date to people, and do not
    count on this money before it has passed.
    """
    stated = receipt.get("extensions", {}).get("reversible-until/1")
    if stated is None or receipt["status"] != "booked":
        return None
    until = parse_time(stated)
    return until if at <= until else None


# Balances

@dataclass(frozen=True)
class Reversible:
    """A part of a balance that whoever paid it in can still take back until this instant."""

    amount: Money
    until: datetime

    def __str__(self) -> str:
        return f"{self.amount} can be taken back until {format_time(self.until)}"


@dataclass(frozen=True)
class Balance:
    """What one identity owns here in one asset."""

    owner: str
    free: Money
    held: Money
    """Set aside for purchases that are still open."""
    reversible: tuple[Reversible, ...] = ()
    """The parts of `free` that can still be taken back, the earliest date first."""
    overdrawn: Money | None = field(default=None)
    """How far this account is below zero. Only the party that keeps the accounts can owe itself."""

    @property
    def firm(self) -> Money:
        """The part of `free` that nobody can take back."""
        return Money.units(max(0, self.free.amount - sum(part.amount.amount for part in self.reversible)),
                           self.free.asset_id, exponent=self.free.exponent)

    @property
    def reversible_until(self) -> datetime | None:
        """When the last part becomes firm, or None when everything is."""
        return self.reversible[-1].until if self.reversible else None

    def __str__(self) -> str:
        return "; ".join([f"{self.free} free, {self.held} set aside", *map(str, self.reversible)])


@dataclass(frozen=True)
class Move:
    """One row of the book: an amount that went from one account to another."""

    at: datetime
    kind: str
    """`paid-in`, `paid-out`, `set-aside`, `freed`, `charged`, `returned` or `payment`."""
    giver: str
    taker: str
    amount: Money
    about: str | None
    """The digest of the acceptance or of the payment that this row belongs to."""
    reversible_until: datetime | None
    note: str


class Accounts:
    """The balances that a party keeps for others, in the same file as its operations.

    The sum over all accounts and the outside is zero for each asset, so no unit appears or
    disappears. `keeper` is the party itself. Its own account shows what it has earned.
    """

    def __init__(self, store: Store, keeper: str):
        self.store, self.keeper = store, keeper
        store.component("accounts", _TABLES)

    # What people do

    def pay_in(self, owner: str, amount: Money, *, name: str, reversible_until: datetime | None = None,
               note: str = "") -> Balance:
        """Record money that arrived for this identity. Check first that it did.

        `name` names the payment, such as the reference of a bank transfer. The same payment
        recorded twice counts once. `reversible_until` is the last instant at which the bank
        or the card company can take it back. Everybody who reads the balance or a receipt
        that is paid with this money sees that date.
        """
        if self.store.restart.pending(SELLING):
            raise StoreError("Records are missing after a restart, so this party takes no new money now.",
                             "Bring the missing records back first (WIR-053).")
        if reversible_until is not None and reversible_until <= self.store.clock.now():
            reversible_until = None
        return self._across("paid-in", owner, amount, name, reversible_until, note)

    def pay_out(self, owner: str, amount: Money, *, name: str, note: str = "",
                also_reversible: bool = False) -> Balance:
        """Record that this identity took out free money. Raises `Refused` when it has less.

        Money that can still be taken back stays here, because this party would lose it.
        Pass `also_reversible=True` to pay it out all the same.
        """
        return self._across("paid-out", owner, amount, name, None, note, also_reversible)

    def _across(self, kind: str, owner: str, amount: Money, name: str, until: datetime | None, note: str,
                also_reversible: bool = True) -> Balance:
        if not _IDENTITY.fullmatch(owner):
            raise ValueError(f"{owner[:80]!r} is not the name of an identity")
        if not name or not amount:
            raise ValueError("A payment has a name and an amount above zero")
        content = raw_digest(canonical([kind, owner, amount.record(), until and format_time(until)]))
        with self.store.within() as tx:
            earlier = self.store.row("SELECT content FROM accounts_names WHERE name = ?", (name,))
            if earlier is not None:
                if earlier["content"] != content:
                    raise StoreError(f"Another payment has the name {name} already.",
                                     "Use the reference that your bank or your cash book gives this one.")
                return self.balance(owner, amount.asset_id, exponent=amount.exponent)
            tx.execute("INSERT INTO accounts_names VALUES (?, ?)", (name, content))
            at = self.store.clock.now()
            if kind == "paid-in":
                if self._sum(owner, amount.asset) + amount.amount >= _LARGEST:
                    raise ValueError("The balance would have more than 38 digits")
                self._put(tx, (OUTSIDE, ""), amount.asset, {_FIRM: -amount.amount})
                self._add(tx, kind, OUTSIDE, (owner, ""), amount.asset,
                          {format_time(until) if until else _FIRM: amount.amount}, None, at, note or name)
            else:
                balance = self.balance(owner, amount.asset_id, exponent=amount.exponent)
                if amount > (balance.free if also_reversible else balance.firm):
                    raise Refused("FUNDS_NOT_AVAILABLE", f"Only {balance.firm} can leave this account now")
                parts = self._take(tx, (owner, ""), amount.asset, amount.amount, at)
                self._put(tx, (OUTSIDE, ""), amount.asset, {_FIRM: amount.amount})
                self._note(tx, kind, owner, OUTSIDE, amount.asset, parts, None, at, note or name)
            return self.balance(owner, amount.asset_id, exponent=amount.exponent)

    def balance(self, owner: str, asset_id: str, *, exponent: int | None = None) -> Balance:
        """What this identity owns here in one asset. It is zero for somebody who is not known."""
        zero = Money.units(0, asset_id, exponent=exponent)
        now = format_time(self.store.clock.now())
        rows = self.store.rows("SELECT purchase, until, amount FROM accounts_parts WHERE owner = ? AND asset_id = ? "
                               "AND exponent = ? ORDER BY until", (owner, *zero.asset))

        def money(amount: int) -> Money:
            return Money.units(amount, asset_id, exponent=zero.exponent)
        free = sum(int(row["amount"]) for row in rows if not row["purchase"])
        held = sum(int(row["amount"]) for row in rows if row["purchase"])
        marked = tuple(Reversible(money(int(row["amount"])), parse_time(row["until"])) for row in rows
                       if not row["purchase"] and row["until"] >= now)
        return Balance(owner, money(max(0, free)), money(held), marked, money(-free) if free < 0 else None)

    def balances(self, owner: str) -> list[Balance]:
        """One balance for each asset that this identity ever had here."""
        return [self.balance(owner, row["asset_id"], exponent=row["exponent"]) for row in self.store.rows(
            "SELECT DISTINCT asset_id, exponent FROM accounts_parts WHERE owner = ? ORDER BY asset_id, exponent",
            (owner,))]

    def statement(self, owner: str, *, limit: int = 100) -> list[Move]:
        """The newest rows of the book that name this identity, the newest first."""
        rows = self.store.rows("SELECT * FROM accounts_moves WHERE giver = ? OR taker = ? ORDER BY id DESC LIMIT ?",
                               (owner, owner, limit))
        return [Move(parse_time(r["at"]), r["kind"], r["giver"], r["taker"],
                     Money.units(int(r["amount"]), r["asset_id"], exponent=r["exponent"]), r["about"],
                     parse_time(r["until"]) if r["until"] else None, r["note"]) for r in rows]

    def problems(self) -> list[str]:
        """Check the whole book. An empty list means that every asset adds up to zero."""
        totals: dict[tuple[str, int], int] = {}
        for row in self.store.rows("SELECT asset_id, exponent, amount FROM accounts_parts"):
            asset = row["asset_id"], row["exponent"]
            totals[asset] = totals.get(asset, 0) + int(row["amount"])
        return [f"The accounts of {asset_id} do not add up: {total}"
                for (asset_id, _), total in totals.items() if total]

    # What the rules of an exchange do. Each of these runs inside the transaction of a decision.

    def free(self, owner: str, asset: tuple[str, int]) -> int:
        """The free amount in the smallest unit. It can be below zero for the keeper itself."""
        return self._sum(owner, asset)

    def follow(self, before: Entry | None, after: Entry, payees: Sequence[str], at: datetime, *,
               overdraw: bool = False) -> None:
        """Book what changed in the amounts of an operation (WIR-041).

        `payees` are the identities in the quote, in its order. What was charged goes to them,
        and what is returned comes from the provider alone, because a record keeper may not take
        a share back from anybody else (WIR-036). `overdraw` lets an account go below zero, for
        records that came back after a loss before the payments did.
        """
        asset, purchase = after.asset, after.acceptance_digest
        if asset is None:
            return
        charged = before.charged_to if before else (0,) * len(after.charged_to)
        rise = after.charged + after.still_chargeable - (before.charged + before.still_chargeable if before else 0)
        hold = after.caller, purchase
        with self.store.within() as tx:
            if rise > 0:
                parts = self._take(tx, (after.caller, ""), asset, rise, at, overdraw=overdraw)
                self._add(tx, "set-aside", after.caller, hold, asset, parts, purchase, at)
            for payee, old, new in zip(payees, charged, after.charged_to):
                if new > old:
                    parts = self._take(tx, hold, asset, new - old, at)
                    self._add(tx, "charged", after.caller, (payee, ""), asset, parts, purchase, at)
            if rise < 0:
                parts = self._take(tx, hold, asset, -rise, at)
                self._add(tx, "freed", after.caller, (after.caller, ""), asset, parts, purchase, at)
            back = after.returned - (before.returned if before else 0)
            if back > 0:
                own = after.provider == self.keeper
                # What can be taken back goes back first, so that nobody turns it into firm money with a refund.
                parts = self._take(tx, (after.provider, ""), asset, back, at, overdraw=own or overdraw,
                                   first=self._dates_charged(purchase))
                self._add(tx, "returned", after.provider, (after.caller, ""), asset, parts, purchase, at)

    def pay(self, giver: str, taker: str, amount: Money, about: str, at: datetime) -> None:
        """Move free money for a signed `wwap.payment` (TRD-042). Check it before."""
        with self.store.within() as tx:
            parts = self._take(tx, (giver, ""), amount.asset, amount.amount, at)
            self._add(tx, "payment", giver, (taker, ""), amount.asset, parts, about, at)

    def purchase_reversible_until(self, purchase: str, at: datetime) -> datetime | None:
        """The latest date at which money that is set aside or was charged for a purchase can be taken back."""
        dates = [row["until"] for row in self.store.rows(
            "SELECT until FROM accounts_parts WHERE purchase = ? UNION ALL "
            "SELECT until FROM accounts_moves WHERE about = ? AND kind = 'charged'", (purchase, purchase))]
        latest = max(dates, default=_FIRM)
        return parse_time(latest) if latest >= format_time(at) else None

    def _dates_charged(self, purchase: str) -> set[str]:
        return {row["until"] for row in self.store.rows(
            "SELECT until FROM accounts_moves WHERE about = ? AND kind = 'charged' AND until != ''", (purchase,))}

    def _sum(self, owner: str, asset: tuple[str, int]) -> int:
        return sum(int(row["amount"]) for row in self.store.rows(
            "SELECT amount FROM accounts_parts WHERE owner = ? AND purchase = '' AND asset_id = ? AND exponent = ?",
            (owner, *asset)))

    def _take(self, tx: Transaction, account: tuple[str, str], asset: tuple[str, int], amount: int, at: datetime, *,
              overdraw: bool = False, first: Collection[str] = ()) -> dict[str, int]:
        """Take an amount out of an account and return its parts by date. Firm money leaves first."""
        held, now = {}, format_time(at)
        for row in self.store.rows("SELECT until, amount FROM accounts_parts WHERE owner = ? AND purchase = ? AND "
                                   "asset_id = ? AND exponent = ?", (*account, *asset)):
            # A date that has passed no longer matters.
            until = row["until"] if row["until"] >= now else _FIRM
            held[until] = held.get(until, 0) + int(row["amount"])
        parts, left = {}, amount
        for until in sorted(held, key=lambda date: (date not in first, date)):
            part = min(left, max(0, held[until]))
            if part:
                parts[until] = part
                left -= part
        if left:
            if not overdraw:
                raise StoreError("An account has less than the operation needs.", "Report this: the book is wrong.")
            parts[_FIRM] = parts.get(_FIRM, 0) + left
        tx.execute("DELETE FROM accounts_parts WHERE owner = ? AND purchase = ? AND asset_id = ? AND exponent = ?",
                   (*account, *asset))
        rest = {until: held.get(until, 0) - parts.get(until, 0) for until in {*held, *parts}}
        # A free account keeps an empty row, which shows that its owner was here.
        self._put(tx, account, asset, rest if any(rest.values()) or account[1] else {_FIRM: 0})
        return parts

    def _put(self, tx: Transaction, account: tuple[str, str], asset: tuple[str, int], parts: Mapping[str, int]) -> None:
        for until, amount in sorted(parts.items()):
            row = self.store.row("SELECT amount FROM accounts_parts WHERE owner = ? AND purchase = ? AND asset_id = ? "
                                 "AND exponent = ? AND until = ?", (*account, *asset, until))
            whole = amount + (int(row["amount"]) if row else 0)
            if whole or (until == _FIRM and not account[1]):
                tx.execute("INSERT INTO accounts_parts VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET "
                           "amount = excluded.amount", (*account, *asset, until, str(whole)))
            elif row:
                tx.execute("DELETE FROM accounts_parts WHERE owner = ? AND purchase = ? AND asset_id = ? "
                           "AND exponent = ? AND until = ?", (*account, *asset, until))

    def _add(self, tx: Transaction, kind: str, giver: str, account: tuple[str, str], asset: tuple[str, int],
             parts: Mapping[str, int], about: str | None, at: datetime, note: str = "") -> None:
        self._put(tx, account, asset, parts)
        self._note(tx, kind, giver, account[0], asset, parts, about, at, note)

    @staticmethod
    def _note(tx: Transaction, kind: str, giver: str, taker: str, asset: tuple[str, int], parts: Mapping[str, int],
              about: str | None, at: datetime, note: str = "") -> None:
        for until, amount in sorted(parts.items()):
            tx.execute("INSERT INTO accounts_moves (kind, giver, taker, asset_id, exponent, amount, until, about, "
                       "note, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (kind, giver, taker, *asset, str(amount), until, about, note, format_time(at)))


# Ways to pay

class Rail:
    """One way to pay for a service. The preferred one stands first in `Service(rails=[...])`."""

    name: str = ""
    """The registered name or the absolute URI that quotes and receipts carry."""
    terms: str | None = None
    """For a balance: how money comes in and goes out, how long that takes and what it costs (WIR-025)."""

    def __init__(self, assets: Iterable[str]):
        if isinstance(assets, str):
            raise TypeError("Give a list of assets, such as [\"fiat:EUR\"]")
        self.assets = tuple(assets)
        if not self.assets:
            raise ValueError("A rail needs at least one asset")

    def takes(self, price: Money) -> bool:
        """Whether a price in this asset can be paid in this way."""
        return price.asset_id in self.assets

    def record_keeper(self, provider: str) -> str:
        """The identity that keeps the payment record."""
        return provider


class TestCredit(Rail):
    """Units without value, for examples and tests. Every new caller begins with `grant`."""

    __test__ = False  # So that pytest does not take this class for a test
    name = "test-credit"
    terms = "Test units without value. Every new caller begins with a balance. Nothing can be paid in or out."

    def __init__(self, grant: Money = Money("100.00", "test:credit")):
        if not grant.asset_id.startswith("test:"):
            raise ValueError(f"{grant.asset_id} can have a value, so nobody gets a gift of it. Use Prepaid")
        super().__init__([grant.asset_id])
        self.grant = grant


class Prepaid(Rail):
    """Balances that callers pay in at the provider before they buy.

    `terms` are shown to every caller. State how money comes in, how its owner takes out the
    free part, how long this takes at most, every fee, and what happens to the balance when the
    owner has lost their keys (WIR-025). Book what arrives with `service.accounts.pay_in`.
    """

    name = "prepaid"

    def __init__(self, terms: str, assets: Iterable[str]):
        super().__init__(assets)
        self.terms = checked_terms(terms)


class Clearing(Rail):
    """Another party that callers and the provider trust keeps the money (WIR-041).

    `record_keeper` is the name of its identity and `address` one of its addresses, such as
    `https://keeper.example`. Whoever answers there has to prove that it is this identity.
    """

    name = "clearing"

    def __init__(self, record_keeper: str, address: str, assets: Iterable[str]):
        super().__init__(assets)
        if not _IDENTITY.fullmatch(record_keeper):
            raise ValueError("record_keeper is the name of an identity, such as shake256-512:03ab...")
        self.keeper, self.address = record_keeper, address

    def record_keeper(self, provider: str) -> str:
        if provider == self.keeper:
            raise ValueError("The rail clearing needs another party than the provider. Use Prepaid")
        return self.keeper


def checked_terms(terms: str) -> str:
    """The text of the service `account` in the manifest (WIR-025)."""
    if not isinstance(terms, str) or not terms.strip() or len(terms) > 2000:
        raise ValueError("Say in 1 to 2000 characters how money comes in and out, how long it takes, what it costs "
                         "and what happens when somebody loses their keys")
    return terms


@dataclass(frozen=True)
class Payment:
    """One payment for one purchase, for the application that carries it out."""

    name: str
    """The same for every attempt, and different for every purchase. Give it to the payment service as its own
    reference, so that it takes the money once (WIR-056)."""
    caller: str
    amount: Money
    """What to take from the caller, in total."""
    payees: tuple[tuple[str, str, Money], ...]
    """Identity, role and share of everybody who receives a part. The shares add up to `amount`."""
    operation_key: str
    acceptance_digest: str


@dataclass(frozen=True)
class Charged:
    """The payment service took the money."""

    settled: bool = False
    """Whether it is final under the rules of that service. The receipt then says `settled`."""
    reversible_until: datetime | None = None
    """The last instant at which the caller can take it back, when the rules of that service say so."""


class ChargeRefused(Exception):
    """The payment service did not take this payment and never will. Raise it only when that is certain."""


class OutsideRail(Rail, ABC):
    """A payment service outside this package, such as a card processor. The application writes the class.

    `name` is an absolute URI of yours, such as `https://pay.example/card/1`. The provider keeps
    the payment record. Every method can be called again with the same `Payment` after a crash or
    a lost reply, and must then not move money twice. An exception other than `ChargeRefused`
    means that nobody knows what happened: the operation stays `unknown` and is tried again.
    """

    splits: bool = False
    """Whether it can pay several payees. Without it a service with paid sources cannot use this rail."""

    def __init__(self, name: str, assets: Iterable[str]):
        if name in data.registry("rails") or not _URI.fullmatch(name):
            raise ValueError("The name of your own rail is an absolute URI, such as https://pay.example/card/1")
        super().__init__(assets)
        self.name = name

    def covers(self, payment: Payment) -> bool:
        """Whether the caller can pay this. It is asked before the purchase is accepted and moves no money."""
        return True

    @abstractmethod
    def charge(self, payment: Payment) -> Charged:
        """Take the money once. The answer is already made, and it is delivered after this returns."""

    @abstractmethod
    def give_back(self, payment: Payment, total: Money) -> None:
        """Bring what the caller got back for this payment to `total`, which includes earlier returns."""

