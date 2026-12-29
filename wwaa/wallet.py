"""Money, what an agent may spend, and the purchases that it has open.

The wallet never decides that money is free because time passed or a connection broke. It
sets the whole limit of an acceptance aside before the acceptance is sent, and frees it
only with a signed record of the party that would book the charge (WIR-032, WIR-041).

Amounts are whole numbers of the smallest unit. `Money` is the only way in and out.
"""
import json
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import total_ordering
from typing import Any, NamedTuple

from .standard import bodies, data, encoding, exchange, identity, records, trade
from .standard.errors import Contradiction, Refused
from .store import BUYING, Message, Store, StoreError, Transaction, Verified

Sending = Sequence[tuple[str, str, Mapping[str, Any]]]
"""Messages as recipient, name of the operation and body. A body has the members of WIR-043."""

_DECIMAL = re.compile(r"(0|[1-9][0-9]*)(?:\.([0-9]+))?")
MAX_REPLIES = 1024
MAX_LISTED = 100_000

# In the tables "" stands for no particular record keeper. A pool is the record keeper from
# whose balance an amount comes, or one of these.
_ANY = ""
_UNTRACKED = "?"  # Real money, from a place for which the owner recorded no balance
_PROMISE = "-"    # No money moves now. It counts against the limits only
_COVERED = "="    # Paid from an allowance, whose ceiling is set aside and counted already
_COVERED_APART = "=="  # The same, but another key signed the allowance. It counts for the key of the acceptance only
_FROM_CEILING = (_COVERED, _COVERED_APART)

# How an operation without its quote came back after a loss: the own records of the agent
# name the record keeper, or only the lists of others do.
_FROM_RECORDS, _FROM_LIST = 1, 2


# Money

@total_ordering
class Money:
    """An exact amount of one asset, such as `Money("2.00", "test:credit")`.

    Write the amount as text. A float cannot hold most decimal amounts exactly, so it is
    refused. `Money.units(200, "test:credit")` counts the smallest unit instead. The
    number of decimals comes from the asset registry in this package. Pass `exponent` for
    an asset that is not there, or when the provider states another one in its manifest.
    """

    __slots__ = ("amount", "asset_id", "exponent")
    amount: int
    asset_id: str
    exponent: int

    def __init__(self, amount: str, asset_id: str, *, exponent: int | None = None):
        if not isinstance(amount, str):
            reason = "A float cannot hold most amounts exactly. " if isinstance(amount, float) else ""
            raise TypeError(f'{reason}Write the amount as text, such as Money("2.00", "test:credit"), or count the '
                            'smallest unit with Money.units(200, "test:credit")')
        places = _exponent(asset_id, exponent)
        match = _DECIMAL.fullmatch(amount)
        if match is None:
            raise ValueError(f"{amount!r} is not an amount. Use digits and one point, such as 2.00")
        whole, part = match[1], match[2] or ""
        if len(part) > places:
            raise ValueError(f"{amount} has more than the {places} decimals of {asset_id}")
        self._fill(int(whole + part.ljust(places, "0")), asset_id, places)

    @classmethod
    def units(cls, amount: int, asset_id: str, *, exponent: int | None = None) -> "Money":
        """Count the smallest unit: 200 units of `test:credit` are 2.00."""
        if type(amount) is not int:
            raise TypeError("Money.units takes a whole number of the smallest unit")
        made = cls.__new__(cls)
        made._fill(amount, asset_id, _exponent(asset_id, exponent))
        return made

    @classmethod
    def from_record(cls, value: Mapping[str, Any]) -> "Money":
        """Read the money object of a record (WIR-007)."""
        return cls.units(int(value["amount"]), value["asset_id"], exponent=value["exponent"])

    def record(self) -> dict[str, Any]:
        """The money object that a record carries."""
        return records.money(self.asset_id, self.exponent, self.amount)

    def _fill(self, amount: int, asset_id: str, exponent: int, *, bounded: bool = True) -> None:
        if amount < 0 or (bounded and amount >= 10**38):
            raise ValueError("An amount is not below zero and has at most 38 digits")
        for name, value in (("amount", amount), ("asset_id", asset_id), ("exponent", exponent)):
            object.__setattr__(self, name, value)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("Money does not change. Make a new amount")

    def __reduce__(self) -> tuple[Any, ...]:
        return _money, (self.amount, self.asset_id, self.exponent)

    @property
    def asset(self) -> tuple[str, int]:
        """The asset and the exponent. Only equal ones can be added or compared."""
        return self.asset_id, self.exponent

    def _same(self, other: "Money") -> int:
        if self.asset != other.asset:
            raise Refused("ASSET_MISMATCH", f"{self} and {other} are different assets")
        return other.amount

    def __add__(self, other: "Money") -> "Money":
        if not isinstance(other, Money):
            return NotImplemented
        return _units(self.amount + self._same(other), self.asset)

    def __sub__(self, other: "Money") -> "Money":
        if not isinstance(other, Money):
            return NotImplemented
        return _units(self.amount - self._same(other), self.asset)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        return (self.amount, self.asset) == (other.amount, other.asset)

    def __lt__(self, other: "Money") -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        return self.amount < self._same(other)

    def __hash__(self) -> int:
        return hash((self.amount, self.asset))

    def __bool__(self) -> bool:
        return self.amount > 0

    def __str__(self) -> str:
        digits = str(self.amount).rjust(self.exponent + 1, "0")
        whole, part = (digits[:-self.exponent], digits[-self.exponent:]) if self.exponent else (digits, "")
        part = part.rstrip("0").ljust(min(2, self.exponent), "0")
        return f"{whole}.{part} {self.asset_id}" if part else f"{whole} {self.asset_id}"

    def __repr__(self) -> str:
        number, _, asset = str(self).partition(" ")
        entry = data.registry("assets").get(asset)
        extra = "" if entry and entry["exponent"] == self.exponent else f", exponent={self.exponent}"
        return f"Money({number!r}, {asset!r}{extra})"


def _money(amount: int, asset_id: str, exponent: int) -> Money:
    return _units(amount, (asset_id, _exponent(asset_id, exponent)))


def _exponent(asset_id: str, exponent: int | None) -> int:
    if exponent is None:
        entry = data.registry("assets").get(asset_id)
        if entry is None:
            raise ValueError(f"The number of decimals of {asset_id!r} is not known here. Pass exponent=...")
        exponent = entry["exponent"]
    records.money(asset_id, exponent, 0)
    return exponent


class Amounts:
    """Amounts of several assets, one for each. They are never added up.

    `amounts["test:credit"]` is one of them, and zero when there is none. With a single
    asset you can compare the whole object with a `Money`.
    """

    __slots__ = ("_items",)
    __hash__ = None  # type: ignore[assignment]

    def __init__(self, items: Iterable[Money] = ()):
        self._items = tuple(sorted(items, key=lambda money: money.asset))

    def __iter__(self) -> Iterator[Money]:
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def __bool__(self) -> bool:
        return any(self._items)

    def __getitem__(self, asset_id: str) -> Money:
        found = [money for money in self._items if money.asset_id == asset_id]
        if len(found) > 1:
            raise KeyError(f"{asset_id} is here with several exponents. Go through the amounts instead")
        return found[0] if found else Money.units(0, asset_id)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Money):
            return self._items == (other,)
        if isinstance(other, Amounts):
            return self._items == other._items
        return NotImplemented

    def __str__(self) -> str:
        return ", ".join(map(str, self._items)) or "nothing"

    def __repr__(self) -> str:
        return f"<Amounts {self}>"


# Why the wallet says no

class WalletRefused(Refused):
    """The wallet of this agent said no, before anything was stored or sent.

    `asked` is the amount in question and `allowed` the most that would have passed.
    """

    def __init__(self, code: str, detail: str, asked: Money | None = None, allowed: Money | None = None):
        super().__init__(code, detail)
        self.asked = asked
        self.allowed = allowed


class NoLimit(WalletRefused):
    """The owner has set no limit for this asset and has not approved this price."""


class OverLimit(WalletRefused):
    """The amount is above a limit of the owner. Only the owner can raise it."""


class NotEnough(WalletRefused):
    """The balance does not cover the amount."""


class StillOpen(StoreError):
    """An earlier purchase for the same need can still succeed (WIR-037)."""

    def __init__(self, earlier: "Operation", new: Money):
        super().__init__("An earlier purchase for the same need is still open. "
                         f"It can cost {earlier.held + earlier.spent}, and the new one {new}.",
                         "Look the first one up or close it. Pay for both only if the owner agrees.")
        self.earlier = earlier
        self.new = new


class RecoverFirst(StoreError):
    """Records of this agent are missing, so it may have bought this already (WIR-055)."""


# Limits and balances

@dataclass(frozen=True)
class Limit:
    """What the owner allows. `record_keeper` None is for every record keeper without its own limit."""

    per_operation: Money
    in_total: Money
    record_keeper: str | None
    without_end: Money
    """The most that can stay set aside for good at a provider that keeps its own payment records."""


@dataclass(frozen=True)
class Commitment:
    """An amount that was set aside for one purpose, and what became of it."""

    name: str
    kind: str
    set_aside: Money
    held: Money
    spent: Money

    @property
    def free(self) -> Money:
        return self.set_aside - self.held - self.spent


class Purse:
    """What one party can spend, what is set aside and what is spent.

    The wallet of an agent is a purse. A provider that keeps balances for its callers uses
    one for each caller, with `needs_funds=True`: what was not paid in cannot be set aside.

    Every method that changes something joins a running transaction or makes its own.
    """

    def __init__(self, store: Store, party: str, *, needs_funds: bool = False):
        self.store = store
        self.party = party
        self.needs_funds = needs_funds

    # Money in and out

    def fund(self, amount: Money, *, name: str, record_keeper: str | None = None, note: str = "") -> None:
        """Record money that the owner paid in at a record keeper.

        `name` names the payment, so that recording it twice counts once. This does not move
        money. Without any entry for an asset the wallet knows no balance, and only the
        limits count.
        """
        self._book_funds(amount, amount.amount, name, record_keeper, note)

    def withdraw(self, amount: Money, *, name: str, record_keeper: str | None = None, note: str = "") -> None:
        """Record money that the owner took out. Money that is set aside stays."""
        with self.store.within():
            if self._funds_row(name) is None:
                self._require_funds(amount, record_keeper, strict=True)
            self._book_funds(amount, -amount.amount, name, record_keeper, note)

    def _funds_row(self, name: str) -> Any:
        return self.store.row("SELECT * FROM funds WHERE party = ? AND name = ?", (self.party, name))

    def _book_funds(self, amount: Money, change: int, name: str, record_keeper: str | None, note: str) -> None:
        place = record_keeper or _ANY
        entry = (place, *amount.asset, str(change))
        with self.store.within() as tx:
            earlier = self._funds_row(name)
            if earlier is not None:
                if (earlier["record_keeper"], earlier["asset_id"], earlier["exponent"], earlier["amount"]) != entry:
                    raise StoreError(f"Another payment has the name {name} already.", "Use a new name.")
                return
            tx.execute("INSERT INTO funds (party, name, record_keeper, asset_id, exponent, amount, note, recorded_at) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (self.party, name, *entry, note, self.store._now()))
            self._add(tx, amount.asset, place, place, "", funded=change)

    # The sums. They change in the transaction of the entry that changes them.

    def _add(self, tx: Transaction, asset: tuple[str, int], pool: str, record_keeper: str, working_key: str, *,
             funded: int = 0, held: int = 0, spent: int = 0) -> None:
        key = (self.party, *asset, pool, record_keeper, working_key)
        row = self.store.row("SELECT funded, held, spent FROM totals WHERE party = ? AND asset_id = ? AND exponent = ? "
                             "AND pool = ? AND record_keeper = ? AND working_key = ?", key)
        new = [int(row[name]) + change if row else change
               for name, change in (("funded", funded), ("held", held), ("spent", spent))]
        if min(new[1:]) < 0:
            raise StoreError("The sums of the wallet do not match its entries.", "Run the check of the store.")
        tx.execute("INSERT INTO totals VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET "
                   "funded = excluded.funded, held = excluded.held, spent = excluded.spent", (*key, *map(str, new)))

    def _totals(self, asset: tuple[str, int] | None = None) -> list[Any]:
        where, values = ("", ()) if asset is None else (" AND asset_id = ? AND exponent = ?", asset)
        return self.store.rows(f"SELECT * FROM totals WHERE party = ?{where}", (self.party, *values))

    def _pools(self, asset: tuple[str, int]) -> set[str]:
        """The places for which the owner recorded money."""
        return {row["record_keeper"] for row in self.store.rows(
            "SELECT DISTINCT record_keeper FROM funds WHERE party = ? AND asset_id = ? AND exponent = ?",
            (self.party, *asset))}

    def _pool_of(self, asset: tuple[str, int], record_keeper: str | None) -> str:
        pools = self._pools(asset)
        return record_keeper if record_keeper in pools else _ANY if _ANY in pools else _UNTRACKED

    def _left_in(self, asset: tuple[str, int], pool: str) -> int:
        return sum(int(row["funded"]) - int(row["held"]) - int(row["spent"])
                   for row in self._totals(asset) if row["pool"] == pool)

    def _require_funds(self, amount: Money, record_keeper: str | None, *, strict: bool) -> None:
        pool = self._pool_of(amount.asset, record_keeper)
        if pool == _UNTRACKED and not strict:
            return
        left = max(0, self._left_in(amount.asset, pool))
        if amount.amount > left:
            raise NotEnough("FUNDS_NOT_AVAILABLE", "The balance does not cover the amount", amount,
                            _units(left, amount.asset))

    # Limits of the owner

    def set_limit(self, per_operation: Money, in_total: Money, *, record_keeper: str | None = None,
                  without_end: Money | None = None) -> None:
        """Allow this much without asking again. A new limit replaces the earlier one.

        `in_total` counts everything that was ever set aside or spent under it, so raise it
        to go on. A limit of zero stops all paid purchases.
        When a provider keeps its own payment records and disappears, nobody can release the
        amount (WIR-054). `without_end` is the most that you risk there for one purchase.
        Without it, `per_operation` counts.
        After a loss of records the limits of a wallet end, because nobody knows how much of
        them was used. Set them again.
        """
        without_end = per_operation if without_end is None else without_end
        per_operation._same(in_total), per_operation._same(without_end)
        with self.store.within() as tx:
            tx.execute("INSERT INTO limits VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET per_operation = "
                       "excluded.per_operation, in_total = excluded.in_total, without_end = excluded.without_end, "
                       "losses = excluded.losses",
                       (self.party, *per_operation.asset, record_keeper or _ANY, str(per_operation.amount),
                        str(in_total.amount), str(without_end.amount), self.store.losses))

    @property
    def limits(self) -> list[Limit]:
        """The limits that count now."""
        rows = self.store.rows("SELECT * FROM limits WHERE party = ? AND (losses = ? OR ?) ORDER BY asset_id, "
                               "record_keeper", (self.party, self.store.losses, int(self.needs_funds)))
        found = []
        for row in rows:
            asset = row["asset_id"], row["exponent"]
            found.append(Limit(_units(row["per_operation"], asset), _units(row["in_total"], asset),
                               row["record_keeper"] or None, _units(row["without_end"], asset)))
        return found

    def limit_at(self, asset: tuple[str, int], record_keeper: str | None) -> Limit | None:
        """The limit that applies there: the one that names the record keeper, or else the general one."""
        fitting = {limit.record_keeper: limit for limit in self.limits if limit.in_total.asset == asset}
        return fitting.get(record_keeper, fitting.get(None))

    def _used_under(self, limit: Limit) -> int:
        asset = limit.in_total.asset
        return sum(int(row["held"]) + int(row["spent"]) for row in self._totals(asset)
                   if row["pool"] not in _FROM_CEILING
                   and self.limit_at(asset, row["record_keeper"] or None) == limit)

    def _limit_for_one(self, whole: Money, record_keeper: str | None, approved: Money | None) -> Limit | None:
        """Whether one purchase can be this large. Returns the limit whose total has to count as well."""
        if approved is not None:
            if whole > approved:
                raise OverLimit("LIMIT_TOO_LOW", f"The owner approved {approved} and not {whole}", whole, approved)
            return None
        limit = self.limit_at(whole.asset, record_keeper)
        if limit is None:
            if self.needs_funds:
                return None
            since = " since records were lost" if self.store.losses else ""
            raise NoLimit("LIMIT_TOO_LOW", f"The owner has set no limit for this{since} and has not approved the price",
                          whole)
        if whole > limit.per_operation:
            raise OverLimit("LIMIT_TOO_LOW", f"{whole} is above the limit of {limit.per_operation} for one purchase",
                            whole, limit.per_operation)
        return limit

    def _require_limit(self, amount: Money, whole: Money, record_keeper: str | None, approved: Money | None) -> None:
        """`amount` is what is new, and `whole` what the operation then has set aside in all."""
        limit = self._limit_for_one(whole, record_keeper, approved) if amount else None
        if limit is None:
            return
        left = max(0, limit.in_total.amount - self._used_under(limit))
        if amount.amount > left:
            raise OverLimit("LIMIT_TOO_LOW", f"Only {_units(left, amount.asset)} is left of the limit of "
                                             f"{limit.in_total} in total", amount, _units(left, amount.asset))

    # Limits of a working key (WIR-022)

    def require_key_limit(self, delegation: identity.Delegation, amount: Money, record_keeper: str | None) -> None:
        """Refuse an amount that would bring a total of this working key above its limit.

        It counts everything that this party ever promised with this key, for purchases,
        debts, pledges, trials and consents alike. A purchase that an allowance pays counts too. It
        counts once, with the ceiling, when the same key signed the allowance.
        """
        for record in delegation.records:
            one = identity.Delegation(delegation.identity, delegation.key_id, (record,))
            if amount and one.limit(*amount.asset, record_keeper) is not None:
                used = self._used_by_key(delegation, record, amount.asset, record_keeper)
                one.check_total(amount.record(), record_keeper, used)

    def _used_by_key(self, delegation: identity.Delegation, record: Mapping[str, Any], asset: tuple[str, int],
                     record_keeper: str | None) -> int:
        """What earlier amounts take from the entry of `record` that applies at this record keeper."""
        named = {item["record_keeper"] for item in record["limits"] if records.asset_of(item) == asset}

        def entry(place: str | None) -> str | None:
            return place if place in named else None

        return sum(int(row["held"]) + int(row["spent"]) for row in self._totals(asset)
                   if entry(row["record_keeper"] or None) == entry(record_keeper)
                   and row["working_key"] == delegation.key_id and row["pool"] != _COVERED)

    # Setting aside

    def set_aside(self, name: str, amount: Money, *, kind: str, record_keeper: str | None = None,
                  delegation: identity.Delegation | None = None, approved: Money | None = None,
                  from_balance: bool = True) -> Commitment:
        """Set an amount aside for one purpose, or refuse without a change.

        `name` names the purpose, for example the digest of a pledge. The same name again
        with the same amount changes nothing. `delegation` is the authority of the working
        key that signs, and None for the identity keys. `approved` is an amount that the owner
        agreed to for this one purpose, whatever their limits are. `from_balance=False` is for a promise that takes no
        money from a balance now, such as a debt or a consent to a set-off. It counts against
        the limits only.
        """
        with self.store.within() as tx:
            earlier = self._row(name)
            if earlier is not None:
                if (earlier["kind"], earlier["asset_id"], earlier["exponent"], earlier["set_aside"]) != \
                        (kind, *amount.asset, str(amount.amount)):
                    raise StoreError(f"Something else was set aside under the name {name}.", "Use a new name.")
                return _commitment(earlier)
            self._require_all(amount, amount, record_keeper, delegation, approved, from_balance)
            pool = self._pool_of(amount.asset, record_keeper) if from_balance else _PROMISE
            return self._enter(tx, name, amount, kind, record_keeper, pool, _key_of(delegation))

    def _enter(self, tx: Transaction, name: str, amount: Money, kind: str, record_keeper: str | None, pool: str,
               working_key: str = "") -> Commitment:
        """Write a new commitment without asking for a limit or a balance."""
        keeper, units = record_keeper or _ANY, str(amount.amount)
        tx.execute("INSERT INTO commitments (party, name, kind, record_keeper, pool, working_key, asset_id, "
                   "exponent, set_aside, held, spent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '0', ?)",
                   (self.party, name, kind, keeper, pool, working_key, *amount.asset, units, units, self.store._now()))
        self._add(tx, amount.asset, pool, keeper, working_key, held=amount.amount)
        return _commitment(self._row(name))

    def _require_all(self, amount: Money, whole: Money, record_keeper: str | None,
                     delegation: identity.Delegation | None, approved: Money | None, from_balance: bool) -> None:
        self._require_limit(amount, whole, record_keeper, approved)
        if from_balance and amount:
            self._require_funds(amount, record_keeper, strict=self.needs_funds)
        if delegation is not None:
            delegation.check_amount(whole.record(), record_keeper)
            self.require_key_limit(delegation, amount, record_keeper)

    def settle(self, name: str, *, held: Money, spent: Money) -> Commitment:
        """Record what is still held and what was spent of a commitment. The rest is free.

        For everything except a purchase, the caller of this method applies the rules of the
        record that allows it. What was freed once cannot be held or spent again here.
        """
        with self.store.within() as tx:
            now = self.commitment(name)
            if held + spent > now.held + now.spent:
                raise StoreError(f"Money of {name} that was freed cannot be taken back.",
                                 "Set a new amount aside under a new name.")
            self._put(tx, name, held.amount, spent.amount)
            return self.commitment(name)

    def _put(self, tx: Transaction, name: str, held: int, spent: int, *, set_aside: int | None = None,
             record_keeper: str | None = None, covered: str | None = None, working_key: str | None = None,
             asset: tuple[str, int] | None = None) -> None:
        """Replace the amounts of a commitment and move the sums with them.

        `covered` is the pool of a purchase that takes its money from the ceiling of an allowance.
        """
        row = self._row(name)
        old_asset, keeper, pool = (row["asset_id"], row["exponent"]), row["record_keeper"], row["pool"]
        key = row["working_key"]
        self._add(tx, old_asset, pool, keeper, key, held=-int(row["held"]), spent=-int(row["spent"]))
        new_asset = old_asset if asset is None else asset
        moved = (record_keeper is not None and record_keeper != keeper) or new_asset != old_asset
        keeper = record_keeper if record_keeper is not None else keeper
        if working_key is not None:
            key = working_key
        if covered is not None:
            pool = covered
        elif pool in _FROM_CEILING or moved and pool != _PROMISE:
            pool = self._pool_of(new_asset, keeper)
        most = int(row["set_aside"]) if set_aside is None else set_aside
        if held + spent > most:
            raise StoreError(f"More would be spent than was set aside for {name}.", "Run the check of the store.")
        self._add(tx, new_asset, pool, keeper, key, held=held, spent=spent)
        tx.execute("UPDATE commitments SET asset_id = ?, exponent = ?, held = ?, spent = ?, set_aside = ?, "
                   "record_keeper = ?, pool = ?, working_key = ? WHERE id = ?",
                   (*new_asset, str(held), str(spent), str(most), keeper, pool, key, row["id"]))

    def _row(self, name: str) -> Any:
        return self.store.row("SELECT * FROM commitments WHERE party = ? AND name = ?", (self.party, name))

    def commitment(self, name: str) -> Commitment:
        """What was set aside under this name, as it is now."""
        row = self._row(name)
        if row is None:
            raise StoreError(f"Nothing was set aside under the name {name}.")
        return _commitment(row)

    # What the owner sees

    def _sum(self, column: str) -> Amounts:
        sums: dict[tuple[str, int], int] = {}
        for row in self._totals():
            if row["pool"] not in (_PROMISE, *_FROM_CEILING):
                asset = row["asset_id"], row["exponent"]
                sums[asset] = sums.get(asset, 0) + int(row[column])
        return Amounts(_units(value, asset) for asset, value in sums.items())

    @property
    def reserved(self) -> Amounts:
        """What is set aside and not decided yet."""
        return self._sum("held")

    @property
    def spent(self) -> Amounts:
        """What was charged, less what was returned."""
        return self._sum("spent")

    @property
    def balance(self) -> Amounts:
        """What was paid in, less what was taken out and spent, where the owner recorded payments."""
        sums: dict[tuple[str, int], int] = {}
        for row in self._totals():
            if row["pool"] not in (_PROMISE, _UNTRACKED, *_FROM_CEILING):
                asset = row["asset_id"], row["exponent"]
                sums[asset] = sums.get(asset, 0) + int(row["funded"]) - int(row["spent"])
        return Amounts(_units(max(0, value), asset) for asset, value in sums.items())

    def available_at(self, record_keeper: str | None, asset: tuple[str, int]) -> Money:
        """What is left for one purchase there, by the limits and the balance that are known."""
        bounds = []
        if limit := self.limit_at(asset, record_keeper):
            bounds += [limit.per_operation.amount, limit.in_total.amount - self._used_under(limit)]
        pool = self._pool_of(asset, record_keeper)
        if self.needs_funds or pool != _UNTRACKED:
            bounds.append(self._left_in(asset, pool))
        return _units(max(0, min(bounds, default=0)), asset)

    @property
    def available(self) -> Amounts:
        """What is left for new purchases, over all record keepers together.

        It is zero for an asset without a limit and without a recorded balance.
        """
        limits = self.limits
        assets = {limit.in_total.asset for limit in limits} | {(r["asset_id"], r["exponent"]) for r in self._totals()}
        result = []
        for asset in assets:
            own = [limit for limit in limits if limit.in_total.asset == asset]
            bounds = [sum(max(0, limit.in_total.amount - self._used_under(limit)) for limit in own)] if own else []
            pools = self._pools(asset)
            if pools or self.needs_funds:
                bounds.append(sum(max(0, self._left_in(asset, pool)) for pool in pools))
            result.append(_units(min(bounds, default=0), asset))
        return Amounts(result)

    def problems(self) -> list[str]:
        """Add everything up again and compare. An empty list means that the sums are right."""
        found: dict[tuple[Any, ...], list[int]] = {}
        for row in self.store.rows("SELECT * FROM commitments WHERE party = ?", (self.party,)):
            entry = found.setdefault((row["asset_id"], row["exponent"], row["pool"], row["record_keeper"],
                                      row["working_key"]), [0, 0, 0])
            entry[1] += int(row["held"])
            entry[2] += int(row["spent"])
        for row in self.store.rows("SELECT * FROM funds WHERE party = ?", (self.party,)):
            place = row["record_keeper"]
            found.setdefault((row["asset_id"], row["exponent"], place, place, ""), [0, 0, 0])[0] += int(row["amount"])
        stored = {(row["asset_id"], row["exponent"], row["pool"], row["record_keeper"], row["working_key"]):
                  [int(row["funded"]), int(row["held"]), int(row["spent"])] for row in self._totals()}
        return [f"The sums for {key[0]} at {key[3] or 'any record keeper'} are wrong"
                for key in sorted({*found, *stored}) if found.get(key, [0, 0, 0]) != stored.get(key, [0, 0, 0])]


def _key_of(delegation: identity.Delegation | None) -> str:
    """The name of the working key that signs, or nothing for the identity keys."""
    return delegation.key_id if delegation else ""


def _units(amount: int | str, asset: tuple[str, int]) -> Money:
    made = Money.__new__(Money)
    made._fill(int(amount), asset[0], _exponent(asset[0], asset[1]), bounded=False)
    return made


def _commitment(row: Any) -> Commitment:
    asset = row["asset_id"], row["exponent"]
    return Commitment(row["name"], row["kind"], _units(row["set_aside"], asset), _units(row["held"], asset),
                      _units(row["spent"], asset))


# Purchases

@dataclass(frozen=True)
class Operation:
    """One purchase as this agent knows it.

    `state` is what the provider last signed, or None while it has signed nothing.
    """

    id: int = field(repr=False)
    operation_key: str
    provider: str | None = field(repr=False)
    record_keeper: str | None = field(repr=False)
    service_id: str | None
    acceptance_digest: str = field(repr=False)
    """The newest acceptance. `earlier_acceptances` can take effect in its place, but never beside it."""
    earlier_acceptances: tuple[str, ...] = field(repr=False)
    state: str | None
    code: str | None
    set_aside: Money
    held: Money
    spent: Money
    settled: bool
    """Nothing more can be charged, by a record that counts under WIR-041."""
    closing: bool
    written_off: bool
    adopted: bool
    """Learnt from a list or a log after a loss, and its quote is not here yet. See `Wallet.take_papers`."""
    need: str | None = field(repr=False)
    """None after a loss. Then it stands in the way of every purchase until it is settled or `name_need` is called."""
    created_at: datetime
    paid_offline: Money | None = None
    """What the provider gets from an allowance in the place of the charge, as soon as the record keeper has
    confirmed that the payment arrived in time. Then send it a close. Its refusal ends the purchase (WIR-054)."""

    @property
    def free(self) -> Money:
        return self.set_aside - self.held - self.spent


@dataclass(frozen=True)
class Applied:
    """The purchase after a reply, and what was refused in that reply.

    A refused record means that this part of the reply is unreadable. It never means that
    the purchase failed. Look the operation up again (WIR-037).
    """

    operation: Operation
    refused: tuple[Refused, ...] = ()
    stored_errors: tuple[str, ...] = ()
    """Current errors in the saved records under WIR-041, once the purchase papers are known.

    A later answer or a missing revision can change these. A record rejected before storage
    appears only in `refused`. Two valid but competing lines are a fault, not two rejected records.
    """


@dataclass(frozen=True)
class Listed:
    """What one partner has signed about everything that is still open there (WIR-055)."""

    purchases: tuple[Operation, ...]
    """The purchases of this agent in the list, as they count now. Look each one up. One that is finished
    is here too, so show it to the owner before the same thing is bought again."""
    others: tuple[dict[str, Any], ...] = field(repr=False)
    """The rows in which somebody else is the caller, because this agent sold or belongs to the order."""
    other: tuple[dict[str, Any], ...]
    """Everything else that is open there: `type`, `digest` and `open`. Allowances are set aside again already. For
    another record under which this agent has promised money, use `set_aside_again`."""
    balances: Amounts
    """What this agent owns there and is free. Compare it with the own books. It changes nothing in them."""
    applied: bool
    """Whether the partner applies the last change of keys. Before that the list does not count as an answer."""
    ask_after: str | None
    """The digest for `after` in the next question, when the list was cut."""
    ask_again_at: datetime | None
    """Set when the partner holds the whole change, and a revocation in it is still to come. Ask from the
    beginning at this instant. None while `applied` is false means that the partner lacks a part of the change."""


@dataclass(frozen=True)
class Allowance:
    """An allowance that this agent owns, and what its holder can still sign (TRD-024)."""

    digest: str = field(repr=False)
    record_keeper: str = field(repr=False)
    ceiling: Money
    left: Money
    present_by: datetime
    """The date that the record keeper has stated last. It can move to a later one (WIR-057)."""
    ended: bool


def _need_type(record: Verified, *types: str) -> None:
    if not isinstance(record, Verified):
        raise TypeError("Check the record with store.evidence.verify first and pass the result")
    if record.type not in types:
        raise TypeError(f"This is a {record.type}. Expected {' or '.join(types)}")


class _Said(NamedTuple):
    """What the papers, the log and the lists say about an acceptance from before a loss."""
    own: bool
    """The own papers or the own log say it, so no list counts beside them."""
    name: tuple[str, str] | None
    """The provider and the operation key, or None when others do not agree about them."""
    key: str
    keepers: frozenset[str]
    amount: int
    asset: tuple[str, int]
    by_asset: dict[tuple[str, int], dict[str, int]]


class Wallet(Purse):
    """The money and the purchases of the agent that owns the store.

    `purchase` stores everything that WIR-032 asks for before an acceptance leaves. `apply`
    takes the signed replies and is the only thing that frees money.
    """

    def __init__(self, store: Store, party: str):
        super().__init__(store, party)

    def _require_records(self) -> None:
        if self.store.restart.pending(BUYING):
            raise RecoverFirst("Records of this agent are missing, so it may have bought this already.",
                               "Ask every partner for open operations first. The agent does it in recover().")

    def set_aside(self, name: str, amount: Money, **details: Any) -> Commitment:
        """As in `Purse`. Refused while records are missing, because the sums can be too low then."""
        self._require_records()
        return super().set_aside(name, amount, **details)

    # Buying

    def purchase(self, quote: Verified, acceptance: Verified, send: Sending, *,
                 need: str, approved: Money | None = None, accept_both: bool = False,
                 request: Mapping[str, Any] | None = None, files: Iterable[bytes] = (),
                 offline: Mapping[str, Any] | None = None) -> Operation:
        """Decide to buy. In one durable step it stores the operation, sets `max_total` aside
        and puts the messages into the outbox. Nothing has been sent when it returns. The same
        acceptance again changes nothing and returns the operation as it is now.

        `send` lists recipient, operation name and body, in the order in which they leave.
        Each one waits until the one before it is finished. When somebody else than the
        provider keeps the payment record, that party comes first (WIR-041), and `apply` puts its
        receipt beside the acceptance for the provider.
        `need` says what the purchase is for, in a form that is equal for a second attempt.
        While an earlier purchase for the same need is open, this raises `StillOpen`. Pass
        `accept_both=True` only after the owner saw both amounts and agreed to pay both.
        `approved` is the amount that the owner approved for this one purchase. It stands in
        the place of their limits, and the balance and the limits of the working key still
        count. `files` are the bytes of the input and of every document that the quote names.
        `offline` is a signed `wwap.offline-payment` that names this acceptance in `pays`. It takes
        the place of the charge (TRD-026), so the amount comes from the allowance and counts
        there. The acceptance then goes to the provider only. For a working key that did not
        sign the allowance, the amount counts towards its total as well.
        """
        _need_type(quote, "wwap.quote")
        _need_type(acceptance, "wwap.acceptance")
        offer, accepted = quote.record, acceptance.record
        if acceptance.signer != self.party:
            raise Refused("BINDING_MISMATCH", "The acceptance is not by the owner of this wallet")
        earlier = self.for_acceptance(acceptance.digest)
        if earlier is not None:
            if offline is not None:
                self._require_paid_by(earlier, offline)
            return earlier
        self._require_records()
        exchange.check_acceptance(offer, accepted, self.store.clock.now(), acceptance.delegation)
        if request is not None and not exchange._named(offer["request_digest"], request):
            raise Refused("BINDING_MISMATCH", "The quote answers another request")
        self._check_messages(offer, acceptance.digest, send, offline)
        amount = Money.from_record(accepted["max_total"])
        with self.store.within() as tx:
            self._check_partners(offer)
            if offer["record_keeper"] == offer["issuer"] and approved is None:
                self._require_risk(amount, offer["issuer"])
            for content in files:
                self.store.keep_file(content)
            self._check_documents(offer)
            operation = self._operation_for(tx, offer, accepted, amount, need, accept_both, offline is not None)
            tx.execute("INSERT INTO acceptances VALUES (?, ?, ?, ?, ?)",
                       (acceptance.digest, operation, acceptance.raw, quote.raw,
                        None if request is None else encoding.canonical(request)))
            self.store.evidence.remember(quote)
            self.store.evidence.remember(acceptance)
            if offline is None:
                if self._payments_for(acceptance.digest, offer):
                    raise Refused("BINDING_MISMATCH", "An offline payment that is stored here pays for this. Pass it "
                                                      "as offline, or the purchase is paid twice")
                self._set_purchase_aside(tx, operation, amount, offer["record_keeper"], acceptance.delegation, approved)
            else:
                self._cover(tx, operation, amount, offer, acceptance, approved, offline)
            self._put_out(offer, accepted, acceptance.digest, send)
            return self._get(operation)

    def _require_risk(self, amount: Money, provider: str) -> None:
        """Whether the owner allows this amount to stay set aside for good (WIR-054)."""
        limit = self.limit_at(amount.asset, provider)
        if limit is not None and amount > limit.without_end:
            raise OverLimit("LIMIT_TOO_LOW", "This provider keeps its own payment records. If it disappears, nobody "
                            f"can release the amount. The owner allows {limit.without_end} for that",
                            amount, limit.without_end)

    @staticmethod
    def _check_messages(offer: Mapping[str, Any], name: str, send: Sending, offline: Mapping[str, Any] | None) -> None:
        recipients = [recipient for recipient, _, _ in send]
        order = [offer["issuer"]] if offline is not None or offer["record_keeper"] == offer["issuer"] else \
            [offer["record_keeper"], offer["issuer"]]
        if recipients != order:
            raise ValueError("The acceptance goes to the record keeper first and then to the provider, once each. When "
                             "the provider keeps the payment record or an allowance pays, it goes to the provider only")
        _require_in(send, name)
        if offline is not None:
            _require_in(send, encoding.digest(offline))

    def _check_partners(self, offer: Mapping[str, Any]) -> None:
        evidence = self.store.evidence
        for name in {offer["issuer"], offer["record_keeper"]}:
            if evidence.contradicted(name):
                raise Refused("NOT_CURRENT", "This party signed two manifests with one revision. Buy nothing there "
                                             "until it has published a higher one")
        exchange.check_record_keeper(offer, evidence.manifest(offer["record_keeper"]))

    def _check_documents(self, offer: Mapping[str, Any]) -> None:
        for document in offer["terms"]["documents"]:
            if self.store.file(document["content"]["digest"]) is None:
                raise StoreError("The quote names a document whose bytes are not here: "
                                 f"{document['title']}.", "Get the document, read it and pass it in files (WIR-030).")

    def _operation_for(self, tx: Transaction, offer: Mapping[str, Any], accepted: Mapping[str, Any], amount: Money,
                       need: str, accept_both: bool, offline: bool) -> int:
        """The row of this operation. A second acceptance with one key belongs to the first (WIR-041)."""
        provider, keeper, now = offer["issuer"], offer["record_keeper"], self.store._now()
        # After a loss it can be unknown who sold something. This key can then be decided at this provider too.
        row = self.store.row("SELECT * FROM operations WHERE operation_key = ? AND (provider = ? OR provider IS NULL) "
                             "ORDER BY provider IS NULL", (accepted["operation_key"], provider))
        if row is not None:
            before = self._get(row["id"])
            # A signed record or list says that one of the acceptances was decided. No other one is taken then.
            if (offline or self._offline_for(row["id"]) or before.settled or before.closing or before.written_off
                    or before.adopted or before.record_keeper != keeper or before.set_aside.asset != amount.asset
                    or before.state is not None or self._listed(row["id"]) or self.replies(before)):
                raise Refused("OPERATION_KEY_CONFLICT", "The operation key was used for another purchase",
                              operation_key=accepted["operation_key"])
            return row["id"]
        if not accept_both:
            self._require_no_other(need, amount)
        number = tx.execute("INSERT INTO operations (provider, operation_key, record_keeper, service_id, need, "
                            "created_at) VALUES (?, ?, ?, ?, ?, ?)",
                            (provider, accepted["operation_key"], keeper, offer["service_id"], need, now)).lastrowid
        for name in {provider, keeper}:
            self._add_partner(tx, name, self.store.losses)
        return number

    def _require_no_other(self, need: str, amount: Money) -> None:
        # The need of an operation from a list is not known, so it can be the same one.
        row = self.store.row(
            "SELECT o.id FROM operations o "
            "JOIN commitments c ON c.party = ? AND c.name = 'purchase:' || o.id "
            "WHERE (o.settled = 0 OR (coalesce(o.state, 'unknown') NOT IN ('ready', 'failed', 'refused') "
            "AND c.spent != '0')) AND (o.need = ? OR o.need IS NULL) ORDER BY o.id LIMIT 1",
            (self.party, need))
        if row is not None:
            raise StillOpen(self._get(row["id"]), amount)

    def _set_purchase_aside(self, tx: Transaction, operation: int, amount: Money, record_keeper: str,
                            delegation: identity.Delegation | None, approved: Money | None) -> None:
        name = _purchase(operation)
        row = self._row(name)
        if row is None:
            self.set_aside(name, amount, kind="purchase", record_keeper=record_keeper, delegation=delegation,
                           approved=approved)
            return
        if row["working_key"] != _key_of(delegation):
            raise Refused("OPERATION_KEY_CONFLICT", "The first acceptance of this operation has another signing key")
        # Only one of the acceptances can take effect, so the largest amount counts once.
        more = max(0, amount.amount - int(row["set_aside"]))
        if more:
            self._require_all(_units(more, amount.asset), amount, record_keeper, delegation, approved, True)
            self._put(tx, name, int(row["held"]) + more, int(row["spent"]), set_aside=amount.amount)

    def _put_out(self, offer: Mapping[str, Any], accepted: Mapping[str, Any], name: str, send: Sending) -> None:
        entry = {"operation_key": accepted["operation_key"], "acceptance_digest": name, "provider": offer["issuer"],
                 "record_keeper": offer["record_keeper"], "set_aside": accepted["max_total"],
                 "addresses": self._addresses(offer["issuer"], offer["record_keeper"]), "stored_at": self.store._now()}
        earlier = None
        for recipient, operation, body in send:
            earlier = self.store.outbox.add(_accept(name, recipient), recipient, operation, body, about=name,
                                            after=earlier, log_entry=entry)

    def _addresses(self, *parties: str) -> dict[str, Any]:
        """Where these parties can be reached. The log of the owner needs an address of each (WIR-032)."""
        found = {name: address for name in parties if (address := self.address_of(name))}
        if self.store.owner_log is not None and len(found) < len(set(parties)):
            raise StoreError("The log of the owner needs an address of the provider and of the record keeper.",
                             "Get the manifest of each of them and pass it to store.evidence.take_manifest first.")
        return found

    def address_of(self, party: str) -> dict[str, Any]:
        """The `endpoints` of the newest manifest of this party, or what the owner's log said. Empty: not known."""
        manifest = self.store.evidence.manifest(party)
        if manifest is not None:
            return manifest["endpoints"]
        row = self.store.row("SELECT addresses FROM partners WHERE identity = ?", (party,))
        return json.loads(row["addresses"]) if row else {}

    # Replies

    def apply(self, *replies: Verified, content: bytes | None = None) -> Applied:
        """Store the signed records of one reply and count again what is held and spent.

        Pass the operation, the receipt and the answer that came together, and the bytes of
        the answer as `content`. Each record is judged alone. One that does not fit is
        listed in `refused` and changes nothing. One that contradicts an earlier record is
        listed there too, and both are kept as a fault. A record that arrives again changes
        nothing. `stored_errors` gives the current verdict on saved records. A later
        answer or missing revision can change it.
        """
        for reply in replies:
            _need_type(reply, "wwap.operation", "wwap.receipt", "wwap.answer")
        refused = []
        with self.store.within():
            touched = self._operation_of(replies)
            # An answer needs the operation record that names it.
            for reply in sorted(replies, key=lambda item: item.type == "wwap.answer"):
                try:
                    with self.store.within() as tx:
                        paper = self._acceptance_row(touched, reply.record["acceptance_digest"])
                        if paper is None:
                            raise Refused("BINDING_MISMATCH", "The record names another acceptance")
                        found = self._keep_reply(tx, paper, reply, content if reply.type == "wwap.answer" else None)
                    touched = found
                    self._compare(reply, paper)
                    if reply.type == "wwap.receipt":
                        self._send_beside(reply, paper["digest"])
                except Refused as error:
                    if not isinstance(error, Contradiction):
                        self._note_broken_reply(touched, reply)
                    refused.append(error)
            with self.store.within() as tx:
                errors = self._recount(tx, touched)
            return Applied(self._get(touched), tuple(refused), errors)

    def _operation_of(self, replies: Sequence[Verified]) -> int:
        for reply in replies:
            row = self._acceptance_row(None, reply.record["acceptance_digest"])
            if row is not None:
                return row["operation"]
        raise Refused("BINDING_MISMATCH", "The reply names no acceptance of this wallet")

    def _acceptance_row(self, operation: int | None, name: str | None) -> Any:
        """Look up the stored name first. Only another supported name needs the papers (WIR-013)."""
        if name is None:
            return None
        row = self.store.row("SELECT * FROM acceptances WHERE digest = ?", (name,))
        if row is not None:
            return row if operation is None or row["operation"] == operation else None
        if name.partition(":")[0] not in encoding.other_digest_algorithms():
            return None
        rows = (self.store.rows("SELECT * FROM acceptances WHERE record IS NOT NULL") if operation is None
                else self._papers(operation))
        return next((row for row in rows if row["record"] is not None
                     and exchange._named(name, _read(row["record"]))), None)

    def _answer_for(self, record: Mapping[str, Any], acceptance: str) -> dict[str, Any] | None:
        if record["type"] != "wwap.receipt" or record["answer_digest"] is None:
            return None
        name = record["answer_digest"]
        held = self.store.row("SELECT record FROM replies WHERE digest = ? AND type = 'wwap.answer'", (name,))
        if held is not None:
            return _read(held["record"])
        if name.partition(":")[0] not in encoding.other_digest_algorithms():
            return None
        return self._named_answers(acceptance).get(name)

    def _named_answers(self, acceptance: str) -> dict[str, dict[str, Any]]:
        rows = self.store.rows("SELECT record FROM replies WHERE acceptance = ? AND type = 'wwap.answer'", (acceptance,))
        return {name: answer for answer in (_read(row["record"]) for row in rows) for name in exchange._names(answer)}

    def _keep_reply(self, tx: Transaction, row: Any, reply: Verified, content: bytes | None) -> int:
        """Store one reply for this operation, and return the row that the operation has then."""
        record = reply.record
        operation = row["operation"]
        acceptance = _read(row["record"]) if row["record"] is not None else None
        if row["quote"] is None:
            self._check_adopted(self.store.row("SELECT * FROM operations WHERE id = ?", (operation,)), record)
        else:
            exchange.check_reply(_read(row["quote"]), acceptance, record, at=self.store.clock.now(),
                                 content=content, answer=self._answer_for(record, row["digest"]))
        if reply.type == "wwap.answer":
            self._check_answer(record, row["digest"], acceptance)
        if content is not None:
            exchange.check_content(record["content"], content)
            self.store.keep_file(content)
        # Counted for each issuer, so that nobody can crowd out the record keeper.
        count = self.store.row("SELECT COUNT(*) AS n FROM replies WHERE acceptance = ? AND issuer = ?",
                               (row["digest"], reply.signer))["n"]
        if count >= MAX_REPLIES and not self.store.row("SELECT 1 FROM replies WHERE digest = ?", (reply.digest,)):
            raise Refused("TOO_LARGE", f"There are more than {MAX_REPLIES} records of this party for one operation")
        # The same record can come again with newer signatures, after its issuer has changed the keys (WIR-041).
        tx.execute("INSERT INTO replies (digest, acceptance, type, issuer, record, received_at) "
                   "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (digest) DO UPDATE SET record = excluded.record",
                   (reply.digest, row["digest"], reply.type, reply.signer, reply.raw, self.store._now()))
        self.store.evidence.remember(reply)
        if row["quote"] is None:
            if reply.type == "wwap.receipt":
                self._add_partner(tx, record["provider"], -1)
            operation = self._place(tx, row["digest"])  # It can say more about the provider than the lists
        self._note_state(tx, operation, reply.type, record)
        if reply.type != "wwap.answer":
            self._finish_accept(row["digest"], reply.signer)
        return operation

    def _check_answer(self, record: Mapping[str, Any], name: str, acceptance: dict[str, Any] | None) -> None:
        found = self.store.rows("SELECT record FROM replies WHERE acceptance = ? AND "
                                 "type IN ('wwap.operation', 'wwap.receipt')", (name,))
        if not exchange.answer_counts(record, (_read(row["record"]) for row in found), acceptance=acceptance):
            raise Refused("BINDING_MISMATCH", "No ready operation or charged receipt names this answer")

    def _finish_accept(self, name: str, recipient: str) -> None:
        """This party has the acceptance, so it is not sent there again."""
        for message in self.store.outbox.about(name):
            if message.name == _accept(name, recipient):
                self.store.outbox.finish(message.id)

    def put_beside(self, hold: Verified) -> None:
        """Send the hold of an order to the provider beside the acceptance (WIR-043).

        `apply` does the same with the receipt, for which the provider waits before it begins
        (WIR-033). Call both in one transaction, because the acceptance can leave right after it.
        When it has left already, nothing changes: the provider then asks the record keeper itself.
        """
        _need_type(hold, "wwap.hold")
        paper = self._acceptance_row(None, hold.record["acceptance_digest"])
        if paper is None or self._get(paper["operation"]).record_keeper != hold.signer:
            raise Refused("BINDING_MISMATCH", "This is no hold for a purchase of this wallet by its record keeper")
        with self.store.within():
            self._send_beside(hold, paper["digest"])

    def _send_beside(self, paper: Verified, name: str) -> None:
        for message in self.store.outbox.about(name):
            if message.name.startswith("accept:") and not message.finished:
                self._add_beside(message, paper)

    def _add_beside(self, message: Message, paper: Verified) -> None:
        record, body = paper.record, message.body
        same = [item for item in body["with"] if (item.get("type"), item.get("issuer")) == (paper.type, paper.signer)]
        # The same record with other signatures takes the place of the old one, because the old keys can have ended.
        if record in same or any(int(item["revision"]) >= int(record["revision"]) for item in same
                                 if encoding.digest(item) != paper.digest):
            return
        known = self.store.evidence.known((paper.signer,))
        more = identity.Evidence(known.states[paper.signer].records, paper.delegation.records if paper.delegation else
                                 (), tuple(_still_needed(known, self.store.clock.now()))).body()
        added = {encoding.digest(item) for items in more.values() for item in items}
        evidence = {name: [*(item for item in given if encoding.digest(item) not in added), *more[name]]
                    for name, given in body["evidence"].items()}
        others = [item for item in body["with"] if item not in same]
        try:
            self.store.outbox.replace(message.id, {**body, "with": [*others, record], "evidence": evidence})
        except Refused:
            pass  # It does not fit into one message, so the provider asks the record keeper for it

    def _note_state(self, tx: Transaction, operation: int, kind: str, record: Mapping[str, Any]) -> None:
        row = self.store.row("SELECT * FROM operations WHERE id = ?", (operation,))
        state, code = row["state"], row["code"]
        if kind == "wwap.operation" and (record["issuer"] == row["provider"] or state is None):
            known = [_read(r["record"]) for r in self.store.rows(
                "SELECT r.record FROM replies r JOIN acceptances a ON a.digest = r.acceptance "
                "WHERE a.operation = ? AND r.type = 'wwap.operation' AND r.issuer = ?", (operation, record["issuer"]))]
            newest = max(known, key=lambda item: int(item["revision"]))
            state, code = newest["state"], newest["code"]
        tx.execute("UPDATE operations SET state = ?, code = ? WHERE id = ?", (state, code, operation))

    def _named_in_replies(self, acceptance: str) -> tuple[str, str] | None:
        """The provider and the key that every signed reply names. None when there is no single answer."""
        named = {(record["provider"] if record["type"] == "wwap.receipt" else record["issuer"], record["operation_key"])
                 for record in (_read(row["record"]) for row in self.store.rows(
                     "SELECT record FROM replies WHERE acceptance = ?", (acceptance,)))
                 if record["type"] != "wwap.operation" or record["state"] != "refused"}
        return named.pop() if len(named) == 1 else None

    def _compare(self, reply: Verified, paper: Any) -> None:
        """Look for a contradiction with the earlier records of this issuer. Both are kept."""
        if reply.type == "wwap.answer":
            return
        record = reply.record
        name = paper["digest"]
        rows = self.store.rows("SELECT record FROM replies WHERE acceptance = ? AND type = ? AND issuer = ? "
                               "AND digest != ? ORDER BY id",
                               (name, reply.type, reply.signer, reply.digest))
        earlier = [_read(row["record"]) for row in rows]
        if not earlier:
            return
        try:
            if reply.type == "wwap.receipt":
                _compare_receipts(record, self._matching_receipts(paper, earlier))
            else:
                acceptance = _read(paper["record"]) if paper["record"] is not None else None
                for other in earlier:
                    exchange.check_operation_change(other, record, acceptance=acceptance)
        except Contradiction as error:
            self._report(reply.signer, name, *error.records)
            raise

    def _matching_receipts(self, paper: Any, earlier: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Papers or an answer received later can rule out a saved receipt before comparing revisions."""
        if paper["quote"] is None:
            return earlier
        quote, acceptance = _read(paper["quote"]), _read(paper["record"])
        answers = self._named_answers(paper["digest"])
        matching = []
        for receipt in earlier:
            try:
                exchange.check_reply(quote, acceptance, receipt, at=self.store.clock.now(),
                                     answer=answers.get(receipt["answer_digest"]))
            except Refused:
                continue
            matching.append(receipt)
        return matching

    def _report(self, issuer: str, acceptance: str, first: Mapping[str, Any], second: Mapping[str, Any]) -> None:
        self.store.report_fault("contradiction", issuer, acceptance, first, second)

    def _note_overcharge(self, quote: Mapping[str, Any] | None, answer: Mapping[str, Any],
                         receipt: Mapping[str, Any]) -> bool:
        """Report a charge above the answer's limits. Without the quote only the total is known."""
        if "charge/1" not in answer.get("critical_extensions", ()):
            return False
        if quote is None:
            if int(receipt["charged"]["amount"]) <= sum(map(int, answer["extensions"]["charge/1"])):
                return False
        else:
            payees = quote["terms"]["payees"]
            try:
                limits = exchange.asked_amounts(answer, exchange._payee_amounts(payees))
            except Refused:
                return False  # The answer itself does not fit this quote.
            try:
                exchange._check_payees(receipt, payees, limits)
                return False
            except Refused:
                pass
        self.store.report_fault("charged-too-much", receipt["issuer"], receipt["acceptance_digest"], answer, receipt)
        return True

    def _note_broken_reply(self, operation: int, reply: Verified) -> None:
        """Keep a verified receipt of the record keeper that breaks its quote as evidence (WIR-036)."""
        if reply.type != "wwap.receipt":
            return
        row = self._acceptance_row(operation, reply.record["acceptance_digest"])
        if row is None or row["quote"] is None:
            return
        quote = _read(row["quote"])
        if reply.signer == quote["record_keeper"]:
            try:
                exchange._check_reply(quote, _read(row["record"]), reply.record)
            except Refused:
                self.store.report_fault("breaks-quote", reply.signer, reply.record["acceptance_digest"],
                                        quote, reply.record)
                self.store.evidence.remember(reply)
            else:
                answer = self._answer_for(reply.record, row["digest"])
                if answer and self._note_overcharge(quote, answer, reply.record):
                    self.store.evidence.remember(reply)

    def _recount(self, tx: Transaction, operation: int, *, working_key: str | None = None) -> tuple[str, ...]:
        """Count held and spent again from every record. The order of arrival does not matter."""
        row = self.store.row("SELECT * FROM operations WHERE id = ?", (operation,))
        name = _purchase(operation)
        papers = self._papers(operation)
        replies = self._records_of(operation)
        answers = self._answers_of(operation)
        errors = ()
        keeper = row["record_keeper"]
        key = self._working_key_of(name, papers, working_key)
        primary_asset: tuple[str, int] | None = None
        extras: dict[tuple[str, int], tuple[int, int, int, str | None]] = {}
        if row["adopted"]:
            per_asset, done, keeper = self._count_adopted_by_asset(row, replies)
            primary_asset = sorted(per_asset)[0]
            held, spent, most = per_asset[primary_asset]
            for asset_key, (e_held, e_spent, e_most) in per_asset.items():
                if asset_key != primary_asset:
                    extras[asset_key] = (e_held, e_spent, e_most, keeper)
            decided = any(record["type"] == "wwap.receipt" or record["state"] == "refused" for record in replies
                          if record["issuer"] == keeper)
        else:
            pairs = [(_read(paper["quote"]), _read(paper["record"])) for paper in papers]
            by_digest = {name: pair for paper, pair in zip(papers, pairs)
                         for name in exchange._names(_read(paper["record"]))}
            for reply in replies:
                its_quote, its_acceptance = by_digest.get(reply["acceptance_digest"], pairs[0])
                try:
                    exchange._check_reply(its_quote, its_acceptance, reply)
                except Refused:
                    self.store.report_fault("breaks-quote", reply["issuer"], reply["acceptance_digest"],
                                            its_quote, reply)
            result = exchange.set_aside(*pairs[0], [*replies, *answers], pairs[1:])
            errors = result.errors
            held, spent, done = result.held, result.spent, result.held == 0
            most, decided = result.free + held + spent, False
            for first, second in result.contradictions:
                self._report(first["issuer"], first["acceptance_digest"], first, second)
        settled = done if most or decided else row["state"] in exchange.FINAL_STATES
        if row["written_off"]:
            held, spent = 0, spent + held
        receipts = [record for record in replies if record["type"] == "wwap.receipt"]
        self._join_payment(tx, operation, papers)
        self._put(tx, name, held, spent, set_aside=most, record_keeper=keeper, working_key=key,
                  asset=primary_asset,
                  covered=self._covered_in(row, [record for record in receipts if record["issuer"] == keeper], key))
        self._sync_extra_assets(tx, operation, extras)
        tx.execute("UPDATE operations SET settled = ?, record_keeper = ? WHERE id = ?", (settled, keeper, operation))
        if settled:
            for paper in papers:
                self.store.outbox.finish_about(paper["digest"], "settled")
        if offline := self._offline_for(operation):
            self._count_ceiling(tx, offline["allowance"])
        for seller, issuer in sorted({(record["provider"], record["issuer"]) for record in receipts}):
            self._count_refunds(tx, seller, issuer)
        if answers:
            # The receipt can have come before its answer.
            named = {name: answer for answer in answers for name in exchange._names(answer)}
            for receipt in receipts:
                if answer := named.get(receipt["answer_digest"]):
                    quote = None if row["adopted"] else by_digest.get(receipt["acceptance_digest"], pairs[0])[0]
                    self._note_overcharge(quote, answer, receipt)
        return errors

    def _working_key_of(self, name: str, papers: Sequence[Any], hint: str | None) -> str:
        """The working key that signed this purchase, if known."""
        key = self._row(name)["working_key"]
        if key:
            return key
        if hint:
            return hint
        if any(paper["record"] is not None for paper in papers):
            known = self.store.evidence.known((self.party,))
            if self.party in known.states:
                for paper in papers:
                    if paper["record"] is not None:
                        found = _signer_once(_read(paper["record"]), known, self.party)
                        if found:
                            return found
        return ""

    def _sync_extra_assets(self, tx: Transaction, operation: int,
                           extras: Mapping[tuple[str, int], tuple[int, int, int, str | None]]) -> None:
        """Keep separate commitments for conflicting assets named in partner lists until resolved (WIR-007)."""
        prefix = f"{_purchase(operation)}:"
        existing = {row["name"] for row in self.store.rows(
            "SELECT name FROM commitments WHERE party = ? AND substr(name, 1, ?) = ?",
            (self.party, len(prefix), prefix))}
        wanted: set[str] = set()
        for asset, (held, spent, most, keeper) in sorted(extras.items()):
            cname = f"{prefix}{asset[0]}:{asset[1]}"
            wanted.add(cname)
            if cname not in existing:
                self._enter(tx, cname, _units(0, asset), "purchase", keeper, self._pool_of(asset, keeper))
            self._put(tx, cname, held, spent, set_aside=most, record_keeper=keeper)
        for cname in sorted(existing - wanted):
            self._put(tx, cname, 0, 0)
            tx.execute("DELETE FROM commitments WHERE party = ? AND name = ?", (self.party, cname))

    def _records_of(self, operation: int) -> list[dict[str, Any]]:
        """The states and the receipts that count, in an order that does not depend on when they came."""
        return [_read(row["record"]) for row in self.store.rows(
            "SELECT r.record FROM replies r JOIN acceptances a ON a.digest = r.acceptance "
            "WHERE a.operation = ? AND r.type != 'wwap.answer' ORDER BY r.digest", (operation,))]

    def _answers_of(self, operation: int) -> list[dict[str, Any]]:
        return [_read(row["record"]) for row in self.store.rows(
            "SELECT r.record FROM replies r JOIN acceptances a ON a.digest = r.acceptance "
            "WHERE a.operation = ? AND r.type = 'wwap.answer' ORDER BY r.digest", (operation,))]

    def _covered_in(self, operation: Any, receipts: Sequence[Mapping[str, Any]],
                    working_key: str | None = None) -> str | None:
        """The pool of a purchase whose money comes from an allowance, or None when it counts beside the ceiling.

        A payment that was presented in time is charged from the ceiling, and the receipt shows that
        charge (TRD-026). Without it, a charge or an amount set aside comes from the free money. After
        the settlement nothing of the ceiling is left for a payment that was not presented in time.
        """
        offline = self._offline_for(operation["id"])
        if offline is None or operation["adopted"]:
            return None
        if not _in_time(offline) and (self.allowance(offline["allowance"]).ended or any(
                int(receipt["charged"]["amount"]) or int(receipt["still_chargeable"]["amount"])
                for receipt in receipts)):
            return None
        key = self._row(_purchase(operation["id"]))["working_key"] if working_key is None else working_key
        return self._pool_under(offline["allowance"], key)

    def _pool_under(self, allowance: str, working_key: str) -> str:
        """One key that signed the allowance and the acceptance counts once, with the ceiling (WIR-022)."""
        return _COVERED if working_key in ("", self._row(_allowance(allowance))["working_key"]) else _COVERED_APART

    # Ending

    def close(self, operation: Operation, close: Verified, send: Sending) -> Operation:
        """Store the wish to end a purchase and the messages for it. The money stays aside.

        An acceptance that has not left yet will not leave any more. With several acceptances
        of one operation, make one close for each. `send` can go to the provider and to the
        record keeper, and the messages do not wait for each other.
        """
        _need_type(close, "wwap.close")
        record = close.record
        named = self.for_acceptance(record["acceptance_digest"])
        if close.signer != self.party or named is None or named.id != operation.id or \
                record["operation_key"] != operation.operation_key:
            raise Refused("BINDING_MISMATCH", "The close names another operation")
        _require_in(send, close.digest)
        with self.store.within() as tx:
            tx.execute("UPDATE operations SET closing = 1 WHERE id = ?", (operation.id,))
            for paper in self._papers(operation.id):
                for message in self.store.outbox.about(paper["digest"]):
                    if message.name.startswith("accept:"):
                        self.store.outbox.finish(message.id, "closed")
            for recipient, name, body in send:
                bytes_digest = encoding.raw_digest(encoding.canonical(body))
                self.store.outbox.add(f"close:{recipient}:{bytes_digest}", recipient, name, body,
                                      about=record["acceptance_digest"])
            return self._get(operation.id)

    def write_off(self, operation: Operation) -> Operation:
        """The owner gives up an amount that nobody releases. It counts as spent, never as free (WIR-054).

        The purchase stays open, because it can still take effect. A later receipt or refusal
        of the record keeper corrects the amount.
        """
        with self.store.within() as tx:
            number = self._number_of(operation)
            tx.execute("UPDATE operations SET written_off = 1 WHERE id = ?", (number,))
            self._recount(tx, number)
            return self._get(number)

    def name_need(self, operation: Operation, need: str) -> Operation:
        """The owner says what an operation was for that came back after a loss.

        Until then it stands in the way of every purchase, because it can be the same one.
        """
        with self.store.within() as tx:
            number = self._number_of(operation)
            tx.execute("UPDATE operations SET need = ? WHERE id = ? AND need IS NULL", (need, number))
            return self._get(number)

    def _number_of(self, operation: Operation) -> int:
        """The row of this purchase now. Two rows can have become one since the caller read it, after a loss."""
        now = self.for_acceptance(operation.acceptance_digest)
        if now is None:
            raise StoreError("This purchase is not known here.")
        return now.id

    # Reading

    def _get(self, number: int) -> Operation:
        row = self.store.row("SELECT * FROM operations WHERE id = ?", (number,))
        *earlier, last = [paper["digest"] for paper in self._papers(number)]
        money = self.commitment(_purchase(number))
        offline = self._offline_for(number)
        return Operation(number, row["operation_key"], row["provider"], row["record_keeper"], row["service_id"],
                         last, tuple(earlier), row["state"], row["code"], money.set_aside, money.held, money.spent,
                         bool(row["settled"]), bool(row["closing"]), bool(row["written_off"]), bool(row["adopted"]),
                         row["need"], encoding.parse_time(row["created_at"]), offline and _paid_offline(offline))

    def _papers(self, operation: int) -> list[Any]:
        """The rows of its acceptances, in the order in which they were stored."""
        return self.store.rows("SELECT * FROM acceptances WHERE operation = ? ORDER BY rowid", (operation,))

    def operation(self, operation_key: str, provider: str | None = None) -> Operation | None:
        """Find a purchase by its key. Name the provider when two of them have the same key."""
        rows = self.store.rows("SELECT id FROM operations WHERE operation_key = ? AND (? IS NULL OR provider = ?)",
                               (operation_key, provider, provider))
        if len(rows) > 1:
            raise ValueError("Several providers have an operation with this key. Name the provider")
        return self._get(rows[0]["id"]) if rows else None

    def for_acceptance(self, digest: str) -> Operation | None:
        """Find a purchase by the digest of one of its acceptances."""
        row = self._acceptance_row(None, digest)
        return None if row is None else self._get(row["operation"])

    def open_operations(self) -> list[Operation]:
        """Every purchase that can still cost money, or was charged and has no answer. The oldest is first.

        After `failed` or `refused` the provider owes the whole charge, and a new receipt shows when it is
        back (WIR-034). For an order the record keeper has decided what comes back.
        """
        return [self._get(row["id"]) for row in self.store.rows(
            "SELECT o.id, o.settled, o.state FROM operations o "
            "JOIN commitments c ON c.party = ? AND c.name = 'purchase:' || o.id "
            "WHERE o.settled = 0 OR (coalesce(o.state, 'unknown') != 'ready' AND c.spent != '0') ORDER BY o.id",
            (self.party,)) if not (row["settled"] and row["state"] in ("failed", "refused") and any(
                "order/1" in _read(paper["quote"]).get("extensions", {}) for paper in self._papers(row["id"])
                if paper["quote"] is not None))]

    def history(self, limit: int = 50, before: Operation | None = None) -> list[Operation]:
        """Past and open purchases, the newest first."""
        return [self._get(row["id"]) for row in self.store.rows(
            "SELECT id FROM operations WHERE id < ? ORDER BY id DESC LIMIT ?",
            (before.id if before else 2**62, limit))]

    def papers(self, operation: Operation) -> dict[str, Any]:
        """The stored request, quote and acceptance. Each is None when it is not known."""
        row = self.store.row("SELECT * FROM acceptances WHERE digest = ?", (operation.acceptance_digest,))
        return {name: None if row[column] is None else _read(row[column])
                for name, column in (("request", "request"), ("quote", "quote"), ("acceptance", "record"))}

    def replies(self, operation: Operation, type_name: str | None = None) -> list[dict[str, Any]]:
        """Every signed reply that was kept, in the order of arrival."""
        return [_read(row["record"]) for row in self.store.rows(
            "SELECT r.record FROM replies r JOIN acceptances a ON a.digest = r.acceptance "
            "WHERE a.operation = ? AND (? IS NULL OR r.type = ?) ORDER BY r.id", (operation.id, type_name, type_name))]

    def answer(self, operation: Operation) -> tuple[dict[str, Any], bytes | None] | None:
        """The answer record and its bytes. The bytes are None when they never arrived."""
        found = [(record, self.store.file(record["content"]["digest"]))
                 for record in self.replies(operation, "wwap.answer")]
        return next((pair for pair in found if pair[1] is not None), found[0] if found else None)

    def charge_ends(self, operation: Operation) -> datetime | None:
        """The instant from which nobody makes a charge any more, or None when it is not known here.

        Nothing is free because this instant has passed. It says from when a close at the record
        keeper brings back an amount that the provider has left open (WIR-054). It can move to a
        later instant when nobody could reach the record keeper for a while (WIR-057), and its
        next receipt then says so. So send a close again as long as the amount stays set aside.
        """
        moved = [encoding.parse_time(receipt["extensions"]["charge-until/1"])
                 for receipt in self.replies(operation, "wwap.receipt")
                 if receipt["issuer"] == operation.record_keeper and "charge-until/1" in receipt.get("extensions", {})]
        if moved:
            return max(moved)
        pairs = [(_read(paper["quote"]), _read(paper["record"])) for paper in self._papers(operation.id)
                 if paper["quote"] is not None]
        if not pairs or operation.adopted or any("order/1" in quote.get("extensions", {}) for quote, _ in pairs):
            return None  # The hold of an order has its own dates
        accepted = [encoding.parse_time(record["recorded_at"]) for record in self.replies(operation, "wwap.operation")
                    if record["issuer"] == operation.record_keeper and record["state"] == "accepted"]
        # Only a provider that keeps the payment record counts from the moment of its decision (WIR-034).
        return max((min(accepted) if accepted else encoding.parse_time(acceptance["expires_at"]))
                   + timedelta(seconds=quote["terms"]["deliver_within_seconds"]) for quote, acceptance in pairs)

    # Payments to an account at the same record keeper (TRD-042)

    def pay(self, payment: Verified, send: Sending, *, approved: Money | None = None) -> Commitment:
        """Order a payment, such as a refund or the payment of a debt.

        In one durable step the amount is set aside and the message to the record keeper waits
        in the outbox. The amount comes back only with a signed result `refused`. An error, such
        as `FUNDS_NOT_AVAILABLE`, decides nothing, so send the same payment again. The same
        payment again changes nothing here.
        """
        _need_type(payment, "wwap.payment")
        record, name = payment.record, _payment(payment.digest)
        if payment.signer != self.party:
            raise Refused("BINDING_MISMATCH", "The payment is not by the owner of this wallet")
        with self.store.within() as tx:
            if self._keep_payment(tx, payment):
                records.check_period(record, self.store.clock.now())
                _require_one(send, record["record_keeper"], payment.digest)
                self.set_aside(name, Money.from_record(record["amount"]), kind=payment.type, approved=approved,
                               record_keeper=record["record_keeper"], delegation=payment.delegation)
                self._add_partner(tx, record["record_keeper"], self.store.losses)
                for recipient, operation, body in send:
                    self.store.outbox.add(name, recipient, operation, body, about=payment.digest)
            return self.commitment(name)

    def _keep_payment(self, tx: Transaction, payment: Verified) -> bool:
        """Store a payment. False when it is here already. One name stands for one payment."""
        record = payment.record
        row = self.store.row("SELECT digest FROM payments WHERE issuer = ? AND payment_id = ?",
                             (record["issuer"], record["payment_id"]))
        if row is not None and row["digest"] != payment.digest:
            raise Refused("OPERATION_KEY_CONFLICT", "Another payment has this payment_id already")
        if row is None:
            tx.execute("INSERT INTO payments (digest, issuer, payment_id, record, stored_at) VALUES (?, ?, ?, ?, ?)",
                       (payment.digest, record["issuer"], record["payment_id"], payment.raw, self.store._now()))
            self.store.evidence.remember(payment)
        return row is None

    def take_result(self, result: Verified) -> Commitment:
        """The signed result of an own payment: `booked` makes the amount spent, and `refused` free."""
        _need_type(result, "wwap.payment-result")
        record = result.record
        row = self.store.row("SELECT * FROM payments WHERE digest = ? AND issuer = ?",
                             (record["payment_digest"], self.party))
        if row is None or _read(row["record"])["record_keeper"] != result.signer:
            raise Refused("BINDING_MISMATCH", "The result is not about a payment of this agent at this record keeper")
        name, booked = _payment(row["digest"]), record["result"] == "booked"
        with self.store.within() as tx:
            earlier = row["result"] and _read(row["result"])
            if earlier and earlier["result"] != record["result"]:
                self._report(result.signer, row["digest"], earlier, record)
                booked = True  # The one that frees less
            if earlier is None or (earlier["result"] == "refused" and record["result"] == "booked"):
                tx.execute("UPDATE payments SET result = ? WHERE digest = ?", (result.raw, row["digest"]))
            self.store.evidence.remember(result)
            self._put(tx, name, 0, self.commitment(name).set_aside.amount if booked else 0)
            self.store.outbox.finish_about(row["digest"], "answered")
            return self.commitment(name)

    def take_payment(self, payment: Verified, result: Verified, receipt: Verified | None = None) -> Money:
        """Money that came into the account of this agent, with the signed result of the record keeper.

        Returns the amount. Pass the new `receipt` that comes with a refund: it lowers what the
        purchase has cost. Any other payment raises the balance there, when the owner has
        recorded one. The same payment again changes nothing. A receipt that is refused raises its
        error after the payment, and both records of a contradiction are stored.
        """
        _need_type(payment, "wwap.payment")
        _need_type(result, "wwap.payment-result")
        record, keeper, amount = payment.record, result.signer, Money.from_record(payment.record["amount"])
        if (record["payee"], record["record_keeper"], result.record["payment_digest"]) != \
                (self.party, keeper, payment.digest):
            raise Refused("BINDING_MISMATCH", "This is not a payment to this agent that its record keeper has booked")
        tracked = self._pool_of(amount.asset, keeper)
        if keeper != tracked and not self.store.row("SELECT 1 FROM partners WHERE identity = ?", (keeper,)):
            raise Refused("NOT_AUTHORIZED", "This agent uses no account at this record keeper")
        refused: tuple[Refused, ...] = ()
        outcome_error: Refused | None = None
        with self.store.within() as tx:
            earlier_row = self.store.row("SELECT result FROM payments WHERE digest = ?", (payment.digest,))
            earlier = earlier_row and earlier_row["result"] and _read(earlier_row["result"])
            new = self._keep_payment(tx, payment)
            contradiction = earlier is not None and earlier["result"] != result.record["result"]
            refused_outcome = contradiction or result.record["result"] == "refused"
            if contradiction:
                self._report(keeper, payment.digest, earlier, result.record)
            if earlier is None or (earlier["result"] == "booked" and result.record["result"] == "refused"):
                tx.execute("UPDATE payments SET result = ? WHERE digest = ?", (result.raw, payment.digest))
            self.store.evidence.remember(result)
            if refused_outcome:
                fund_row = self._funds_row(_payment(payment.digest))
                if fund_row is not None and int(fund_row["amount"]):
                    tx.execute("UPDATE funds SET amount = '0' WHERE id = ?", (fund_row["id"],))
                    self._add(tx, amount.asset, fund_row["record_keeper"], fund_row["record_keeper"], "",
                              funded=-int(fund_row["amount"]))
                outcome_error = (Contradiction("BINDING_MISMATCH",
                                               "The record keeper signed both results for this payment",
                                               (earlier, result.record))
                                 if contradiction else
                                 Refused("BINDING_MISMATCH",
                                         "This is not a payment to this agent that its record keeper has booked"))
            elif new and tracked != _UNTRACKED:
                self._book_funds(amount, amount.amount, _payment(payment.digest), tracked, "")
            if receipt is not None:
                try:
                    refused = self.apply(receipt).refused
                except Refused as error:
                    refused = error,
            self._count_refunds(tx, payment.signer, keeper)
        if outcome_error is not None:
            raise outcome_error
        if refused:
            raise refused[0]  # Only now, because the error would undo what was stored above
        return amount

    def _count_refunds(self, tx: Transaction, issuer: str, record_keeper: str) -> None:
        """Count the payments of one party again. What a receipt shows as returned is not new money too (TRD-042).

        A refund can come before the receipt that it names. It counts as new money until a receipt
        shows what it was. `returned` is the sum of the payments for a receipt, unless the provider
        keeps the record itself. So a part of it that no payment here explains belongs to one that
        names a revision which never came here.
        """
        given = [(row, record) for row in self.store.rows(
            "SELECT p.record, p.result, f.id, f.record_keeper AS place, f.amount FROM payments p LEFT JOIN funds f "
            "ON f.party = ? AND f.name = 'payment:' || p.digest WHERE p.issuer = ? AND instr(p.record, ?) = 0 "
            "ORDER BY p.digest", (self.party, issuer, b'"for":null')) for record in (_read(row["record"]),)
            if (record["payee"], record["record_keeper"]) == (self.party, record_keeper)
            and (row["result"] is None or _read(row["result"])["result"] == "booked")]
        if all(row["id"] is None for row, _ in given):
            return
        belongs: dict[str, int] = {}
        returned: dict[int, tuple[tuple[str, int], int, bool]] = {}
        for operation, receipts in self._receipts_with_returns(issuer, record_keeper).items():
            numbers = sorted(int(item["revision"]) for item in receipts)
            most = max((item["returned"] for item in receipts), key=lambda money: int(money["amount"]))
            complete = numbers == list(range(1, len(numbers) + 1))
            returned[operation] = records.asset_of(most), int(most["amount"]), complete
            belongs.update(dict.fromkeys({encoding.digest(item) for item in receipts}
                                         | {item["previous"] for item in receipts if item["previous"]}, operation))
        for _, record in given:
            named = self.store.row("SELECT a.operation FROM replies r JOIN acceptances a ON a.digest = r.acceptance "
                                   "WHERE r.digest = ? AND r.type = 'wwap.receipt' AND r.issuer = ?",
                                   (record["for"], record_keeper))
            if named is not None:
                belongs[record["for"]] = named["operation"]
        unexplained: dict[tuple[str, int], int] = {}
        for operation, (asset, amount, complete) in returned.items():
            amount -= sum(int(record["amount"]["amount"]) for _, record in given
                          if belongs.get(record["for"]) == operation)
            if amount > 0 and not complete and issuer != record_keeper:
                unexplained[asset] = unexplained.get(asset, 0) + amount
        for row, record in given:
            if row["id"] is None:
                continue
            asset, new = records.asset_of(record["amount"]), int(record["amount"]["amount"])
            operation = belongs.get(record["for"])
            if operation is None:
                known = min(new, unexplained.get(asset, 0))
                if known:
                    unexplained[asset] -= known
                new -= known
            else:
                new = 0
            if new != int(row["amount"]):
                tx.execute("UPDATE funds SET amount = ? WHERE id = ?", (str(new), row["id"]))
                self._add(tx, asset, row["place"], row["place"], "", funded=new - int(row["amount"]))

    def _receipts_with_returns(self, provider: str, record_keeper: str) -> dict[int, list[dict[str, Any]]]:
        """Every receipt for each purchase from this provider of which something was returned."""
        found: dict[int, list[dict[str, Any]]] = {}
        for row in self.store.rows(
                "SELECT a.operation, r.record FROM replies r JOIN acceptances a ON a.digest = r.acceptance "
                "WHERE r.type = 'wwap.receipt' AND r.issuer = ? AND a.operation IN (SELECT o.id FROM operations o "
                "JOIN acceptances b ON b.operation = o.id JOIN replies s ON s.acceptance = b.digest WHERE "
                "(o.provider = ? OR o.provider IS NULL) AND s.type = 'wwap.receipt' AND instr(s.record, ?) = 0) "
                "ORDER BY r.digest", (record_keeper, provider, b'"returned":{"amount":"0"')):
            record = _read(row["record"])
            if record["provider"] == provider:
                found.setdefault(row["operation"], []).append(record)
        return found

    # Allowances for payments while offline (TRD-024 to TRD-026)

    def allow(self, allowance: Verified, send: Sending, *, approved: Money | None = None) -> Allowance:
        """Set the ceiling of an allowance aside before it goes to the record keeper.

        Check it with `store.evidence.verify_all`. The ceiling counts like a purchase and stays
        set aside until `take_presented` gets the settlement. After a loss, pass the allowance again
        to count its settlement. It then takes no new payments.
        """
        _need_type(allowance, "wwap.allowance")
        record, name = allowance.record, _allowance(allowance.digest)
        if allowance.signer != self.party or record["owner"] != self.party:
            raise Refused("BINDING_MISMATCH", "The allowance is not by the owner of this wallet")
        if allowance.delegation is not None and not any(
                "spend" in item["purposes"] and item["expires_at"] >= record["present_by"]
                for item in allowance.delegation.records):
            raise Refused("NOT_AUTHORIZED", "The delegation of this working key ends before present_by")
        with self.store.within() as tx:
            # One that came back with a list can have payments that nobody remembers here.
            losses = self.store.losses if (new := self._row(name) is None) else -1
            if new:
                records.check_period({"issued_at": record["issued_at"], "expires_at": record["expires_at"]},
                                     self.store.clock.now())
                _require_one(send, record["issuer"], allowance.digest)
                self.set_aside(name, Money.from_record(record["ceiling"]), kind=allowance.type, approved=approved,
                               record_keeper=record["issuer"], delegation=allowance.delegation)
                self._add_partner(tx, record["issuer"], self.store.losses)
                for recipient, operation, body in send:
                    self.store.outbox.add(name, recipient, operation, body, about=allowance.digest)
            tx.execute("INSERT INTO allowances (digest, record, present_by, losses) VALUES (?, ?, ?, ?) "
                       "ON CONFLICT DO NOTHING",
                       (allowance.digest, allowance.raw, record["present_by"], losses))
            self.store.evidence.remember(allowance)
            return self.allowance(allowance.digest)

    def allowance(self, digest: str) -> Allowance:
        """An own allowance as it is now."""
        row = self.store.row("SELECT * FROM allowances WHERE digest = ?", (digest,))
        if row is None:
            raise StoreError("This allowance is not known here.", "Pass it to allow() first.")
        record = _read(row["record"])
        ceiling = Money.from_record(record["ceiling"])
        used = sum(int(item["amount"]) for item in self.store.rows(
            "SELECT amount FROM offline_payments WHERE allowance = ?", (digest,)))
        return Allowance(digest, record["issuer"], ceiling, _units(max(0, ceiling.amount - used), ceiling.asset),
                         encoding.parse_time(row["present_by"]), bool(row["ended"]))

    def keep_offline(self, payment: Mapping[str, Any]) -> Allowance:
        """Store a payment that the holder has signed for something that is no purchase of this wallet.

        Do it before the payment is handed over (TRD-025). For a purchase, pass it to `purchase`.
        """
        records.check(payment, "wwap.offline-payment")
        amount = int(payment["amount"]["amount"])
        with self.store.within() as tx:
            allowance = self._check_offline(payment, amount)
            for paper in self.store.rows("SELECT * FROM acceptances WHERE digest = ? AND quote IS NOT NULL",
                                         (payment["pays"],)):
                if not self._pays(allowance, payment, paper["digest"], _read(paper["quote"])):
                    raise Refused("BINDING_MISMATCH", "The payment is not for this purchase at its record keeper")
                self._require_paid_by(self._get(paper["operation"]), payment)
            self._insert_offline(tx, payment, None, amount)
            return self.allowance(payment["allowance_digest"])

    def _require_paid_by(self, operation: Operation, payment: Mapping[str, Any]) -> None:
        stored = self._offline_for(operation.id)
        if stored is None or stored["digest"] != encoding.digest(payment):
            raise Refused("BINDING_MISMATCH", "This purchase is stored without this payment. Do not hand the payment "
                                              "over, or the purchase is paid twice")

    def _pays(self, allowance: Mapping[str, Any], payment: Mapping[str, Any], acceptance: str,
              offer: Mapping[str, Any]) -> bool:
        """Whether this payment takes the place of the charge for this acceptance (TRD-026)."""
        return (allowance["issuer"] == offer["record_keeper"]
                and allowance["payee"] == offer["issuer"]
                and payment["amount"] == offer["price"]
                and trade.order_of_quote(offer) is None
                and trade.takes_place_of_charge(allowance, payment, [acceptance], caller=self.party,
                                                provider=offer["issuer"]))

    def _payments_for(self, acceptance: str, offer: Mapping[str, Any]) -> list[Any]:
        """The stored payments that pay for this acceptance and belong to no purchase yet."""
        return [row for row in self.store.rows(
            "SELECT * FROM offline_payments WHERE operation IS NULL AND instr(record, ?) ORDER BY digest",
            (acceptance.encode(),))
            if self._pays(self._allowance_record(row["allowance"]), _read(row["record"]), acceptance, offer)]

    def _check_offline(self, payment: Mapping[str, Any], amount: int) -> dict[str, Any]:
        """Whether a new payment fits its allowance and the payments before it. Returns the allowance.

        `amount` is what it can take from the ceiling.
        """
        allowance = self._allowance_record(payment["allowance_digest"])
        name = encoding.digest(allowance)
        stored = self.store.row("SELECT amount FROM offline_payments WHERE digest = ?", (encoding.digest(payment),))
        row, now = self.store.row("SELECT losses FROM allowances WHERE digest = ?", (name,)), self.allowance(name)
        if stored is None:
            lost = "Do not pay with it again. A second payment would look like a fraud (TRD-025)."
            if row["losses"] != self.store.losses:
                raise RecoverFirst("Payments under this allowance can be missing here since records were lost.", lost)
            before: tuple[str | None, int] = (None, 0)
            for earlier, sequence, previous in self._payments_under(name):
                if sequence > before[1] + 1:
                    raise RecoverFirst("A payment under this allowance is missing here.", lost)
                if (previous, sequence) != (before[0], before[1] + 1):
                    raise Refused("BINDING_MISMATCH", "Two payments under this allowance have one place in the row, so "
                                                      "it was used twice. Do not pay with it again (TRD-027)")
                before = earlier, sequence
            trade.check_offline_payment(allowance, payment, before=before)
        more = amount - (int(stored["amount"]) if stored else 0)
        if more > 0 and (now.ended or more > now.left.amount):
            raise Refused("BINDING_MISMATCH", f"Only {now.left} is left of this allowance")
        return allowance

    def _payments_under(self, allowance: str) -> list[tuple[str, int, str | None]]:
        """Digest, sequence and `previous` of each payment, by sequence. They can come here in any order."""
        found = [(row["digest"], _read(row["record"])) for row in self.store.rows(
            "SELECT digest, record FROM offline_payments WHERE allowance = ?", (allowance,))]
        return sorted(((name, int(record["sequence"]), record["previous"]) for name, record in found),
                      key=lambda item: (item[1], item[0]))

    def _insert_offline(self, tx: Transaction, payment: Mapping[str, Any], operation: int | None, amount: int) -> None:
        """Store a payment, or join the one that is here already to its purchase."""
        name = encoding.digest(payment)
        stored = self.store.row("SELECT amount FROM offline_payments WHERE digest = ?", (name,))
        if stored is None:
            tx.execute("INSERT INTO offline_payments (digest, allowance, operation, amount, record) "
                       "VALUES (?, ?, ?, ?, ?)", (name, payment["allowance_digest"], operation, str(amount),
                                                  encoding.canonical(payment)))
        else:
            tx.execute("UPDATE offline_payments SET operation = COALESCE(operation, ?), amount = ? WHERE digest = ?",
                       (operation, str(max(amount, int(stored["amount"]))), name))

    def _cover(self, tx: Transaction, operation: int, amount: Money, offer: Mapping[str, Any], acceptance: Verified,
               approved: Money | None, payment: Mapping[str, Any]) -> None:
        """Pay a purchase from an allowance. The provider gets the payment or the charge, never both (TRD-026).

        So the larger of the two comes from the ceiling, which is set aside and counted already. The key
        that signed the acceptance can be another one than that of the allowance. The purchase then
        counts for it too, because the acceptance alone lets the provider charge (WIR-022).
        """
        records.check(payment, "wwap.offline-payment")
        most = max(int(offer["price"]["amount"]), int(payment["amount"]["amount"]))
        allowance = self._check_offline(payment, most)
        name, keeper = encoding.digest(payment), offer["record_keeper"]
        if not self._pays(allowance, payment, acceptance.digest, offer):
            raise Refused("BINDING_MISMATCH", "The payment is not for this purchase at its record keeper")
        if any(row["digest"] != name for row in self._payments_for(acceptance.digest, offer)):
            raise Refused("BINDING_MISMATCH", "Another payment that is stored here pays for this acceptance")
        if Money.from_record(payment["amount"]) > amount:
            raise Refused("LIMIT_TOO_LOW", "The payment is above max_total")
        self._limit_for_one(amount, keeper, approved)
        pool = self._pool_under(payment["allowance_digest"], _key_of(acceptance.delegation))
        if acceptance.delegation is not None:
            acceptance.delegation.check_amount(amount.record(), keeper)
            if pool == _COVERED_APART:
                self.require_key_limit(acceptance.delegation, amount, keeper)
        self._enter(tx, _purchase(operation), amount, "purchase", keeper, pool, _key_of(acceptance.delegation))
        self._insert_offline(tx, payment, operation, most)
        stored = self._offline_for(operation)
        if self.allowance(payment["allowance_digest"]).ended and not _in_time(stored):
            raise Refused("BINDING_MISMATCH", "The allowance is settled, and this payment came too late")
        if stored["presented"] or stored["settled"]:
            self._recount(tx, operation)

    def _join_payment(self, tx: Transaction, operation: int, papers: Sequence[Any]) -> None:
        """Another device can have paid this purchase. When it was in time, the ceiling is charged for it (TRD-026)."""
        if self._offline_for(operation) is not None:
            return
        for paper in papers:
            for row in self._payments_for(paper["digest"], _read(paper["quote"])) if paper["quote"] else ():
                if _in_time(row):
                    tx.execute("UPDATE offline_payments SET operation = ? WHERE id = ?", (operation, row["id"]))
                    return

    def _offline_for(self, operation: int) -> Any:
        return self.store.row("SELECT * FROM offline_payments WHERE operation = ?", (operation,))

    def take_presented(self, presented: Verified, payment: Mapping[str, Any] | None = None) -> Allowance:
        """What the record keeper signs about a payment that the payee has presented (TRD-026).

        With `total` it is the settlement: the ceiling is spent up to that total, and the rest is
        free. Without it, `present_by` is the date that applies now. Pass the `payment` as well
        when another device has signed it.
        """
        _need_type(presented, "wwap.payment-presented")
        record = presented.record
        with self.store.within() as tx:
            if payment is not None and encoding.digest(payment) == record["payment_digest"]:
                records.check(payment, "wwap.offline-payment")
                trade.check_offline_payment(self._allowance_record(payment["allowance_digest"]), payment)
                self._insert_offline(tx, payment, None, int(payment["amount"]["amount"]))
            row = self.store.row("SELECT * FROM offline_payments WHERE digest = ?", (record["payment_digest"],))
            if row is None or self._allowance_record(row["allowance"])["issuer"] != presented.signer:
                raise Refused("BINDING_MISMATCH", "This is no payment under an allowance of this agent there")
            self.store.evidence.remember(presented)
            self._keep_presented(tx, row, record)
            tx.execute("UPDATE allowances SET present_by = MAX(present_by, ?) WHERE digest = ?",
                       (record["present_by"], row["allowance"]))
            if record["total"] is not None:
                tx.execute("UPDATE allowances SET ended = 1 WHERE digest = ?", (row["allowance"],))
                self.store.outbox.finish_about(row["allowance"], "settled")
            named = self.store.row("SELECT operation FROM acceptances WHERE digest = ?",
                                   (_read(row["record"])["pays"],))
            under = self.store.rows("SELECT operation FROM offline_payments WHERE allowance = ? AND operation "
                                    "IS NOT NULL", (row["allowance"],))
            for operation in sorted({item["operation"] for item in (*under, named) if item is not None}):
                self._recount(tx, operation)
            self._count_ceiling(tx, row["allowance"])
            return self.allowance(row["allowance"])

    def _keep_presented(self, tx: Transaction, row: Any, record: Mapping[str, Any]) -> None:
        """Keep one statement of each kind about a payment: the latest date, and the settlement that costs more."""
        column = "presented" if record["total"] is None else "settled"
        kept = [record] if row[column] is None else [_read(row[column]), record]
        if record["total"] is None:
            best = max(kept, key=lambda item: (item["present_by"], encoding.digest(item)))
        else:
            best = max(kept, key=lambda item: (int(item["total"]), int(item["paid"]), encoding.digest(item)))
            if (kept[0]["total"], kept[0]["paid"]) != (record["total"], record["paid"]):
                self._report(record["issuer"], row["allowance"], *kept)
        tx.execute(f"UPDATE offline_payments SET {column} = ? WHERE id = ?", (encoding.canonical(best), row["id"]))

    def _allowance_record(self, digest: str) -> dict[str, Any]:
        row = self.store.row("SELECT record FROM allowances WHERE digest = ?", (digest,))
        if row is None:
            raise Refused("BINDING_MISMATCH", "This allowance is not known here")
        return _read(row["record"])

    def _count_ceiling(self, tx: Transaction, digest: str) -> None:
        """Count again what was charged from the ceiling of an allowance, and what is still set aside.

        The settlement states one total in every record, or the record keeper is at fault. It contains
        what was charged for a purchase, and not what came back of it later.
        """
        allowance, name = self._allowance_record(digest), _allowance(digest)
        most, open_ = int(allowance["ceiling"]["amount"]), self.commitment(name).set_aside.amount
        charged = back = 0
        op_charged: dict[int, int] = {}
        for row in self.store.rows("SELECT operation FROM offline_payments WHERE allowance = ? AND operation "
                                   "IS NOT NULL", (digest,)):
            if self._row(_purchase(row["operation"]))["pool"] in _FROM_CEILING:
                receipt = _counting_receipt([record for record in self._records_of(row["operation"])
                                             if record["issuer"] == allowance["issuer"]])
                one = int(receipt["charged"]["amount"]) if receipt else 0
                op_charged[row["operation"]] = one
                charged += one
                back += int(receipt["returned"]["amount"]) if receipt else 0
        charged = min(charged, most)
        settled_rows = self.store.rows(
            "SELECT operation, record, settled FROM offline_payments WHERE allowance = ? AND settled IS NOT NULL",
            (digest,))
        stated = sorted(((_read(row["settled"]), _read(row["record"]), row["operation"]) for row in settled_rows),
                        key=lambda item: (int(item[0]["total"]), encoding.digest(item[0])))
        if stated:
            contradicted = stated[0][0]["total"] != stated[-1][0]["total"]
            if contradicted:
                self._report(allowance["issuer"], digest, stated[0][0], stated[-1][0])
            total = int(stated[-1][0]["total"])
            saved = 0
            sum_paid = sum(int(st["paid"]) for st, _, _ in stated)
            if not contradicted:
                for statement, payment, op_id in stated:
                    if payment["pays"] is None:
                        continue
                    face, paid = int(payment["amount"]["amount"]), int(statement["paid"])
                    if encoding.parse_time(statement["presented_at"]) < encoding.parse_time(statement["present_by"]) \
                            and total >= face:
                        actual = max(paid, op_charged.get(op_id, 0)) if op_id is not None else paid
                        saved += max(0, face - actual)
            charged, held = max(charged, min(most, sum_paid), min(most, max(0, total - saved))), 0
        else:
            held = min(open_, most - charged)  # After a loss, a list names what is open now
        spent = max(0, charged - back)
        self._put(tx, name, held, spent, set_aside=max(open_, held + spent))

    # After a loss of records (WIR-055)

    def _add_partner(self, tx: Transaction, name: str, answered: int) -> None:
        tx.execute("INSERT INTO partners (identity, first_used_at, answered_losses) VALUES (?, ?, ?) "
                   "ON CONFLICT DO NOTHING", (name, self.store._now(), answered))

    def add_partner(self, name: str, address: Mapping[str, Any] | None = None) -> None:
        """Name a provider or record keeper that the agent used before the loss.

        An older copy does not know partners that came later. The owner's log does. `address`
        is the `endpoints` of a manifest, for a party whose manifest is not here.
        """
        with self.store.within() as tx:
            self._add_partner(tx, name, -1)
            if address:
                tx.execute("UPDATE partners SET addresses = ? WHERE identity = ?", (json.dumps(address), name))

    def partners_to_ask(self) -> list[str]:
        """Everyone who has not said yet what is open since the last loss. `address_of` says where they are."""
        return [row["identity"] for row in self.store.rows(
            "SELECT identity FROM partners WHERE answered_losses < ? ORDER BY first_used_at, identity",
            (self.store.losses,))] if self.store.restart.pending(BUYING) else []

    @property
    def ask_since(self) -> datetime:
        """The instant for `since` in the question. It is before the first operation that can be missing."""
        known = self.store.restart.last_change
        if known is None:
            own = self.store.evidence.state(self.party)
            if own is None:
                raise StoreError("The identity of this agent is not known here.", "Learn its own evidence first.")
            known = encoding.parse_time(own.records[0]["issued_at"])
        return known - records.CLOCK_DIFFERENCE

    def _listed_name(self, name: str) -> str:
        """Keep a list's name until we have the acceptance and can check another name for it."""
        if name.partition(":")[0] in encoding.other_digest_algorithms():
            paper = self._acceptance_row(None, name)
            if paper is not None:
                return paper["digest"]
        return name

    def take_log(self, entries: Iterable[Mapping[str, Any]]) -> list[Operation]:
        """Set aside again what the owner's log lists and this store does not know.

        The log also says whom to ask for a list, and where they are.
        """
        found = []
        self.store.record_loss()
        with self.store.within() as tx:
            for entry in entries:
                name = self._listed_name(entry["acceptance_digest"])
                provider, keeper = entry["provider"], entry["record_keeper"]
                for party in {provider, keeper}:
                    self.add_partner(party, entry.get("addresses", {}).get(party))
                amount = Money.from_record(entry["set_aside"])
                known = self._row_of(name)
                if known is None:
                    self._adopt(tx, name, entry["operation_key"], keeper, amount)
                if known is None or known["adopted"]:
                    # The own log says more than the lists of others.
                    self._write_listed(tx, name, self.party, amount, (provider, entry["operation_key"], keeper))
                    self._place(tx, name, amount)
                found.append(self.for_acceptance(name))
        return found

    def take_list(self, question: Mapping[str, Any], reply: Verified) -> Listed:
        """Take the list of open operations of one partner, and set aside what can still be charged.

        `question` is the record that this agent sent after the loss, with `ask_since` in
        `since`. Look up each purchase that this returns. Follow `ask_after` until the list is
        complete. A partner that does not apply the last change of keys yet has not answered,
        because an acceptance with a lost key could still take effect there. What it lists is
        set aside all the same. Send it the revocation, and ask again from the beginning.
        """
        _need_type(reply, "wwap.open-operations-list")
        record = reply.record
        if question["since"] is None or encoding.parse_time(question["since"]) > self.ask_since:
            raise StoreError("The question does not reach back far enough, so a finished purchase could be missing.",
                             "Ask with ask_since in the member since.")
        own = self.store.evidence.known((self.party,))
        needed = _still_needed(own, self.store.clock.now())
        check = exchange.check_open_operations(question, record, sequence=own.state(self.party).sequence,
                                               revocations=needed)
        self.store.record_loss()
        with self.store.within() as tx:
            self._add_partner(tx, reply.signer, -1)
            self._follow_pages(tx, reply.signer, question["after"], check)
            for item in record["other"]:
                if item["type"] == "wwap.allowance" and self._row(_allowance(item["digest"])) is None:
                    amount = Money.from_record(item["open"])
                    self._enter(tx, _allowance(item["digest"]), amount, item["type"], reply.signer,
                                self._pool_of(amount.asset, reply.signer))
            found = self._take_rows(tx, reply.signer, [row for row in record["operations"]
                                                       if row["caller"] == self.party])
        others = tuple(row for row in record["operations"] if row["caller"] != self.party)
        holds_all = int(record["identity_sequence"]) >= own.state(self.party).sequence and all(
            encoding.digest(item) in record["revocations"] for item in needed)
        starts = max((encoding.parse_time(item["effective_at"]) for item in needed), default=None)
        return Listed(found, others, tuple(record["other"]), Amounts(map(Money.from_record, record["balances"])),
                      check.change_applied, check.ask_after,
                      starts if holds_all and not check.change_applied else None)

    def _follow_pages(self, tx: Transaction, partner: str, after: str | None, check: exchange.ListCheck) -> None:
        row = self.store.row("SELECT * FROM partners WHERE identity = ?", (partner,))
        if after is not None and after != row["listed_to"]:
            raise StoreError("A part of the list is missing.", "Ask from the beginning, with after null.")
        complete = check.change_applied and check.ask_after is None
        tx.execute("UPDATE partners SET listed_to = ?, answered_losses = ? WHERE identity = ?",
                   (check.ask_after if check.change_applied else None,
                    self.store.losses if complete else row["answered_losses"], partner))

    def _take_rows(self, tx: Transaction, issuer: str, rows: Sequence[Mapping[str, Any]]) -> tuple[Operation, ...]:
        """The purchases of this agent in one page of the list of `issuer`."""
        listed = self.store.row("SELECT COUNT(*) AS n FROM listed WHERE issuer = ?", (issuer,))["n"]
        names, lost, touched, keys = [], [], set(), set()
        for row in rows:
            name = self._listed_name(row["acceptance_digest"])
            names.append(name)
            provider, keeper = row["provider"], row["record_keeper"]
            if issuer not in (provider, keeper):
                raise Refused("BINDING_MISMATCH", "This party neither sold this nor keeps its payment record")
            for party in {provider, keeper}:
                self._add_partner(tx, party, -1)
            known, amount = self._row_of(name), Money.from_record(row["still_chargeable"])
            if known is None:
                listed += 1
                if listed > MAX_LISTED:
                    raise Refused("TOO_LARGE", f"This party lists more than {MAX_LISTED} operations")
                self._adopt(tx, name, row["operation_key"], keeper, amount)
            self._write_listed(tx, name, issuer, amount, (provider, row["operation_key"], keeper))
            if known is None or known["adopted"]:  # The amounts of all others stay. But their key is decided there
                lost.append((name, row))
                keys |= self._move(tx, name, None, touched)
        for key in sorted(keys):
            self._share(tx, key, touched)
        for name, row in lost:
            now = self._row_of(name)
            touched.add(now["id"])
            # The provider knows the state best. Among all others the purchase is open while one of them says so.
            # A signed operation record says more than any list.
            told = self.store.row("SELECT 1 FROM listed WHERE acceptance = ? AND issuer = ?", (name, now["provider"]))
            if (now["state"] is None or issuer == now["provider"] or not told
                    and row["state"] not in exchange.FINAL_STATES) and self.store.row(
                    "SELECT 1 FROM replies r JOIN acceptances a ON a.digest = r.acceptance "
                    "WHERE a.operation = ? AND r.type = 'wwap.operation' LIMIT 1", (now["id"],)) is None:
                tx.execute("UPDATE operations SET state = ? WHERE id = ?", (row["state"], now["id"]))
        self._settle(tx, touched)
        places = [self._row_of(name)["id"] for name in names]
        found = {number: self._get(number) for number in set(places)}
        return tuple(found[number] for number in places)

    def _adopt(self, tx: Transaction, name: str, operation_key: str, record_keeper: str, amount: Money) -> None:
        """Store an acceptance from before the loss in a row of its own. `_place` then says where it belongs."""
        number = tx.execute("INSERT INTO operations (operation_key, record_keeper, created_at, adopted) "
                            "VALUES (?, ?, ?, ?)", (operation_key, record_keeper, self.store._now(),
                                                    _FROM_LIST)).lastrowid
        self._enter(tx, _purchase(number), _units(0, amount.asset), "purchase", record_keeper,
                    self._pool_of(amount.asset, record_keeper))
        tx.execute("INSERT INTO acceptances VALUES (?, ?, NULL, NULL, NULL)", (name, number))

    def _write_listed(self, tx: Transaction, acceptance: str, issuer: str, amount: Money,
                      claim: tuple[str, str, str]) -> None:
        """Note what one party says is open. A list is not a receipt, so it never lowers an amount.

        `claim` is the provider, the key and the record keeper that it names. All that it ever named are kept.
        The issuer is this agent itself for what its own log says.
        """
        row = self.store.row("SELECT * FROM listed WHERE acceptance = ? AND issuer = ?", (acceptance, issuer))
        merged: dict[tuple[str, str, str, tuple[str, int]], int] = {(*claim, amount.asset): amount.amount}
        most = amount.amount
        if row is not None and issuer != self.party:
            for provider, key, keeper, asset, value in self._listed_entries(row):
                entry = provider, key, keeper, asset
                merged[entry] = max(merged.get(entry, 0), value)
                if asset == amount.asset:
                    most = max(most, value)
        stored = [[p, k, rk, a[0], a[1], str(v)] for (p, k, rk, a), v in sorted(merged.items())]
        tx.execute("INSERT INTO listed (acceptance, issuer, still_chargeable, record_keeper) VALUES (?, ?, ?, ?) "
                   "ON CONFLICT DO UPDATE SET still_chargeable = excluded.still_chargeable, "
                   "record_keeper = excluded.record_keeper",
                   (acceptance, issuer, str(most), json.dumps(stored)))

    def _listed_entries(self, row: Any) -> list[tuple[str, str, str, tuple[str, int], int]]:
        text = row["record_keeper"]
        operation = self._row_of(row["acceptance"])
        fallback_asset = self.commitment(_purchase(operation["id"])).set_aside.asset
        if text.startswith("["):
            found = []
            for item in json.loads(text):
                if len(item) == 6:
                    found.append((item[0], item[1], item[2], (item[3], item[4]), int(item[5])))
                else:
                    found.append((item[0], item[1], item[2], fallback_asset, int(row["still_chargeable"])))
            return found
        # An earlier version wrote the record keeper only, or nothing when it was the issuer.
        return [(operation["provider"], operation["operation_key"], text or row["issuer"],
                 fallback_asset, int(row["still_chargeable"]))]

    def _claims_in(self, row: Any) -> set[tuple[str, str, str]]:
        return {(provider, key, keeper) for provider, key, keeper, _, _ in self._listed_entries(row)}

    def _row_of(self, acceptance: str) -> Any:
        return self.store.row("SELECT o.* FROM operations o JOIN acceptances a ON a.operation = o.id "
                              "WHERE a.digest = ?", (acceptance,))

    def _said(self, acceptance: str) -> _Said:
        """What is known about an acceptance: from the own papers or the own log, and else from all others together."""
        paper = self.store.row("SELECT quote, record FROM acceptances WHERE digest = ?", (acceptance,))
        if paper["quote"] is not None:
            offer, accepted = _read(paper["quote"]), _read(paper["record"])
            asset = records.asset_of(accepted["max_total"])
            amount = int(accepted["max_total"]["amount"])
            return _Said(True, (offer["issuer"], accepted["operation_key"]), accepted["operation_key"],
                         frozenset({offer["record_keeper"]}), amount, asset, {asset: {offer["record_keeper"]: amount}})
        rows = self.store.rows("SELECT * FROM listed WHERE acceptance = ?", (acceptance,))
        own = [row for row in rows if row["issuer"] == self.party]
        source = own or rows
        entries = [(row["issuer"], *entry) for row in source for entry in self._listed_entries(row)]
        claims = {(provider, key, keeper) for _, provider, key, keeper, _, _ in entries}
        replied = None if own else self._named_in_replies(acceptance)
        names = {replied} if replied else {(provider, key) for provider, key, _ in claims}
        keepers = frozenset(keeper for *_, keeper in claims)
        by_asset: dict[tuple[str, int], dict[str, int]] = {}
        for keeper in sorted(keepers):
            own_keeper = [(asset, val) for issuer, _, _, rk, asset, val in entries if rk == keeper and issuer == keeper]
            chosen_assets = {asset for asset, _ in own_keeper} if own_keeper else {
                asset for _, _, _, rk, asset, _ in entries if rk == keeper}
            for _, _, _, rk, asset, val in entries:
                if rk == keeper and asset in chosen_assets:
                    bucket = by_asset.setdefault(asset, {})
                    bucket[keeper] = max(bucket.get(keeper, 0), val)
        primary = sorted(by_asset)[0]
        return _Said(bool(own), *names if len(names) == 1 else (None,), min(key for _, key in names),
                     keepers, max(by_asset[primary].values()), primary, by_asset)

    def _place(self, tx: Transaction, acceptance: str, amount: Money | None = None, *,
               working_key: str | None = None, aliases: Sequence[str] = ()) -> int:
        """Put an acceptance from before the loss to the operation that it belongs to, and return that row.

        One key at one provider with one record keeper is one operation. Only one of its acceptances can
        take effect, so the largest amount counts once (WIR-041). The own log and the own papers decide
        where an acceptance belongs. What others say can be false. It joins two purchases only while
        nobody says anything else, and in doubt each counts alone. All of this follows from what is
        stored, and not from the order in which it came.
        """
        touched: set[int] = set()
        keys = self._move(tx, acceptance, amount, touched)
        for name in aliases:
            keys |= self._move(tx, name, amount, touched)
        for key in sorted(keys):
            self._share(tx, key, touched)
        number = self._row_of(acceptance)["id"]
        for name in aliases:
            self._combine_names(tx, acceptance, name)
        self._settle(tx, touched | {number}, working_key=working_key, hinted=number)
        return number

    def _combine_names(self, tx: Transaction, acceptance: str, other: str) -> None:
        """The recovered signed paper proves these two list entries are a single attempt (WIR-013)."""
        if self._row_of(acceptance)["id"] != self._row_of(other)["id"]:
            raise Refused("BINDING_MISMATCH", "The two names refer to different purchases")
        for row in self.store.rows("SELECT * FROM listed WHERE acceptance = ?", (other,)):
            for provider, key, keeper, asset, value in self._listed_entries(row):
                self._write_listed(tx, acceptance, row["issuer"], _units(value, asset), (provider, key, keeper))
        tx.execute("UPDATE replies SET acceptance = ? WHERE acceptance = ?", (acceptance, other))
        tx.execute("DELETE FROM listed WHERE acceptance = ?", (other,))
        tx.execute("DELETE FROM acceptances WHERE digest = ?", (other,))

    def _move(self, tx: Transaction, acceptance: str, amount: Money | None, touched: set[int]) -> set[str]:
        """Take an acceptance away from a name that is not its own. Returns the keys to decide again with `_share`."""
        row, said = self._row_of(acceptance), self._said(acceptance)
        number, before = row["id"], (row["provider"], row["operation_key"])
        asset = self.commitment(_purchase(number)).set_aside.asset
        target_asset = amount.asset if amount is not None else said.asset
        if asset != target_asset:
            asset = target_asset
            number = self._part(tx, acceptance, number, asset, touched)
        if said.name != before:
            if self.store.row("SELECT COUNT(*) AS n FROM acceptances WHERE operation = ?", (number,))["n"] > 1:
                number = self._part(tx, acceptance, number, asset, touched)
            tx.execute("UPDATE operations SET provider = NULL, operation_key = ? WHERE id = ?", (said.key, number))
        return {before[1], said.key}

    def _settle(self, tx: Transaction, touched: set[int], *, working_key: str | None = None,
                hinted: int | None = None) -> None:
        for number in sorted(touched):
            self._note_papers(tx, number)
            self._recount(tx, number, working_key=working_key if number == hinted else None)

    def _share(self, tx: Transaction, operation_key: str, touched: set[int]) -> None:
        """Decide for each provider which acceptances with this key are one operation. All others stand alone."""
        found: dict[str, dict[str, tuple[bool, tuple[frozenset[str], tuple[str, int]]]]] = {}
        for row in self.store.rows("SELECT id FROM operations WHERE operation_key = ? ORDER BY provider IS NULL, id",
                                   (operation_key,)):
            asset = self.commitment(_purchase(row["id"])).set_aside.asset
            for paper in self._papers(row["id"]):
                said = self._said(paper["digest"])
                if said.name is not None:
                    found.setdefault(said.name[0], {})[paper["digest"]] = said.own, (said.keepers, asset)
        for provider, members in found.items():
            self._share_name(tx, provider, members, touched)

    def _share_name(self, tx: Transaction, provider: str,
                    members: Mapping[str, tuple[bool, tuple[frozenset[str], tuple[str, int]]]],
                    touched: set[int]) -> None:
        own = [place for known, place in members.values() if known]
        # Two record keepers cannot share an operation, and nobody knows then which of them has this name.
        sure = own[:1] or {place for _, place in members.values() if len(place[0]) == 1} or \
            [place for _, place in members.values()]
        chosen = next(iter(sure)) if len(sure) == 1 else None
        group = [name for name, (_, place) in members.items() if place == chosen]
        for name in members.keys() - set(group):
            number = self._row_of(name)["id"]
            if self.store.row("SELECT COUNT(*) AS n FROM acceptances WHERE operation = ?", (number,))["n"] > 1:
                self._part(tx, name, number, members[name][1][1], touched)
            else:
                tx.execute("UPDATE operations SET provider = NULL WHERE id = ?", (number,))
        if group:
            known = self._row_of(group[0])["id"]
            for name in group:
                number = self._row_of(name)["id"]
                if number != known:
                    self._join(tx, number, known, touched)
            tx.execute("UPDATE operations SET provider = ? WHERE id = ?", (provider, known))

    def _part(self, tx: Transaction, acceptance: str, operation: int, asset: tuple[str, int],
              touched: set[int]) -> int:
        """Take an acceptance out of an operation that it does not belong to. Returns its new row."""
        number = tx.execute("INSERT INTO operations (operation_key, record_keeper, need, created_at, state, closing, "
                            "written_off, adopted) SELECT operation_key, record_keeper, need, created_at, state, "
                            "closing, written_off, ? FROM operations WHERE id = ?", (_FROM_LIST, operation)).lastrowid
        self._enter(tx, _purchase(number), _units(0, asset), "purchase", None, self._pool_of(asset, None))
        tx.execute("UPDATE acceptances SET operation = ? WHERE digest = ?", (number, acceptance))
        tx.execute("UPDATE offline_payments SET operation = ? WHERE operation = ? AND instr(record, ?) != 0",
                   (number, operation, acceptance.encode()))
        touched.add(number)
        if self.store.row("SELECT 1 FROM acceptances WHERE operation = ? LIMIT 1", (operation,)) is None:
            self._drop(tx, operation, touched)
        else:
            touched.add(operation)
        return number

    def _join(self, tx: Transaction, operation: int, known: int, touched: set[int]) -> None:
        """Put the acceptances of one row to those of another row for the same operation."""
        for table in ("acceptances", "offline_payments"):
            tx.execute(f"UPDATE {table} SET operation = ? WHERE operation = ?", (known, operation))
        tx.execute("UPDATE operations SET state = COALESCE(operations.state, o.state), "
                   "need = COALESCE(operations.need, o.need), closing = MAX(operations.closing, o.closing), "
                   "written_off = MAX(operations.written_off, o.written_off) FROM operations o "
                   "WHERE operations.id = ? AND o.id = ?", (known, operation))
        self._drop(tx, operation, touched)
        touched.add(known)

    def _drop(self, tx: Transaction, operation: int, touched: set[int]) -> None:
        """Delete a row that has no acceptance any more."""
        touched.discard(operation)
        self._sync_extra_assets(tx, operation, {})
        self._put(tx, _purchase(operation), 0, 0)
        tx.execute("DELETE FROM commitments WHERE party = ? AND name = ?", (self.party, _purchase(operation)))
        tx.execute("DELETE FROM operations WHERE id = ?", (operation,))

    def _note_papers(self, tx: Transaction, operation: int) -> None:
        """Note who says what is known about an operation. With all its papers it counts by its own terms."""
        papers = self._papers(operation)
        own = [said for paper in papers for said in (self._said(paper["digest"]),) if said.own]
        if own:
            tx.execute("UPDATE operations SET record_keeper = ? WHERE id = ?", (*own[0].keepers, operation))
        if all(paper["quote"] for paper in papers):
            tx.execute("UPDATE operations SET adopted = 0, service_id = ? WHERE id = ?",
                       (_read(papers[0]["quote"])["service_id"], operation))
        else:
            tx.execute("UPDATE operations SET adopted = ? WHERE id = ?",
                       (_FROM_RECORDS if own else _FROM_LIST, operation))

    def take_papers(self, quote: Mapping[str, Any], acceptance: Mapping[str, Any], *,
                    evidence: identity.Evidence | Mapping[str, Any] | None = None, files: Iterable[bytes] = (),
                    known_extensions: Iterable[str] = ()) -> Operation:
        """Take back the quote and the acceptance of a purchase that came back after a loss (WIR-038).

        The reply to a lookup has both in `with`, the documents in `objects`, and the evidence for
        them. The purchase then counts by its own terms again, whatever others have listed, and
        `papers` shows the rights to its answer. Until a receipt is here, the whole `max_total` is
        set aside, so pass the records of the same reply to `apply` as well.
        Nobody else can make these papers up: the acceptance needs a signature by a key of this
        agent that could spend. The key can have ended since then.
        """
        known_extensions = tuple(known_extensions)
        records.check(quote, "wwap.quote", known_extensions)
        records.check(acceptance, "wwap.acceptance", known_extensions)
        exchange.check_acceptance(quote, acceptance, encoding.parse_time(acceptance["issued_at"]))
        name, *other = exchange._names(acceptance)
        operation = self.for_acceptance(name)
        aliases = [one for one in other if self._row_of(one) is not None]
        if (operation is None and not aliases) or acceptance["caller"] != self.party:
            raise Refused("BINDING_MISMATCH", "These are not the papers of a purchase of this wallet")
        if operation is not None and not operation.adopted and not aliases:
            # The first reply can have come from a party that does not have the documents.
            named = {document["content"]["digest"] for document in quote["terms"]["documents"]}
            for content in files:
                if encoding.raw_digest(content) in named:
                    self.store.keep_file(content)
            return operation
        known = self.store.evidence.known((self.party,)) if evidence is None else self.store.evidence.learn(evidence)
        signer_key = _signer_once(acceptance, known, self.party)
        if signer_key is None:
            raise Refused("SIGNATURE_INVALID", "No key of this agent signed the acceptance")
        with self.store.within() as tx:
            for content in files:
                self.store.keep_file(content)
            if operation is None:
                tx.execute("INSERT INTO acceptances (digest, operation) VALUES (?, ?)",
                           (name, self._row_of(aliases[0])["id"]))
            raw, offer = encoding.canonical(acceptance), encoding.canonical(quote)
            for stored in (name, *aliases):
                tx.execute("UPDATE acceptances SET record = ?, quote = ? WHERE digest = ?", (raw, offer, stored))
            for party in {quote["issuer"], quote["record_keeper"]}:
                self._add_partner(tx, party, -1)  # Perhaps no list has named it, and it has to be asked too (WIR-055)
            # A list can have named another provider, key or record keeper. The signature of this agent says more.
            return self._get(self._place(tx, name, Money.from_record(acceptance["max_total"]),
                                         working_key=signer_key, aliases=aliases))

    def set_aside_again(self, name: str, amount: Money, *, kind: str, record_keeper: str | None = None,
                        from_balance: bool = True) -> Commitment:
        """Set aside what was promised before a loss, such as a pledge that `Listed.other` shows.

        The promise stands, so neither a limit nor the balance can stop it. The same name again
        changes nothing. `from_balance` is that of `set_aside`.
        """
        if not self.store.losses:
            raise StoreError("This store has lost no records.", "Use set_aside, which asks for the limits.")
        with self.store.within() as tx:
            earlier = self._row(name)
            if earlier is not None:
                return _commitment(earlier)
            pool = self._pool_of(amount.asset, record_keeper) if from_balance else _PROMISE
            return self._enter(tx, name, amount, kind, record_keeper, pool)

    def _keepers_named(self, operation: Any) -> frozenset[str]:
        """Who keeps the payment record of an operation without a quote. More than one: the lists do not agree."""
        if operation["adopted"] != _FROM_LIST:
            return frozenset({operation["record_keeper"]})
        return frozenset().union(*(self._said(paper["digest"]).keepers for paper in self._papers(operation["id"])))

    def _most_said(self, operation: int) -> int:
        """The largest amount of its acceptances (WIR-041)."""
        return max(self._said(paper["digest"]).amount for paper in self._papers(operation))

    def _listed(self, operation: int) -> list[Any]:
        return self.store.rows("SELECT l.* FROM listed l JOIN acceptances a ON a.digest = l.acceptance "
                               "WHERE a.operation = ?", (operation,))

    def _check_adopted(self, operation: Any, record: Mapping[str, Any]) -> None:
        """What can be compared for an operation whose quote is lost."""
        said, caller = self._said(record["acceptance_digest"]), record.get("caller") or record["audience"]
        provider, key = said.name if said.own else (operation["provider"], record["operation_key"])
        # A list can name a false provider and a false key. A receipt still counts, because its issuer keeps the record.
        if caller != self.party or key != record["operation_key"] or \
                said.own and record.get("provider", provider) != provider:
            raise Refused("BINDING_MISMATCH", "The record names another operation")
        allowed = {"wwap.receipt": said.keepers, "wwap.answer": {provider}}.get(
            record["type"], said.keepers | {provider})
        if record["issuer"] not in allowed:
            raise Refused("BINDING_MISMATCH", "This party neither sold this nor keeps its payment record")

    def _count_adopted_by_asset(
            self, operation: Any, replies: Sequence[Mapping[str, Any]]
    ) -> tuple[dict[tuple[str, int], tuple[int, int, int]], bool, str | None]:
        """Per-asset (held, spent, most), whether all keepers settled, and the unique record keeper."""
        keepers = self._keepers_named(operation)
        per_asset_keepers: dict[tuple[str, int], dict[str, int]] = {}
        for paper in self._papers(operation["id"]):
            for asset, bucket in self._said(paper["digest"]).by_asset.items():
                dest = per_asset_keepers.setdefault(asset, {})
                for keeper, val in bucket.items():
                    if keeper in keepers:
                        dest[keeper] = max(dest.get(keeper, 0), val)
        # A receipt of a keeper shows that keeper's real asset when only another party had listed a different one.
        for keeper in sorted(keepers):
            own_receipts = [r for r in replies if r["issuer"] == keeper and r["type"] == "wwap.receipt"]
            if own_receipts:
                receipt_asset = records.asset_of(own_receipts[0]["charged"])
                for asset in list(per_asset_keepers):
                    if asset != receipt_asset and keeper in per_asset_keepers[asset]:
                        del per_asset_keepers[asset][keeper]
                        if not per_asset_keepers[asset]:
                            del per_asset_keepers[asset]
                per_asset_keepers.setdefault(receipt_asset, {}).setdefault(keeper, 0)
        results: dict[tuple[str, int], tuple[int, int, int]] = {}
        all_done = True
        for asset, bucket in sorted(per_asset_keepers.items()):
            most = max(bucket.values())
            counts = []
            for keeper in sorted(bucket):
                own = [record for record in replies if record["issuer"] == keeper
                       and (record["type"] != "wwap.receipt" or records.asset_of(record["charged"]) == asset)]
                counts.append(_count_replies(own, most))
                if pair := _charge_after_refusal(own):
                    self._report(keeper, pair[1]["acceptance_digest"], *pair)
            spent = max(spent for _, spent in counts)
            held = max(map(sum, counts)) - spent
            results[asset] = held, spent, max(held + spent, most)
            if any(h for h, _ in counts):
                all_done = False
        return results, all_done, next(iter(keepers)) if len(keepers) == 1 else None

    def finish_recovery(self, *, except_for: Iterable[str] = ()) -> None:
        """Allow purchases again. Everyone who can still charge has said what is open.

        Learn the present evidence of this agent first. A list shows which purchases are finished,
        but not what they have cost. The owner therefore sets the limits again, and a new working
        key is better than one whose total is not known.
        `except_for` names partners that never answered. Something can still be open there, so
        name them only when the owner accepts that both purchases can succeed.
        An older copy does not list the partners that came after it. Add them first.
        """
        silent = sorted(set(self.partners_to_ask()) - set(except_for))
        if silent:
            raise RecoverFirst(f"{len(silent)} partners have not said what is still open there.",
                               "Ask each of them for its list of open operations: " + ", ".join(silent))
        if self.store.evidence.state(self.party) is not None:
            # The keys of this agent are its own knowledge, so nobody else has to confirm them.
            self.store.evidence.confirm(self.party)
        self.store.finish_rebuild(BUYING)


def _purchase(operation: int) -> str:
    return f"purchase:{operation}"


def _payment(digest: str) -> str:
    return f"payment:{digest}"


def _allowance(digest: str) -> str:
    return f"allowance:{digest}"


def _accept(acceptance: str, recipient: str) -> str:
    return f"accept:{acceptance}:{recipient}"


def _require_in(send: Sending, name: str) -> None:
    """Every message has the form of its operation, and contains this record with its signatures."""
    for _, operation, body in send:
        bodies.check_request(operation, body)
        if not any(encoding.digest(record) == name and record.get("signatures")
                   for record in (body["record"], *body["with"])):
            raise ValueError("A message does not contain the record that is being stored")


def _require_one(send: Sending, recipient: str, name: str) -> None:
    if [message[0] for message in send] != [recipient]:
        raise ValueError("There is one message, and it goes to the record keeper")
    _require_in(send, name)


def _paid_offline(row: Any) -> Money | None:
    """What the provider gets under an allowance, after the record keeper has confirmed that it was in time."""
    amount = Money.from_record(_read(row["record"])["amount"])
    if row["settled"] is not None:
        return _units(_read(row["settled"])["paid"], amount.asset)
    return amount if _in_time(row) else None


def _in_time(row: Any) -> bool:
    """Whether the record keeper took this payment before `present_by`. The settlement pays nothing for a late one."""
    if row["settled"] is not None:
        settled = _read(row["settled"])
        return settled["paid"] != "0" or (
            encoding.parse_time(settled["presented_at"]) < encoding.parse_time(settled["present_by"])
            and int(settled["total"]) >= int(_read(row["record"])["amount"]["amount"]))
    shown = row["presented"] and _read(row["presented"])
    return bool(shown) and encoding.parse_time(shown["presented_at"]) < encoding.parse_time(shown["present_by"])


def _read(raw: bytes) -> dict[str, Any]:
    return encoding.parse(raw)


def _compare_receipts(receipt: Mapping[str, Any], others: Sequence[Mapping[str, Any]]) -> None:
    """Use the same lines as the balance calculation. Reject only this reply here."""
    errors = {}
    lines = exchange._receipt_lines(list(enumerate([*others, receipt])), errors, [])
    if len(others) in errors:
        raise errors[len(others)]
    for first, second in exchange._same_revision(lines):
        if first is receipt or second is receipt:
            raise Contradiction("BINDING_MISMATCH", "Two different receipts have one revision", (first, second))


def _count_replies(replies: Sequence[Mapping[str, Any]], listed: int) -> tuple[int, int]:
    """Held and spent after the records of one record keeper, by the rule of WIR-041."""
    last = _newest_receipts([record for record in replies if record["type"] == "wwap.receipt"])
    refused = any(record["type"] == "wwap.operation" and record["state"] == "refused" for record in replies)
    if refused and not any(int(record["charged"]["amount"]) for record in last):
        return 0, 0
    receipt = _counting_receipt(replies)
    return _left_of(receipt) if receipt else (listed, 0)


def _left_of(receipt: Mapping[str, Any]) -> tuple[int, int]:
    """Held and spent after this receipt."""
    return (int(receipt["still_chargeable"]["amount"]),
            int(receipt["charged"]["amount"]) - int(receipt["returned"]["amount"]))


def _counting_receipt(replies: Iterable[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    """The receipt that applies: the newest one, and after a contradiction the one that frees less (WIR-041)."""
    last = _newest_receipts(record for record in replies if record["type"] == "wwap.receipt")
    return max(last, key=lambda receipt: (sum(_left_of(receipt)), _left_of(receipt)[1]), default=None)


def _charge_after_refusal(replies: Sequence[Mapping[str, Any]]) -> tuple[Mapping[str, Any], Mapping[str, Any]] | None:
    """A refusal and a charge by one record keeper for one operation. Both together prove its fault (WIR-041)."""
    refusals = [record for record in replies if record["type"] == "wwap.operation" and record["state"] == "refused"]
    charges = [record for record in _newest_receipts(record for record in replies if record["type"] == "wwap.receipt")
               if int(record["charged"]["amount"])]
    return (refusals[0], charges[0]) if refusals and charges else None


def _newest_receipts(receipts: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The newest receipt of each line. There is more than one line only when the issuer contradicted itself."""
    return exchange.newest_receipts(receipts)


def _signer_once(record: Mapping[str, Any], known: identity.Known, name: str) -> str | None:
    """The working key that signed the record, '' for identity keys, or None when none could spend."""
    for item in known.state(name).records:
        try:
            identity.check_signatures(record, item["keys"], item["threshold"])
        except Refused:
            continue
        return ""
    for item in known.delegations:
        if item["identity"] == name and "spend" in item["purposes"]:
            try:
                identity.check_signatures(record, [item["key"]], 1)
            except Refused:
                continue
            return item["key"]["key_id"]
    return None


def _still_needed(own: identity.Known, now: datetime) -> list[dict[str, Any]]:
    """The revocations that a partner has to apply: those that can still stop a working key."""
    ends = {item["delegation_id"]: encoding.parse_time(item["expires_at"]) for item in own.delegations}
    return [item for item in own.revocations if any(ends.get(name, now) >= now for name in item["delegation_ids"])]
