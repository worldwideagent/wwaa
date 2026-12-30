"""Posting rules for one keeper and asset (WIR-022, TRD-024–026, 042, 050).

The keeper verifies signed records, resolves their digests and checks their
authority before applying a step. Serialize steps in the same transaction as
the signed replies, revisions of receipts, open debts and the clock notes.
Persist `to_dict()` on success. Discard a failed transaction. No method sends
money or contacts a bank.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping

from . import trade
from .encoding import digest, format_time, parse_time
from .errors import Refused
from .exchange import _after_pause
from .identity import Delegation
from .records import asset_of, require

Record = Mapping[str, Any]
OUTSIDE_WAIT = timedelta(days=10)


def _bound(ok: bool, why: str) -> None:
    require(ok, "BINDING_MISMATCH", why)


def _parts(payees: list[Record], price: int, amounts: Iterable[str] | None) -> list[int]:
    maxima = [int(person["amount"]) for person in payees]
    values = maxima if amounts is None else [int(v) for v in amounts]
    _bound(sum(maxima) == price and len(values) == len(maxima)
           and all(0 <= n <= maximum for n, maximum in zip(values, maxima)),
           "The charge must fit every quoted payee")
    return values


def _remember(row: dict, key: Delegation | None) -> None:
    # Later signatures on the same record count too, without a second debit.
    if key is not None and key.key_id not in row["keys"]:
        row["keys"].append(key.key_id)


@dataclass(frozen=True)
class Purchase:
    """Facts from a verified acceptance and its matching quote, without any new wire record."""
    acceptance: str
    caller: str
    provider: str
    record_keeper: str
    quote: str
    operation_key: str
    price: Record
    payees: list[Record]

    @classmethod
    def from_records(cls, quote: Record, acceptance: Record) -> "Purchase":
        _bound(acceptance["quote_digest"] == digest(quote) and acceptance["caller"] == quote["caller"]
               and acceptance["audience"] == quote["issuer"], "The acceptance is for another quote")
        return cls(digest(acceptance), acceptance["caller"], quote["issuer"], quote["record_keeper"],
                   acceptance["quote_digest"], acceptance["operation_key"], quote["price"], quote["terms"]["payees"])


@dataclass
class Accounts:
    """Free amounts and commitments, in integer units. Index verified inputs by digest."""
    keeper: str
    asset_id: str
    exponent: int
    free: dict[str, int] = field(default_factory=dict)
    owes: dict[str, int] = field(default_factory=dict)
    payments: dict[str, dict] = field(default_factory=dict)
    purchases: dict[str, dict] = field(default_factory=dict)
    allowances: dict[str, dict] = field(default_factory=dict)
    presentations: dict[str, dict] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Record) -> "Accounts":
        return cls(**deepcopy(dict(data)))

    def _amount(self, money: Record) -> int:
        require(asset_of(money) == (self.asset_id, self.exponent), "ASSET_MISMATCH", "Another asset")
        amount = int(money["amount"])
        require(amount >= 0, "MALFORMED", "A posting cannot have a negative amount")
        return amount

    def _take(self, owner: str, amount: int) -> None:
        require(0 <= amount <= self.free.get(owner, 0), "FUNDS_NOT_AVAILABLE", "Not enough free money")
        self.free[owner] = self.free.get(owner, 0) - amount

    def _give(self, owner: str, amount: int) -> None:
        if amount:
            self.free[owner] = self.free.get(owner, 0) + amount

    def taken_back(self, account: str, amount: Record) -> None:
        """Apply a new, verified outside reversal to free money only (WIR-059)."""
        value = self._amount(amount)
        debit = min(self.free.get(account, 0), value)
        self._take(account, debit)
        if value > debit:
            self.owes[account] = self.owes.get(account, 0) + value - debit

    def used(self, owner: str, key: Delegation | None) -> int:
        """What this keeper has committed under one key, net of returns and same-key allowances."""
        if key is None:
            return 0
        name = key.key_id
        total = sum(p["amount"] for p in self.payments.values()
                    if p["owner"] == owner and name in p["keys"] and p["result"] != "refused")
        total += sum(a["committed"] for a in self.allowances.values()
                     if a["owner"] == owner and name in a["keys"])
        for p in self.purchases.values():
            if p["caller"] != owner or name not in p["keys"] or p["status"] == "refused":
                continue
            source = self.allowances.get(p["allowance"])
            if not source or name not in source["keys"]:
                total += p["amount"] - p["returned"]
        return total

    # An ordinary payment ends now. A payment out stays pending until the
    # keeper knows the result, or ten days past expiry, whichever comes first.
    def pay(self, at: datetime, payment: Record, *, pays: trade.Payable | None = None,
            delegation: Delegation | None = None, refund_of: str | None = None) -> str | None:
        owner, name = payment["issuer"], digest(payment)
        _bound(payment["record_keeper"] == self.keeper, "The payment names another keeper")
        for old_name, old in self.payments.items():
            if (old["owner"], old["id"]) == (owner, payment["payment_id"]):
                require(old_name == name, "OPERATION_KEY_CONFLICT", "This payment name was already used")
                self.expire(at)
                _remember(old, delegation)
                return old["result"]
        value = self._amount(payment["amount"])
        result = trade.decide_payment(payment, record_keeper=self.keeper, at=at, free=self.free.get(owner, 0),
                                      pays=pays, delegation=delegation, used=self.used(owner, delegation))
        if result != "refused":
            if refund_of is not None:
                p = self.purchases.get(refund_of)
                _bound(result == "booked" and p is not None and payment["for"] is not None and p["status"] == "charged"
                       and (owner, payment["payee"]) == (p["provider"], p["caller"])
                       and value <= p["amount"] - p["returned"], "The return does not fit the purchase")
                p["returned"] += value
                p["revision"] += 1
            self._take(owner, value)
            if result == "booked":
                self._give(payment["payee"], value)
        row = {"owner": owner, "id": payment["payment_id"], "amount": value, "keys": [],
               "expires": payment["expires_at"], "result": result, "at": format_time(at)}
        _remember(row, delegation)
        self.payments[name] = row
        return result

    def _pending(self, name: str, at: datetime) -> dict:
        self.expire(at)
        item = self.payments.get(name)
        require(item is not None and item["result"] is None, "NOT_CURRENT", "No pending payment out")
        return item

    def sent(self, at: datetime, paper: Record) -> str:
        """A verified paid-out statement arrived, possibly after the order expired."""
        item = self._pending(paper["for"], at)
        _bound(paper["account"] == item["owner"] and self._amount(paper["amount"]) == item["amount"],
               "What left differs from the order")
        item.update(result="booked", at=format_time(at))
        return "booked"

    def not_sent(self, at: datetime, payment: str) -> str:
        item = self._pending(payment, at)
        self._give(item["owner"], item["amount"])
        item.update(result="refused", at=format_time(at))
        return "refused"

    def expire(self, at: datetime) -> list[str]:
        """Return the digests that need a final refusal in this transaction."""
        ended = []
        for name, item in self.payments.items():
            if item["result"] is None and at - parse_time(item["expires"]) >= OUTSIDE_WAIT:
                self._give(item["owner"], item["amount"])
                item.update(result="refused", at=format_time(at))
                ended.append(name)
        return ended

    def _check_purchase(self, at: datetime, purchase: Purchase, key: Delegation | None,
                        allowance: str | None = None) -> None:
        for item in self.purchases.values():
            if item["acceptance"] == purchase.acceptance:
                continue
            same_operation = (item["caller"], item["provider"], item["operation_key"]) == (
                purchase.caller, purchase.provider, purchase.operation_key)
            if same_operation and item["status"] == "refused":
                raise Refused("NOT_AUTHORIZED", "This operation was closed")
            require(not same_operation and (item["quote"] != purchase.quote or item["status"] == "refused"),
                    "OPERATION_KEY_CONFLICT", "The quote or operation already has an acceptance")
        if key is None:
            return
        current = tuple(r for r in key.records if "spend" in r["purposes"] and
                        ("expires_at" not in r or at < parse_time(r["expires_at"])))
        require(bool(current), "NOT_AUTHORIZED", "This key cannot spend now")
        key = Delegation(key.identity, key.key_id, current)
        key.check_amount(purchase.price, self.keeper)
        if allowance is None or key.key_id not in self.allowances[allowance]["keys"]:
            key.check_total(purchase.price, self.keeper, self.used(purchase.caller, key))

    def reserve(self, at: datetime, purchase: Purchase, delegation: Delegation | None = None) -> str:
        _bound(purchase.record_keeper == self.keeper, "The quote names another keeper")
        prior = self.purchases.get(purchase.acceptance)
        if prior:
            _bound(all(prior[k] == v for k, v in asdict(purchase).items()),
                   "A digest must identify the same purchase")
            _remember(prior, delegation)
            return prior["status"]
        amount = self._amount(purchase.price)
        self._check_purchase(at, purchase, delegation)
        self._take(purchase.caller, amount)
        row = {**asdict(purchase), "amount": amount, "returned": 0,
               "keys": [], "status": "set-aside", "allowance": None, "revision": 1}
        _remember(row, delegation)
        self.purchases[purchase.acceptance] = row
        return "set-aside"

    def close(self, acceptance: str) -> str:
        item = self.purchases[acceptance]
        if item["status"] == "set-aside":
            self._give(item["caller"], item["amount"])
            item["status"] = "refused"
            item["revision"] += 1
        return item["status"]

    def charge(self, acceptance: str, amounts: Iterable[str] | None = None) -> str:
        item = self.purchases[acceptance]
        if item["status"] != "set-aside":
            return item["status"]
        parts = _parts(item["payees"], item["amount"], amounts)
        self._credit(item, parts)
        return "charged"

    def _credit(self, item: dict, parts: list[int]) -> None:
        charged = sum(parts)
        if item["allowance"] is None:
            self._give(item["caller"], item["amount"] - charged)
        else:
            self.allowances[item["allowance"]]["left"] -= charged
        for part, value in zip(item["payees"], parts):
            self._give(part["identity"], value)
        item.update(amount=charged, status="charged", paid=parts, revision=item["revision"] + 1)

    # An allowance holds its full ceiling. An immediate charge uses only
    # the amount actually charged. Other presentations share the remainder.
    def allow(self, at: datetime, allowance: Record, signers: Mapping[str, Delegation | None]) -> str:
        owner, name = allowance["owner"], digest(allowance)
        key = signers.get(owner)
        if name in self.allowances:
            _remember(self.allowances[name], key)
            return "signed"
        value = self._amount(allowance["ceiling"])
        trade.accept_allowance(allowance, signers, at=at, record_keeper=self.keeper,
                               free=self.free.get(owner, 0), used=self.used(owner, key))
        self._take(owner, value)
        row = {"owner": owner, "payee": allowance["payee"], "by": allowance["present_by"],
               "overflow": allowance["overflow"], "left": value, "committed": value, "keys": [],
               "hour": None, "settled": False}
        _remember(row, key)
        self.allowances[name] = row
        return "signed"

    def pause(self, begins: datetime, at: datetime) -> None:
        """Apply one pair of keeper notes to still open presentation times before settlement."""
        for row in self.allowances.values():
            if row["settled"]:
                continue
            hour = parse_time(row["hour"]) if row["hour"] else None
            by, hour = _after_pause(parse_time(row["by"]), begins, at, hour)
            row.update(by=format_time(by), hour=format_time(hour) if hour else None)

    def _offline_charge(self, at: datetime, name: str, value: int, payee: str, purchase: Purchase,
                        key: Delegation | None, amounts: Iterable[str] | None) -> str:
        source = self.allowances[name]
        _bound(purchase.record_keeper == self.keeper and source["owner"] == purchase.caller
               and source["payee"] == purchase.provider == payee
               and self._amount(purchase.price) == value <= source["left"],
               "The payment must cover the purchase at the same keeper, caller and provider")
        parts = _parts(purchase.payees, value, amounts)
        earlier = self.purchases.get(purchase.acceptance)
        if earlier is not None:
            _bound(earlier["status"] != "charged", "This purchase was already charged")
            if earlier["status"] == "refused":
                return "presented"
            _bound(all(earlier[k] == v for k, v in asdict(purchase).items()),
                   "The acceptance must identify the reserved purchase")
            self._give(purchase.caller, value)
            row = earlier
        else:
            row = {**asdict(purchase), "amount": value, "returned": 0, "keys": [],
                   "status": "set-aside", "allowance": name, "revision": 0}
            try:
                self._check_purchase(at, purchase, key, name)
            except Refused as error:
                if error.code not in ("NOT_AUTHORIZED", "OPERATION_KEY_CONFLICT"):
                    raise
                # The provider can rely on the offline payment. Keep a refusal
                # for this acceptance so it can never acquire a second charge.
                row["status"] = "refused"
            self.purchases[purchase.acceptance] = row
        _remember(row, key)
        if row["status"] == "refused":
            return "presented"
        row["allowance"] = name
        self._credit(row, parts)
        return "charged"

    def present(self, at: datetime, payment: Record, *, purchase: Purchase | None = None,
                debt: trade.Payable | None = None, delegation: Delegation | None = None,
                amounts: Iterable[str] | None = None) -> str:
        """Post a verified offline payment after `check_offline_payment` (TRD-026).

        Resolve `pays` before calling. For an obligation pass its open part at
        handover, including earlier reductions. For an acceptance pass the
        verified purchase and amounts of its signed answer, if any.
        """
        label, name = digest(payment), payment["allowance_digest"]
        if label in self.presentations:
            return self.presentations[label]["result"]
        source = self.allowances.get(name)
        _bound(source is not None, "The allowance is missing")
        value, payee, target = self._amount(payment["amount"]), payment["payee"], payment["pays"]
        _bound(source["payee"] in (None, payee), "The allowance names another payee")
        _bound((target is None and purchase is None and debt is None)
               or (target is not None and (purchase is None) != (debt is None)),
               "The named acceptance or obligation is missing")
        if purchase is not None:
            _bound(target == purchase.acceptance, "The payment names another acceptance")
        if debt is not None:
            _bound(debt.debtor == source["owner"] and debt.creditor == payee
                   and (debt.asset_id, debt.exponent) == (self.asset_id, self.exponent)
                   and value <= debt.open, "The payment does not fit the debt at handover")
        result, paid = "presented", None
        if source["settled"] or at >= parse_time(source["by"]):
            result, paid = "late", 0
        elif purchase is not None:
            result = self._offline_charge(at, name, value, payee, purchase, delegation, amounts)
            if result == "charged":
                paid = self.purchases[target]["amount"]
        self.presentations[label] = {"allowance": name, "payee": payee, "amount": value, "result": result,
                                     "paid": paid, "debt": target if debt is not None else None,
                                     "issued": payment["issued_at"], "at": format_time(at),
                                     "sequence": int(payment["sequence"])}
        return result

    def paid_on_debt(self, name: str, through: datetime | None = None) -> int:
        """Count the whole amount until settlement and the actual payment afterwards (TRD-019)."""
        total = 0
        for p in self.presentations.values():
            if p["debt"] != name or through is not None and parse_time(p["issued"]) > through:
                continue
            pending = p["paid"] is None or (through and "settled_at" in p and parse_time(p["settled_at"]) > through)
            total += p["amount"] if pending else p["paid"]
        return total

    def settle(self, at: datetime) -> dict[str, trade.AllowanceSettlement]:
        """Settle each due allowance once. Keep the inputs for final signed statements."""
        done = {}
        for name, row in self.allowances.items():
            by = parse_time(row["by"])
            if row["settled"] or at < by:
                continue
            first = {label: p for label, p in self.presentations.items() if p["allowance"] == name}
            payments = [trade.Presented(label, p["sequence"], p["amount"], parse_time(p["at"]),
                                        p["paid"] if p["result"] == "charged" else None)
                        for label, p in first.items()]
            allocation = trade.settle_allowance(row["committed"], row["overflow"], by, payments)
            for label, amount in allocation.paid.items():
                p = first[label]
                if p["result"] == "presented":
                    p.update(paid=amount, settled_at=format_time(at))
                    self._give(p["payee"], amount)
            self._give(row["owner"], allocation.returned)
            row.update(settled=True, left=0, committed=row["committed"] - allocation.returned)
            done[name] = allocation
        return done

    def open_amounts(self, owner: str) -> dict[str, int]:
        """Other commitments on WIR-055, after the keeper has processed due dates."""
        other = {name: row["amount"] for name, row in self.payments.items()
                 if row["result"] is None and row["owner"] == owner}
        other.update({name: row["left"] for name, row in self.allowances.items()
                      if row["owner"] == owner and not row["settled"]})
        return other
