"""Private replay of shared budgets in order of recording (MKT-026 to 030, 038)."""

from collections.abc import Iterable
from copy import deepcopy
from dataclasses import dataclass
from datetime import timedelta

from .. import trade
from ..data.schema import strictly_sorted
from ..encoding import format_time, parse_time
from ..records import Record, asset_of, counter, require, seconds_between
from .calls import bind, form
from .evidence import PPM


def _budget(data: Record) -> None:
    form(strictly_sorted([x["identity"] for x in data["members"]]), "members")
    form(all(int(x["weight"]) > 0 for x in data["members"]), "weight")
    for key in ("tests", "judges"):
        form(strictly_sorted(data.get(key, [])), key)
    total = int(data["per_period"]["amount"]) * data["periods"]
    form(total > 0, "per_period")
    counter(total)


def _account(account: Record) -> None:
    used = int(account["used"])
    bind(int(account["allotted"]) == used + int(account["lapsed"]) + int(account["left"]), "allotted")
    payment = account["purchase"]
    if payment is not None:
        bind(account["member"] is not None, "purchase in whole account")
        amount = int(payment["amount"])
        form(amount > 0, "purchase amount")
        bind(0 <= amount - int(payment["returned"]) <= used, "purchase or returned")


def shares(budget: Record, period: int) -> dict[str, int]:
    """Rotate ties before applying the same largest-remainder split as Trade."""
    amount = int(budget["per_period"]["amount"])
    members = budget["members"]
    weights = [int(m["weight"]) for m in members]
    total = sum(weights)
    left = amount - sum(w * amount // total for w in weights)
    start = period * left % len(members)
    amounts = trade.split(amount, weights[start:] + weights[:start])
    return {person["identity"]: share for person, share in zip(members[start:] + members[:start], amounts)}


def _judged(judges: Iterable[str], member: str, order: Record | None) -> bool:
    if not order:
        return False
    speakers = {s["event_by"] for s in order["slices"]}
    if not speakers <= set(judges) - {member}:
        return False
    if order["arbiter"] is not None and order["arbiter"] not in set(judges) - speakers:
        return False
    return order["if_undecided"] == "caller" and all(
        s["if_silent"] == "return" and s["payee"] not in speakers | {member} for s in order["slices"]
    )


@dataclass
class _Use:
    member: str
    provider: str
    price: int
    amount: int
    portions: list[tuple[int, int]]
    returned: int = 0
    decisions: int = 0
    restored: int = 0


class Budget:
    """Replay verified events for one budget. Never publish a member's account or remaining balance.

    Supply events in time order. Persist the request, outcome and purchase
    reservation together, and check for a previous use across all budgets.
    This class does not reserve money or verify signatures.
    """

    def __init__(self, terms: Record):
        _budget(terms)
        self.terms = deepcopy(terms)
        self.start = terms["starts_at"]
        self.periods = terms["periods"]
        self.carry = terms["carry_periods"]
        self.seconds = terms["period_seconds"]
        self.total = int(terms["per_period"]["amount"]) * self.periods
        self.first = 0
        self.started = 0
        self.unspent: dict[int, dict[str, int]] = {}
        self.purchases: dict[str, _Use] = {}
        self.allotted = {p["identity"]: 0 for p in terms["members"]}
        self.used = dict.fromkeys(self.allotted, 0)
        self.final: Record | None = None
        self._last: str | None = None

    def advance(self, at: str) -> None:
        bind(self._last is None or self._last <= at, "budget time moved backwards")
        self._last = at
        now = seconds_between(self.start, at) // self.seconds
        while self.started <= now and self.started < self.periods:
            row = shares(self.terms, self.started)
            for who, value in row.items():
                self.allotted[who] += value
            self.unspent[self.started] = row
            self.started += 1
        while self.first < self.started and self.first + self.carry < now:
            del self.unspent[self.first]
            self.first += 1
        if self.final is None and self.started == self.periods and not self.unspent:
            self.final = self._hold()

    def withdraw(self, at: str) -> None:
        self.advance(at)
        self.periods = self.started
        self.advance(at)

    def _left(self, member: str) -> int:
        return sum(period[member] for period in self.unspent.values())

    def use(
        self,
        at: str,
        purchase: str,
        member: str,
        caller: str,
        provider: str,
        price: Record,
        amount: int,
        *,
        set_aside: bool = False,
        ready: bool = True,
        test: str | None = None,
        order: Record | None = None,
        used_elsewhere: bool = False,
    ) -> None:
        """A purchase identifies one acceptance. The first fault in MKT-028 decides."""
        self.advance(at)
        require(member in self.used and member == caller and member != provider, "NOT_AUTHORIZED", "member")
        previous = self.purchases.get(purchase)
        if previous is not None and (previous.member, previous.amount) == (member, amount):
            return
        require(previous is None and not used_elsewhere, "OPERATION_KEY_CONFLICT", "another use")
        require(self.started > 0 and not set_aside, "NOT_CURRENT", "period or already reserved")
        require(asset_of(price) == asset_of(self.terms["per_period"]), "ASSET_MISMATCH", "price")
        cost = int(price["amount"])
        bind(0 < amount <= cost * self.terms["pays_ppm"] // PPM, "pays_ppm")
        if "tests" in self.terms:
            bind(test in self.terms["tests"], "test")
        if "judges" in self.terms:
            bind(_judged(self.terms["judges"], member, order), "judges")
        require(ready, "NOT_AVAILABLE", "provider")
        require(amount <= self._left(member), "FUNDS_NOT_AVAILABLE", "member balance")

        remaining = amount
        parts = []
        for q, balances in self.unspent.items():
            value = min(balances[member], remaining)
            if value:
                balances[member] -= value
                parts.append((q, value))
                remaining -= value
            if not remaining:
                break
        self.purchases[purchase] = _Use(member, provider, cost, amount, parts)
        self.used[member] += amount

    def check_settlement(self, purchase: str, to_payee: int | None) -> None:
        require(
            purchase not in self.purchases or "judges" not in self.terms or not to_payee,
            "NOT_AUTHORIZED",
            "settlement",
        )

    def credit(self, at: str, purchase: str, *, returned_in_total: int | None = None, decision: int = 0) -> None:
        """Supply the total returned so far and only newly verified decision payments."""
        self.advance(at)
        bind(purchase in self.purchases, "unknown purchase")
        bind(decision >= 0, "decision")
        payment = self.purchases[purchase]
        if returned_in_total is not None:
            bind(payment.returned <= returned_in_total <= payment.price, "returned")
            payment.returned = returned_in_total
        payment.decisions += decision
        total = min(payment.price, payment.returned + payment.decisions)
        restored = total * payment.amount // payment.price
        remaining = restored - payment.restored
        self.used[payment.member] -= remaining
        payment.restored = restored
        while remaining:
            period, value = payment.portions.pop()
            back = min(value, remaining)
            if period in self.unspent:
                self.unspent[period][payment.member] += back
            if value > back:
                payment.portions.append((period, value - back))
            remaining -= back

    def account(self, member: str | None = None) -> Record:
        """Only the whole account is public. An account can change after the hold is final."""
        if member is None:
            allot, used = sum(self.allotted.values()), sum(self.used.values())
            left = sum(sum(row.values()) for row in self.unspent.values())
        else:
            require(member in self.allotted, "NOT_AUTHORIZED", "member")
            allot, used, left = self.allotted[member], self.used[member], self._left(member)
        return {
            "periods_started": self.started,
            "allotted": str(allot),
            "used": str(used),
            "lapsed": str(allot - used - left),
            "left": str(left),
        }

    def _hold(self) -> Record:
        account = self.account()
        released = int(account["used"])
        held = int(account["left"]) + (self.periods - self.started) * int(self.terms["per_period"]["amount"])
        end = parse_time(self.start) + timedelta(seconds=self.seconds * (self.periods + self.carry))
        closed = self.periods == self.started and not self.unspent
        return {
            "slice_id": "all",
            "state": "final" if closed else "waiting",
            "result": ("met" if released else "not-met") if closed else None,
            "until": None if closed else format_time(end),
            "held": str(held),
            "released": str(released),
            "returned": str(self.total - held - released),
        }

    def slice(self) -> Record:
        return dict(self.final) if self.final else self._hold()
