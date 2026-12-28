"""A single owner's outside balance in one asset, without a book (WIR-055, 059).

Use verified records for the same account, asset and keeper. All amounts
are integers in the asset's smallest unit. Apply changes in the caller's
transaction. A purchase never acquires a reversal date from a deposit.
"""
from dataclasses import dataclass
from datetime import datetime

from .records import require


@dataclass
class _Deposit:
    amount: int
    until: datetime | None
    remaining: int
    waiting: int

    def reversible(self, at: datetime) -> bool:
        return self.until is None or at < self.until


def _amount(n: int, minimum: int = 1) -> None:
    if type(n) is not int or n < minimum:
        raise ValueError(f"Expected an integer of at least {minimum} units")


class OutsideBalance:
    """Money available now, deposits still waiting, debt of the owner and loss of the keeper."""

    def __init__(self, free: int = 0):
        _amount(free, 0)
        self.free, self.lost = free, 0
        self._payments: dict[str, _Deposit] = {}
        self._returns: dict[str, tuple[str, str, int]] = {}
        self._debts: dict[str, int] = {}

    @property
    def waits(self) -> int:
        return sum(payment.waiting for payment in self._payments.values())

    @property
    def owes(self) -> int:
        return sum(self._debts.values())

    def pay_in(self, digest: str, amount: int, reversible_until: datetime | None, *, wait: bool) -> None:
        """Enter a paid-in record once. None means that a return has no time limit."""
        _amount(amount)
        if digest in self._payments:
            paid = self._payments[digest]
            require((paid.amount, paid.until) == (amount, reversible_until),
                    "BINDING_MISMATCH", "Payment does not match the original deposit")
            return
        self._payments[digest] = _Deposit(amount, reversible_until, amount, amount if wait else 0)
        if not wait:
            self.free += amount

    def _payment(self, digest: str) -> _Deposit:
        require(digest in self._payments, "BINDING_MISMATCH", "Unknown outside payment")
        return self._payments[digest]

    def let_use(self, digest: str) -> None:
        """Make what still waits available. The return rule does not change."""
        payment = self._payment(digest)
        self.free += payment.waiting
        payment.waiting = 0

    def advance(self, now: datetime) -> None:
        """Release deposits whose return period has ended. Run before spending or listing."""
        for digest, payment in self._payments.items():
            if payment.waiting and not payment.reversible(now):
                self.let_use(digest)

    def spend(self, amount: int) -> None:
        _amount(amount)
        require(self.free >= amount, "FUNDS_NOT_AVAILABLE", "Only the free part can be spent")
        self.free -= amount

    def take_back(self, name: str, digest: str, original: str, amount: int, issued_at: datetime) -> None:
        """Apply a paid-out return, using its signed time even if it arrived late."""
        _amount(amount)
        change = digest, original, amount
        if name in self._returns:
            require(self._returns[name] == change, "OPERATION_KEY_CONFLICT", "Another return has this name")
            return
        payment = self._payment(original)
        covered = min(amount, payment.remaining) if payment.reversible(issued_at) else 0
        waiting = min(covered, payment.waiting)
        available = min(self.free, covered - waiting)
        debt = covered - waiting - available
        self._returns[name] = change
        self.lost += amount - covered
        payment.remaining -= covered
        payment.waiting -= waiting
        self.free -= available
        if debt:
            self._debts[digest] = debt

    def collect(self) -> None:
        """Optionally apply newly available money to outstanding returns in arrival order."""
        for name, due in list(self._debts.items()):
            if not self.free:
                return
            paid = min(self.free, due)
            self.free -= paid
            if paid == due:
                del self._debts[name]
            else:
                self._debts[name] -= paid

    def open_amounts(self, at: datetime) -> dict[str, int]:
        """Amounts for a WIR-055 list. An early release still has an open row with zero waiting."""
        open_ = {key: item.waiting for key, item in self._payments.items() if item.remaining and item.reversible(at)}
        return dict(sorted((open_ | self._debts).items()))
