"""Check an outside payment against a book (LDG-053 to LDG-055 and LDG-058).

All money here is integer units. Compare the complete set of postings before
changing the book, including the keeper's share of a late return.
"""
from collections import Counter, defaultdict
from collections.abc import Collection, Iterable
from dataclasses import dataclass

from ..encoding import digest
from ..records import Record, asset_of, require
from . import conflicts, purchases
from .groups import authorized, bound
from .matters import Matters, Step, changes, order_name
from .movements import Rows, identity_account

_FINAL = ("own", "free")
_WAITING = ("reversible", "held")
_USABLE = ("reversible", "free")
_STATEMENTS = {"wwap.paid-in", "wwap.paid-out"}


def _post(money: Record, *moves: tuple[str, str, int]) -> dict[tuple, int]:
    combined = Counter()
    for account, part, delta in moves:
        combined[account, part, *asset_of(money)] += delta
    return {k: amount for k, amount in combined.items() if amount}


def _final(record: Record, when: str) -> bool:
    end = record["reversible_until"]
    return end is not None and when >= end


@dataclass
class _Deposit:
    place: tuple[str, str]
    remaining: int
    owed: int = 0

    @classmethod
    def read(cls, record: Record, steps: list[Step]) -> "_Deposit":
        """The first step fixes which witness statements belong to this deposit."""
        authorized(digest(record) in steps[0].records)
        money = record["amount"]
        unit = asset_of(money)
        deposit = cls(_FINAL, int(money["amount"]))
        for step in steps:
            def delta(place):
                return step.posted.get((*place, *unit), 0)
            destination = next((p for p in (_FINAL, _WAITING, _USABLE) if delta(p) < 0), None)
            if destination:
                deposit.place = destination
            elif len(step.records) == 1:
                # The owner repaid a shortfall, possibly after the keeper covered it.
                deposit.owed += delta((record["account"], "free"))
            elif deposit.place != _FINAL:
                returned = delta(deposit.place)
                deposit.remaining -= returned
                if deposit.place == _USABLE:
                    deposit.owed += returned + delta((record["account"], "free"))
        return deposit


class Payment:
    """One proposed post. The caller verifies the records and term."""

    def __init__(self, entry: Record, rows: Rows, history: Matters, rules: Record,
                 known: Iterable[Record], writers: Collection[str], *, binding: bool = False):
        self.entry, self.rows, self.history = entry, rows, history
        self.rules, self.writers, self.known = rules, writers, known
        self.binding = binding
        self.book, self.when = entry["book"], entry["recorded_at"]
        self.posted = changes(entry)
        self.names = {n["name"]: n for n in entry["names"] if n["name"] != "pause"}

    def _balance(self, account: str, money: Record) -> int:
        return int(self.rows.get(("balance", account, "free", *asset_of(money)), {}).get("delta", "0"))

    def _witness(self, record: Record) -> bool:
        account = record["name"].removeprefix("outside:").partition("/")[0]
        return {"account": account, "identity": record["issuer"]} in self.rules["witnesses"]

    def _waiting(self, owner: str, money: Record, originals: Collection[str]) -> bool:
        """A known return takes precedence over releasing or spending the money."""
        return identity_account(owner) and any(
            r["type"] == "wwap.paid-out" and r["for"] in originals
            and r["account"] == owner and r["book"] == self.book and self._witness(r)
            and asset_of(r["amount"]) == asset_of(money) and ("name", r["name"]) not in self.rows
            for r in self.known)

    def check(self, found: list[Record]) -> None:
        statements = [r for r in found if r["type"] in _STATEMENTS]
        authorized(bool(statements) and all(r["book"] == self.book for r in statements))
        authorized(all(r["type"] in _STATEMENTS or r["type"] == "wwap.payment" for r in found))
        new = [r for r in statements if ("name", r["name"]) not in self.rows]
        sent = [r for r in statements if r["type"] == "wwap.paid-out"]
        authorized(all(self._witness(r) for r in new + sent))
        issuers = {r["issuer"] for r in new}
        seen = {}
        for r in self.known:
            if r["type"] in _STATEMENTS and r["issuer"] in issuers:
                key = (r["type"], r["name"], r["issuer"])
                authorized(not conflicts.witness_disagreed(seen.setdefault(key, r), r))
        require(not any(n["last"] is None and ("name", n["name"]) in self.rows for n in self.entry["names"])
                and all(("name", s["name"]) not in self.rows for s in sent),
                "NOT_CURRENT", "Already entered")
        bound(self.entry["by"] is None and all(n["until"] is None for n in self.names.values()))
        if sent:
            bound(len(sent) == 1 and len(found) == 1 + (sent[0]["for"] is not None))
            self._sent(sent[0], next((r for r in found if r is not sent[0]), None))
        elif new:
            authorized(len(found) == len(new))
            self._receive(new)
        else:
            bound(len(found) == 1 and set(self.names) == {found[0]["name"]})
            self._update(found[0])

    def _receive(self, statements: list[Record]) -> None:
        groups = defaultdict(list)
        for record in statements:
            groups[record["name"]].append(record)
        authorized(set(self.names) == set(groups))
        expected = Counter()
        for name, group in groups.items():
            first = group[0]
            authorized(len({r["issuer"] for r in group}) >= self.rules["witnesses_needed"])
            authorized(all(r[k] == first[k] for r in group for k in ("account", "amount", "reversible_until")))
            who, money = first["account"], first["amount"]
            amount = int(money["amount"])
            if who == "missing":
                amount = min(amount, -self._balance("missing", money))
            sources = {digest(r) for r in self.known if r["type"] == "wwap.paid-in" and r["name"] == name}
            # Another member could have known of a return at the time.
            waiting = (*_WAITING, *asset_of(money)) in self.posted
            if self._waiting(who, money, sources) or self.binding and identity_account(who) and waiting:
                place = _WAITING
            elif _final(first, self.when):
                place = _FINAL
            else:
                authorized(identity_account(who))
                place = _WAITING if waiting else _USABLE
            authorized(place == _FINAL or len(groups) == 1)
            expected.update(_post(money, (*place, -amount), (who, place[1], amount)))
        authorized(self.posted == {k: v for k, v in expected.items() if v})

    def _update(self, original: Record) -> None:
        steps = self.history.chain(self.rows, original["name"])
        deposit = _Deposit.read(original, steps)
        amount, money, who = deposit.remaining, original["amount"], original["account"]
        paid = -self.posted.get((who, "free", *asset_of(money)), 0)
        if paid > 0:
            bound(paid <= deposit.owed)
            fill = min(paid, -self._balance("missing", money))
            bound(self.posted == _post(money, (who, "free", -paid),
                                       ("missing", "free", fill), (*_FINAL, paid - fill)))
            return
        bound(amount > 0 and deposit.place != _FINAL and bool(self.posted))
        final = (*_FINAL, *asset_of(money)) in self.posted
        target = _FINAL if final else _USABLE
        move = [(who, "held", -amount), (who, "free", amount)] if deposit.place == _WAITING else []
        bound(self.posted == _post(money, (*target, -amount), (*deposit.place, amount), *move))
        require((not final or _final(original, self.when)) and not self._waiting(who, money, steps[0].records),
                "NOT_CURRENT", "The payment is not final yet or a return is waiting")
        bound(final == _final(original, self.when))

    def _sent(self, receipt: Record, original: Record | None) -> None:
        money, who = receipt["amount"], receipt["account"]
        amount = int(money["amount"])
        loss = _post(money, (*_FINAL, amount), ("missing", "free", -amount))
        if original is None:
            bound(who == "missing" and set(self.names) == {receipt["name"]} and self.posted == loss)
            return
        bound(receipt["for"] == digest(original) and asset_of(money) == asset_of(original["amount"]))
        if original["type"] == "wwap.payment":
            name = order_name(original)
            bound("pay-out/1" in original.get("extensions", {}) and who == original["issuer"]
                  and money == original["amount"] and set(self.names) == {receipt["name"], name})
            require(("name", name) in self.rows, "NOT_CURRENT", "The amount was never set aside")
            state = self.history.order(self.rows, name, digest(original))
            require(state != "ended", "NOT_CURRENT", "The amount has already left")
            if state == "held":
                bound(self.posted == _post(money, (who, "held", -amount), (*_FINAL, amount)))
                self._result(original, "booked")
            else:
                bound(self.posted == loss)
                self._result(original, None)
            return
        bound(original["type"] == "wwap.paid-in" and who == original["account"])
        bound(set(self.names) == {receipt["name"], original["name"]})
        deposit = _Deposit.read(original, self.history.chain(self.rows, original["name"]))
        # The ledger cannot undo what has already been paid or made final.
        reversible = 0 if deposit.place == _FINAL else min(amount, deposit.remaining)
        held = reversible if deposit.place == _WAITING else 0
        free = min(reversible - held, self._balance(who, money)) if deposit.place == _USABLE else 0
        bound(self.posted == _post(money, (*deposit.place, reversible), (*_FINAL, amount - reversible),
                                   (who, "held", -held), (who, "free", -free),
                                   ("missing", "free", held + free - amount)))

    def _result(self, order: Record, result: str | None) -> None:
        actual = [(r["type"], r.get("payment_digest"), r.get("issuer"), r.get("result"))
                  for r in self.entry["results"]]
        expected = [("wwap.payment-result", digest(order), order["record_keeper"], result)] if result else []
        bound(actual == expected)

    def order(self, record: Record) -> None:
        """An order sets aside the owner's entire amount or returns it on refusal."""
        name, owner, money = order_name(record), record["issuer"], record["amount"]
        amount = int(money["amount"])
        bound(set(self.names) == {name} and self.names[name]["until"] is None)
        bound(record["payee"] == record["record_keeper"] and record["for"] is None)
        purchases.order_fee(record, self.book, self.writers)
        if self.names[name]["last"] is None:
            bound(self.entry["by"] == owner)
            bound(self.posted == _post(money, (owner, "free", -amount), (owner, "held", amount)))
            self._result(record, None)
            require(self.when < record["expires_at"], "NOT_CURRENT", "The order has expired")
        else:
            bound(self.entry["by"] is None)
            state = self.history.order(self.rows, name, digest(record))
            require(state == "held" and not self._waiting(owner, money, {digest(record)}),
                    "NOT_CURRENT", "The order has ended or money has left")
            bound(self.posted == _post(money, (owner, "held", -amount), (owner, "free", amount)))
            self._result(record, "refused")
