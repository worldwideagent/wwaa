"""The limits of one verified term (LDG-052, LDG-054, LDG-057).

Remember counts and amounts, without keeping the commands that caused them.
Count using recorded_at and the balances immediately before each entry.
"""
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass

from ..encoding import parse_time
from ..errors import Refused
from ..records import DAY, Record, asset_of, require
from .groups import authorized, bound
from .movements import Rows, identity_account


def listed(items: Sequence[Record], unit: Record) -> int:
    """A price or limit for this asset and exponent, zero when absent."""
    return next((int(item["amount"]) for item in items if asset_of(item) == asset_of(unit)), 0)


def _time(entry: Record) -> int:
    return int(parse_time(entry["recorded_at"]).timestamp())


@dataclass(frozen=True)
class Activity:
    when: int
    who: str | None
    opens: frozenset[str]
    release: bool


def activity(rows: Rows, entry: Record) -> Activity:
    """A refund to the caller needs no opening balance. Each issuer counts once."""
    who = entry["by"]
    gains = {p["account"] for p in entry["postings"]
             if int(p["delta"]) > 0 and identity_account(p["account"])}
    if who or gains:
        have = {k[1] for k in rows if k[0] == "balance"}
        if who and who not in have:
            who = ""  # A shared bucket for people who had no account.
        gains.difference_update(have)
        gains.difference_update(r["caller"] for r in entry["results"]
                                if r["type"] == "wwap.receipt" and isinstance(r.get("caller"), str))
    release = any(identity_account(p["account"]) and p["part"] == "held" and int(p["delta"]) < 0
                  for p in entry["postings"])
    return Activity(_time(entry), who, frozenset(gains), release)


class Usage:
    def __init__(self) -> None:
        self._daily: deque[tuple[int, str, int]] = deque()
        self._borrowed: deque[tuple[int, tuple, int]] = deque()
        self._since: int | None = None

    def remember(self, facts: Activity, entry: Record) -> None:
        when = facts.when
        while self._daily and when - self._daily[0][0] >= DAY:
            self._daily.popleft()
        if facts.who is not None and not facts.release:
            self._daily.append((when, facts.who, len(facts.opens)))
        # Keep at most the longest period the next term can specify.
        while self._borrowed and when - self._borrowed[0][0] >= 400 * DAY:
            self._borrowed.popleft()
        for p in entry["postings"]:
            if p["account"].startswith("book:") and p["part"] == "free" and int(p["delta"]) < 0:
                self._borrowed.append((when, (p["account"], *asset_of(p)), -int(p["delta"])))

    def resume(self, rows: Rows, recent: Sequence[Record]) -> None:
        """Undo the known suffix to recover which accounts each entry opened."""
        if recent[0]["position"] != "0":
            self._since = _time(recent[0])
        prior = dict(rows)
        changes = []
        for entry in reversed(recent):
            for p in entry["postings"]:
                key = ("balance", p["account"], p["part"], *asset_of(p))
                old = int(prior.get(key, {}).get("delta", "0")) - int(p["delta"])
                if old:
                    prior[key] = dict(p, delta=str(old))
                else:
                    prior.pop(key, None)
            changes.append(activity(prior, entry))
        for facts, entry in zip(reversed(changes), recent):
            self.remember(facts, entry)

    def _counts(self, facts: Activity, rules: Record) -> None:
        require(self._since is None or facts.when - self._since >= DAY, "EVIDENCE_MISSING",
                "The recent entries do not establish a full day of counts")
        remaining = rules["entries_per_day"] - 1
        accounts = rules["accounts_per_day"] - len(facts.opens)
        if accounts < 0:
            raise Refused("BUSY", "This entry opens too many accounts for one day", retry_after_seconds=DAY)
        # Walk back only to the first entry that would put us over either
        # cap. When it expires, all older entries will have expired too.
        for when, who, opened in reversed(self._daily):
            if facts.when - when >= DAY:
                break
            if who == facts.who:
                remaining -= 1
                accounts -= opened
                if remaining < 0 or accounts < 0:
                    raise Refused("BUSY", "Daily book limit reached", retry_after_seconds=when + DAY - facts.when)

    def overdue(self, rows: Rows, other: str, now: int, seconds: int) -> bool:
        """A current debt minus all new borrowing equals the remaining old debt, floored at zero."""
        account = "book:" + other
        debt = {(account, *asset_of(row)): -int(row["delta"]) for key, row in rows.items()
                if key[:3] == ("balance", account, "free") and int(row["delta"]) < 0}
        if not debt:
            return False
        for when, key, amount in reversed(self._borrowed):
            if now - when >= seconds:
                break
            if key in debt:
                debt[key] -= amount
        if not any(d > 0 for d in debt.values()):
            return False
        require(self._since is None or now - self._since >= seconds, "EVIDENCE_MISSING",
                "The earlier entries do not establish the age of this debt")
        return True

    def check(self, rows: Rows, facts: Activity, entry: Record, rules: Record) -> None:
        kind, changes = entry["kind"], entry["postings"]
        if kind in ("in", "pass"):
            require(not self.overdue(rows, entry["from"]["book"], facts.when, rules["owed_for_seconds"]),
                    "FUNDS_NOT_AVAILABLE", "The sending book has overdue debt")
        if kind == "post":
            for p in changes:
                if (p["account"], p["part"]) == ("reversible", "free") and int(p["delta"]) < 0:
                    risk = -sum(int(rows.get(("balance", a, "free", *asset_of(p)), {}).get("delta", "0"))
                                for a in ("reversible", "missing"))
                    require(risk - int(p["delta"]) <= listed(rules["reversible"], p),
                            "FUNDS_NOT_AVAILABLE", "The book cannot accept more reversible payments")
        if facts.release:
            return
        if facts.who is not None:
            self._counts(facts, rules)
        for limit in entry["limits"]:
            caps = [cap for cap in rules["limits"] if cap["book"] == limit["book"]]
            authorized(int(limit["amount"]) <= listed(caps, limit))
        if kind in ("post", "in"):
            for p in changes:
                if p["account"] in facts.opens and int(p["delta"]) > 0:
                    bound(int(p["delta"]) >= listed(rules["opens_with"], p))
        if entry["by"] and not any(p["part"] == "held" and identity_account(p["account"]) for p in changes):
            for p in changes:
                if p["part"] == "free" and identity_account(p["account"]) and int(p["delta"]) < 0:
                    fee = sum(int(q["delta"]) for q in changes
                              if q["account"] == "own" and asset_of(q) == asset_of(p))
                    bound(fee == listed(rules["prices"], p))
