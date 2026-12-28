"""Replay the local arithmetic of a covered book, from zero or a covered state.

A copy has no power to authorize a payment. Its caller checks signatures,
the applicable term, records behind each entry and coverage separately.
"""
from collections import Counter
from collections.abc import Iterable, Sequence
from copy import deepcopy

from ..encoding import digest
from ..mesh.tree import RunningRoot
from ..records import Record, asset_of, require
from . import histories, movements, states, usage
from .causes import Evidence
from .forms import check
from .groups import authorized, bound
from .matters import Matters
from .movements import Rows

# LDG-003 and LDG-029. Required fields, then optional ones.
_FIELDS = {
    "post": ("", "records names spent by postings results"),
    "carry": ("postings", "records names"),
    "turn": ("records", ""),
    "members": ("records", ""),
    "limit": ("limits", "records"),
    "out": ("records by to names postings", "spent"),
    "in": ("records from postings", ""),
    "refused": ("records from", ""),
    "pass": ("records from to postings", ""),
    "taken": ("to postings", ""),
    "back": ("to postings", ""),
}


def _shape(entry: Record, carrying: bool) -> None:
    kind = entry["kind"]
    require(kind in _FIELDS, "UNSUPPORTED_CRITICAL", "Unknown entry kind")
    required, optional = (set(fields.split()) for fields in _FIELDS[kind])
    present = {key for key in ("records", "spent", "by", "from", "to", "limits", "postings", "results")
               if entry[key]}
    names = {item["name"]: item for item in entry["names"]}
    pause = names.pop("pause", None)
    bound((pause is not None) == (entry["since"] is not None))
    if pause:
        bound(pause["until"] is None)
    if names:
        present.add("names")
    bound(required <= present <= required | optional)
    if kind in ("members", "turn"):
        bound(len(entry["records"]) == 1)
    if kind != "turn":
        bound((kind == "carry") == carrying)


def _balances(rows: Rows, entry: Record) -> None:
    names = [n["name"] for n in entry["names"] if n["name"] != "pause"]
    outside = (entry["by"] is None and len(names) <= len(entry["records"])
               and any(name.startswith("outside:") for name in names))
    kind, totals = entry["kind"], Counter()
    for posting in entry["postings"]:
        account, part = posting["account"], posting["part"]
        unit, change = asset_of(posting), int(posting["delta"])
        totals[unit] += change
        key = ("balance", account, part, *unit)
        amount = int(rows.get(key, {}).get("delta", "0")) + change
        special = account in ("reversible", "missing")
        keeper = (account, part) == ("own", "free")
        if kind == "post":
            if change < 0:
                authorized(bool(entry["records"]))
                if part == "free" and movements.identity_account(account):
                    authorized(entry["by"] is not None or outside)
            if special or (keeper and change < 0):
                authorized(outside)
        if account.startswith("old:") and change > 0:
            bound(kind == "carry")
        floor = 0
        if account.startswith("book:"):
            if part == "held":
                bound(kind in ("out", "pass", "back", "taken"))
            else:
                floor = -int(rows.get(("limit", account[5:], *unit), {}).get("amount", "0"))
        if change < 0 and not (keeper or special):
            require(amount >= floor, "FUNDS_NOT_AVAILABLE", "The entry exceeds the available balance")
        bound(abs(amount) < 10**38 and (not special or amount <= 0))
        if amount:
            rows[key] = dict(posting, row="balance", delta=str(amount))
        else:
            rows.pop(key, None)
    bound(not any(totals.values()))


def _names(rows: Rows, entry: Record, used: set[str]) -> None:
    if entry["kind"] in ("post", "out") and any(p["part"] == "free" and int(p["delta"]) < 0
                                              for p in entry["postings"]):
        bound(any(n["name"] != "pause" and (n["last"] is None or n["name"].startswith("outside:"))
                  for n in entry["names"]))
    for item in entry["names"]:
        name, until = item["name"], item["until"]
        key = ("name", name)
        if item["last"] is None:
            require(name not in used and key not in rows, "NOT_CURRENT", "A name cannot be opened twice")
        else:
            bound(key in rows and rows[key]["position"] == item["last"])
        bound(until is None or entry["recorded_at"] <= until)
        rows[key] = {"row": "name", "name": name, "position": entry["position"], "until": until}


def _spending(rows: Rows, entry: Record) -> None:
    for item in entry["spent"]:
        key = ("spent", item["identity"], item["key_id"], *asset_of(item))
        prior = rows.get(key, {})
        total = int(prior.get("delta", "0")) + int(item["delta"])
        bound(total >= 0 and item["until"] > entry["recorded_at"] and item["until"] >= prior.get("until", ""))
        rows[key] = dict(item, row="spent", delta=str(total))
    for limit in entry["limits"]:
        bound(limit["book"] != entry["book"])
        rows["limit", limit["book"], *asset_of(limit)] = dict(limit, row="limit")


def _carried(rows: Rows) -> Record:
    """An earlier keeper cannot know the positions added by later pauses (LDG-048)."""
    return states.build(dict(r, position="0") if r["row"] == "name" else r
                        for r in rows.values() if r.get("name") != "pause").summary()


class Book:
    """An in-memory copy. Use from_term for a book that takes over an older ledger."""

    def __init__(self, name: str):
        self.name = name
        self._rows: Rows = {}
        self._used: set[str] = set()
        self._history = RunningRoot()
        self._checked_from = 0
        self._missing_prefix = False
        self._usage = usage.Usage()
        self._matters = Matters()
        self._last = ""
        self._carried: Record | None = None
        self._next: str | None = None

    @classmethod
    def from_term(cls, first: Record) -> "Book":
        """Supply the trusted first term of the book, including its carry-over commitment."""
        check(first, "wwap.book")
        bound(first["term"] == "0")
        book = cls(digest(first))
        if first["carried"] and first["carried"]["state"] != _carried({}):
            book._carried = dict(first["carried"]["state"])
        return book

    @classmethod
    def from_checkpoint(cls, checkpoint: Record, rows: Iterable[Record], last: Record, tiles: Sequence[str],
                        *, carried: Record | None, recent: Sequence[Record] = (),
                        matters: Iterable[Record] = ()) -> "Book":
        """Start from a covered, nonempty checkpoint (LDG-042).

        Supply carried from the authenticated first term. Verify coverage and
        the entries supplied for open matters and recent counts separately.
        The recent entries form a contiguous suffix through last. For an
        empty history start at position zero with from_term.
        """
        check(checkpoint, "wwap.checkpoint")
        history = histories.resume(checkpoint, last, tiles)
        require(carried is None or last["kind"] not in ("carry", "turn"),
                "EVIDENCE_MISSING", "A ledger import might still be in progress")
        _shape(last, carried is not None and last["kind"] == "carry")
        bound(last["recorded_at"] <= checkpoint["issued_at"])
        local = cls(checkpoint["book"])
        for row in rows:
            key = states.row_index(row)
            require(key not in local._rows, "MALFORMED", "Duplicate state row key")
            local._rows[key] = deepcopy(row)
        bound(states.build(local._rows.values()).summary() == checkpoint["state"])
        local._check_outside(checkpoint)
        local._history = history
        local._checked_from = history.count
        local._last = last["recorded_at"]
        local._next = last["records"][0] if last["kind"] == "members" else None
        local._used = {key[1] for key in local._rows if key[0] == "name"}
        suffix = recent or [last]
        local._restore(suffix, last)
        # A recent entry may also have been fetched for an open matter.
        known = {int(e["position"]): e for e in suffix}
        for entry in matters:
            check(entry, "wwap.entry")
            index = int(entry["position"])
            bound(entry["book"] == local.name and index < history.count)
            bound(known.setdefault(index, entry) == entry)
        for index in sorted(known):
            local._matters.add(known[index])
            local._used.update(n["name"] for n in known[index]["names"])
        return local

    def _restore(self, entries: Sequence[Record], last: Record) -> None:
        start = self._checked_from - len(entries)
        bound(start >= 0 and entries[-1] == last)
        self._missing_prefix = start > 0
        history = RunningRoot()
        when = ""
        for position, entry in enumerate(entries, start):
            check(entry, "wwap.entry")
            bound(entry["book"] == self.name and entry["position"] == str(position))
            bound(when <= entry["recorded_at"])
            when = entry["recorded_at"]
            if not start:
                history.add(digest(entry))
        if not start:
            bound(history.root == self._history.root)
        self._usage.resume(self._rows, entries)

    @property
    def checked_from(self) -> int:
        """First position whose arithmetic this copy checks itself (LDG-042)."""
        return self._checked_from

    def outside(self) -> list[Record]:
        """The public totals of LDG-056, without individual account details."""
        amounts = {}
        for key, row in self._rows.items():
            if key[0] == "balance" and key[1] in ("reversible", "missing") and key[2] == "free":
                pair = amounts.setdefault(asset_of(row), {"reversible": "0", "missing": "0"})
                pair[key[1]] = str(-int(row["delta"]))
        return [dict(values, asset_id=asset, exponent=exponent)
                for (asset, exponent), values in sorted(amounts.items())]

    def _check_outside(self, checkpoint: Record) -> None:
        amounts = self.outside()
        extensions = checkpoint.get("extensions", {})
        bound(("outside/1" in extensions) == bool(amounts) and extensions.get("outside/1", []) == amounts)

    def rows(self) -> list[Record]:
        """A snapshot. Its order has no meaning."""
        return deepcopy(list(self._rows.values()))

    def summary(self) -> Record:
        """Compare these three members with a separately covered checkpoint."""
        return {"size": str(self._history.count), "root": self._history.root,
                "state": states.build(self._rows.values()).summary()}

    def enter(self, entry: Record, *, next_term: str | None = None, rules: Record | None = None,
              evidence: Evidence | None = None) -> None:
        """Append one entry. A refusal leaves the entire copy unchanged.

        On the first entry after a membership change, supply the digest of
        the next term that you verified. Otherwise leave it out. Supply
        the applicable term's rules to enforce prices, limits and debt age.
        With evidence, check the records behind the entry as well. The
        caller still verifies authority, signatures and contract terms.
        """
        check(entry, "wwap.entry")
        bound(entry["book"] == self.name and entry["position"] == str(self._history.count))
        if self._next is not None:
            require(next_term is not None, "EPOCH_ENDED", "The last entry ended this term")
        bound(next_term == self._next)
        at = entry["recorded_at"]
        bound(self._last <= at)
        _shape(entry, self._carried is not None)
        if self._missing_prefix and not entry["postings"]:
            require(not any(n["last"] is None and n["until"] is not None for n in entry["names"]),
                    "EVIDENCE_MISSING", "An earlier entry might already have used this name")
        if evidence is not None:
            require(rules is not None, "EVIDENCE_MISSING", "The rules of the term are missing")
            evidence.check(entry, self._rows, rules, self._matters, self._usage)
        facts = usage.activity(self._rows, entry)
        if rules is not None:
            self._usage.check(self._rows, facts, entry, rules)

        # Build replacements only. Even the expiration of a row takes effect
        # only if every check of the new entry succeeds.
        rows = {key: row for key, row in self._rows.items() if row.get("until") is None or at < row["until"]}
        movements.apply(rows, entry)
        _balances(rows, entry)
        _names(rows, entry, self._used)
        _spending(rows, entry)
        completed = self._carried is not None and _carried(rows) == self._carried
        self._history.add(digest(entry))
        self._usage.remember(facts, entry)
        self._matters.add(entry)
        self._rows, self._last = rows, at
        self._used.update(n["name"] for n in entry["names"])
        if completed:
            self._carried = None
        self._next = entry["records"][0] if entry["kind"] == "members" else None


def replay(checkpoint: Record, entries: Iterable[Record], *, first_term: Record | None = None) -> Book:
    """Check a complete copy against an independently covered checkpoint.

    Verify the term chain and causes separately. Supply entries in order.
    A missing suffix, even from a valid shorter history, cannot pass.
    """
    check(checkpoint, "wwap.checkpoint")
    local = Book.from_term(first_term) if first_term is not None else Book(checkpoint["book"])
    bound(local.name == checkpoint["book"])
    next_term, changes = None, 0
    for entry in entries:
        if next_term is not None:
            changes += 1
            bound(changes <= int(checkpoint["term"]))
        local.enter(entry, next_term=next_term)
        next_term = entry["records"][0] if entry["kind"] == "members" else None
    bound(all(value == checkpoint[key] for key, value in local.summary().items()))
    local._check_outside(checkpoint)
    return local
