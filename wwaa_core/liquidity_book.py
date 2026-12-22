"""Read one committed D183 checkpoint. No writer, signer or ledger initialization.

The host authenticates the snapshot, its genesis time, the covered accounts and
the canonical source of each lot. Local consistency checks do not authenticate
a peer or confer any authority. Returned digests bind private evidence, which
must stay available to an authorized reviewer. Do not publish individual lots.
"""

from __future__ import annotations

import re
import sqlite3
from collections import Counter
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path

from .canonical import digest, strict_loads
from .vouch import (
    ENDOWMENT,
    GENESIS_ACCOUNTS,
    Q64,
    SUPPLY,
    advance_index,
)

_MAX = 2**128 - 1
_SAFE = 2**53 - 1
_STOPS = {
    "UNPINNED_ORIGIN",
    "UNCHECKPOINTED_CLOCK",
    "UNCLASSIFIED_BALANCE",
    "COVERAGE_BREACH",
}
_TAG = "WWAA/LIQUIDITY/0.1/book"


def _require(ok, reason="invalid observation evidence"):
    if not ok:
        raise ValueError(reason)


def _number(n, cap=_SAFE):
    _require(type(n) is int and 0 <= n <= cap, "integer out of range")
    return n


def _decimal(s, cap):
    _require(
        type(s) is str and re.fullmatch(r"0|[1-9][0-9]{0,38}", s),
        "invalid unsigned decimal",
    )
    return _number(int(s), cap)


def checked_product(a: int, b: int) -> int:
    """Unsigned 128-bit arithmetic for supported share and index products."""
    return _number(_number(a, _MAX) * _number(b, _MAX), _MAX)


def decay_numerator(shares: int, old_index: int, new_index: int) -> int:
    """Exact loss in numerator units, never a difference of display floors."""
    _require(0 < _number(new_index, Q64) <= _number(old_index, Q64))
    return checked_product(shares, old_index - new_index)


def replay_ticks(index: int, coefficient: int, ticks: int) -> int:
    """Bounded Chapter 39 comparator. Never substitute for D183 history."""
    _require(_number(index, Q64) and _number(coefficient, Q64))
    for _ in range(_number(ticks, 525600)):
        index = (index * coefficient) // Q64
        _require(index > 0, "index exhausted")
    return index


@dataclass(frozen=True)
class Lot:
    """Canonical source slice, independent of the number of mirrors."""

    lot_id: str
    account: str
    shares: int
    category: str  # H operating restriction or B dedicated collateral


def _scope(operating, excluded, lots):
    def names(items):
        _require(not isinstance(items, (str, bytes)))
        keys = set(items)
        _require(all(type(k) is str and k.strip() for k in keys))
        return keys

    free, out = names(operating), names(excluded)
    _require(not free.intersection(out) and not free.intersection(GENESIS_ACCOUNTS))
    _require(all(not k.startswith("hold:") and k != ENDOWMENT for k in free | out))
    unique = {}
    for lot in lots:
        _require(
            type(lot) is Lot
            and type(lot.lot_id) is str
            and lot.lot_id.strip()
            and type(lot.account) is str
            and lot.account.strip()
            and lot.category in ("H", "B")
            and _number(lot.shares, SUPPLY) > 0
        )
        _require(
            lot.account not in GENESIS_ACCOUNTS
            and lot.account != ENDOWMENT
            and lot.account not in out,
            "excluded source cannot back an operating lot",
        )
        _require(unique.setdefault(lot.lot_id, lot) == lot, "conflicting source lot")
    return free, out, [unique[key] for key in sorted(unique)]


def _has_clear(db):
    # The original Epoch-0 schema predates the optional CLEAR profile.
    return (
        db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='vouch_clear'"
        ).fetchone()
        is not None
    )


def _journal(db, origin, stops):
    """Check raw postings against receipts and reconstruct balances from genesis."""
    balances = dict(GENESIS_ACCOUNTS)
    root = digest(_TAG + "/genesis", [GENESIS_ACCOUNTS, origin])
    seq, stamp, index, count = 0, origin, Q64, 0
    # Disputes advance D183's clock without a corresponding monetary posting.
    # When such a transition intervenes, report missing checkpoints explicitly.
    disputed = (
        _has_clear(db)
        and db.execute("SELECT 1 FROM vouch_clear WHERE disputed=1 LIMIT 1").fetchone()
    )
    for row in db.execute("SELECT * FROM vouch_ops ORDER BY seq"):
        seq += 1
        _require(_number(row["seq"]) == seq, "journal gap")
        now = _number(row["stamp"])
        idx = _decimal(row["idx"], Q64)
        _require(0 < idx <= index)
        if stamp is None:
            stops.add("UNPINNED_ORIGIN")
        else:
            _require(now >= stamp, "reversed clock")
            if advance_index(index, now - stamp) != idx:
                _require(disputed and now > stamp, "invalid index checkpoint")
                stops.add("UNCHECKPOINTED_CLOCK")
        op = row["op_id"]
        result = strict_loads(row["result"])
        deltas = {}
        for name, change in db.execute(
            "SELECT account,delta_shares FROM vouch_postings WHERE op_id=?", (op,)
        ):
            _require(type(name) is str and name and name != ENDOWMENT)
            _require(type(change) is int and name not in deltas)
            deltas[name] = change
            count += 1
            balances[name] = _number(balances.get(name, 0) + change, SUPPLY)
        _require(
            deltas
            and sum(deltas.values()) == 0
            and type(result) is dict
            and result.get("op_id") == op
            and result.get("index_q64") == str(idx)
            and _number(result.get("stamp")) == now
            and result.get("deltas") == deltas
            and all(type(d) is int for d in result["deltas"].values()),
            "receipt or posting mismatch",
        )
        root = digest(_TAG + "/posting", [root, seq, row["request_hash"], result])
        stamp, index = now, idx
    _require(db.execute("SELECT COUNT(*) FROM vouch_postings").fetchone()[0] == count)
    current = {
        key: _number(value, SUPPLY)
        for key, value in db.execute("SELECT account,shares FROM vouch_accounts")
    }
    _require(
        current == balances and sum(current.values()) == SUPPLY, "account mismatch"
    )
    clock = db.execute("SELECT singleton,stamp,idx FROM vouch_clock").fetchall()
    _require(len(clock) == 1 and clock[0][0] == 1)
    now, idx = _number(clock[0][1]), _decimal(clock[0][2], Q64)
    _require(0 < idx <= index)
    if seq == 0:
        _require(idx == Q64 and (origin is None or origin == now), "invalid genesis")
    elif (stamp, index) != (now, idx):
        _require(disputed and now > stamp, "unexplained clock change")
        if advance_index(index, now - stamp) != idx:
            stops.add("UNCHECKPOINTED_CLOCK")
    return current, seq, now, idx, root


def _holds(db, current, at, index, root, stops):
    required = {}
    for row in db.execute("SELECT * FROM vouch_holds ORDER BY hold_id"):
        status = row["status"]
        _require(status in ("OPEN", "VOID", "SETTLED"))
        # These columns govern the horizon. Authenticate them against the
        # request that actually locked the shares, not just the current view.
        lock = db.execute(
            "SELECT request_hash,result FROM vouch_ops WHERE op_id=?",
            ("lock:" + row["hold_id"],),
        ).fetchone()
        requested = [
            "hold",
            row["hold_id"],
            row["payer"],
            row["seller"],
            row["principal"],
            row["expected_end"],
        ]
        _require(
            lock
            and lock["request_hash"] == digest("vouch.request", requested)
            and strict_loads(lock["result"]).get("shares") == row["shares"],
            "hold terms changed",
        )
        if status != "OPEN":
            close = db.execute(
                "SELECT result FROM vouch_ops WHERE op_id=?",
                ("close:" + row["hold_id"],),
            ).fetchone()
            _require(
                close and strict_loads(close[0]).get("status") == status,
                "hold disposition mismatch",
            )
        root = digest(_TAG + "/hold", [root, dict(row)])
        if status == "OPEN":
            shares = _number(row["shares"], SUPPLY)
            principal = _number(row["principal"])
            _require(shares and principal)
            required["hold:" + row["hold_id"]] = shares
            end = row["expected_end"]
            if (
                end is not None and at > _number(end)
            ) or shares * index < principal * Q64:
                stops.add("COVERAGE_BREACH")
    batches = (
        db.execute("SELECT * FROM vouch_clear ORDER BY batch") if _has_clear(db) else ()
    )
    for row in batches:
        root = digest(_TAG + "/clear", [root, dict(row)])
        _require(row["phase"] in ("PREPARED", "DISPUTED", "ABORTED", "COMMITTED"))
        if row["phase"] in ("PREPARED", "DISPUTED"):
            key = "hold:clear:" + row["batch"]
            _require(key not in required)
            claim = strict_loads(row["claim"])
            initial = db.execute(
                "SELECT request_hash FROM vouch_ops WHERE op_id=?",
                ("clear:PREPARE:" + row["batch"],),
            ).fetchone()
            _require(
                type(claim) is dict
                and claim.get("asset") == "KNC-GENESIS:share"
                and claim.get("source_slice") == row["source_slice"]
                and initial
                and initial[0]
                == digest("vouch.request", ["PREPARE", row["batch"], claim]),
                "reservation terms changed",
            )
            required[key] = _number(claim.get("shares"), SUPPLY)
    _require(
        required == {k: v for k, v in current.items() if k.startswith("hold:") and v},
        "reservation mismatch",
    )
    return root


def _partition(balances, free, excluded, lots, stops):
    available = balances.copy()
    counts = Counter()
    for lot in lots:
        remaining = available.get(lot.account, 0)
        _require(remaining >= lot.shares, "unfunded or overlapping restrictions")
        available[lot.account] -= lot.shares
        counts[lot.category] += lot.shares
    for name, amount in available.items():
        if name.startswith("hold:"):
            counts["H"] += amount
        elif name in free:
            counts["F"] += amount
        else:
            counts["X"] += amount
            if amount and name not in GENESIS_ACCOUNTS and name not in excluded:
                stops.add("UNCLASSIFIED_BALANCE")
    return {k: str(counts[k]) for k in "FHBX"}


def read_book(
    path, *, operating=(), excluded=(), lots=(), genesis_stamp=None, as_of_stamp=None
) -> dict:
    """Read a trusted local SQLite file, never create a ledger or advance its clock.

    Non-genesis account balances default to unknown in X. A caller may attest
    spendable accounts or explicitly excluded accounts. Open reservations are H
    unless a dedicated lot reclassifies the same shares into B. as_of_stamp only
    checks horizons. All monetary values remain at the persisted stamp.
    """
    free, out, unique = _scope(operating, excluded, lots)
    if genesis_stamp is not None:
        _number(genesis_stamp)
    stops = set()
    uri = Path(path).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only = ON")
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("BEGIN")
        current, seq, stamp, index, journal = _journal(db, genesis_stamp, stops)
        at = stamp if as_of_stamp is None else _number(as_of_stamp)
        _require(at >= stamp, "reversed observation time")
        journal = _holds(db, current, at, index, journal, stops)
    shares = _partition(current, free, out, unique, stops)
    evidence = [journal, sorted(free), sorted(out), [asdict(lot) for lot in unique]]
    book = {
        "series": "KNC-GENESIS",
        "mode": "OBSERVE",
        "posting_authority": False,
        "stamp": stamp,
        "as_of_stamp": at,
        "sequence": seq,
        "index_q64": str(index),
        "total_shares": str(SUPPLY),
        "shares": shares,
        "stop_reasons": sorted(stops),
        "active_numerator": str(checked_product(SUPPLY, index)),
        "hce_numerator": str(decay_numerator(SUPPLY, Q64, index)),
        "hce_display_micro_knc": str(SUPPLY - SUPPLY * index // Q64),
        "journal_digest": digest(_TAG + "/scope", evidence),
    }
    book["book_digest"] = digest(_TAG, book)
    validate_book(book)
    return book


def validate_book(book) -> None:
    """Verify the local aggregate and its digest. A digest is not owner approval."""
    _require(
        type(book) is dict
        and set(book)
        == {
            "series",
            "mode",
            "posting_authority",
            "stamp",
            "as_of_stamp",
            "sequence",
            "index_q64",
            "total_shares",
            "shares",
            "stop_reasons",
            "active_numerator",
            "hce_numerator",
            "hce_display_micro_knc",
            "journal_digest",
            "book_digest",
        }
    )
    _require(book["series"] == "KNC-GENESIS" and book["mode"] == "OBSERVE")
    _require(book["posting_authority"] is False and book["total_shares"] == str(SUPPLY))
    _require(_number(book["as_of_stamp"]) >= _number(book["stamp"]))
    _number(book["sequence"])
    stops = book["stop_reasons"]
    _require(type(stops) is list and all(type(r) is str and r in _STOPS for r in stops))
    _require(stops == sorted(set(stops)))
    counts = book["shares"]
    _require(type(counts) is dict and set(counts) == set("FHBX"))
    _require(sum(_decimal(v, SUPPLY) for v in counts.values()) == SUPPLY)
    index = _decimal(book["index_q64"], Q64)
    _require(index and book["active_numerator"] == str(checked_product(SUPPLY, index)))
    _require(book["hce_numerator"] == str(decay_numerator(SUPPLY, Q64, index)))
    _require(book["hce_display_micro_knc"] == str(SUPPLY - SUPPLY * index // Q64))
    _require(
        type(book["journal_digest"]) is str
        and re.fullmatch("[0-9a-f]{64}", book["journal_digest"])
    )
    body = book.copy()
    seal = body.pop("book_digest")
    _require(seal == digest(_TAG, body), "book digest mismatch")
