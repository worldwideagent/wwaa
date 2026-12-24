"""Decision 183, the node's fixed-supply clearing profile.

The journal moves shares, never floor-rounded account values. The exempt
Endowment is the complement of aggregate live value. Account rounding dust
is displayed separately and cannot be spent by any account.

RIGHTS_POOL is unallocated suspense. The book does not record which sources
or people earned it. Moving money out of RIGHTS_POOL or AUDIT_POOL therefore
needs a pool_authority reference, which the receipt keeps.

wwaa_core.book describes the host object that Vouch(db) needs and provides
LocalBook for local use.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass
from functools import wraps

from .book import add_table, require_host
from .canonical import canonical_bytes, digest

Q64 = 1 << 64
GAMMA_Q64 = 18446744056161279103
MICRO = 10**6
SUPPLY = 10**13
SPEC_POOL = "SPEC_COMMONS_BOUNTY_POOL"
RIGHTS_POOL = "UPSTREAM_SPEC_RIGHTS_POOL"
AUDIT_POOL = "VERIFIER_AUDIT_POOL"
TREASURY = "FOUNDER_CUSTODIAN_TREASURY"
ENDOWMENT = "HUMAN_CONTINUITY_ENDOWMENT"
SHARE_ASSET = "KNC-GENESIS:share"
BUILTINS = tuple(f"worker_builtin_{i}" for i in range(8))
GENESIS_ACCOUNTS = {
    SPEC_POOL: 8_000_000 * MICRO,
    TREASURY: 1_000_000 * MICRO,
    RIGHTS_POOL: 0,
    AUDIT_POOL: 0,
    **dict.fromkeys(BUILTINS, 125_000 * MICRO),
}

_POOLS = (RIGHTS_POOL, AUDIT_POOL)
# The book builds its own operation IDs with these prefixes.
_RESERVED_IDS = (
    "lock:",
    "close:",
    "close#2:",
    "clear:",
    "clear#2:",
    "solver-bounty:",
    "xfer:",
    "clock:",
)


def _uint(value: int) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("nonnegative integer required")
    return value


def pow_q64(base: int, exponent: int) -> int:
    _uint(exponent)
    if _uint(base) > Q64:
        raise ValueError("invalid decay rate")
    result = Q64
    while exponent:
        if exponent & 1:
            result = result * base >> 64
        base = base * base >> 64
        exponent >>= 1
    return result


def advance_index(previous: int, dt: int) -> int:
    index = _uint(previous) * pow_q64(GAMMA_Q64, dt) >> 64
    if not 0 < index <= Q64:
        raise ValueError("invalid index or horizon")
    return index


def shares_for(micro_knc: int, index: int) -> int:
    if not 0 < index <= Q64:
        raise ValueError("invalid index")
    return (_uint(micro_knc) << 64) // index


def shares_to_deliver(micro_knc: int, index: int) -> int:
    """The fewest shares worth at least this amount at this index."""
    if not 0 < index <= Q64:
        raise ValueError("invalid index")
    return ceil_div(_uint(micro_knc) << 64, index)


def live_value(shares: int, index: int) -> int:
    return _uint(shares) * _uint(index) >> 64


def ceil_div(a: int, b: int) -> int:
    return -(-a // b)


def split_shares(total: int, weights: dict[str, int]) -> dict[str, int]:
    """Split whole shares by weight. The parts always add up to the total.

    With AUDIT_POOL among the weights, every part is rounded down and the audit
    pool receives the whole residue. Otherwise the residue goes to the largest
    remainders, with account order as the tie breaker.
    """
    _uint(total)
    denom = sum(_uint(v) for v in weights.values())
    if not denom or any(not k for k in weights):
        raise ValueError("missing allocation")
    parts = {key: total * v // denom for key, v in weights.items()}
    if AUDIT_POOL in weights:
        parts[AUDIT_POOL] += total - sum(parts.values())
        return parts
    order = sorted(parts, key=lambda k: (-(total * weights[k] % denom), k))
    for key in order[: total - sum(parts.values())]:
        parts[key] += 1
    return parts


def _text(value, name: str) -> str:
    if type(value) is not str or not value.strip():
        raise ValueError(f"{name} must be a nonempty string")
    return value


def _valid_tariff(tariff, recipients) -> bool:
    return (
        tariff in ("compute", "rights")
        and isinstance(recipients, (list, tuple))
        and bool(recipients)
        and all(
            type(k) is str
            and k
            and not k.startswith("hold:")
            and k not in {ENDOWMENT, AUDIT_POOL, RIGHTS_POOL}
            for k in recipients
        )
        and (tariff == "rights" or len(set(recipients)) == len(recipients))
    )


def _settlement_terms(terms) -> dict:
    """Check the payment terms to pin, and return a private copy."""
    kind = terms.get("kind") if type(terms) is dict else None
    ok = False
    if kind == "split" and set(terms) == {"kind", "weights"}:
        weights = terms["weights"]
        ok = (
            type(weights) is dict
            and all(
                type(k) is str and k and not k.startswith("hold:") and k != ENDOWMENT
                for k in weights
            )
            and sum(_uint(v) for v in weights.values()) > 0
        )
    elif kind == "tariff" and terms.get("recipients") == "DEFERRED":
        ok = (
            set(terms) == {"kind", "tariff", "recipients", "authority"}
            and terms["tariff"] in ("compute", "rights")
            and type(terms["authority"]) is str
            and bool(terms["authority"].strip())
        )
    elif kind == "tariff" and set(terms) == {"kind", "tariff", "recipients"}:
        ok = _valid_tariff(terms["tariff"], terms["recipients"])
    if not ok:
        raise ValueError("invalid settlement terms")
    return json.loads(canonical_bytes(terms))


@dataclass(frozen=True)
class ShareClaim:
    """An entire, independently identified source slice on this D183 book."""

    source_slice: str
    debtor: str
    creditor: str
    asset: str
    shares: int
    matures_at: int
    terms: str


def _atomic_event(method):
    """Keep receipts, postings and hold or clearing state in one savepoint."""

    @wraps(method)
    def apply(self, conn, *args, **kwargs):
        # The caller may catch a statement error and commit unrelated work.
        # A top-level SAVEPOINT would let RELEASE commit the event on its own.
        if not conn.in_transaction:
            raise ValueError("a VOUCH transaction is required")
        conn.execute("SAVEPOINT vouch_event")
        try:
            result = method(self, conn, *args, **kwargs)
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK TO vouch_event")
                conn.execute("RELEASE vouch_event")
            raise
        conn.execute("RELEASE vouch_event")
        return result

    return apply


class Vouch:
    """Use the caller's database transaction for every posting and receipt.

    db is a host object. See wwaa_core.book.BookHost for its members, or pass
    LocalBook(path) for local use.

    max_step_seconds refuses a write when the clock has moved further than this
    since the last write. A single write with a clock that is years ahead decays
    every balance for good and then blocks the book until that time arrives.
    86400 suits a node that runs all day. Use advance_clock after a longer pause.
    """

    def __init__(self, db, *, max_step_seconds: int | None = None):
        require_host(db, "Vouch", "genesis", "conn", "tx", "now")
        if getattr(db.conn, "row_factory", sqlite3.Row) is None:
            raise TypeError("Vouch needs conn.row_factory = sqlite3.Row")
        if max_step_seconds is not None and not _uint(max_step_seconds):
            raise ValueError("max_step_seconds must be a positive integer")
        self.db = db
        self.max_step_seconds = max_step_seconds
        if db.genesis.get("genesis_supply", SUPPLY) != SUPPLY:
            raise ValueError("invalid genesis supply")
        db.conn.executescript("""
        CREATE TABLE IF NOT EXISTS vouch_clock (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), stamp INTEGER, idx TEXT);
        CREATE TABLE IF NOT EXISTS vouch_accounts (
            account TEXT PRIMARY KEY, shares INTEGER NOT NULL CHECK(shares>=0));
        CREATE TABLE IF NOT EXISTS vouch_ops (
            seq INTEGER PRIMARY KEY, op_id TEXT UNIQUE, request_hash TEXT, stamp INTEGER,
            idx TEXT, result TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS vouch_postings (
            op_id TEXT NOT NULL REFERENCES vouch_ops(op_id),
            account TEXT NOT NULL, delta_shares INTEGER NOT NULL, PRIMARY KEY(op_id,account));
        CREATE TABLE IF NOT EXISTS vouch_holds (
            hold_id TEXT PRIMARY KEY, payer TEXT, seller TEXT, principal INTEGER,
            expected_end INTEGER, shares INTEGER, status TEXT);
        CREATE TABLE IF NOT EXISTS vouch_clear (
            batch TEXT PRIMARY KEY, source_slice TEXT NOT NULL, claim TEXT NOT NULL,
            phase TEXT NOT NULL, disputed INTEGER NOT NULL DEFAULT 0);
        CREATE UNIQUE INDEX IF NOT EXISTS vouch_clear_exclusive
            ON vouch_clear(source_slice) WHERE phase != 'ABORTED';
        """)
        add_table(
            db.conn,
            """CREATE TABLE IF NOT EXISTS vouch_hold_terms (
            hold_id TEXT PRIMARY KEY, settlement TEXT NOT NULL)""",
        )
        with db.tx() as conn:
            if not conn.execute("SELECT 1 FROM vouch_clock").fetchone():
                conn.execute(
                    "INSERT INTO vouch_clock VALUES (1,?,?)",
                    (db.genesis["t0"], str(Q64)),
                )
                conn.executemany(
                    "INSERT INTO vouch_accounts VALUES (?,?)", GENESIS_ACCOUNTS.items()
                )
            self._check_supply(conn)

    @staticmethod
    def _check_supply(conn):
        if (
            conn.execute("SELECT sum(shares) FROM vouch_accounts").fetchone()[0]
            != SUPPLY
        ):
            raise ValueError("share conservation failed")

    def _clock(self, conn, *, write=False, to=None):
        row = conn.execute("SELECT stamp,idx FROM vouch_clock").fetchone()
        now = self.db.now() if to is None else to
        if now < row["stamp"]:
            if write:
                raise ValueError("ledger clock rollback")
            now = row["stamp"]
        limit, step = self.max_step_seconds, now - row["stamp"]
        if write and to is None and limit is not None and step > limit:
            raise ValueError(
                f"ledger clock step refused: {step} seconds since the last write, "
                f"limit {limit}. Check the host clock. After a planned pause call "
                "advance_clock"
            )
        idx = advance_index(int(row["idx"]), now - row["stamp"])
        if write and now != row["stamp"]:
            conn.execute("UPDATE vouch_clock SET stamp=?,idx=?", (now, str(idx)))
        return now, idx

    @staticmethod
    def _owned(conn, account):
        row = conn.execute(
            "SELECT shares FROM vouch_accounts WHERE account=?", (account,)
        ).fetchone()
        return row["shares"] if row else 0

    @staticmethod
    def _existing(conn, op_id, request):
        if not op_id:
            raise ValueError("missing operation ID")
        prev = conn.execute(
            "SELECT request_hash,result FROM vouch_ops WHERE op_id=?", (op_id,)
        ).fetchone()
        if prev:
            if prev["request_hash"] != digest("vouch.request", request):
                error = ValueError("operation ID reused with different terms")
                error.add_note(
                    "A repeat must pass exactly the arguments of the first call. "
                    "Use a new ID for a new operation"
                )
                raise error
            return json.loads(prev["result"])
        return None

    @staticmethod
    def _own_id(conn, op_id, field, name):
        """Return the ID that ends this hold or reservation.

        Earlier SDKs let a transfer take any ID. The operation then runs under a
        second name, so that the shares behind it are not stranded.
        """
        row = conn.execute(
            "SELECT json_extract(result,?) FROM vouch_ops WHERE op_id=?",
            ("$." + field, op_id),
        ).fetchone()
        if row is None or row[0] == name:
            return op_id
        kind, rest = op_id.split(":", 1)
        return f"{kind}#2:{rest}"

    def _post(
        self,
        conn,
        op_id,
        request,
        now,
        idx,
        source,
        allocations,
        details,
        *,
        zero=False,
    ):
        if not source or any(type(key) is not str or not key for key in allocations):
            raise ValueError("missing account")
        if ENDOWMENT in allocations or source == ENDOWMENT:
            raise ValueError("exempt endowment is outside the share pool")
        total = sum(_uint(v) for v in allocations.values())
        if not total and not zero:
            raise ValueError("the amount must be greater than zero")
        owned = self._owned(conn, source)
        if owned < total:
            # Hosts compare this text, so the explanation travels as a note.
            error = ValueError("insufficient shares")
            error.add_note(
                f"The paying account holds {owned} shares and needs {total}. "
                "Fund it first. A LocalBook has faucet(account, amount) for this"
            )
            raise error
        deltas = allocations.copy()
        deltas[source] = deltas.get(source, 0) - total
        if sum(deltas.values()) != 0:
            raise ValueError("unbalanced postings")
        result = dict(
            op_id=op_id, stamp=now, index_q64=str(idx), deltas=deltas, **details
        )
        conn.execute(
            "INSERT INTO vouch_ops(op_id,request_hash,stamp,idx,result) VALUES (?,?,?,?,?)",
            (
                op_id,
                digest("vouch.request", request),
                now,
                str(idx),
                canonical_bytes(result).decode(),
            ),
        )
        for account, delta in deltas.items():
            conn.execute(
                "INSERT OR IGNORE INTO vouch_accounts VALUES (?,0)", (account,)
            )
            conn.execute(
                "UPDATE vouch_accounts SET shares=shares+? WHERE account=?",
                (delta, account),
            )
            conn.execute(
                "INSERT INTO vouch_postings VALUES (?,?,?)", (op_id, account, delta)
            )
        return result

    @staticmethod
    def _pool_reference(account, pool_authority):
        """Return the receipt field that names who released pool money."""
        if pool_authority is None:
            if account in _POOLS:
                raise ValueError(
                    "this pool needs pool_authority, a reference to the decision "
                    "that releases its money"
                )
            return {}
        return {"pool_authority": _text(pool_authority, "pool_authority")}

    @_atomic_event
    def transfer(
        self,
        conn,
        source,
        dest,
        amount: int,
        op_id: str,
        *,
        principal: str | None = None,
        pool_authority: str | None = None,
    ):
        """Move an amount once per operation ID. A repeat returns the saved receipt.

        Shares are rounded up, so the payee receives at least the amount.

        All operation IDs of a book share one namespace. When somebody else
        chooses op_id, such as a client with its own idempotency key, pass the
        authenticated client as principal. Each principal then has its own IDs.
        """
        req = ["transfer", source, dest, amount]
        if principal is not None and op_id:
            earlier = conn.execute(
                "SELECT request_hash,result FROM vouch_ops WHERE op_id=?", (op_id,)
            ).fetchone()
            # A payment saved before the host passed principal must not repeat.
            if earlier and earlier["request_hash"] == digest("vouch.request", req):
                return json.loads(earlier["result"])
            op_id = "xfer:" + digest(
                "vouch.op", [_text(principal, "principal"), _text(op_id, "op_id")]
            )
        old = self._existing(conn, op_id, req)
        if old:
            return old
        if (
            principal is None
            and isinstance(op_id, str)
            and op_id.startswith(_RESERVED_IDS)
        ):
            raise ValueError(
                "reserved operation ID. The book itself uses IDs that start with "
                + ", ".join(_RESERVED_IDS)
            )
        if source == TREASURY or source.startswith("hold:") or dest.startswith("hold:"):
            raise ValueError("reserved account")
        reference = self._pool_reference(source, pool_authority)
        now, idx = self._clock(conn, write=True)
        shares = shares_to_deliver(amount, idx)
        return self._post(
            conn,
            op_id,
            req,
            now,
            idx,
            source,
            {dest: shares},
            {
                "amount_micro_knc": amount,
                "delivered_micro_knc": live_value(shares, idx),
                **reference,
            },
        )

    @_atomic_event
    def advance_clock(self, conn, to_stamp: int, op_id: str, authorize):
        """Let a book that stood idle catch up on purpose. No shares move.

        The step may exceed max_step_seconds. It cannot pass the host's current
        time. authorize(last_stamp, to_stamp) must return True.
        """
        if not op_id:
            raise ValueError("missing operation ID")
        op, req = "clock:" + op_id, ["clock", to_stamp]
        old = self._existing(conn, op, req)
        if old:
            return old
        last = conn.execute("SELECT stamp FROM vouch_clock").fetchone()["stamp"]
        if not last < _uint(to_stamp) <= self.db.now():
            raise ValueError(
                "to_stamp must be later than the last write and not in the future"
            )
        if authorize(last, to_stamp) is not True:
            raise ValueError("missing clock authority")
        now, idx = self._clock(conn, write=True, to=to_stamp)
        return self._post(
            conn,
            op,
            req,
            now,
            idx,
            SPEC_POOL,
            {SPEC_POOL: 0},
            {"previous_stamp": last},
            zero=True,
        )

    @staticmethod
    def clear_status(conn, batch):
        row = conn.execute(
            "SELECT * FROM vouch_clear WHERE batch=?", (batch,)
        ).fetchone()
        if row is None:
            return None
        return {
            "batch": batch,
            "claim": json.loads(row["claim"]),
            "phase": row["phase"],
            "disputed": bool(row["disputed"]),
        }

    @_atomic_event
    def clear(
        self,
        conn,
        batch,
        claim: ShareClaim,
        action,
        authorize,
        *,
        pool_authority: str | None = None,
    ):
        """Reserve or dispose one mature share claim in the caller's transaction.

        The trusted book supplies canonical source identities and a read-only
        authorization check over (batch, claim, prior phase, action). No network
        vote, external payment, partial discharge or cross-book netting occurs.
        Replays return the original event. Query clear_status for current state.
        PREPARE needs pool_authority when the debtor is the rights or audit pool.
        """
        if type(claim) is not ShareClaim or any(
            type(v) is not str or not v.strip()
            for v in (
                batch,
                claim.source_slice,
                claim.terms,
                claim.debtor,
                claim.creditor,
            )
        ):
            raise ValueError("invalid share claim")
        if (
            claim.asset != SHARE_ASSET
            or not _uint(claim.shares)
            or claim.debtor in (claim.creditor, TREASURY, ENDOWMENT)
            or claim.creditor == ENDOWMENT
            or claim.debtor.startswith("hold:")
            or claim.creditor.startswith("hold:")
        ):
            raise ValueError("invalid share asset or parties")
        transitions = {
            None: {"PREPARE": "PREPARED"},
            "PREPARED": {
                "COMMIT": "COMMITTED",
                "ABORT": "ABORTED",
                "DISPUTE": "DISPUTED",
            },
            "DISPUTED": {"RESOLVE_COMMIT": "COMMITTED", "RESOLVE_ABORT": "ABORTED"},
        }
        maturity = _uint(claim.matures_at)
        fields = asdict(claim)
        request = [action, batch, fields]
        op = "clear:" + action + ":" + batch
        if action != "PREPARE":
            op = self._own_id(conn, op, "batch", batch)
        prior = self._existing(conn, op, request)
        if prior:
            return prior
        current = self.clear_status(conn, batch)
        if current and current["claim"] != fields:
            raise ValueError("different claim for batch")
        if action == "DISPUTE" and current and current["disputed"]:
            # A dispute recorded by an earlier SDK has no journal row.
            return {"batch": batch, "phase": "DISPUTED", "claim": fields}
        phase = current["phase"] if current else None
        target = transitions.get(phase, {}).get(action)
        if not target:
            raise ValueError("invalid clearing transition")
        wire = canonical_bytes(fields).decode()
        account = "hold:clear:" + batch
        if phase is None and (
            conn.execute(
                "SELECT 1 FROM vouch_clear WHERE source_slice=? AND (phase!='ABORTED' OR claim!=?)",
                (claim.source_slice, wire),
            ).fetchone()
            or conn.execute(
                "SELECT 1 FROM vouch_holds WHERE hold_id=?", ("clear:" + batch,)
            ).fetchone()
        ):
            raise ValueError("source slice or hold already claimed")
        reference = (
            self._pool_reference(claim.debtor, pool_authority) if phase is None else {}
        )
        if authorize(batch, claim, phase, action) is not True:
            raise ValueError("missing clearing authority")
        now, idx = self._clock(conn, write=True)
        if now < maturity:
            raise ValueError("claim not mature")
        if phase and self._owned(conn, account) != claim.shares:
            raise ValueError("prepared shares missing")
        event = {"batch": batch, "phase": target, "claim": fields, **reference}
        if target == "DISPUTED":
            conn.execute(
                "UPDATE vouch_clear SET phase=?,disputed=1 WHERE batch=?",
                (target, batch),
            )
            # The dispute moves the clock, so it needs a checkpoint in the journal.
            return self._post(
                conn, op, request, now, idx, account, {account: 0}, event, zero=True
            )
        recipient = claim.creditor if target == "COMMITTED" else claim.debtor
        receipt = self._post(
            conn,
            op,
            request,
            now,
            idx,
            account if phase else claim.debtor,
            {recipient if phase else account: claim.shares},
            event,
        )
        if phase is None:
            conn.execute(
                "INSERT INTO vouch_clear(batch,source_slice,claim,phase) VALUES(?,?,?,?)",
                (batch, claim.source_slice, wire, target),
            )
        else:
            conn.execute(
                "UPDATE vouch_clear SET phase=? WHERE batch=?", (target, batch)
            )
        return receipt

    @_atomic_event
    def bounty(self, conn, root_fp: str):
        if not root_fp or root_fp.startswith("acct:"):
            raise ValueError("invalid root")
        op_id, req = "solver-bounty:" + root_fp, ["solver-bounty", root_fp]
        old = self._existing(conn, op_id, req)
        if old:
            return old
        now, idx = self._clock(conn, write=True)
        # The once-only award is exactly 25 KNC at the time of transfer.
        amount = 25 * MICRO
        return self._post(
            conn,
            op_id,
            req,
            now,
            idx,
            TREASURY,
            {"acct:" + root_fp: ceil_div(amount * Q64, idx)},
            {"amount_micro_knc": amount},
        )

    @_atomic_event
    def open_hold(
        self,
        conn,
        hold_id,
        payer,
        seller,
        principal: int,
        expected_end: int | None = None,
        *,
        founder_stake=False,
        settlement: dict | None = None,
        pool_authority: str | None = None,
    ):
        """Lock the principal, and optionally pin how it must be paid out.

        With expected_end the hold locks enough shares to pay the full principal
        at any close up to that second. Without it the hold carries no such
        promise: decay after this second is a shortfall for the seller, and an
        observer reports COVERAGE_BREACH as soon as the value falls below the
        principal. Pass the deadline plus a margin for settlement.

        settlement pins the payout. settle() must then match it exactly:
          {"kind": "split", "weights": {"author": 70, "host": 30}}
          {"kind": "tariff", "tariff": "rights", "recipients": ["author"]}
          {"kind": "tariff", "tariff": "compute", "recipients": "DEFERRED",
           "authority": "<reference to the policy that names them later>"}
        """
        if payer == TREASURY and not founder_stake:
            raise ValueError("founder staking permission required")
        req = ["hold", hold_id, payer, seller, principal, expected_end]
        terms = None if settlement is None else _settlement_terms(settlement)
        if terms is not None:
            req.append(digest("vouch.settlement", terms))
        op_id = "lock:" + hold_id
        old = self._existing(conn, op_id, req)
        if old:
            return old
        if (
            not hold_id
            or hold_id.startswith("clear:")  # reserved for clearing batches
            or not payer
            or not seller
            or not _uint(principal)
            or payer == ENDOWMENT
            or (
                payer.startswith("hold:")
                or seller.startswith("hold:")
                or seller == ENDOWMENT
            )
        ):
            raise ValueError("invalid hold")
        reference = self._pool_reference(payer, pool_authority)
        now, idx = self._clock(conn, write=True)
        buffer, floor_index = 0, None
        shares = shares_to_deliver(principal, idx)
        if expected_end is not None:
            span = _uint(expected_end) - now
            if span < 0:
                raise ValueError(
                    f"expected_end {expected_end} is earlier than the book time {now}"
                )
            # Other writes split the interval into steps, and every step rounds
            # down. With whole seconds that loses at most two units per second.
            floor_index = advance_index(idx, span) - 2 * span
            if floor_index <= 0:
                raise ValueError("expected_end is too far away to fund this hold")
            # Project the minimum shares that can still fund the principal.
            needed = ceil_div(principal * Q64, floor_index)
            buffer = ceil_div(needed * idx, Q64) - principal
            shares = shares_for(principal + buffer, idx)
        result = self._post(
            conn,
            op_id,
            req,
            now,
            idx,
            payer,
            {"hold:" + hold_id: shares},
            {
                "hold_id": hold_id,
                "principal": principal,
                "buyer_buffer": buffer,
                "shares": shares,
                "expected_end": expected_end,
                "floor_index_q64": None if floor_index is None else str(floor_index),
                **({} if terms is None else {"settlement": terms}),
                **reference,
            },
        )
        conn.execute(
            "INSERT INTO vouch_holds VALUES (?,?,?,?,?,?,'OPEN')",
            (hold_id, payer, seller, principal, expected_end, shares),
        )
        if terms is not None:
            conn.execute(
                "INSERT INTO vouch_hold_terms VALUES (?,?)",
                (hold_id, canonical_bytes(terms).decode()),
            )
        return result

    @staticmethod
    def _check_pinned(conn, hold_id, seller, allocations, tariff, recipients, authorize):
        row = conn.execute(
            "SELECT settlement FROM vouch_hold_terms WHERE hold_id=?", (hold_id,)
        ).fetchone()
        terms = json.loads(row[0]) if row else None
        deferred = terms is not None and terms.get("recipients") == "DEFERRED"
        if tariff:
            payees = list(recipients)
            actual = {"kind": "tariff", "tariff": tariff, "recipients": payees}
        else:
            weights = {seller: 1} if allocations is None else allocations
            payees = list(weights)
            actual = {"kind": "split", "weights": weights}
        if deferred:
            if tariff != terms["tariff"]:
                raise ValueError("settlement differs from the terms pinned at opening")
            if authorize is None:
                raise ValueError(
                    "this hold names its recipients later. Pass authorize to settle"
                )
        elif terms is not None and actual != terms:
            raise ValueError("settlement differs from the terms pinned at opening")
        if authorize is not None and authorize(hold_id, payees) is not True:
            raise ValueError("missing settlement authority")

    @_atomic_event
    def _close(
        self,
        conn,
        hold_id,
        cancel,
        allocations,
        tariff=None,
        recipients=None,
        *,
        require_full=False,
        authorize=None,
        use_event=None,
        source_digest=None,
    ):
        if tariff is None:
            if recipients is not None:
                raise ValueError("tariff required for recipients")
        elif allocations is not None or not _valid_tariff(tariff, recipients):
            raise ValueError("invalid tariff participants")
        usage = {
            name: _text(value, name)
            for name, value in (
                ("use_event", use_event),
                ("source_digest", source_digest),
            )
            if value is not None
        }
        if usage and tariff != "rights":
            raise ValueError("use_event and source_digest need the rights tariff")
        status = "VOID" if cancel else "SETTLED"
        op_id = self._own_id(conn, "close:" + hold_id, "hold_id", hold_id)
        req = [status, hold_id, allocations, tariff, recipients]
        if usage:
            req.append(usage)
        old = self._existing(conn, op_id, req)
        if old:
            return old
        row = conn.execute(
            "SELECT * FROM vouch_holds WHERE hold_id=?", (hold_id,)
        ).fetchone()
        if not row or row["status"] != "OPEN":
            raise ValueError("no open hold")
        if not cancel:
            self._check_pinned(
                conn,
                hold_id,
                row["seller"],
                allocations,
                tariff,
                recipients,
                authorize,
            )
        now, idx = self._clock(conn, write=True)
        actual = row["shares"]
        if self._owned(conn, "hold:" + hold_id) != actual:
            raise ValueError("hold mismatch")
        payout = 0 if cancel else min(actual, ceil_div(row["principal"] * Q64, idx))
        shortfall = 0 if cancel else row["principal"] - live_value(payout, idx)
        if require_full and shortfall:
            raise ValueError(
                f"the hold is {shortfall} micro-KNC short of its principal. "
                "Nothing was posted and the hold stays open"
            )
        if allocations is None:
            allocations = {row["seller"]: 1}
        if any(k.startswith("hold:") or k == ENDOWMENT for k in allocations):
            raise ValueError("reserved recipient")
        if tariff:
            primary, upstream = (95, 3) if tariff == "compute" else (70, 28)
            each = (payout * primary // 100) // len(recipients)
            credits = {RIGHTS_POOL: payout * upstream // 100}
            for key in recipients:
                credits[key] = credits.get(key, 0) + each
            credits[AUDIT_POOL] = payout - sum(credits.values())
            policy = "floor-audit-residue/1"
        else:
            credits = split_shares(payout, allocations)
            policy = (
                "floor-audit-residue/1"
                if AUDIT_POOL in allocations
                else "largest-remainder/1"
            )
        if cancel:
            policy = None
        redirected = not tariff and any(
            shares and name != row["seller"] for name, shares in credits.items()
        )
        credits[row["payer"]] = credits.get(row["payer"], 0) + actual - payout
        result = self._post(
            conn,
            op_id,
            req,
            now,
            idx,
            "hold:" + hold_id,
            credits,
            {
                "hold_id": hold_id,
                "status": status,
                "paid_shares": payout,
                "paid_micro_knc": live_value(payout, idx),
                "refund_shares": actual - payout,
                "seller_shortfall_micro_knc": shortfall,
                "coverage": None if cancel else "SHORT" if shortfall else "FULL",
                "seller": row["seller"],
                "redirected": redirected,
                "tariff": tariff,
                "allocation_policy": policy,
                **usage,
            },
        )
        conn.execute(
            "UPDATE vouch_holds SET status=? WHERE hold_id=?", (status, hold_id)
        )
        return result

    def settle(
        self,
        conn,
        hold_id,
        *,
        allocations=None,
        tariff=None,
        recipients=None,
        require_full=False,
        authorize=None,
        use_event: str | None = None,
        source_digest: str | None = None,
    ):
        """Pay the principal out of a hold and return the rest to the payer.

        SETTLED does not mean paid in full. The seller absorbs decay after
        expected_end. The receipt then says coverage SHORT and states the
        shortfall. Pass require_full=True to refuse a short payment and keep the
        hold open. A repeat returns the saved receipt, also when that one is
        SHORT. D183 has no claim or breach record for the unpaid part.

        The receipt names the seller. redirected is True when a settlement
        without a tariff pays anyone else. When the hold was opened with
        settlement terms, the payout must match them. authorize(hold_id, payees),
        when given, must return True before anything is posted.

        use_event and source_digest record which use a rights payment is for.
        They do not create an entitlement: the upstream share still goes to
        RIGHTS_POOL without a named beneficiary.
        """
        return self._close(
            conn,
            hold_id,
            False,
            allocations,
            tariff,
            recipients,
            require_full=require_full,
            authorize=authorize,
            use_event=use_event,
            source_digest=source_digest,
        )

    def cancel(self, conn, hold_id):
        return self._close(conn, hold_id, True, None)

    def _balance(self, conn, account, idx):
        shares = self._owned(conn, account)
        value = (
            SUPPLY - live_value(SUPPLY, idx)
            if account == ENDOWMENT
            else live_value(shares, idx)
        )
        return {
            "account": account,
            "shares": shares,
            "micro_knc": value,
            "index_q64": str(idx),
        }

    def balance(self, account):
        with self.db.tx() as conn:
            _, idx = self._clock(conn)
            return self._balance(conn, account, idx)

    def snapshot(self):
        with self.db.tx() as conn:
            self._check_supply(conn)
            now, idx = self._clock(conn)
            aggregate = live_value(SUPPLY, idx)
            account_sum = sum(
                live_value(row[0], idx)
                for row in conn.execute(
                    "SELECT shares FROM vouch_accounts WHERE shares>0"
                )
            )
            held = sum(
                live_value(row[0], idx)
                for row in conn.execute(
                    "SELECT shares FROM vouch_accounts WHERE substr(account,1,5)='hold:'"
                )
            )
            # Holds whose ID starts with compute:. The host chose those IDs, so
            # this counts settlements and does not verify any computation.
            done, short = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM("
                "json_extract(result,'$.seller_shortfall_micro_knc')>0),0) "
                "FROM vouch_ops WHERE (op_id LIKE 'close:compute:%' "
                "OR op_id LIKE 'close#2:compute:%') "
                "AND json_extract(result,'$.status')='SETTLED'"
            ).fetchone()
            accounts = [
                self._balance(conn, name, idx)
                for name in (*GENESIS_ACCOUNTS, ENDOWMENT)
            ]
            return {
                "timestamp": now,
                "genesis_supply": SUPPLY,
                "total_shares": SUPPLY,
                "index_q64": str(idx),
                "gamma_q64": str(GAMMA_Q64),
                "live_micro_knc": aggregate,
                "endowment_micro_knc": SUPPLY - aggregate,
                "accounts": accounts,
                "sub_unit_account_floor_dust": aggregate - account_sum,
                "account_floor_sum": account_sum,
                "active_liquid_value": account_sum - held,
                "active_holds_value": held,
                "human_continuity_endowment": SUPPLY - aggregate,
                "current_demurrage_index_q64": str(idx),
                "settled_compute_holds": done,
                "settled_compute_short": short,
                # Earlier name of settled_compute_holds. Existing pages read it.
                "verified_compute_receipts_count": done,
            }
