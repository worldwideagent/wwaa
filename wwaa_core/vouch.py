"""Decision 183, the node's fixed-supply clearing profile.

The journal moves shares, never floor-rounded account values. The exempt
Endowment is the complement of aggregate live value. Account rounding dust
is displayed separately and cannot be spent by any account.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from functools import wraps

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


def live_value(shares: int, index: int) -> int:
    return _uint(shares) * _uint(index) >> 64


def ceil_div(a: int, b: int) -> int:
    return -(-a // b)


def split_shares(total: int, weights: dict[str, int]) -> dict[str, int]:
    """Largest remainder, with canonical account order as the tie breaker."""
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
    """Use the caller's database transaction for every posting and receipt."""

    def __init__(self, db):
        self.db = db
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

    def _clock(self, conn, *, write=False):
        row = conn.execute("SELECT stamp,idx FROM vouch_clock").fetchone()
        now = self.db.now()
        if now < row["stamp"]:
            if write:
                raise ValueError("ledger clock rollback")
            now = row["stamp"]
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
                raise ValueError("operation ID reused with different terms")
            return json.loads(prev["result"])
        return None

    def _post(self, conn, op_id, request, now, idx, source, allocations, details):
        if not source or any(type(key) is not str or not key for key in allocations):
            raise ValueError("missing account")
        if ENDOWMENT in allocations or source == ENDOWMENT:
            raise ValueError("exempt endowment is outside the share pool")
        total = sum(_uint(v) for v in allocations.values())
        if not total or self._owned(conn, source) < total:
            raise ValueError("insufficient shares")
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

    @_atomic_event
    def transfer(self, conn, source, dest, amount: int, op_id: str):
        req = ["transfer", source, dest, amount]
        old = self._existing(conn, op_id, req)
        if old:
            return old
        if source == TREASURY or source.startswith("hold:") or dest.startswith("hold:"):
            raise ValueError("reserved account")
        now, idx = self._clock(conn, write=True)
        return self._post(
            conn,
            op_id,
            req,
            now,
            idx,
            source,
            {dest: shares_for(amount, idx)},
            {"amount_micro_knc": amount},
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
    def clear(self, conn, batch, claim: ShareClaim, action, authorize):
        """Reserve or dispose one mature share claim in the caller's transaction.

        The trusted book supplies canonical source identities and a read-only
        authorization check over (batch, claim, prior phase, action). No network
        vote, external payment, partial discharge or cross-book netting occurs.
        Replays return the original event. Query clear_status for current state.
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
        prior = self._existing(conn, op, request)
        if prior:
            return prior
        current = self.clear_status(conn, batch)
        if current and current["claim"] != fields:
            raise ValueError("different claim for batch")
        if action == "DISPUTE" and current and current["disputed"]:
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
        if authorize(batch, claim, phase, action) is not True:
            raise ValueError("missing clearing authority")
        now, idx = self._clock(conn, write=True)
        if now < maturity:
            raise ValueError("claim not mature")
        if phase and self._owned(conn, account) != claim.shares:
            raise ValueError("prepared shares missing")
        event = {"batch": batch, "phase": target, "claim": fields}
        if target == "DISPUTED":
            conn.execute(
                "UPDATE vouch_clear SET phase=?,disputed=1 WHERE batch=?",
                (target, batch),
            )
            return event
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
    ):
        if payer == TREASURY and not founder_stake:
            raise ValueError("founder staking permission required")
        req = ["hold", hold_id, payer, seller, principal, expected_end]
        op_id = "lock:" + hold_id
        old = self._existing(conn, op_id, req)
        if old:
            return old
        if (
            not hold_id
            or (
                hold_id.startswith("clear:")
                and conn.execute(
                    "SELECT 1 FROM vouch_clear WHERE batch=?",
                    (hold_id.removeprefix("clear:"),),
                ).fetchone()
            )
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
        now, idx = self._clock(conn, write=True)
        buffer = 0
        if expected_end is not None:
            span = _uint(expected_end) - now
            projected = advance_index(idx, span)
            # Project the minimum shares that can still fund the principal.
            needed = ceil_div(principal * Q64, projected)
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
            },
        )
        conn.execute(
            "INSERT INTO vouch_holds VALUES (?,?,?,?,?,?,'OPEN')",
            (hold_id, payer, seller, principal, expected_end, shares),
        )
        return result

    @_atomic_event
    def _close(self, conn, hold_id, cancel, allocations, tariff=None, recipients=None):
        if tariff is None:
            if recipients is not None:
                raise ValueError("tariff required for recipients")
        elif (
            tariff not in ("compute", "rights")
            or allocations is not None
            or not isinstance(recipients, (list, tuple))
            or not recipients
            or any(
                type(k) is not str
                or not k
                or k.startswith("hold:")
                or k in {ENDOWMENT, AUDIT_POOL, RIGHTS_POOL}
                for k in recipients
            )
            or (tariff == "compute" and len(set(recipients)) != len(recipients))
        ):
            raise ValueError("invalid tariff participants")
        status = "VOID" if cancel else "SETTLED"
        op_id, req = (
            "close:" + hold_id,
            [status, hold_id, allocations, tariff, recipients],
        )
        old = self._existing(conn, op_id, req)
        if old:
            return old
        row = conn.execute(
            "SELECT * FROM vouch_holds WHERE hold_id=?", (hold_id,)
        ).fetchone()
        if not row or row["status"] != "OPEN":
            raise ValueError("no open hold")
        now, idx = self._clock(conn, write=True)
        actual = row["shares"]
        if self._owned(conn, "hold:" + hold_id) != actual:
            raise ValueError("hold mismatch")
        payout = 0 if cancel else min(actual, ceil_div(row["principal"] * Q64, idx))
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
        else:
            credits = split_shares(payout, allocations)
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
                "seller_shortfall_micro_knc": 0
                if cancel
                else row["principal"] - live_value(payout, idx),
            },
        )
        conn.execute(
            "UPDATE vouch_holds SET status=? WHERE hold_id=?", (status, hold_id)
        )
        return result

    def settle(self, conn, hold_id, *, allocations=None, tariff=None, recipients=None):
        return self._close(conn, hold_id, False, allocations, tariff, recipients)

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
            done = conn.execute(
                "SELECT COUNT(*) FROM vouch_ops WHERE op_id LIKE 'close:compute:%' "
                "AND json_extract(result,'$.status')='SETTLED'"
            ).fetchone()[0]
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
                "verified_compute_receipts_count": done,
            }
