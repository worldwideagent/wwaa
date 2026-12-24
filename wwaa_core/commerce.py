"""WWAP-COMMERCE-CLOSE/1.0. Durable, single-asset, single-slice SDK.

Commands and statements are canonical bytes. Signing and verification are
injected so the caller can use an existing isolated signer. A writer lease is
an external trust input, never reconstructed solely from a restored database.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import warnings
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from itertools import pairwise

from .broker import Broker, Intent, warn_unissued
from .canonical import canonical_bytes, digest, strict_loads
from .mandate import Mandate
from .vouch import Q64, live_value

PROFILE = "WWAP-COMMERCE-CLOSE/1.0"
OTHER_POLICY = (
    "dedicated budget or policy mismatch: this journal belongs to another mandate, "
    "asset or clock setting. After renew() open it with the new mandate. Use "
    "add_clock() to give it a clock"
)
RECEIPT = PROFILE.encode() + b"\0"
REQUEST = PROFILE.encode() + b"/COMMAND\0"
ROLES = {"ORDER", "INVENTORY", "PAYMENT", "OTHER"}
SIGN = Callable[[bytes], str]
VERIFY = Callable[[str, bytes, str], bool]
OPTIONAL_MEMBERS = ("reservation_id", "payment_operation_id")
MAX_REASON = 512


class Refused(ValueError):
    """A command cannot be admitted. Query the journal before resubmitting.

    `code` is stable for programs. `reasons` lists every limit of the mandate
    that stopped a purchase. Both are for the principal. Do not send them to
    the other party.
    """

    def __init__(self, message="", *, code="REFUSED", reasons=()):
        super().__init__(message)
        self.code = code
        self.reasons = tuple(reasons) or (code,)


class _LostCover(Exception):
    """Abort the attempted instruction but commit a scoped funding stop."""


def check(condition, message, code="REFUSED"):
    if not condition:
        raise Refused(message, code=code)


def text_id(value):
    return type(value) is str and bool(value.strip())


def amount(value):
    return type(value) is int and 0 <= value <= 2**53 - 1


def iso(now):
    check(amount(now), "invalid time")
    return datetime.fromtimestamp(now, UTC).isoformat().replace("+00:00", "Z")


def encode(obj):
    return canonical_bytes(obj).decode("utf8")


def signed(body, domain, signer):
    sig = signer(domain + canonical_bytes(body))
    check(text_id(sig), "missing signature")
    return dict(body, signature=sig)


def checked(obj, domain, identity, verifier):
    data = strict_loads(canonical_bytes(obj))
    check(isinstance(data, dict), "invalid envelope")
    sig = data.pop("signature", None)
    check(
        text_id(sig)
        and not sig.startswith("SYNTHETIC-PLACEHOLDER")
        and verifier(identity, domain + canonical_bytes(data), sig) is True,
        "signature or role rejected",
    )
    return data


@dataclass(frozen=True)
class Owner:
    issuer: str
    role: str
    key: str
    epoch: int = 1
    parent: str = ""


@dataclass(frozen=True)
class Purchase:
    principal: str
    intent: Intent
    quote_digest: str
    owners: tuple[Owner, ...]
    accept_until: int
    retry_until: int
    slice_id: str = "whole"
    asset: str = "TEST"

    def __post_init__(self):
        check(
            isinstance(self.owners, tuple) and isinstance(self.intent, Intent),
            "immutable plan required",
        )
        i = self.intent
        check(
            all(
                text_id(s)
                for s in (
                    self.principal,
                    self.asset,
                    self.slice_id,
                    self.quote_digest,
                    i.operation_id,
                    i.action,
                    i.provider,
                    i.payload_cid,
                    i.terms_cid,
                )
            ),
            "incomplete purchase",
        )
        check(
            amount(i.amount) and amount(self.accept_until) and amount(self.retry_until),
            "invalid amount or window",
        )
        check(
            all(
                isinstance(o, Owner)
                and o.role in ROLES
                and text_id(o.key)
                and text_id(o.issuer)
                and amount(o.epoch)
                and type(o.parent) is str
                for o in self.owners
            ),
            "invalid owner",
        )
        keys = {o.key: o for o in self.owners}
        check(len(keys) == len(self.owners), "duplicate slot")
        check(
            {"ORDER", "INVENTORY", "PAYMENT"} <= {o.role for o in self.owners}
            and sum(o.role == "PAYMENT" for o in self.owners) == 1,
            "one payment authority plus order and inventory required",
        )
        for slot in self.owners:
            seen = set()
            while slot.parent:
                check(
                    slot.parent in keys and slot.parent not in seen,
                    "incomplete or cyclic plan",
                )
                seen.add(slot.parent)
                slot = keys[slot.parent]

    @property
    def op(self):
        return self.intent.operation_id

    @property
    def cid(self):
        return digest(PROFILE + "/ACTION", asdict(self))

    def bindings(self, owner):
        check(owner in self.owners, "unknown owner")
        return {
            "schema": PROFILE,
            "issuer_id": owner.issuer,
            "provider_id": self.intent.provider,
            "principal_scope": self.principal,
            "role": owner.role,
            "original_operation_id": self.op,
            "owner_operation_id": owner.key,
            "action_intent_digest": self.cid,
            "quote_digest": self.quote_digest,
            "term_cid": self.intent.terms_cid,
            "slice_id": self.slice_id,
            "owner_set_digest": digest(
                PROFILE + "/PLAN", [asdict(o) for o in self.owners]
            ),
            "owner_epoch": str(owner.epoch),
        }

    def children(self, owner):
        return sorted(o.key for o in self.owners if o.parent == owner.key)

    @classmethod
    def load(cls, wire):
        d = strict_loads(wire)
        i = d.pop("intent")
        for key in ("data_scope", "rights"):
            i[key] = tuple(i[key])
        return cls(
            intent=Intent(**i), owners=tuple(Owner(**o) for o in d.pop("owners")), **d
        )


def journal_file(path):
    name = os.fsdecode(path)
    in_memory = name in ("", ":memory:") or (
        name.startswith("file:") and (":memory:" in name or "mode=memory" in name)
    )
    check(
        not in_memory,
        "a journal needs a real file, because every call opens it again. "
        "In a test use tmp_path / 'journal.db'",
        "NO_DURABLE_FILE",
    )
    return name


@contextmanager
def transaction(path, writable=True):
    db = sqlite3.connect(journal_file(path), isolation_level=None, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        # A receipt leaves right after the commit. EXTRA also syncs the folder
        # when the rollback journal is removed, so that a power cut cannot
        # bring the journal back and undo a decision that was already signed.
        db.execute("PRAGMA synchronous=EXTRA")
        if sys.platform == "darwin":
            db.execute("PRAGMA fullfsync=ON")
        check(
            db.execute("PRAGMA synchronous").fetchone()[0] == 3,
            "this SQLite build cannot keep a commit through a power cut",
            "NOT_DURABLE",
        )
        db.execute("BEGIN IMMEDIATE" if writable else "BEGIN")
        yield db
        db.commit()
    finally:
        db.close()  # rollback any incomplete operation


def request(purchase, kind, command_id, refund=0):
    check(
        kind in {"EXECUTE", "CLOSE", "REVERSE"}
        and text_id(command_id)
        and amount(refund)
        and refund <= purchase.intent.amount,
        "invalid command",
    )
    check(kind == "REVERSE" or refund == 0, "refund outside remedy")
    return {
        "kind": kind,
        "command_id": command_id,
        "action_intent_digest": purchase.cid,
        "principal_scope": purchase.principal,
        "refund": refund,
    }


def statement(
    p,
    owner,
    state,
    version,
    now,
    *,
    children=None,
    close_id=None,
    refund=0,
    gross=None,
    reason=None,
):
    """Produce a typed statement and the exact evidence committed by its hash.

    `gross` is what the payment owner really charged. It can be lower than the
    approved amount, never higher, and defaults to the approved amount.
    """
    effects = [] if state in {"PENDING", "FENCED_UNUSED"} else [owner.key]
    ceiling = p.intent.amount if owner.role == "PAYMENT" and effects else 0
    gross = ceiling if gross is None else gross
    if owner.role != "PAYMENT":
        refund = 0
    check(
        amount(gross) and gross <= ceiling,
        "charge above the approved amount",
        "OVER_CHARGE",
    )
    check(
        amount(refund) and refund <= gross, "refund above the charge", "OVER_REFUND"
    )
    proof = {
        "slot": owner.key,
        "asset": p.asset,
        "gross": gross,
        "refund": refund,
        "sealed": state != "PENDING",
        "action": p.cid,
        "sequence": str(version),
    }
    body = dict(
        p.bindings(owner),
        disposition=state,
        reason=reason
        or {
            "PENDING": "NO_FINAL_RESULT",
            "FENCED_UNUSED": "REFUSED_BEFORE_USE",
            "EFFECT_FINAL": "EXECUTED",
            "EFFECT_REVERSED": "REMEDY_FINAL",
        }[state],
        fence_version=str(version),
        effective_at=iso(now),
        effect_refs=effects,
        evidence_digests=[digest(PROFILE + "/EVIDENCE", proof)],
        child_refs=p.children(owner) if children is None else children,
    )
    if close_id is not None:
        body["close_request_id"] = close_id
    return {"receipt": body, "proof": proof}


def validate(package, p, owner, verify):
    """Verify the native evidence subprofile. Unknown encodings fail closed."""
    check(
        type(package) is dict and set(package) == {"receipt", "proof"},
        "unsupported package",
    )
    body = checked(package["receipt"], RECEIPT, owner.issuer, verify)
    state = body.get("disposition")
    check(
        state in ("PENDING", "FENCED_UNUSED", "EFFECT_FINAL", "EFFECT_REVERSED"),
        "invalid disposition",
    )
    proof = package["proof"]
    check(
        isinstance(proof, dict)
        and amount(proof.get("gross"))
        and amount(proof.get("refund"))
        and proof["refund"] <= proof["gross"] <= p.intent.amount
        and (
            not proof["refund"]
            or (state == "EFFECT_REVERSED" and owner.role == "PAYMENT")
        ),
        "invalid remedy",
    )
    children = body.get("child_refs")
    check(
        type(children) is list
        and all(text_id(x) for x in children)
        and children == sorted(set(children)),
        "invalid child list",
    )
    if "close_request_id" in body:
        check(text_id(body["close_request_id"]), "invalid close request")
    try:
        version = int(body["fence_version"])
        now = int(datetime.fromisoformat(body["effective_at"]).timestamp())
    except (TypeError, KeyError, ValueError, OverflowError, OSError) as e:
        raise Refused("invalid version or time") from e
    check(amount(version) and (version == 0) == (state == "PENDING"), "missing fence")
    expected = statement(
        p,
        owner,
        state,
        version,
        now,
        children=children,
        close_id=body.get("close_request_id"),
        refund=proof["refund"],
        gross=proof["gross"],
    )
    for key in OPTIONAL_MEMBERS:
        if key in body:
            check(text_id(body[key]), "invalid " + key)
            expected["receipt"][key] = body[key]
    # The wire contract permits issuer-specific explanations. Only the typed
    # disposition and its bound proof decide the effect.
    check(text_id(body.get("reason")), "missing reason")
    expected["receipt"]["reason"] = body["reason"]
    check(
        canonical_bytes(expected) == canonical_bytes({"receipt": body, "proof": proof}),
        "receipt or evidence differs from the pinned operation",
    )
    return body


@dataclass(frozen=True)
class Charged:
    """A payment hook returns this when the final price is below the ceiling."""

    amount: int


class OwnerJournal:
    """One signing authority. All admission paths must share this database.

    The writer callback must hold a current lease through commit. External
    actions are out of scope for this native SQLite adapter. A transactional
    effect hook may update local business tables through the same connection.

    Without `apply` this journal says yes to every valid order, at the price the
    buyer wrote. A seller needs a hook that confirms the quote and the price.
    Pass `clock` so that the deadline is checked after the wait for the lock.
    """

    def __init__(
        self,
        path,
        owner: Owner,
        signer: SIGN,
        verify_request: VERIFY,
        current_writer,
        apply=None,
        *,
        clock=None,
    ):
        check(clock is None or callable(clock), "invalid clock")
        self.path, self.owner = path, owner
        self.signer, self.verify_request = signer, verify_request
        self.current_writer, self.apply = current_writer, apply
        self.clock = clock
        with transaction(path) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS commerce_slots(
                slot TEXT PRIMARY KEY, action TEXT NOT NULL, record TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS commerce_commands(
                slot TEXT, id TEXT, payload TEXT, result TEXT, PRIMARY KEY(slot,id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS commerce_children(
                slot TEXT, action TEXT, child TEXT, PRIMARY KEY(slot,child))""")

    def _slot(self, p):
        o = self.owner
        check(
            o in p.owners and self.current_writer(o) is True, "stale or offline owner"
        )
        return encode([o.issuer, p.principal, o.role, o.key])

    def _read(self, db, p):
        slot = self._slot(p)
        row = db.execute(
            "SELECT * FROM commerce_slots WHERE slot=?", (slot,)
        ).fetchone()
        pending = db.execute(
            "SELECT * FROM commerce_children WHERE slot=?", (slot,)
        ).fetchall()
        check(
            (not row or row["action"] == p.cid)
            and all(r["action"] == p.cid for r in pending),
            "owner key conflicts with prior operation",
        )
        children = sorted(set(p.children(self.owner)) | {r["child"] for r in pending})
        return (slot, strict_loads(row["record"]) if row else None, children)

    def _deliver(self, item):
        return {
            "receipt": signed(item["receipt"], RECEIPT, self.signer),
            "proof": item["proof"],
        }

    def status(self, p, now):
        with transaction(self.path, False) as db:
            _, item, children = self._read(db, p)
        return self._deliver(
            item or statement(p, self.owner, "PENDING", 0, now, children=children)
        )

    def register_child(self, p, child):
        """Called only by the authorized local delegator before handing off work."""
        check(text_id(child), "empty child")
        with transaction(self.path) as db:
            slot, item, _ = self._read(db, p)
            check(not item, "delegation sealed")
            db.execute(
                "INSERT OR IGNORE INTO commerce_children VALUES(?,?,?)",
                (slot, p.cid, child),
            )
            self._slot(p)  # the delegator must still hold its lease at commit

    def _authentic(self, p, command):
        body = checked(command, REQUEST, p.principal, self.verify_request)
        kind, key, refund = body.get("kind"), body.get("command_id"), body.get("refund")
        check(body == request(p, kind, key, refund), "command binding")
        return body

    def _instant(self, now):
        """Call this while holding the write lock. The wait for it can be long."""
        check(amount(now), "invalid time")
        if self.clock is None:
            return now
        current = self.clock()
        check(amount(current), "invalid time")
        return max(now, current)

    @staticmethod
    def _answered(db, slot, body):
        """The stored answer to this exact command, if it was handled before."""
        old = db.execute(
            "SELECT * FROM commerce_commands WHERE slot=? AND id=?",
            (slot, body["command_id"]),
        ).fetchone()
        if old is None:
            return None
        check(old["payload"] == encode(body), "conflicting command")
        return strict_loads(old["result"])

    @staticmethod
    def _store(db, p, slot, body, item):
        # Persist the decision before signing. The command log is also
        # the replayable receipt outbox following a lost acknowledgment.
        db.execute(
            "INSERT OR REPLACE INTO commerce_slots VALUES(?,?,?)",
            (slot, p.cid, encode(item)),
        )
        db.execute(
            "INSERT INTO commerce_commands VALUES(?,?,?,?)",
            (slot, body["command_id"], encode(body), encode(item)),
        )

    def _first_decision(self, db, p, body, now, children):
        kind = body["kind"]
        check(kind != "REVERSE", "no prior effect")
        if kind == "CLOSE" or now >= p.accept_until:
            return statement(
                p,
                self.owner,
                "FENCED_UNUSED",
                1,
                now,
                children=children,
                close_id=body["command_id"] if kind == "CLOSE" else None,
            )
        result = self.apply(db, p, kind, 0) if self.apply else None
        gross = None
        if isinstance(result, Charged):
            check(self.owner.role == "PAYMENT", "only the payment owner charges")
            gross = result.amount
        return statement(
            p, self.owner, "EFFECT_FINAL", 1, now, children=children, gross=gross
        )

    def _reversal(self, db, p, body, now, children, item):
        check(
            item["receipt"]["disposition"] == "EFFECT_FINAL", "remedy not applicable"
        )
        item = statement(
            p,
            self.owner,
            "EFFECT_REVERSED",
            2,
            now,
            children=children,
            close_id=body["command_id"],
            refund=body["refund"],
            gross=item["proof"]["gross"],
        )
        if self.apply:
            self.apply(db, p, "REVERSE", item["proof"]["refund"])
        return item

    def process(self, p, command, now):
        body = self._authentic(p, command)
        with transaction(self.path) as db:
            now = self._instant(now)
            slot, item, children = self._read(db, p)
            answer = self._answered(db, slot, body)
            if answer is None:
                if item is None:
                    answer = self._first_decision(db, p, body, now, children)
                elif body["kind"] == "REVERSE":
                    answer = self._reversal(db, p, body, now, children, item)
                else:
                    answer = item
                self._store(db, p, slot, body, answer)
            # An effect hook may have lost its lease. Roll it back with the
            # slot and outbox, before any signed response leaves this writer.
            self._slot(p)
        return self._deliver(answer)

    def refuse(self, p, command, now, reason="REJECTED_BEFORE_ACCEPTANCE"):
        """Commit a final no to an order, for example when the room is sold.

        Call it only if nothing was started for this order and nothing was sent
        to another system. An earlier decision wins and is returned unchanged.
        If a registered child may hold the work, the answer stays PENDING. The
        same order sent again later gets the same refusal.
        """
        check(
            text_id(reason) and len(reason) <= MAX_REASON,
            f"give a reason of at most {MAX_REASON} characters",
        )
        body = self._authentic(p, command)
        check(body["kind"] == "EXECUTE", "only an order can be refused")
        with transaction(self.path) as db:
            now = self._instant(now)
            slot, item, children = self._read(db, p)
            answer = self._answered(db, slot, body) or item
            if answer is None:
                handed_off = db.execute(
                    "SELECT 1 FROM commerce_children WHERE slot=?", (slot,)
                ).fetchone()
                if handed_off:
                    answer = statement(
                        p, self.owner, "PENDING", 0, now, children=children
                    )
                else:
                    answer = statement(
                        p,
                        self.owner,
                        "FENCED_UNUSED",
                        1,
                        now,
                        children=children,
                        reason=reason,
                    )
                    self._store(db, p, slot, body, answer)
            self._slot(p)
        return self._deliver(answer)


@dataclass(frozen=True)
class Coverage:
    """Receipt from a funding adapter. Decimal strings retain Q64.64 precision.

    `entry_index` is the index when the buyer funded the backing lot. With it,
    the seller lien must also cover what the buyer paid in at that index, so a
    breach can be made good. For renewed or mixed lots pass the exact product of
    shares and entry index as `refund_reference_num` instead. Without either
    the coverage protects the principal only.
    """

    backing_lot: str
    lien_lot: str
    buyer_shares: str
    seller_shares: str
    floor_index: str
    principal: int
    until: int
    unused_credit: int = 0
    entry_index: str | None = None
    refund_reference_num: str | None = None

    def record(self):
        """The stored form. Absent members stay absent, as in older journals."""
        return {k: v for k, v in asdict(self).items() if v is not None}

    @property
    def kind(self):
        restitution = self.entry_index or self.refund_reference_num
        return "BREACH_RESTITUTION" if restitution else "PRINCIPAL_ONLY"

    def _check_refund_reference(self, floor):
        if self.kind == "PRINCIPAL_ONLY":
            return
        check(
            self.entry_index is None or self.refund_reference_num is None,
            "give entry_index or refund_reference_num, not both",
        )
        if self.entry_index is not None:
            check(floor <= int(self.entry_index) <= Q64, "invalid entry index")
            reference = int(self.buyer_shares) * int(self.entry_index)
        else:
            reference = int(self.refund_reference_num)
            check(reference >= self.principal * Q64, "invalid refund reference")
        check(
            int(self.seller_shares) * floor
            >= reference - int(self.buyer_shares) * floor,
            "seller lien does not cover the buyer's refund reference",
            "LIEN_TOO_SMALL",
        )

    def check(self, ceiling, now):
        check(
            text_id(self.backing_lot)
            and text_id(self.lien_lot)
            and self.backing_lot != self.lien_lot,
            "overlapping funding lots",
        )
        units = [self.buyer_shares, self.seller_shares, self.floor_index]
        units += [
            n for n in (self.entry_index, self.refund_reference_num) if n is not None
        ]
        for n in units:
            check(
                text_id(n)
                and n.isascii()
                and n.isdecimal()
                and len(n) <= 80
                and str(int(n)) == n,
                "invalid share units",
            )
        floor = int(self.floor_index)
        check(
            0 < floor <= Q64
            and amount(self.until)
            and now < self.until
            and amount(self.unused_credit)
            and amount(self.principal)
            and self.principal <= ceiling,
            "unfunded window",
        )
        check(
            live_value(int(self.buyer_shares), floor) >= self.principal
            and live_value(int(self.seller_shares), floor) >= ceiling - self.principal,
            "insufficient protected backing",
        )
        self._check_refund_reference(floor)


def mandate_record(mandate):
    return {
        k: sorted(v) if isinstance(v, frozenset) else v
        for k, v in asdict(mandate).items()
    }


def policy(root):
    return digest(PROFILE + "/POLICY", mandate_record(root))


# What a purchase takes from the current mandate. An earlier period keeps what it
# already counted. Anything found later, for example in a dispute, counts now.
EARLIER = """coalesce((SELECT counted FROM closed_periods
    WHERE closed_periods.op=purchases.op),0)"""
SPEND = f"coalesce(sum(max(0,spent-{EARLIER})),0)"

FORMAT = 3
FIRST_TABLES = (
    "closure_policy",
    "purchases",
    "dispatch",
    "observations",
    "funding_lots",
    "adjustments",
    "signed_commands",
)
ADDED_TABLES = {
    "choices": "choice_id TEXT PRIMARY KEY, slices TEXT, declared INTEGER",
    "mandates": "epoch INTEGER PRIMARY KEY, body TEXT",
    "delegations": """id TEXT PRIMARY KEY, epoch INTEGER, parent TEXT,
        delegate TEXT, budget INTEGER, max_depth INTEGER, body TEXT,
        UNIQUE(epoch,delegate)""",
    "closed_periods": "op TEXT PRIMARY KEY, epoch INTEGER, counted INTEGER",
    "capabilities": "op TEXT, slot TEXT, digest TEXT, PRIMARY KEY(op,slot)",
    "superseded_polls": """op TEXT, slot TEXT, record_id TEXT, package TEXT,
        PRIMARY KEY(op,slot,record_id)""",
    "replaced_signatures": """op TEXT, slot TEXT, record_id TEXT, package TEXT,
        PRIMARY KEY(op,slot,record_id,package)""",
    "reviews": "id INTEGER PRIMARY KEY, op TEXT, decision TEXT",
}


class ClosureBroker:
    """Opt-in durable budget authority. Use one journal per principal and budget.

    The caller controls the trusted time source, grant inputs, writer lease and
    private choice mapping. All prices are integer all-in ceilings in one asset.
    Only the broker creates executable commands. Receipts never act as commands.

    Pass `decision_clock` so that expiry does not depend on the caller's `now`.
    Pass `authorities(provider, owner, asset)` so that no order is signed for a
    payment issuer nobody approved. It returns a dict with at least `profile`
    and `role`, or None for an unknown issuer.
    """

    def __init__(
        self,
        path,
        root: Mandate,
        signer: SIGN,
        verify: VERIFY,
        writer,
        *,
        asset="TEST",
        restore_refunds=True,
        verify_funding=None,
        funding_clock=None,
        decision_clock=None,
        review_channel="principal",
        poll_seconds=60,
        authorities=None,
    ):
        check(text_id(asset) and type(restore_refunds) is bool, "invalid budget policy")
        check(
            (funding_clock is None) == (verify_funding is None),
            "funding clock required",
        )
        check(
            text_id(review_channel) and amount(poll_seconds) and poll_seconds > 0,
            "missing review route or interval",
        )
        self.funding_clock, self.review_channel, self.poll_seconds = (
            funding_clock,
            review_channel,
            poll_seconds,
        )
        self.path, self.root, self.signer, self.verify = path, root, signer, verify
        self.writer, self.asset, self.restore_refunds = writer, asset, restore_refunds
        self.verify_funding = verify_funding
        check(
            decision_clock is None or callable(decision_clock), "invalid decision clock"
        )
        self.decision_clock = decision_clock
        check(authorities is None or callable(authorities), "invalid authorities")
        self.authorities = authorities
        self._warn_open_settings()
        self._binding = self._policy_binding()
        self._read_only = False
        with transaction(path) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS closure_policy (id INTEGER PRIMARY KEY, binding TEXT)"
            )
            db.execute(
                "INSERT OR IGNORE INTO closure_policy VALUES (1,?)", (self._binding,)
            )
            check(
                db.execute("SELECT binding FROM closure_policy WHERE id=1").fetchone()[
                    0
                ]
                == self._binding,
                OTHER_POLICY,
                "DIFFERENT_POLICY",
            )
            db.execute("""CREATE TABLE IF NOT EXISTS purchases(
                op TEXT PRIMARY KEY, plan TEXT, choice TEXT, generation INTEGER,
                delegate TEXT, grant_digest TEXT, spent INTEGER, state TEXT,
                stopped INTEGER, coverage TEXT, breached INTEGER DEFAULT 0,
                review_at INTEGER, UNIQUE(choice,generation))""")
            db.execute("""CREATE TABLE IF NOT EXISTS dispatch(
                id TEXT PRIMARY KEY, op TEXT, payload TEXT, sent INTEGER DEFAULT 0)""")
            db.execute("CREATE INDEX IF NOT EXISTS dispatch_op ON dispatch(op)")
            db.execute("""CREATE TABLE IF NOT EXISTS signed_commands(
                id TEXT PRIMARY KEY, envelope TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS observations(
                op TEXT, slot TEXT, record_id TEXT, package TEXT,
                PRIMARY KEY(op,slot,record_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS funding_lots(
                id TEXT PRIMARY KEY, op TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS adjustments(
                op TEXT PRIMARY KEY, returned INTEGER, charged INTEGER)""")
            for table, columns in ADDED_TABLES.items():
                db.execute(f"CREATE TABLE IF NOT EXISTS {table}({columns})")
            self._upgrade(db)

    def _warn_open_settings(self):
        if self.decision_clock is None and self.funding_clock is None:
            warnings.warn(
                "ClosureBroker has no decision_clock, so a wrong `now` from the "
                "caller can use an expired mandate. Pass decision_clock.",
                stacklevel=3,
            )
        if self.authorities is None:
            warnings.warn(
                "ClosureBroker has no authorities check, so it signs orders for "
                "any payment issuer named in the plan. Pass authorities.",
                stacklevel=3,
            )

    @staticmethod
    def _writer_connection(db):
        # Old, already-open binaries never register this SQLite function.
        # This is a local schema compatibility check, not a lease service.
        db.create_function(f"wwaa_closure_writer_v{FORMAT}", 0, lambda: 1)

    def _upgrade(self, db):
        db.execute(
            "CREATE TABLE IF NOT EXISTS closure_format(version INTEGER PRIMARY KEY)"
        )
        versions = [r[0] for r in db.execute("SELECT version FROM closure_format")]
        if versions == [FORMAT]:
            return
        check(versions in ([], [2]), "unsupported broker journal")
        populated = db.execute("SELECT 1 FROM purchases LIMIT 1").fetchone()
        if populated:
            self._writable()
        self._writer_connection(db)
        # Install the guard and account for historical credits atomically.
        # All writes used by older brokers pass one of these guards.
        for table in (*FIRST_TABLES[1:], *ADDED_TABLES):
            for event in ("INSERT", "UPDATE"):
                db.execute(f"DROP TRIGGER IF EXISTS closure_v2_{table}_{event}")
                db.execute(f"""CREATE TRIGGER IF NOT EXISTS
                    closure_v{FORMAT}_{table}_{event} BEFORE {event} ON {table}
                    BEGIN SELECT wwaa_closure_writer_v{FORMAT}(); END""")
        if not versions:
            self._recheck_releases(db)
        self._adopt_choices(db)
        self._record_mandate(db, self.root)
        db.execute("DELETE FROM closure_format")
        db.execute("INSERT INTO closure_format VALUES (?)", (FORMAT,))
        if populated:
            self._writable()

    def _recheck_releases(self, db):
        for row in db.execute("""SELECT p.*, a.charged, a.returned
                   FROM purchases p LEFT JOIN adjustments a USING(op)
                   WHERE p.state='RELEASED'""").fetchall():
            p = Purchase.load(row["plan"])
            latest, conflict, unverified = self._latest(db, p)
            check(
                not unverified,
                "stored evidence cannot be checked now, so the journal was not "
                "upgraded and nothing changed. Open it again when every issuer "
                "key can be looked up",
                "EVIDENCE_UNVERIFIABLE",
            )
            if (
                conflict
                or row["breached"]
                or row["charged"] != row["spent"]
                or row["returned"] != p.intent.amount - row["spent"]
                or self._retained(p, latest) != row["spent"]
            ):
                self._review(db, row, p)

    @staticmethod
    def _adopt_choices(db):
        """Fix the slices that an older journal already uses."""
        used = {}
        for row in db.execute("SELECT DISTINCT choice FROM purchases"):
            choice_id, slice_id = strict_loads(row["choice"])
            used.setdefault(choice_id, set()).add(slice_id)
        for choice_id, slices in used.items():
            db.execute(
                "INSERT OR IGNORE INTO choices VALUES(?,?,?)",
                (choice_id, encode(sorted(slices)), int("whole" in slices)),
            )

    @staticmethod
    def _record_mandate(db, root):
        db.execute(
            "INSERT OR IGNORE INTO mandates VALUES(?,?)",
            (root.policy_epoch, encode(mandate_record(root))),
        )

    @staticmethod
    def _review(db, row, p):
        db.execute(
            "UPDATE purchases SET state='REVIEW',stopped=1 WHERE choice=?",
            (row["choice"],),
        )
        # Keep the posting and all successors. Restore only the disputed
        # operation's ceiling, even when this makes the balance negative.
        db.execute("UPDATE purchases SET spent=? WHERE op=?", (p.intent.amount, p.op))
        return "REVIEW"

    def _policy_binding(self, *, root=None, clock=None):
        parts = [
            policy(root or self.root),
            self.asset,
            self.restore_refunds,
            self.verify_funding is not None,
        ]
        if (clock or self.decision_clock) is not None:
            parts.append("live-decision-clock")
        return encode(parts)

    def _check_binding(self, db):
        binding = db.execute("SELECT binding FROM closure_policy WHERE id=1").fetchone()
        check(
            binding
            and binding[0] == self._binding
            and self._binding == self._policy_binding(),
            OTHER_POLICY,
            "DIFFERENT_POLICY",
        )

    def _rebind(self, db, binding):
        db.execute("UPDATE closure_policy SET binding=? WHERE id=1", (binding,))

    def renew(self, root: Mandate, authorize, *, carry_spend: bool):
        """Continue this journal under the principal's next mandate.

        Every purchase, choice and dispute stays. Open exposure always counts in
        full against the new budget. `carry_spend` says whether finished
        purchases count too (a higher or longer limit for the same period) or
        not (a new period). Orders made under the old mandate cannot be sent
        again. Status, close and refund go on. Issue delegated mandates again
        with grant(). `authorize(old, new)` must return True.
        """
        old = self.root
        check(type(carry_spend) is bool, "say whether finished spend carries over")
        check(
            isinstance(root, Mandate)
            and root.principal == old.principal
            and root.budget_id == old.budget_id
            and root.policy_epoch == old.policy_epoch + 1,
            "a renewal keeps the principal and budget_id and adds one to policy_epoch",
        )
        binding = self._policy_binding(root=root)
        with self._write() as db:
            check(authorize(old, root) is True, "renewal not authorized")
            self._rebind(db, binding)
            self._record_mandate(db, root)
            if not carry_spend:
                db.execute(
                    f"""INSERT OR REPLACE INTO closed_periods
                       SELECT op,?,max(spent,{EARLIER}) FROM purchases
                       WHERE state IN ('SETTLED','RELEASED')""",
                    (old.policy_epoch,),
                )
        self.root, self._binding = root, binding

    def add_clock(self, decision_clock, authorize):
        """Bind a live clock to a journal that was made without one.

        This cannot be undone. Open the journal with decision_clock from then on.
        `authorize(root)` must return True.
        """
        check(callable(decision_clock), "invalid decision clock")
        check(self.decision_clock is None, "this journal already has a clock")
        binding = self._policy_binding(clock=decision_clock)
        with self._write() as db:
            check(authorize(self.root) is True, "clock change not authorized")
            self._rebind(db, binding)
        self.decision_clock, self._binding = decision_clock, binding

    def grant(self, mandate: Mandate, parent=None, *, authorize, max_depth=0):
        """Issue a delegated allowance that also draws on every mandate above it.

        `parent` is an issued mandate, or None for the root. After the first
        grant this journal refuses every mandate it did not issue. `max_depth`
        is the number of further levels the delegate may hand on.
        `authorize(mandate, parent)` must return True.
        """
        parent = self.root if parent is None else parent
        check(amount(max_depth), "invalid delegation depth")
        with self._write() as db:
            above = self._line(db, parent, known=True)
            check(
                mandate.is_subset_of(parent),
                "a delegate cannot get more than its parent has",
                "OUTSIDE_PARENT_MANDATE",
            )
            check(
                not above or max_depth < above[0]["max_depth"],
                "the parent mandate does not allow this depth",
                "DELEGATION_TOO_DEEP",
            )
            row = (
                policy(mandate),
                mandate.policy_epoch,
                policy(parent),
                mandate.delegate,
                mandate.budget,
                max_depth,
                encode(mandate_record(mandate)),
            )
            held = db.execute(
                "SELECT * FROM delegations WHERE epoch=? AND delegate=?",
                (mandate.policy_epoch, mandate.delegate),
            ).fetchone()
            if held and tuple(held) == row:
                return row[0]
            check(
                not held and mandate.delegate != self.root.delegate,
                "this delegate name already has a mandate",
                "DELEGATE_NAME_USED",
            )
            check(authorize(mandate, parent) is True, "delegation not authorized")
            db.execute("INSERT INTO delegations VALUES(?,?,?,?,?,?,?)", row)
        return row[0]

    def _line(self, db, mandate, *, known=False):
        """The issued mandate and every mandate above it, below the root."""
        line, ref, root = [], policy(mandate), policy(self.root)
        if not known and not self._has_grants(db):
            return line
        while ref != root:
            row = db.execute("SELECT * FROM delegations WHERE id=?", (ref,)).fetchone()
            check(
                row is not None,
                "this journal never issued that mandate. The principal has to "
                "call grant() first",
                "MANDATE_NOT_ISSUED",
            )
            line.append(row)
            ref = row["parent"]
        return line

    @staticmethod
    def _has_grants(db):
        return bool(db.execute("SELECT 1 FROM delegations LIMIT 1").fetchone())

    @staticmethod
    def _used(db, delegate):
        """What this delegate and everyone below it have spent or reserved.

        A purchase belongs to the line of mandates it was made under, so a later
        renewal can place the same delegate name somewhere else.
        """
        return db.execute(
            f"""WITH RECURSIVE below(id) AS (
                  SELECT id FROM delegations WHERE delegate=:name UNION
                  SELECT c.id FROM delegations c JOIN below ON c.parent=below.id)
                SELECT {SPEND} FROM purchases WHERE delegate=:name
                  OR grant_digest IN (SELECT id FROM below)""",
            {"name": delegate},
        ).fetchone()[0]

    def _instant(self, now):
        samples = [now]
        if self.decision_clock is not None:
            samples.append(self.decision_clock())
        if self.funding_clock is not None:
            samples.append(self.funding_clock()[0])
        check(all(amount(t) for t in samples), "invalid decision time")
        return max(samples)

    def _writable(self):
        check(
            not self._read_only and self.writer() is True, "read-only or stale writer"
        )

    @contextmanager
    def _write(self):
        """Recheck an external lease after callbacks, while still serialized."""
        lost = False
        with transaction(self.path) as db:
            self._writable()
            self._writer_connection(db)
            self._check_binding(db)
            db.execute("SAVEPOINT attempt")
            try:
                yield db
            except _LostCover as exc:
                db.execute("ROLLBACK TO attempt")
                db.execute(
                    "UPDATE purchases SET stopped=1,breached=1 WHERE op=?",
                    (exc.args[0],),
                )
                lost = True
            db.execute("RELEASE attempt")
            self._writable()
        if lost:
            raise Refused("funding unavailable", code="COVERAGE_BREACH")

    @staticmethod
    def _row(db, op):
        row = db.execute("SELECT * FROM purchases WHERE op=?", (op,)).fetchone()
        check(row is not None, "unknown original operation")
        return row

    @staticmethod
    def _current(db, choice):
        return db.execute(
            "SELECT * FROM purchases WHERE choice=? ORDER BY generation DESC LIMIT 1",
            (choice,),
        ).fetchone()

    def _balance(self, db):
        self._check_binding(db)
        spent = db.execute(f"SELECT {SPEND} FROM purchases").fetchone()[0]
        return self.root.budget - spent

    @property
    def remaining(self):
        with transaction(self.path, False) as db:
            return self._balance(db)

    def _uncovered(self, r, now=None):
        if not r["coverage"] or r["state"] in {"RELEASED", "SETTLED"}:
            return False
        c = Coverage(**strict_loads(r["coverage"]))
        at, index = self.funding_clock()
        check(
            amount(at) and type(index) is int and 0 < index <= Q64,
            "invalid funding snapshot",
        )
        return (
            max(at, now if now is not None else at) >= c.until
            or index < int(c.floor_index)
            or self.verify_funding(Purchase.load(r["plan"]), c) is not True
        )

    def status(self, op, now):
        check(amount(now), "invalid status time")
        p, checked_before = self._check_stored(op)
        with transaction(self.path, False) as db:
            r = self._row(db, op)
            known, conflict, unverified = self._latest(db, p, checked_before)
            closing = r["state"] == "CLOSING" or (
                r["state"] == "REVIEW"
                and bool(self._commands(db, op) & {"CLOSE", "REVERSE"})
            )
            missing = [
                o.key
                for o in p.owners
                if o.key not in known
                or known[o.key]["receipt"]["disposition"] == "PENDING"
                or (
                    closing
                    and known[o.key]["receipt"]["disposition"] == "EFFECT_FINAL"
                )
            ]
            breach = r["breached"] or self._uncovered(r, now)
            active = r["state"] not in {"RELEASED", "SETTLED"}
            review = (
                conflict
                or breach
                or r["state"] == "REVIEW"
                or (now >= r["review_at"] and active)
            )
            outcomes = []
            for owner in p.owners:
                observed = known.get(owner.key, {})
                record = observed.get("receipt", {})
                proof = observed.get("proof", {})
                outcomes.append(
                    {
                        "issuer": owner.issuer,
                        "role": owner.role,
                        "slot": owner.key,
                        "observed": record.get("disposition", "UNKNOWN"),
                        "effective_at": record.get("effective_at"),
                        "gross": proof.get("gross"),
                        "refund": proof.get("refund"),
                    }
                )
            return {
                "outcomes": outcomes,
                "status": r["state"],
                "exposure": r["spent"],
                "remaining": self._balance(db),
                "missing": missing,
                "generation": r["generation"],
                "coverage": "COVERAGE_BREACH"
                if breach
                else ("FUNDED" if active else "CLOSED")
                if r["coverage"]
                else "UNINDEXED",
                "coverage_kind": Coverage(**strict_loads(r["coverage"])).kind
                if r["coverage"]
                else None,
                "evidence": "CONFLICT"
                if conflict
                else "UNVERIFIABLE"
                if unverified
                else "CONSISTENT",
                "review_at": r["review_at"],
                "overdue": now >= r["review_at"] and active,
                "review_channel": self.review_channel if review else None,
                "next_check_at": (
                    now + self.poll_seconds
                    if review or not active
                    else min(now + self.poll_seconds, r["review_at"])
                )
                if active or unverified
                else None,
                "next_action": "REVIEW" if review else "STATUS",
            }

    def _admit(self, db, p, mandate, now, grants):
        check(
            p.principal == self.root.principal,
            "this purchase names another principal",
            "WRONG_PRINCIPAL",
        )
        check(
            p.asset == self.asset,
            f"this budget is in {self.asset}, the purchase is in {p.asset}",
            "WRONG_ASSET",
        )
        self._in_time(p, now)
        self._allowed(p, mandate, now, grants)
        self._check_budget(db, mandate, additional=p.intent.amount)

    @staticmethod
    def _in_time(p, now):
        check(now < p.accept_until, "the quote has expired", "QUOTE_EXPIRED")
        check(now < p.retry_until, "the retry window is over", "RETRY_WINDOW_OVER")

    def _allowed(self, p, mandate, now, grants):
        decision = Broker(self.root).explain(p.intent, mandate, now, grants)
        if decision.result != "ALLOW":
            raise Refused(
                "the mandate or the rights do not allow this purchase: "
                + ", ".join(decision.reasons),
                code=decision.reasons[0],
                reasons=decision.reasons,
            )

    def _check_budget(self, db, mandate, *, additional=0):
        # After reservation this operation already counts toward every limit.
        # A dispute on another operation can consume a limit before send.
        line = self._line(db, mandate)
        limits = {row["delegate"]: row["budget"] for row in line} or {
            mandate.delegate: mandate.budget
        }
        free = [limit - self._used(db, name) for name, limit in limits.items()]
        check(
            additional <= min(self._balance(db), *free),
            "budget exceeded",
            "OVER_BUDGET",
        )

    def _check_authorities(self, db, p):
        """Every issuer must be approved for its role before an order is signed."""
        pinned = {
            row["slot"]: row["digest"]
            for row in db.execute("SELECT * FROM capabilities WHERE op=?", (p.op,))
        }
        if self.authorities is None:
            check(
                not pinned,
                "this purchase was reserved with an authorities check. Open the "
                "broker with authorities again",
                "AUTHORITY_UNCHECKED",
            )
            return
        for owner in p.owners:
            capability = self.authorities(p.intent.provider, owner, p.asset)
            check(
                isinstance(capability, dict)
                and capability.get("profile") == PROFILE
                and capability.get("role") == owner.role,
                f"{owner.issuer} is not approved as {owner.role} for "
                f"{p.intent.provider}",
                "AUTHORITY_NOT_APPROVED",
            )
            mark = digest(PROFILE + "/CAPABILITY", capability)
            check(
                pinned.get(owner.key, mark) == mark,
                f"the approval of {owner.issuer} changed after the reservation",
                "AUTHORITY_CHANGED",
            )
            db.execute(
                "INSERT OR IGNORE INTO capabilities VALUES(?,?,?)",
                (p.op, owner.key, mark),
            )

    @staticmethod
    def _claim_slice(db, choice_id, slice_id, slices):
        """Fix how a choice is divided at its first purchase and keep to it."""
        if slices is not None:
            check(
                isinstance(slices, (tuple, list, set, frozenset)),
                "slices must be a tuple of names",
            )
            slices = sorted(slices)
            check(
                slices
                and all(text_id(name) for name in slices)
                and len(set(slices)) == len(slices)
                and ("whole" not in slices or slices == ["whole"]),
                "slices must be different names, without 'whole' among parts",
            )
        row = db.execute(
            "SELECT * FROM choices WHERE choice_id=?", (choice_id,)
        ).fetchone()
        if row is None:
            fixed = slices or ["whole"]
            db.execute(
                "INSERT INTO choices VALUES(?,?,1)", (choice_id, encode(fixed))
            )
        else:
            fixed = strict_loads(row["slices"])
            if slices is not None and not row["declared"]:
                check(
                    set(fixed) <= set(slices),
                    "name every slice that already has a purchase",
                    "SLICE_CONFLICT",
                )
                fixed = slices
                db.execute(
                    "UPDATE choices SET slices=?,declared=1 WHERE choice_id=?",
                    (encode(fixed), choice_id),
                )
            check(
                slices is None or slices == fixed,
                "this choice is already divided in another way",
                "SLICE_CONFLICT",
            )
        check(
            slice_id in fixed,
            f"slice {slice_id!r} overlaps or is not part of this choice, which has "
            f"{', '.join(fixed)}. Name all parts with slices=(...) at the first "
            "purchase",
            "SLICE_CONFLICT",
        )

    def _predecessor(self, db, choice, generation):
        """Revalidate every consumed generation, including the financial posting."""
        prior = None
        count = 0
        for row in db.execute(
            """SELECT p.*, a.charged, a.returned
               FROM purchases p LEFT JOIN adjustments a USING(op)
               WHERE p.choice=? AND p.generation<=? ORDER BY p.generation""",
            (choice, generation),
        ):
            count += 1
            prior = Purchase.load(row["plan"])
            check(
                row["generation"] == count
                and row["state"] == "RELEASED"
                and not row["breached"]
                and row["charged"] == row["spent"]
                and row["returned"] == prior.intent.amount - row["spent"]
                and self._closed(db, prior) == row["spent"],
                "closure no longer verifiable. Ask the owners of the earlier "
                "purchase for their status and pass the receipts to receive()",
                "EVIDENCE_UNVERIFIABLE",
            )
        check(count == generation, "missing predecessor")
        return prior

    @staticmethod
    def _need(remaining_need, prior, p):
        check(
            callable(remaining_need) and remaining_need(prior, p) is True,
            "remaining need not confirmed",
        )

    def reserve(
        self,
        p: Purchase,
        choice_id,
        mandate,
        now,
        *,
        review_at,
        predecessor=None,
        generation=0,
        coverage: Coverage | None = None,
        grants=None,
        remaining_need=None,
        slices=None,
    ):
        """Compare-and-swap the private choice and create one durable outbox row.

        `slices` names all parts of a choice whose terms allow separate
        replacement. The first purchase fixes them. The default is one slice
        called "whole". Use the same choice_id for the same need. The broker
        cannot know that two different IDs mean the same stay.
        """
        check(
            text_id(choice_id)
            and amount(now)
            and amount(generation)
            and amount(review_at)
            and review_at > now,
            "invalid choice, generation or review time",
        )
        wire = encode(asdict(p))
        choice = encode([choice_id, p.slice_id])
        with self._write() as db:
            existing = db.execute(
                "SELECT * FROM purchases WHERE op=?", (p.op,)
            ).fetchone()
            if existing:
                prior = db.execute(
                    "SELECT op FROM purchases WHERE choice=? AND generation=?",
                    (choice, generation),
                ).fetchone()
                check(
                    existing["plan"] == wire
                    and existing["choice"] == choice
                    and existing["generation"] == generation + 1
                    and existing["review_at"] == review_at
                    and (prior["op"] if prior else None) == predecessor
                    and existing["coverage"]
                    == (encode(coverage.record()) if coverage else None)
                    and existing["grant_digest"] == policy(mandate),
                    "operation conflict",
                )
                return existing["state"]
            check(
                not db.execute("SELECT 1 FROM dispatch WHERE id=?", (p.op,)).fetchone(),
                "command ID conflict",
            )
            self._claim_slice(db, choice_id, p.slice_id, slices)
            previous = self._current(db, choice)
            if previous:
                check(
                    previous["op"] == predecessor
                    and previous["generation"] == generation
                    and previous["state"] == "RELEASED"
                    and not previous["breached"],
                    "prior commitment unresolved or choice already claimed",
                    "CHOICE_TAKEN",
                )
                prior = self._predecessor(db, choice, generation)
                self._need(remaining_need, prior, p)
            else:
                check(predecessor is None and generation == 0, "missing predecessor")
            check(
                not db.execute(
                    "SELECT 1 FROM purchases WHERE choice=? AND state='REVIEW'",
                    (choice,),
                ).fetchone(),
                "purchase under review",
                "UNDER_REVIEW",
            )
            check(
                (coverage is None) == (self.verify_funding is None),
                "coverage required or unsupported",
            )
            if coverage is not None:
                coverage.check(p.intent.amount, now)
                check(
                    not self._uncovered(
                        {
                            "coverage": encode(coverage.record()),
                            "state": "RESERVED",
                            "plan": wire,
                        },
                        now,
                    ),
                    "funding horizon unavailable",
                )
                for lot in (coverage.backing_lot, coverage.lien_lot):
                    check(
                        not db.execute(
                            "SELECT 1 FROM funding_lots WHERE id=?", (lot,)
                        ).fetchone(),
                        "funding lot reused",
                    )
                    db.execute("INSERT INTO funding_lots VALUES(?,?)", (lot, p.op))
            instant = self._instant(now)
            check(instant < review_at, "review deadline passed")
            if coverage is not None:
                coverage.check(p.intent.amount, instant)
            self._admit(db, p, mandate, instant, grants)
            self._check_authorities(db, p)
            db.execute(
                """INSERT INTO purchases
                (op,plan,choice,generation,delegate,grant_digest,spent,state,stopped,coverage,review_at)
                VALUES (?,?,?,?,?,?,?,'RESERVED',0,?,?)""",
                (
                    p.op,
                    wire,
                    choice,
                    generation + 1,
                    mandate.delegate,
                    policy(mandate),
                    p.intent.amount,
                    encode(coverage.record()) if coverage else None,
                    review_at,
                ),
            )
            db.execute(
                "INSERT INTO dispatch(id,op,payload) VALUES(?,?,?)",
                (p.op, p.op, encode(request(p, "EXECUTE", p.op))),
            )
            unissued = policy(mandate) != policy(self.root) and not self._has_grants(db)
        if unissued:
            warn_unissued(mandate.delegate)
        return "RESERVED"

    def _dispatchable(self, db, row, mandate, now, grants, remaining_need):
        p = Purchase.load(row["plan"])
        check(
            not row["stopped"]
            and not row["breached"]
            and self._current(db, row["choice"])["op"] == p.op,
            "execute disabled: this purchase was stopped or replaced",
            "ORDER_STOPPED",
        )
        check(
            mandate is not None and row["grant_digest"] == policy(mandate),
            "execute disabled: use the mandate this purchase was reserved with",
            "DIFFERENT_MANDATE",
        )
        check(amount(now), "invalid time")
        self._in_time(p, now)
        self._allowed(p, mandate, now, grants)
        if row["generation"] > 1:
            prior = self._predecessor(db, row["choice"], row["generation"] - 1)
            self._need(remaining_need, prior, p)
        self._check_budget(db, mandate)
        if row["coverage"] and self._uncovered(row, now):
            raise _LostCover(p.op)
        # Sample again after all local verifiers and the signer. A timestamp
        # captured by the caller before a delay cannot extend a live grant.
        instant = self._instant(now)
        if (
            row["coverage"]
            and instant >= Coverage(**strict_loads(row["coverage"])).until
        ):
            raise _LostCover(p.op)
        self._in_time(p, instant)
        self._allowed(p, mandate, instant, grants)
        self._check_authorities(db, p)

    def _command(
        self, body, op, *, mandate=None, now=None, grants=None, remaining_need=None
    ):
        # The outbox and lease survive a signer crash. Never return a second
        # signature for a command already handed to the transport.
        with self._write() as db:
            r = self._row(db, op)
            if body["kind"] == "EXECUTE":
                check(r["state"] != "REVIEW", "purchase under review", "UNDER_REVIEW")
                check(r["state"] == "UNKNOWN", "execute withdrawn", "ORDER_STOPPED")
                self._dispatchable(db, r, mandate, now, grants, remaining_need)
            else:
                self._check_withdrawable(db, r, body["kind"])
            command_id = body["command_id"]
            check(
                db.execute(
                    "SELECT 1 FROM dispatch WHERE id=? AND op=? AND sent=1 AND payload=?",
                    (command_id, op, encode(body)),
                ).fetchone(),
                "command not in outbox",
            )
            existing = db.execute(
                "SELECT envelope FROM signed_commands WHERE id=?", (command_id,)
            ).fetchone()
            if existing:
                return strict_loads(existing["envelope"])
            envelope = signed(body, REQUEST, self.signer)
            if body["kind"] == "EXECUTE":
                self._dispatchable(db, r, mandate, now, grants, remaining_need)
            db.execute(
                "INSERT INTO signed_commands VALUES(?,?)",
                (command_id, encode(envelope)),
            )
            return envelope

    def execute(
        self, op, mandate, now, *, grants=None, retry=False, remaining_need=None
    ):
        """Mark possible delivery before signing. Recheck need for each successor handoff."""
        with self._write() as db:
            r = self._row(db, op)
            p = Purchase.load(r["plan"])
            d = db.execute("SELECT * FROM dispatch WHERE id=?", (op,)).fetchone()
            check(r["state"] != "REVIEW", "purchase under review", "UNDER_REVIEW")
            check(
                r["state"] in {"RESERVED", "UNKNOWN"}
                and d
                and d["op"] == op
                and d["payload"] == encode(request(p, "EXECUTE", op)),
                "execute disabled: this purchase was stopped or replaced",
                "ORDER_STOPPED",
            )
            check(
                bool(d["sent"]) is retry,
                "this order was never handed out. Call execute() without retry"
                if retry
                else "this order may already be on its way. Ask for its status, or "
                "use retry=True to get the same order again",
                "RETRY_MISMATCH",
            )
            self._dispatchable(db, r, mandate, now, grants, remaining_need)
            db.execute("UPDATE purchases SET state='UNKNOWN' WHERE op=?", (op,))
            db.execute("UPDATE dispatch SET sent=1 WHERE id=?", (op,))
            body = strict_loads(d["payload"])
        return self._command(
            body,
            op,
            mandate=mandate,
            now=now,
            grants=grants,
            remaining_need=remaining_need,
        )

    def _check_withdrawable(self, db, r, kind):
        """A dispute stops orders. It does not stop a cancellation.

        A refund needs undisputed evidence of what was charged, so it waits until
        the review of that same purchase is resolved.
        """
        if r["state"] != "REVIEW" or kind == "CLOSE":
            return
        _, conflict, unverified = self._latest(db, Purchase.load(r["plan"]))
        check(
            not conflict and not unverified,
            "the evidence for this purchase is disputed. Use resolve_review() "
            "before asking for a refund",
            "UNDER_REVIEW",
        )

    def _check_refund(self, db, p, refund):
        """The other owners would cancel, and the payment owner would refuse."""
        slot = next(o.key for o in p.owners if o.role == "PAYMENT")
        item = self._latest(db, p)[0].get(slot)
        if item and item["receipt"]["disposition"] == "EFFECT_FINAL":
            charged = item["proof"]["gross"]
            check(
                refund <= charged,
                f"the refund is above the charge, only {charged} was charged",
                "OVER_REFUND",
            )

    def close(self, op, command_id, authorize, *, refund=None):
        """Stop EXECUTE and persist a separately authorized close or linked remedy.

        During a review the purchase can still be closed, and it stays in REVIEW.
        """
        with self._write() as db:
            r = self._row(db, op)
            p = Purchase.load(r["plan"])
            kind = "CLOSE" if refund is None else "REVERSE"
            body = request(p, kind, command_id, 0 if refund is None else refund)
            check(authorize(p, kind, refund) is True, "unauthorized remedy")
            d = db.execute(
                "SELECT * FROM dispatch WHERE id=?", (command_id,)
            ).fetchone()
            if d:
                check(d["payload"] == encode(body), "command ID conflict")
            else:
                check(
                    r["state"] != "RELEASED"
                    and (r["state"] != "REVIEW" or self._closed(db, p) is None),
                    "this purchase is already closed. If it is still under review, "
                    "use resolve_review()",
                    "ALREADY_CLOSED",
                )
                self._check_withdrawable(db, r, kind)
                self._check_refund(db, p, body["refund"])
                db.execute(
                    "INSERT INTO dispatch VALUES(?,?,?,1)",
                    (command_id, op, encode(body)),
                )
                state = "REVIEW" if r["state"] == "REVIEW" else "CLOSING"
                db.execute(
                    "UPDATE purchases SET stopped=1,state=? WHERE op=?", (state, op)
                )
        return self._command(body, op)

    @staticmethod
    def _issued(db, p, kind, command_id, refund=0):
        """An unsigned outbox entry alone cannot authorize a receipt."""
        row = db.execute(
            """SELECT d.payload,s.envelope FROM dispatch d JOIN signed_commands s USING(id)
               WHERE d.op=? AND d.id=? AND d.sent=1""",
            (p.op, command_id),
        ).fetchone()
        if not row:
            return False
        envelope = strict_loads(row["envelope"])
        signature = envelope.pop("signature", None)
        return (
            text_id(signature)
            and row["payload"] == encode(envelope)
            and envelope == request(p, kind, command_id, refund)
        )

    def _supported(self, db, p, owner, item, *, accepted=False):
        """Whether this statement fits the commands that were really issued.

        `accepted` says that the principal agreed to a refund that the payment
        owner chose alone and that is smaller than the charge.
        """
        body, proof = item["receipt"], item["proof"]
        state = body["disposition"]
        if set(body["child_refs"]) != set(p.children(owner)):
            return False
        key = body.get("close_request_id")
        if state == "PENDING":
            return key is None
        if state == "FENCED_UNUSED" and key:
            return self._issued(db, p, "CLOSE", key)
        if not self._issued(db, p, "EXECUTE", p.op):
            return False
        if state == "FENCED_UNUSED":
            return True  # the owner refused the order or let it expire
        if state == "EFFECT_FINAL":
            stamp = int(datetime.fromisoformat(body["effective_at"]).timestamp())
            return key is None and stamp < p.accept_until
        if not key:
            # The owner cancelled on its own. It may not keep money that way
            # unless the principal agrees.
            paid_back = owner.role != "PAYMENT" or proof["refund"] == proof["gross"]
            return paid_back or accepted
        cmd = db.execute(
            "SELECT payload FROM dispatch WHERE id=? AND op=?", (key, p.op)
        ).fetchone()
        if not cmd:
            return False
        refund = strict_loads(cmd["payload"])["refund"]
        return (owner.role != "PAYMENT" or refund == proof["refund"]) and self._issued(
            db, p, "REVERSE", key, refund
        )

    def _observed(self, db, p):
        """Stored statements in arrival order, and the polls that a later one replaced.

        Of all "no answer yet" polls with the same child list only the newest
        counts. A child that is not in the plan stays visible this way.
        """
        owners = {o.key: o for o in p.owners}
        kept, newest, replaced = [], {}, []
        for row in db.execute(
            "SELECT rowid,* FROM observations WHERE op=? ORDER BY rowid", (p.op,)
        ):
            item, owner = strict_loads(row["package"]), owners[row["slot"]]
            body = item["receipt"]
            if body["disposition"] == "PENDING" and "close_request_id" not in body:
                group = (owner.key, tuple(body["child_refs"]))
                at = datetime.fromisoformat(body["effective_at"])
                rank = (at, row["record_id"])
                other = newest.get(group)
                if other and other[0] > rank:
                    replaced.append(row)
                    continue
                if other:
                    replaced.append(other[1])
                newest[group] = (rank, row)
            kept.append((row, owner, item))
        old = {row["rowid"] for row in replaced}
        return [entry for entry in kept if entry[0]["rowid"] not in old], replaced

    @staticmethod
    def _archive(db, replaced):
        for row in replaced:
            db.execute(
                "INSERT OR IGNORE INTO superseded_polls VALUES(?,?,?,?)",
                (row["op"], row["slot"], row["record_id"], row["package"]),
            )
            db.execute("DELETE FROM observations WHERE rowid=?", (row["rowid"],))

    def _keep(self, db, p, owner, body, package, checked_before):
        """Store a statement once, under the digest of its body.

        An issuer that changed its key can sign the same statement again. The new
        signature takes the place of one that cannot be checked any more.
        """
        key = (p.op, owner.key, digest(PROFILE + "/RECORD", body))
        held = db.execute(
            "SELECT package FROM observations WHERE op=? AND slot=? AND record_id=?",
            key,
        ).fetchone()
        if held is None:
            db.execute("INSERT INTO observations VALUES(?,?,?,?)", (*key, package))
            return
        old = held["package"]
        valid = checked_before.get(old)
        if valid is None:
            valid = self._can_verify(p, owner, strict_loads(old))
        if not valid:
            db.execute(
                "INSERT OR IGNORE INTO replaced_signatures VALUES(?,?,?,?)",
                (*key, old),
            )
            db.execute(
                """UPDATE observations SET package=?
                   WHERE op=? AND slot=? AND record_id=?""",
                (package, *key),
            )

    def _can_verify(self, p, owner, item):
        """Check a stored statement again. Any failure means "not checked now"."""
        try:
            validate(item, p, owner, self.verify)
        except Exception:  # the injected verifier can fail in its own ways
            return False
        return True

    def _check_stored(self, op):
        """Check the stored signatures while no database lock is held.

        A slow key lookup must not stop other purchases.
        """
        with transaction(self.path, False) as db:
            p = Purchase.load(self._row(db, op)["plan"])
            stored = self._observed(db, p)[0]
        return p, {
            row["package"]: self._can_verify(p, owner, item)
            for row, owner, item in stored
        }

    @staticmethod
    def _review_decisions(db, op):
        """Record IDs the principal set aside, and partial refunds they accepted."""
        disregard, accept = set(), set()
        for row in db.execute(
            "SELECT decision FROM reviews WHERE op=? ORDER BY id", (op,)
        ):
            decision = strict_loads(row["decision"])
            taken_back = set(decision["restore"])
            disregard = (disregard - taken_back) | set(decision["disregard"])
            accept = (accept - taken_back) | set(decision["accept"])
        return disregard, accept

    def _latest(self, db, p, checked_before=None):
        """Return the current statement per owner, `conflict` and `unverified`.

        `conflict` means that statements contradict each other or no issued
        command explains one. Every stored statement was authenticated when it
        arrived, so an old one counts here even if its key is gone by now.
        `unverified` means that the current statement of an owner cannot be
        checked now, for example while a key directory is down. It is then
        missing from the result, and nothing may be released. `checked_before`
        holds results from before the write lock was taken.
        """
        checked_before = checked_before or {}
        disregard, accept = self._review_decisions(db, p.op)
        histories, conflict = {}, False
        for row, owner, item in self._observed(db, p)[0]:
            if row["record_id"] in disregard:
                continue
            if not self._supported(
                db, p, owner, item, accepted=row["record_id"] in accept
            ):
                conflict = True
            version = int(item["receipt"]["fence_version"])
            history = histories.setdefault(owner.key, {})
            if version > 0 and version in history:
                conflict = True  # two different statements with one version
            history[version] = (row, owner, item)
        latest, unverified = {}, False
        for slot, history in histories.items():
            final = [history[version][2] for version in sorted(history) if version]
            if not all(self._follows(*pair) for pair in pairwise(final)):
                conflict = True
            row, owner, item = history[max(history)]
            valid = checked_before.get(row["package"])
            if valid is None:
                valid = self._can_verify(p, owner, item)
            if valid:
                latest[slot] = item
            else:
                unverified = True
        return latest, conflict, unverified

    @staticmethod
    def _follows(earlier, later):
        """Only a reversal of the same charge may follow a final statement."""
        return (
            earlier["receipt"]["disposition"] == "EFFECT_FINAL"
            and later["receipt"]["disposition"] == "EFFECT_REVERSED"
            and earlier["proof"]["gross"] == later["proof"]["gross"]
        )

    def _closed(self, db, p):
        latest, conflict, unverified = self._latest(db, p)
        return None if conflict or unverified else self._retained(p, latest)

    def _retained(self, p, latest):
        if len(latest) != len(p.owners):
            return None
        retained = 0
        for item in latest.values():
            if item["receipt"]["disposition"] not in (
                "FENCED_UNUSED",
                "EFFECT_REVERSED",
            ):
                return None
            proof = item["proof"]
            retained += proof["gross"] - (
                proof["refund"] if self.restore_refunds else 0
            )
        return retained

    def _advance(self, db, r, p, latest):
        """Move one purchase to the state its evidence supports."""
        states = [item["receipt"]["disposition"] for item in latest.values()]
        # An owner whose statement cannot be checked now is missing from latest.
        complete = len(latest) == len(p.owners)
        if r["state"] == "RELEASED" and not complete:
            return "RELEASED"
        retained = self._retained(p, latest) if complete else None
        if retained is not None:
            db.execute(
                "INSERT OR IGNORE INTO adjustments VALUES(?,?,?)",
                (p.op, p.intent.amount - retained, retained),
            )
            db.execute(
                "UPDATE purchases SET spent=?,state='RELEASED',stopped=1 WHERE op=?",
                (retained, p.op),
            )
            return "RELEASED"
        if complete and set(states) == {"EFFECT_FINAL"}:
            # The original effects can be final while a separate remedy
            # is still outstanding. Its old receipts cannot end polling.
            state = "CLOSING" if "REVERSE" in self._commands(db, p.op) else "SETTLED"
            charged = sum(item["proof"]["gross"] for item in latest.values())
            db.execute(
                "UPDATE purchases SET state=?,spent=?,stopped=1 WHERE op=?",
                (state, charged, p.op),
            )
            return state
        if {"FENCED_UNUSED", "EFFECT_REVERSED"} & set(states):
            db.execute(
                "UPDATE purchases SET stopped=1,state='CLOSING' WHERE op=?", (p.op,)
            )
            return "CLOSING"
        return r["state"]

    @staticmethod
    def _commands(db, op):
        """The kinds of command that may have reached an owner."""
        return {
            strict_loads(row["payload"])["kind"]
            for row in db.execute(
                "SELECT payload FROM dispatch WHERE op=? AND sent=1", (op,)
            )
        }

    def receive(self, op, package):
        """Verify, retain, and adjust once. Conflicting evidence stays inspectable."""
        package = strict_loads(canonical_bytes(package))
        check(
            type(package) is dict and type(package.get("receipt")) is dict,
            "missing receipt",
        )
        p, checked_before = self._check_stored(op)
        slot = package["receipt"].get("owner_operation_id")
        owner = next((o for o in p.owners if o.key == slot), None)
        check(owner is not None, "unplanned owner")
        body = validate(package, p, owner, self.verify)
        if body["disposition"] == "PENDING":
            check(len(body["reason"]) <= MAX_REASON, "status reason too long")
        checked_before[encode(package)] = True
        with self._write() as db:
            r = self._row(db, op)
            # Keep authenticated, correctly scoped contradictions. _latest
            # classifies every record, including earlier generations on replay.
            self._keep(db, p, owner, body, encode(package), checked_before)
            self._archive(db, self._observed(db, p)[1])
            latest, conflict, _ = self._latest(db, p, checked_before)
            if conflict:
                return self._review(db, r, p)
            if self._uncovered(r):
                db.execute(
                    "UPDATE purchases SET stopped=1,breached=1 WHERE op=?", (op,)
                )
                r = self._row(db, op)
            if r["state"] == "REVIEW":
                return "REVIEW"
            if r["breached"]:
                db.execute(
                    "UPDATE purchases SET state='CLOSING', stopped=1 WHERE op=?", (op,)
                )
                return "CLOSING"
            return self._advance(db, r, p, latest)

    def records(self, op):
        """Every retained statement about a purchase, for a reviewer to read."""
        with transaction(self.path, False) as db:
            p = Purchase.load(self._row(db, op)["plan"])
            disregard, accept = self._review_decisions(db, op)
            return [
                {
                    "record_id": row["record_id"],
                    "issuer": owner.issuer,
                    "role": owner.role,
                    "slot": owner.key,
                    "receipt": item["receipt"],
                    "proof": item["proof"],
                    "explained": self._supported(
                        db, p, owner, item, accepted=row["record_id"] in accept
                    ),
                    "disregarded": row["record_id"] in disregard,
                }
                for row, owner, item in self._observed(db, p)[0]
            ]

    def resolve_review(
        self,
        op,
        authorize,
        evidence_ref,
        *,
        disregard=(),
        accept=(),
        restore=(),
        coverage_repaired=False,
    ):
        """Store the principal's decision on a dispute, then decide again.

        records(op) lists the statements and their record IDs. `disregard` names
        statements that must not count. `accept` names a refund the payment
        owner chose alone and that is smaller than the charge. `restore` takes
        back an earlier choice of either kind, also after the review has ended.
        `coverage_repaired` ends a funding breach once the funds are back or the
        purchase is closed. `evidence_ref` says where the reasons are kept.
        `authorize(purchase, decision)` must return True.

        No statement is deleted. The answer is the new state. It stays REVIEW,
        and the money stays reserved, while the remaining statements about any
        purchase of the same choice contradict each other.
        """
        check(text_id(evidence_ref), "say where the evidence for this decision is")
        disregard, accept, restore = (
            sorted(set(names)) for names in (disregard, accept, restore)
        )
        with self._write() as db:
            r = self._row(db, op)
            p = Purchase.load(r["plan"])
            check(
                r["state"] == "REVIEW" or r["breached"] or restore,
                "this purchase is not under review",
                "NOT_UNDER_REVIEW",
            )
            check(
                r["breached"] or not coverage_repaired, "there is no funding breach"
            )
            self._check_decision(db, p, disregard, accept, restore)
            decision = {
                "evidence_ref": evidence_ref,
                "disregard": disregard,
                "accept": accept,
                "restore": restore,
                "coverage_repaired": coverage_repaired is True,
                "before": self._accounts(db, r["choice"]),
            }
            check(
                authorize(p, strict_loads(encode(decision))) is True,
                "review decision not authorized",
            )
            db.execute(
                "INSERT INTO reviews(op,decision) VALUES(?,?)", (op, encode(decision))
            )
            return self._resume_choice(db, r, coverage_repaired is True)

    @staticmethod
    def _accounts(db, choice):
        """The state and posting of every purchase that a decision can change."""
        return [
            dict(row)
            for row in db.execute(
                """SELECT p.op, p.state, p.spent, a.returned, a.charged
                   FROM purchases p LEFT JOIN adjustments a USING(op)
                   WHERE p.choice=? ORDER BY p.generation""",
                (choice,),
            )
        ]

    def _check_decision(self, db, p, disregard, accept, restore):
        stored = {
            row["record_id"]: (owner, item)
            for row, owner, item in self._observed(db, p)[0]
        }
        check(
            {*disregard, *accept} <= set(stored),
            "the decision names a statement this journal does not hold",
            "UNKNOWN_RECORD",
        )
        check(
            set(restore) <= set().union(*self._review_decisions(db, p.op))
            and not set(restore) & {*disregard, *accept},
            "only a statement that an earlier decision set aside or accepted can "
            "be restored",
            "UNKNOWN_RECORD",
        )
        for record_id in accept:
            owner, item = stored[record_id]
            check(
                not self._supported(db, p, owner, item)
                and self._supported(db, p, owner, item, accepted=True),
                "only a smaller refund that the payment owner chose alone can be "
                "accepted",
            )

    def _resume_choice(self, db, target, coverage_repaired):
        """Recompute every purchase of a choice from the remaining evidence."""
        rows = db.execute(
            "SELECT * FROM purchases WHERE choice=? ORDER BY generation",
            (target["choice"],),
        ).fetchall()
        plans = {row["op"]: Purchase.load(row["plan"]) for row in rows}
        evidence = {op: self._latest(db, p) for op, p in plans.items()}
        check(
            not any(unverified for _, _, unverified in evidence.values()),
            "stored evidence cannot be checked now, so nothing was decided. Try "
            "again when every issuer key can be looked up",
            "EVIDENCE_UNVERIFIABLE",
        )
        disputed = [op for op, (_, conflict, _) in evidence.items() if conflict]
        for op in disputed:
            self._review(db, self._row(db, op), plans[op])
        if disputed:
            return "REVIEW"
        if coverage_repaired:
            latest = evidence[target["op"]][0]
            finished = len(latest) == len(plans[target["op"]].owners) and not any(
                item["receipt"]["disposition"] == "PENDING" for item in latest.values()
            )
            check(
                finished or not self._uncovered(target),
                "the funding is still missing",
                "COVERAGE_BREACH",
            )
            db.execute("UPDATE purchases SET breached=0 WHERE op=?", (target["op"],))
        for op, p in plans.items():
            # The stored decision keeps the earlier posting. An earlier decision
            # about this purchase may have waited for this one.
            db.execute("DELETE FROM adjustments WHERE op=?", (op,))
            commands = self._commands(db, op)
            breached = self._row(db, op)["breached"]
            if commands & {"CLOSE", "REVERSE"}:
                state = "CLOSING"
            else:
                state = "UNKNOWN" if "EXECUTE" in commands else "RESERVED"
            db.execute(
                "UPDATE purchases SET state=?,spent=?,stopped=? WHERE op=?",
                (state, p.intent.amount, int(state == "CLOSING" or breached), op),
            )
            if not breached:
                self._advance(db, self._row(db, op), p, evidence[op][0])
        return self._row(db, target["op"])["state"]

    def check_horizon(self, op, now, index):
        """Record loss of coverage without moving any claim, lot or credit."""
        with self._write() as db:
            r = self._row(db, op)
            check(
                r["coverage"]
                and type(index) is int
                and 0 < index <= Q64
                and amount(now),
                "missing funded exposure or index",
            )
            cover = Coverage(**strict_loads(r["coverage"]))
            if r["state"] not in {"RELEASED", "SETTLED"} and (
                now >= cover.until
                or index < int(cover.floor_index)
                or self._uncovered(r, now)
            ):
                db.execute(
                    "UPDATE purchases SET stopped=1,breached=1 WHERE op=?", (op,)
                )
            return {
                "principal": cover.principal,
                "lien": cover.lien_lot,
                "buyer_live": live_value(int(cover.buyer_shares), index),
                "seller_live": live_value(int(cover.seller_shares), index),
                "unused_credit": cover.unused_credit,
            }

    def _snapshot(self, db):
        return {
            t: [dict(r) for r in db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
            for t in (*FIRST_TABLES, *ADDED_TABLES)
        }

    def _matches(self, db, bundle):
        """Whether the bundle shows this journal as it is now.

        An older SDK wrote fewer tables. Its bundle still matches until this
        version records something those tables cannot show.
        """
        now = self._snapshot(db)
        if bundle == canonical_bytes(now):
            return True
        recorded = (
            "delegations",
            "closed_periods",
            "superseded_polls",
            "replaced_signatures",
            "reviews",
        )
        return bundle == canonical_bytes(
            {table: now[table] for table in FIRST_TABLES}
        ) and not any(now[table] for table in recorded)

    def export(self, key):
        """Encrypted copy to compare with the live journal in resume().

        This is not a backup and not a way to move to another computer.
        """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = os.urandom(12)
        with transaction(self.path, False) as db:
            return nonce + AESGCM(key).encrypt(
                nonce, canonical_bytes(self._snapshot(db)), PROFILE.encode()
            )

    def resume(self, bundle, key):
        """No state is overwritten. Only a matching, current handoff permits writes."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self._read_only = True
        raw = AESGCM(key).decrypt(bundle[:12], bundle[12:], PROFILE.encode())
        with transaction(self.path, False) as db:
            check(
                self._matches(db, raw) and self.writer() is True,
                "stale or incomplete handoff",
            )
        self._read_only = False
