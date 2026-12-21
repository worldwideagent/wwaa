"""WWAP-COMMERCE-CLOSE/1.0. Durable, single-asset, single-slice SDK.

Commands and statements are canonical bytes. Signing and verification are
injected so the caller can use an existing isolated signer. A writer lease is
an external trust input, never reconstructed solely from a restored database.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime

from .broker import Broker, Intent
from .canonical import canonical_bytes, digest, strict_loads
from .mandate import Mandate
from .vouch import Q64, live_value

PROFILE = "WWAP-COMMERCE-CLOSE/1.0"
RECEIPT = PROFILE.encode() + b"\0"
REQUEST = PROFILE.encode() + b"/COMMAND\0"
ROLES = {"ORDER", "INVENTORY", "PAYMENT", "OTHER"}
SIGN = Callable[[bytes], str]
VERIFY = Callable[[str, bytes, str], bool]


class Refused(ValueError):
    """A command cannot be admitted. Query the journal before resubmitting."""


def check(condition, message):
    if not condition:
        raise Refused(message)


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


@contextmanager
def transaction(path, writable=True):
    db = sqlite3.connect(path, isolation_level=None, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA synchronous=FULL")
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


def statement(p, owner, state, version, now, *, children=None, close_id=None, refund=0):
    """Produce a typed statement and the exact evidence committed by its hash."""
    effects = [] if state in {"PENDING", "FENCED_UNUSED"} else [owner.key]
    gross = p.intent.amount if owner.role == "PAYMENT" and effects else 0
    if owner.role != "PAYMENT":
        refund = 0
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
        reason={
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
        and amount(proof.get("refund"))
        and proof["refund"] <= p.intent.amount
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
    )
    check(
        canonical_bytes(expected) == canonical_bytes({"receipt": body, "proof": proof}),
        "receipt or evidence differs from the pinned operation",
    )
    return body


class OwnerJournal:
    """One signing authority. All admission paths must share this database.

    The writer callback must hold a current lease through commit. External
    actions are out of scope for this native SQLite adapter. A transactional
    effect hook may update local business tables through the same connection.
    """

    def __init__(
        self,
        path,
        owner: Owner,
        signer: SIGN,
        verify_request: VERIFY,
        current_writer,
        apply=None,
    ):
        self.path, self.owner = path, owner
        self.signer, self.verify_request = signer, verify_request
        self.current_writer, self.apply = current_writer, apply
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

    def process(self, p, command, now):
        body = checked(command, REQUEST, p.principal, self.verify_request)
        kind, key, refund = body.get("kind"), body.get("command_id"), body.get("refund")
        check(body == request(p, kind, key, refund), "command binding")
        check(amount(now), "invalid time")
        with transaction(self.path) as db:
            slot, item, children = self._read(db, p)
            old = db.execute(
                "SELECT * FROM commerce_commands WHERE slot=? AND id=?", (slot, key)
            ).fetchone()
            if old:
                check(old["payload"] == encode(body), "conflicting command")
                item = strict_loads(old["result"])
            else:
                state = item["receipt"]["disposition"] if item else None
                if state is None:
                    check(kind != "REVERSE", "no prior effect")
                    state = (
                        "EFFECT_FINAL"
                        if kind == "EXECUTE" and now < p.accept_until
                        else "FENCED_UNUSED"
                    )
                    item = statement(
                        p,
                        self.owner,
                        state,
                        1,
                        now,
                        children=children,
                        close_id=key if kind == "CLOSE" else None,
                    )
                    if self.apply and state == "EFFECT_FINAL":
                        self.apply(db, p, kind, 0)
                elif kind == "REVERSE":
                    check(state == "EFFECT_FINAL", "remedy not applicable")
                    item = statement(
                        p,
                        self.owner,
                        "EFFECT_REVERSED",
                        2,
                        now,
                        children=children,
                        close_id=key,
                        refund=refund,
                    )
                    if self.apply:
                        self.apply(db, p, kind, refund)
                # Persist the decision before signing. The command log is also
                # the replayable receipt outbox following a lost acknowledgment.
                db.execute(
                    "INSERT OR REPLACE INTO commerce_slots VALUES(?,?,?)",
                    (slot, p.cid, encode(item)),
                )
                db.execute(
                    "INSERT INTO commerce_commands VALUES(?,?,?,?)",
                    (slot, key, encode(body), encode(item)),
                )
        return self._deliver(item)


@dataclass(frozen=True)
class Coverage:
    """Receipt from a funding adapter. Decimal strings retain Q64.64 precision."""

    backing_lot: str
    lien_lot: str
    buyer_shares: str
    seller_shares: str
    floor_index: str
    principal: int
    until: int
    unused_credit: int = 0

    def check(self, ceiling, now):
        check(
            text_id(self.backing_lot)
            and text_id(self.lien_lot)
            and self.backing_lot != self.lien_lot,
            "overlapping funding lots",
        )
        for n in (self.buyer_shares, self.seller_shares, self.floor_index):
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


def policy(root):
    return digest(
        PROFILE + "/POLICY",
        {
            k: sorted(v) if isinstance(v, frozenset) else v
            for k, v in asdict(root).items()
        },
    )


class ClosureBroker:
    """Opt-in durable budget authority. Use one journal per dedicated mandate.

    The caller controls the trusted time source, grant inputs, writer lease and
    private choice mapping. All prices are integer all-in ceilings in one asset.
    Only the broker creates executable commands. Receipts never act as commands.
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
        review_channel="principal",
        poll_seconds=60,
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
        self._binding = encode(
            [policy(root), asset, restore_refunds, verify_funding is not None]
        )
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
                "dedicated budget or policy mismatch",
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

    def _writable(self):
        check(
            not self._read_only and self.writer() is True, "read-only or stale writer"
        )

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
        return (
            self.root.budget
            - db.execute("SELECT coalesce(sum(spent),0) FROM purchases").fetchone()[0]
        )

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
        return max(at, now if now is not None else at) >= c.until or index < int(
            c.floor_index
        )

    def status(self, op, now):
        check(amount(now), "invalid status time")
        with transaction(self.path, False) as db:
            r = self._row(db, op)
            p = Purchase.load(r["plan"])
            known = self._latest(db, p)[0]
            missing = [
                o.key
                for o in p.owners
                if o.key not in known
                or known[o.key]["receipt"]["disposition"] == "PENDING"
            ]
            breach = r["breached"] or self._uncovered(r, now)
            active = r["state"] not in {"RELEASED", "SETTLED"}
            review = (
                breach or r["state"] == "REVIEW" or (now >= r["review_at"] and active)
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
                "review_at": r["review_at"],
                "overdue": now >= r["review_at"] and active,
                "review_channel": self.review_channel if review else None,
                "next_check_at": (
                    now + self.poll_seconds
                    if review
                    else min(now + self.poll_seconds, r["review_at"])
                )
                if active
                else None,
                "next_action": "REVIEW" if review else "STATUS",
            }

    def _admit(self, db, p, mandate, now, grants):
        check(
            p.principal == self.root.principal
            and p.asset == self.asset
            and amount(now)
            and now < min(p.accept_until, p.retry_until)
            and Broker(self.root).decide(p.intent, mandate, now, grants) == "ALLOW",
            "mandate, rights, quote or retry window",
        )
        self._check_budget(db, mandate, additional=p.intent.amount)

    def _check_budget(self, db, mandate, *, additional=0):
        # After reservation this operation already counts toward both limits.
        # A dispute on another operation can consume either limit before send.
        used = db.execute(
            "SELECT coalesce(sum(spent),0) FROM purchases WHERE delegate=?",
            (mandate.delegate,),
        ).fetchone()[0]
        check(
            additional <= min(self._balance(db), mandate.budget - used),
            "budget exceeded",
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
    ):
        """Compare-and-swap the private choice and create one durable outbox row."""
        check(
            text_id(choice_id)
            and amount(generation)
            and amount(review_at)
            and review_at > now,
            "invalid choice, generation or review time",
        )
        wire = encode(asdict(p))
        choice = encode([choice_id, p.slice_id])
        with transaction(self.path) as db:
            self._writable()
            existing = db.execute(
                "SELECT * FROM purchases WHERE op=?", (p.op,)
            ).fetchone()
            if existing:
                check(
                    existing["plan"] == wire
                    and existing["choice"] == choice
                    and existing["coverage"]
                    == (encode(asdict(coverage)) if coverage else None)
                    and existing["grant_digest"] == policy(mandate),
                    "operation conflict",
                )
                return existing["state"]
            previous = self._current(db, choice)
            if previous:
                check(
                    previous["op"] == predecessor
                    and previous["generation"] == generation
                    and previous["state"] == "RELEASED"
                    and not previous["breached"],
                    "prior commitment unresolved or choice already claimed",
                )
                prior = Purchase.load(previous["plan"])
                check(
                    self._closed(db, prior) is not None, "closure no longer verifiable"
                )
                check(
                    callable(remaining_need) and remaining_need(prior, p) is True,
                    "remaining need not confirmed",
                )
            else:
                check(predecessor is None and generation == 0, "missing predecessor")
            check(
                not db.execute(
                    "SELECT 1 FROM purchases WHERE choice=? AND state='REVIEW'",
                    (choice,),
                ).fetchone(),
                "purchase under review",
            )
            self._admit(db, p, mandate, now, grants)
            check(
                (coverage is None) == (self.verify_funding is None),
                "coverage required or unsupported",
            )
            if coverage is not None:
                coverage.check(p.intent.amount, now)
                check(
                    not self._uncovered(
                        {"coverage": encode(asdict(coverage)), "state": "RESERVED"}, now
                    ),
                    "funding horizon unavailable",
                )
                check(self.verify_funding(p, coverage) is True, "unverified funding")
                for lot in (coverage.backing_lot, coverage.lien_lot):
                    check(
                        not db.execute(
                            "SELECT 1 FROM funding_lots WHERE id=?", (lot,)
                        ).fetchone(),
                        "funding lot reused",
                    )
                    db.execute("INSERT INTO funding_lots VALUES(?,?)", (lot, p.op))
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
                    encode(asdict(coverage)) if coverage else None,
                    review_at,
                ),
            )
            db.execute(
                "INSERT INTO dispatch(id,op,payload) VALUES(?,?,?)",
                (p.op, p.op, encode(request(p, "EXECUTE", p.op))),
            )
        return "RESERVED"

    def _command(self, body, op, *, mandate=None):
        # The outbox and lease survive a signer crash. Never return a second
        # signature for a command already handed to the transport.
        with transaction(self.path) as db:
            self._writable()
            r = self._row(db, op)
            check(r["state"] != "REVIEW", "purchase under review")
            if body["kind"] == "EXECUTE":
                check(
                    mandate is not None
                    and not r["stopped"]
                    and not r["breached"]
                    and not self._uncovered(r)
                    and r["state"] == "UNKNOWN",
                    "execute withdrawn",
                )
                # Another writer may have reconciled a conflicting receipt
                # since execute() committed the outbox, even for a retry.
                self._check_budget(db, mandate)
            command_id = body["command_id"]
            existing = db.execute(
                "SELECT envelope FROM signed_commands WHERE id=?", (command_id,)
            ).fetchone()
            if existing:
                return strict_loads(existing["envelope"])
            envelope = signed(body, REQUEST, self.signer)
            db.execute(
                "INSERT INTO signed_commands VALUES(?,?)",
                (command_id, encode(envelope)),
            )
            return envelope

    def execute(self, op, mandate, now, *, grants=None, retry=False):
        """Mark possibly sent before signing. Retry requires explicit continuing intent."""
        with transaction(self.path) as db:
            self._writable()
            r = self._row(db, op)
            p = Purchase.load(r["plan"])
            d = db.execute("SELECT * FROM dispatch WHERE id=?", (op,)).fetchone()
            check(
                not r["stopped"]
                and not r["breached"]
                and r["state"] in {"RESERVED", "UNKNOWN"}
                and bool(d["sent"]) == retry
                and now < min(p.accept_until, p.retry_until)
                and r["grant_digest"] == policy(mandate)
                and Broker(self.root).decide(p.intent, mandate, now, grants) == "ALLOW",
                "execute disabled",
            )
            self._check_budget(db, mandate)
            if r["coverage"]:
                cover = Coverage(**strict_loads(r["coverage"]))
                cover.check(p.intent.amount, now)
                check(self.verify_funding(p, cover) is True, "funding unavailable")
            db.execute("UPDATE purchases SET state='UNKNOWN' WHERE op=?", (op,))
            db.execute("UPDATE dispatch SET sent=1 WHERE id=?", (op,))
            body = strict_loads(d["payload"])
        return self._command(body, op, mandate=mandate)

    def close(self, op, command_id, authorize, *, refund=None):
        """Stop EXECUTE and persist a separately authorized close or linked remedy."""
        with transaction(self.path) as db:
            self._writable()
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
                check(r["state"] not in {"REVIEW", "RELEASED"}, "closed or disputed")
                db.execute(
                    "INSERT INTO dispatch VALUES(?,?,?,1)",
                    (command_id, op, encode(body)),
                )
                db.execute(
                    "UPDATE purchases SET stopped=1,state='CLOSING' WHERE op=?", (op,)
                )
        return self._command(body, op)

    def _latest(self, db, p):
        latest, versions, conflict = {}, {}, False
        for row in db.execute("SELECT * FROM observations WHERE op=?", (p.op,)):
            item = strict_loads(row["package"])
            owner = next(o for o in p.owners if o.key == row["slot"])
            body = validate(item, p, owner, self.verify)
            if set(body["child_refs"]) != set(p.children(owner)):
                conflict = True
            version = int(body["fence_version"])
            history = versions.setdefault(owner.key, {})
            if version in history and history[version] != body and version > 0:
                conflict = True
            history[version] = body
            previous = latest.get(owner.key)
            if previous is None or version > int(previous["receipt"]["fence_version"]):
                latest[owner.key] = item
        for history in versions.values():
            seen = None
            for _, entry in sorted(history.items()):
                state = entry["disposition"]
                if seen and (seen, state) != ("EFFECT_FINAL", "EFFECT_REVERSED"):
                    conflict = True
                if state != "PENDING":
                    seen = state
        return latest, conflict

    def _closed(self, db, p):
        latest, conflict = self._latest(db, p)
        if conflict or len(latest) != len(p.owners):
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

    def receive(self, op, package):
        """Verify, retain, and adjust once. Conflicting evidence stays inspectable."""
        package = strict_loads(canonical_bytes(package))
        with transaction(self.path) as db:
            self._writable()
            r = self._row(db, op)
            p = Purchase.load(r["plan"])
            check(
                type(package) is dict and type(package.get("receipt")) is dict,
                "missing receipt",
            )
            slot = package["receipt"].get("owner_operation_id")
            owner = next((o for o in p.owners if o.key == slot), None)
            check(owner is not None, "unplanned owner")
            body = validate(package, p, owner, self.verify)
            close_id = body.get("close_request_id")
            if close_id:
                cmd = db.execute(
                    "SELECT payload FROM dispatch WHERE op=? AND id=?", (op, close_id)
                ).fetchone()
                check(cmd is not None, "unknown close or remedy")
                req = strict_loads(cmd["payload"])
                if body["disposition"] == "EFFECT_REVERSED":
                    check(
                        req["kind"] == "REVERSE"
                        and (
                            owner.role != "PAYMENT"
                            or req["refund"] == package["proof"]["refund"]
                        ),
                        "wrong remedy",
                    )
                else:
                    check(req["kind"] == "CLOSE", "wrong close command")
            elif body["disposition"] == "EFFECT_REVERSED":
                raise Refused("missing remedy link")
            db.execute(
                "INSERT OR IGNORE INTO observations VALUES(?,?,?,?)",
                (op, slot, digest(PROFILE + "/RECORD", body), encode(package)),
            )
            latest, conflict = self._latest(db, p)
            if self._uncovered(r):
                db.execute(
                    "UPDATE purchases SET stopped=1,breached=1 WHERE op=?", (op,)
                )
                r = self._row(db, op)
            if conflict:
                db.execute(
                    "UPDATE purchases SET state='REVIEW',stopped=1 WHERE choice=?",
                    (r["choice"],),
                )
                # Freeze the whole choice, but only restore the disputed
                # operation's ceiling. Other generations retain their accounting.
                db.execute(
                    "UPDATE purchases SET spent=? WHERE op=?", (p.intent.amount, op)
                )
                return "REVIEW"
            if r["state"] == "REVIEW":
                return "REVIEW"
            if r["breached"]:
                db.execute(
                    "UPDATE purchases SET state='CLOSING', stopped=1 WHERE op=?", (op,)
                )
                return "CLOSING"
            retained = self._closed(db, p)
            if retained is not None and not r["breached"]:
                db.execute(
                    "INSERT OR IGNORE INTO adjustments VALUES(?,?,?)",
                    (op, p.intent.amount - retained, retained),
                )
                db.execute(
                    "UPDATE purchases SET spent=?,state='RELEASED',stopped=1 WHERE op=?",
                    (retained, op),
                )
                return "RELEASED"
            if all(
                x["receipt"]["disposition"] == "EFFECT_FINAL" for x in latest.values()
            ) and len(latest) == len(p.owners):
                # The original effects can be final while a separate remedy
                # is still outstanding. Its old receipts cannot end polling.
                reversing = any(
                    strict_loads(row["payload"])["kind"] == "REVERSE"
                    for row in db.execute(
                        "SELECT payload FROM dispatch WHERE op=?", (op,)
                    )
                )
                state = "CLOSING" if reversing else "SETTLED"
                db.execute(
                    "UPDATE purchases SET state=?,stopped=1 WHERE op=?", (state, op)
                )
                return state
            if any(
                x["receipt"]["disposition"] in ("FENCED_UNUSED", "EFFECT_REVERSED")
                for x in latest.values()
            ):
                db.execute(
                    "UPDATE purchases SET stopped=1,state='CLOSING' WHERE op=?", (op,)
                )
                return "CLOSING"
            return r["state"]

    def check_horizon(self, op, now, index):
        """Record loss of coverage without moving any claim, lot or credit."""
        with transaction(self.path) as db:
            self._writable()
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
                now >= cover.until or index < int(cover.floor_index)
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
            for t in (
                "closure_policy",
                "purchases",
                "dispatch",
                "observations",
                "funding_lots",
                "adjustments",
                "signed_commands",
            )
        }

    def export(self, key):
        """Encrypted export for handoff to a new client of the same authority."""
        import os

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
                raw == canonical_bytes(self._snapshot(db)) and self.writer() is True,
                "stale or incomplete handoff",
            )
        self._read_only = False
