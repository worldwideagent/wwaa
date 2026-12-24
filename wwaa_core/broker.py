"""Local authorization and original-operation recovery for an offline principal."""

from __future__ import annotations

import secrets
import warnings
from dataclasses import asdict, dataclass
from threading import RLock

from .canonical import canonical_bytes, digest
from .mandate import Mandate, check_rights, content_use

OUTCOME_PROFILE = "WWAA-BROKER-OUTCOME/2"


@dataclass(frozen=True)
class Intent:
    """One proposed action. An operation ID must be random and never reused.

    Use Intent.new() to get a fresh 128-bit ID. Sequential or guessable IDs let
    evidence for one purchase be mistaken for evidence about another.
    """

    operation_id: str
    action: str
    provider: str
    amount: int
    terms_cid: str
    payload_cid: str
    data_scope: tuple[str, ...] = ()
    rights: tuple[str, ...] = ()
    source_revision: str = ""

    @classmethod
    def new(cls, action, provider, amount, terms_cid, payload_cid, **options):
        return cls(
            secrets.token_hex(16),
            action,
            provider,
            amount,
            terms_cid,
            payload_cid,
            **options,
        )


@dataclass(frozen=True)
class Decision:
    """ALLOW, DENY or INDETERMINATE, with stable codes that explain a refusal.

    The codes describe the principal's own limits. Never send them to a peer.
    """

    result: str
    reasons: tuple[str, ...] = ()


def outcome_evidence(
    principal: str, budget_id: str, operation_id, intent_cid, provider, outcome
) -> dict:
    """The version 2 result a provider signs. It names the principal and budget."""
    return {
        "profile": OUTCOME_PROFILE,
        "principal": principal,
        "budget_id": budget_id,
        "operation_id": operation_id,
        "intent_cid": intent_cid,
        "provider": provider,
        "outcome": outcome,
    }


def outcome_bytes(evidence: dict) -> bytes:
    """The exact bytes to sign. Only version 2 evidence has its own domain."""
    scoped = evidence.get("profile") == OUTCOME_PROFILE
    domain = OUTCOME_PROFILE.encode() + b"\0" if scoped else b""
    return domain + canonical_bytes(evidence)


class Broker:
    """One shared principal budget. A dropped reply never returns authorization.

    `allow_unscoped_evidence` decides about provider results that do not name
    the principal and budget: None accepts them with a warning in this release,
    True accepts them, False ignores them.
    """

    def __init__(self, root: Mandate, *, allow_unscoped_evidence: bool | None = None):
        self.root = root
        self.allow_unscoped_evidence = allow_unscoped_evidence
        self._operations: dict[str, dict] = {}
        self._decisions: dict[str, dict[str, tuple[bytes, bytes | str]]] = {}
        self._grants: dict[str, tuple[Mandate, str | None, int]] = {}
        self._lock = RLock()

    @property
    def remaining(self):
        with self._lock:
            return self.root.budget - sum(
                op["amount"]
                for op in self._operations.values()
                if op["status"] != "released"
            )

    def status(self, operation_id):
        with self._lock:
            return self._operations[operation_id]["status"]

    def grant(self, mandate: Mandate, parent: Mandate | None = None, *, max_depth=0):
        """Issue a delegated allowance that also draws on every mandate above it.

        After the first grant this broker refuses every mandate it did not issue.
        `max_depth` is the number of further levels the delegate may hand on.
        """
        if type(max_depth) is not int or max_depth < 0:
            raise ValueError("max_depth must be a nonnegative integer")
        with self._lock:
            above = None
            if parent is not None and parent != self.root:
                held = self._grants.get(parent.delegate)
                if held is None or held[0] != parent:
                    raise ValueError("the parent mandate was never issued here")
                if max_depth >= held[2]:
                    raise ValueError("the parent mandate does not allow this depth")
                above = parent.delegate
            if not mandate.is_subset_of(parent or self.root):
                raise ValueError("a delegate cannot get more than its parent has")
            if mandate.delegate == self.root.delegate:
                raise ValueError("the delegate needs its own name")
            entry = (mandate, above, max_depth)
            if self._grants.setdefault(mandate.delegate, entry) != entry:
                raise ValueError("this delegate name already has a mandate")

    def _issued(self, mandate):
        if mandate == self.root or not self._grants:
            return True
        held = self._grants.get(mandate.delegate)
        return held is not None and held[0] == mandate

    def _line(self, delegate):
        """The delegate and every delegate above it, below the root."""
        while delegate is not None:
            yield delegate
            held = self._grants.get(delegate)
            delegate = held[1] if held else None

    def _free(self, mandate):
        """The smallest unused allowance between this mandate and the root."""
        limits = {mandate.delegate: mandate.budget}
        for name in self._line(mandate.delegate):
            if name in self._grants:
                limits[name] = self._grants[name][0].budget
        used = dict.fromkeys(limits, 0)
        for op in self._operations.values():
            if op["status"] != "released":
                for name in self._line(op["delegate"]):
                    if name in used:
                        used[name] += op["amount"]
        return min(self.remaining, *(limits[n] - used[n] for n in limits))

    def decide(self, intent: Intent, mandate: Mandate, now: int, grants=None) -> str:
        return self.explain(intent, mandate, now, grants).result

    def explain(
        self, intent: Intent, mandate: Mandate, now: int, grants=None
    ) -> Decision:
        """Decide and name every limit that stopped the proposal.

        `grants` maps a source revision to its rights. An action that uses
        content, such as FINE_TUNE, needs a source and a right of that name even
        when the proposal does not declare it.
        """
        if not mandate.is_subset_of(self.root):
            return Decision("DENY", ("OUTSIDE_PARENT_MANDATE",))
        with self._lock:
            if not self._issued(mandate):
                return Decision("DENY", ("MANDATE_NOT_ISSUED",))
        broken = tuple(
            code
            for code, stops in (
                ("INVALID_TIME", type(now) is not int),
                ("NOT_YET_VALID", type(now) is int and now < mandate.not_before),
                ("EXPIRED", type(now) is int and now >= mandate.expires_at),
                (
                    "INVALID_AMOUNT",
                    type(intent.amount) is not int or intent.amount < 0,
                ),
                (
                    "OVER_OPERATION_LIMIT",
                    type(intent.amount) is int
                    and intent.amount > mandate.operation_limit,
                ),
                ("ACTION_NOT_ALLOWED", intent.action not in mandate.actions),
                ("RECIPIENT_NOT_ALLOWED", intent.provider not in mandate.recipients),
                (
                    "DATA_SCOPE_NOT_ALLOWED",
                    not set(intent.data_scope) <= mandate.data_scope,
                ),
            )
            if stops
        )
        if broken:
            return Decision("DENY", broken)
        if any(
            type(value) is not str or not value
            for value in (intent.operation_id, intent.terms_cid, intent.payload_cid)
        ):
            return Decision("INDETERMINATE", ("INCOMPLETE_INTENT",))
        rights = set(intent.rights)
        use = content_use(intent.action)
        if use:
            rights.add(use)
        if not rights <= mandate.rights:
            return Decision("DENY", ("RIGHTS_NOT_IN_MANDATE",))
        if rights or intent.source_revision:
            if not intent.source_revision:
                return Decision("INDETERMINATE", ("SOURCE_MISSING",))
            if not grants:
                return Decision("INDETERMINATE", ("RIGHTS_GRANT_MISSING",))
            if not rights:
                return Decision("INDETERMINATE", ("RIGHTS_NOT_DECLARED",))
            result = check_rights(intent.source_revision, grants, rights)
            if result != "ALLOW":
                reason = "RIGHTS_DENIED" if result == "DENY" else "RIGHTS_UNCERTAIN"
                return Decision(result, (reason,))
        with self._lock:
            if intent.amount > self._free(mandate):
                return Decision("DENY", ("OVER_BUDGET",))
        return Decision("ALLOW")

    def reserve(self, intent: Intent, mandate: Mandate, now: int, grants=None):
        """Return an operation state. Only an initial ALLOW authorizes a dispatch."""
        with self._lock:
            cid = digest("WWAA-INTENT-v5.3", asdict(intent))
            existing = self._operations.get(intent.operation_id)
            if existing:
                if (
                    existing["intent_cid"] != cid
                    or existing["delegate"] != mandate.delegate
                ):
                    raise ValueError("conflicting original operation")
                return existing["status"]
            result = self.decide(intent, mandate, now, grants)
            if result == "ALLOW":
                if mandate != self.root and not self._grants:
                    warn_unissued(mandate.delegate)
                self._operations[intent.operation_id] = {
                    "intent_cid": cid,
                    "delegate": mandate.delegate,
                    "provider": intent.provider,
                    "amount": intent.amount,
                    "status": "reserved",
                    "terms_cid": intent.terms_cid,
                }
            return result

    def dropped_ack(self, operation_id):
        with self._lock:
            op = self._operations[operation_id]
            if op["status"] == "reserved":
                op["status"] = "unknown"
            return op["status"]

    def _scope(self, evidence):
        """SCOPED, UNSCOPED, or None when the evidence belongs to someone else."""
        ours = {
            "profile": OUTCOME_PROFILE,
            "principal": self.root.principal,
            "budget_id": self.root.budget_id,
        }
        if any(key in evidence and evidence[key] != ours[key] for key in ours):
            return None
        if "principal" in evidence and "budget_id" in evidence:
            return "SCOPED"
        return None if "profile" in evidence else "UNSCOPED"

    def reconcile(self, operation_id, evidence, signature, verify_provider):
        """Legacy single-provider results only. Use commerce.ClosureBroker
        for exclusive purchases with independently controlled effects.
        This result cannot serve as evidence of multi-owner closure.

        Providers should sign outcome_bytes(outcome_evidence(...)). Evidence that
        names another principal or budget is ignored.
        """
        with self._lock:
            op = self._operations[operation_id]
            if (
                not isinstance(evidence, dict)
                or type(evidence.get("outcome")) is not str
                or type(signature) not in (bytes, str)
                or not signature
            ):
                return op["status"]
            scope = self._scope(evidence)
            if scope is None or (
                scope == "UNSCOPED" and self.allow_unscoped_evidence is False
            ):
                return op["status"]
            final = {"confirmed": "captured", "rejected": "released"}.get(
                evidence["outcome"]
            )
            if (
                final
                and evidence.get("operation_id") == operation_id
                and evidence.get("intent_cid") == op["intent_cid"]
                and evidence.get("provider") == op["provider"]
            ):
                records = self._decisions.setdefault(operation_id, {})
                if final in records:
                    return op["status"]
                payload = outcome_bytes(evidence)
                if verify_provider(op["provider"], payload, signature) is True:
                    if scope == "UNSCOPED" and self.allow_unscoped_evidence is None:
                        warnings.warn(
                            "This provider result does not name the principal and "
                            "budget, so it could belong to someone else. Ask for "
                            f"{OUTCOME_PROFILE} evidence. A later release refuses "
                            "it unless allow_unscoped_evidence=True.",
                            DeprecationWarning,
                            stacklevel=2,
                        )
                    records[final] = (payload, signature)
                    # Keep the original exposure on conflicting final decisions.
                    # Review is sticky even when the earlier answer is replayed.
                    op["status"] = final if len(records) == 1 else "review"
            return op["status"]

    def observations(self, operation_id):
        """First authenticated local record per final outcome, in arrival order."""
        with self._lock:
            return tuple(self._decisions.get(operation_id, {}).values())

    def snapshot(self):
        with self._lock:
            return {op_id: entry.copy() for op_id, entry in self._operations.items()}


def warn_unissued(delegate, stacklevel=3):
    warnings.warn(
        f"The mandate for {delegate!r} was not issued with grant(). It counts "
        "as a direct child of the root mandate in this release. A later release "
        "refuses it.",
        DeprecationWarning,
        stacklevel=stacklevel,
    )
