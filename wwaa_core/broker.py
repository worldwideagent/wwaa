"""Local authorization and original-operation recovery for an offline principal."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from threading import RLock

from .canonical import canonical_bytes, digest
from .mandate import Mandate, check_rights


@dataclass(frozen=True)
class Intent:
    operation_id: str
    action: str
    provider: str
    amount: int
    terms_cid: str
    payload_cid: str
    data_scope: tuple[str, ...] = ()
    rights: tuple[str, ...] = ()
    source_revision: str = ""


class Broker:
    """One shared principal budget. A dropped reply never returns authorization."""

    def __init__(self, root: Mandate):
        self.root = root
        self._operations: dict[str, dict] = {}
        self._decisions: dict[str, dict[str, tuple[bytes, bytes | str]]] = {}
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

    def decide(self, intent: Intent, mandate: Mandate, now: int, grants=None) -> str:
        if not mandate.is_subset_of(self.root):
            return "DENY"
        if (
            type(now) is not int
            or not mandate.not_before <= now < mandate.expires_at
            or type(intent.amount) is not int
            or not 0 <= intent.amount <= mandate.operation_limit
            or intent.action not in mandate.actions
            or intent.provider not in mandate.recipients
            or not set(intent.data_scope) <= mandate.data_scope
        ):
            return "DENY"
        if any(
            type(value) is not str or not value
            for value in (intent.operation_id, intent.terms_cid, intent.payload_cid)
        ):
            return "INDETERMINATE"
        rights = set(intent.rights)
        if intent.action in {"AI_TRAINING", "REDISTRIBUTE"}:
            rights.add(intent.action)
        if not rights <= mandate.rights:
            return "DENY"
        if rights or intent.source_revision:
            if not grants or not intent.source_revision:
                return "INDETERMINATE"
            result = check_rights(intent.source_revision, grants, rights)
            if result != "ALLOW":
                return result
        with self._lock:
            used = sum(
                op["amount"]
                for op in self._operations.values()
                if op["delegate"] == mandate.delegate and op["status"] != "released"
            )
            if intent.amount > min(self.remaining, mandate.budget - used):
                return "DENY"
            return "ALLOW"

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

    def reconcile(self, operation_id, evidence, signature, verify_provider):
        """Legacy single-provider results only. Use commerce.ClosureBroker
        for exclusive purchases with independently controlled effects.
        This result cannot serve as evidence of multi-owner closure.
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
                payload = canonical_bytes(evidence)
                if verify_provider(op["provider"], payload, signature) is True:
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
