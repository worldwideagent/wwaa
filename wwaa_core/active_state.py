"""Portable, fenced worker cutover retaining original operation identities."""

from __future__ import annotations

from copy import deepcopy
from threading import RLock

from .canonical import b64, canonical_bytes, digest, unb64
from .crypto import verify

PROFILE = "WWAA-ACTIVE-STATE-v5.3"


class WorkerLease:
    """Single local writer authority for the offline exit drill."""

    def __init__(
        self,
        job_id: str,
        owner: str,
        terms: dict,
        *,
        budget: int,
        grants: list[str],
        recovery_ref: str,
    ):
        if (
            not all((job_id, owner, terms, grants, recovery_ref))
            or type(budget) is not int
            or budget < 0
        ):
            raise ValueError("missing contract authority")
        self._lock = RLock()
        self._state = {
            "profile": PROFILE,
            "job_id": job_id,
            "owner": owner,
            "terms": deepcopy(terms),
            "grants": list(grants),
            "recovery_ref": recovery_ref,
            "budget": budget,
            "fence": 0,
            "watermark": 0,
            "operations": {},
            "holds": {},
            "receipts": [],
        }

    def _check(self, owner, fence):
        if (
            type(fence) is not int
            or owner != self._state["owner"]
            or fence != self._state["fence"]
        ):
            raise PermissionError("stale worker fence")

    def record(
        self, owner: str, fence: int, operations: dict, holds: dict, receipts: list[str]
    ):
        """Append authorized evidence. A checkpoint cannot drop or rewrite prior duties."""
        with self._lock:
            self._check(owner, fence)
            state = self._state
            # Compare the same canonical representation carried across the
            # handoff. Python equality alone conflates booleans and integers.
            operations, holds = deepcopy(operations), deepcopy(holds)
            if any(
                key not in operations
                or canonical_bytes(operations[key]) != canonical_bytes(op)
                for key, op in state["operations"].items()
            ):
                raise ValueError("prior operation altered")
            if any(holds.get(key) != hold for key, hold in state["holds"].items()):
                raise ValueError("prior obligation altered")
            for key, op in operations.items():
                if (
                    not key
                    or not op.get("provider")
                    or not op.get("intent_cid")
                    or op.get("status")
                    not in ("reserved", "unknown", "released", "captured")
                    or type(op.get("amount")) is not int
                    or op["amount"] < 0
                ):
                    raise ValueError("incomplete operation")
            if any(
                not key or type(value) is not int or value < 0
                for key, value in holds.items()
            ):
                raise ValueError("invalid hold")
            captured = sum(
                v["amount"] for v in operations.values() if v["status"] == "captured"
            )
            pending = sum(
                v["amount"]
                for v in operations.values()
                if v["status"] in {"reserved", "unknown"}
            )
            # Holds collateralize pending obligations. Neither representation
            # may exceed the uncaptured budget, even after a partial import.
            if captured + max(pending, sum(holds.values())) > state["budget"]:
                raise ValueError("aggregate budget exceeded")
            state.update(
                operations=operations,
                holds=holds,
                watermark=state["watermark"] + 1,
                receipts=state["receipts"] + list(receipts),
            )

    def export(self, owner: str, fence: int, target: str, signer):
        with self._lock:
            self._check(owner, fence)
            if not target or target == owner:
                raise ValueError("missing successor")
            body = {"state": deepcopy(self._state), "target": target}
            return {
                "body": body,
                "signature": b64(signer.sign("128f", canonical_bytes(body))),
            }

    def migrate(
        self,
        bundle: dict,
        target: str,
        trusted_source_pk: bytes,
        *,
        supported_terms_cid: str,
    ):
        """Verify the immutable snapshot, then compare and advance the exclusive fence."""
        body = deepcopy(bundle["body"])
        if not verify(
            "128f",
            trusted_source_pk,
            canonical_bytes(body),
            unb64(bundle["signature"], 17088),
        ):
            raise PermissionError("invalid bundle signature")
        if (
            target != body["target"]
            or digest("WWAA-TERMS-v5.3", body["state"]["terms"]) != supported_terms_cid
        ):
            raise PermissionError("wrong successor or unrecognized terms")
        with self._lock:
            if canonical_bytes(body["state"]) != canonical_bytes(self._state):
                raise ValueError("stale or incomplete snapshot")
            self._state["owner"] = target
            self._state["fence"] += 1
            self._state["watermark"] += 1
            return deepcopy(self._state)
