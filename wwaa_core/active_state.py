"""Portable, fenced worker cutover retaining original operation identities."""

from __future__ import annotations

from copy import deepcopy
from threading import RLock

from .canonical import b64, canonical_bytes, digest, unb64
from .crypto import verify

PROFILE = "WWAA-ACTIVE-STATE-v5.3"
_FINAL = ("captured", "released")
# A provider can contradict its own final answer. "review" is sticky and holds the amount again.
_NEXT = {
    "reserved": ("unknown", *_FINAL, "review"),
    "unknown": (*_FINAL, "review"),
    "captured": ("review",),
    "released": ("review",),
    "review": (),
}


def _settlements(previous, operations):
    """Bound each one-time release by the original operation, never its replacement."""
    settled = {}
    for key, before in previous.items():
        after = operations.get(key)
        # Use the signed representation for *all* non-status fields, including
        # extensions. Python equality alone conflates booleans and integers.
        if after is None or canonical_bytes(
            dict(after, status=before["status"])
        ) != canonical_bytes(before):
            raise ValueError("prior operation altered")
        status = after["status"]
        if status == before["status"]:
            continue
        if status not in _NEXT[before["status"]]:
            raise ValueError("prior operation altered")
        if status in _FINAL:
            settled[key] = before["amount"]
    return settled


def _check_holds(state, operations, holds):
    settled = _settlements(state["operations"], operations)
    for key, held in state["holds"].items():
        # A later operation cannot adopt a pre-existing independent obligation.
        if key in operations and key not in state["operations"]:
            raise ValueError("prior obligation altered")
        if holds.get(key) == held:
            continue
        reduction = held - holds.get(key, 0)
        if key not in settled or not 0 <= reduction <= settled[key]:
            raise ValueError("prior obligation altered")


def _exposure(operations, holds, reopened=()):
    """Only an operation without a final answer can overlap its own hold."""
    used = sum(holds.values())
    for key, op in operations.items():
        if op["status"] == "captured" or key in reopened:
            used += op["amount"]
        elif op["status"] != "released":
            used += max(0, op["amount"] - holds.get(key, 0))
    return used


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
        """Checkpoint a trusted reconciler's snapshot, never an unverified reply.

        Reduce a same-ID hold alongside its operation's first final decision.
        Differently named holds stay independent, even for equal amounts.

        A contradiction ("review") is recorded even when it exceeds the budget.
        New work then waits until the exposure fits again.
        """
        with self._lock:
            self._check(owner, fence)
            state = self._state
            operations, holds = deepcopy(operations), deepcopy(holds)
            for key, op in operations.items():
                if (
                    not isinstance(key, str)
                    or not key
                    or not isinstance(op, dict)
                    or not op.get("provider")
                    or not op.get("intent_cid")
                    or not isinstance(op.get("status"), str)
                    or op["status"] not in _NEXT
                    or type(op.get("amount")) is not int
                    or op["amount"] < 0
                ):
                    raise ValueError("incomplete operation")
            if any(
                not isinstance(key, str)
                or not key
                or type(value) is not int
                or value < 0
                for key, value in holds.items()
            ):
                raise ValueError("invalid hold")
            _check_holds(state, operations, holds)
            before = state["operations"]
            reopened = set(state.get("reopened", ()))
            prior = _exposure(before, state["holds"], reopened)
            contradicted = {
                key
                for key, op in before.items()
                if op["status"] != operations[key]["status"] == "review"
            }
            # The hold of a decided operation is no longer its own cover.
            reopened |= {k for k in contradicted if before[k]["status"] in _FINAL}
            total = _exposure(operations, holds, reopened)
            # An older writer may have pooled unrelated collateral. Allow
            # recovery of existing obligations without admitting new work.
            if (prior > state["budget"] or (contradicted and total > state["budget"])) and (
                operations.keys() - before.keys()
                or holds.keys() - state["holds"].keys()
            ):
                raise ValueError("budget shortfall requires reconciliation")
            # Everything except a contradiction has to fit.
            settled = operations | {key: before[key] for key in contradicted}
            if _exposure(settled, holds, reopened - contradicted) > max(prior, state["budget"]):
                raise ValueError("aggregate budget exceeded")
            if reopened:
                state["reopened"] = sorted(reopened)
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
            if (
                _exposure(
                    self._state["operations"],
                    self._state["holds"],
                    self._state.get("reopened", ()),
                )
                > self._state["budget"]
            ):
                raise ValueError("budget shortfall requires reconciliation")
            self._state["owner"] = target
            self._state["fence"] += 1
            self._state["watermark"] += 1
            return deepcopy(self._state)
