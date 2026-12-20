"""Public cooperative compute protocol. No server or private-key imports."""

from __future__ import annotations

import re
import secrets
import time
from functools import lru_cache

from .canonical import (
    b64,
    canonical_bytes,
    digest,
    root_fingerprint,
    strict_loads,
    unb64,
)

DELEGATION = "WWAA-COMPUTE-DELEGATION-v5.3"
REQUEST = "WWAA-COMPUTE-REQUEST-v5.3"
COST = 10_000_000
RIGHTS_COST = 2_000_000


def delegate(
    root_signer, hot_signer, *, budget_micro_knc=0, duration=86400, bond_micro_knc=0
) -> dict:
    """Authorize one operational key. Keep the returned certificate public."""
    if any(
        type(n) is not int or n < 0
        for n in (budget_micro_knc, bond_micro_knc, duration)
    ):
        raise ValueError("invalid delegation limits")
    if not duration:
        raise ValueError("empty delegation lifetime")
    issued = int(time.time())
    root_pk = root_signer.public_keys()["128s"]
    claims = {
        "purpose": DELEGATION,
        "root_pk": b64(root_pk),
        "root_fp": root_fingerprint(root_pk),
        "delegate_pk": b64(hot_signer.public_keys()["128f"]),
        "issued_at": issued,
        "expires_at": issued + duration,
        "budget_micro_knc": budget_micro_knc,
        "bond_micro_knc": bond_micro_knc,
        "audience": "worldwideagent.ai",
        "actions": ["lease", "commit", "reveal"]
        + (["fund"] if budget_micro_knc else []),
    }
    return {
        "claims": claims,
        "signature": b64(root_signer.sign("128s", canonical_bytes(claims))),
    }


def signed_request(delegation, hot_signer, action, payload) -> dict:
    claims = delegation["claims"]
    now = int(time.time())
    if (
        action not in claims["actions"]
        or not claims["issued_at"] <= now < claims["expires_at"]
    ):
        raise PermissionError("delegation lacks current authority for this action")
    if action == "fund" and claims["budget_micro_knc"] < COST:
        raise PermissionError("delegated budget below one consultation")
    body = {
        "purpose": REQUEST,
        "delegation_cid": digest(DELEGATION, claims),
        "action": action,
        "timestamp": now,
        "nonce": secrets.token_hex(16),
        "payload": payload,
    }
    return {
        "delegation": delegation,
        "request": body,
        "signature": b64(hot_signer.sign("128f", canonical_bytes(body))),
    }


@lru_cache(maxsize=256)
def _verified_root_signature(pk: bytes, claims: bytes, signature: bytes):
    """Remember exact public certificate bytes only after a successful check."""
    from .crypto import verify

    if not verify("128s", pk, claims, signature):
        raise ValueError("invalid delegation signature")


def verify_request(envelope: dict, now: int, actions) -> tuple[dict, dict]:
    """Verify both signatures before any reservation or queue mutation."""
    from .crypto import verify

    cert, request = envelope["delegation"], envelope["request"]
    claims = cert["claims"]
    root_pk, delegate_pk = (
        unb64(claims["root_pk"], 32),
        unb64(claims["delegate_pk"], 32),
    )
    if (
        claims["purpose"] != DELEGATION
        or request["purpose"] != REQUEST
        or claims["audience"] != "worldwideagent.ai"
        or root_pk == delegate_pk
        or claims["root_fp"] != root_fingerprint(root_pk)
        or request["delegation_cid"] != digest(DELEGATION, claims)
    ):
        raise ValueError("bad delegation binding")
    if any(
        type(claims[k]) is not int or claims[k] < 0
        for k in ("issued_at", "expires_at", "budget_micro_knc", "bond_micro_knc")
    ):
        raise ValueError("bad delegation limits")
    if (
        not claims["issued_at"] <= now < claims["expires_at"]
        or type(request["timestamp"]) is not int
        or not claims["issued_at"] <= request["timestamp"] < claims["expires_at"]
        or abs(now - request["timestamp"]) > 30
        or not isinstance(request["nonce"], str)
        or not re.fullmatch("[0-9a-f]{32}", request["nonce"])
        or not isinstance(request["payload"], dict)
        or not isinstance(claims["actions"], list)
        or request["action"] not in actions
        or request["action"] not in claims["actions"]
    ):
        raise ValueError("expired or out-of-scope compute request")
    # Slot admission, commit and reveal carry the same delegation. The time
    # checks above and the request signature below always run on each message.
    _verified_root_signature(
        root_pk, canonical_bytes(claims), unb64(cert["signature"], 7856)
    )
    if not verify(
        "128f",
        delegate_pk,
        canonical_bytes(request),
        unb64(envelope["signature"], 17088),
    ):
        raise ValueError("invalid compute signatures")
    return claims, request


def citation_result(candidates: list[dict]) -> dict:
    ordered = sorted(candidates, key=lambda item: item["procedure_id"])
    pages = sorted({p for item in ordered for p in item["cited_pages"]})
    ids = [item["procedure_id"] for item in ordered]
    answer = "\n\n".join(item["answer"] for item in ordered)
    return {
        "procedure_ids": ids,
        "cited_pages": pages,
        "answer": answer,
        "claim_cid": digest("WWAA-SPEC-CLAIM-v5.3", [ids, pages, answer]),
    }


def compute_result(task: dict) -> dict:
    """Select the highest-scoring revision, including ties up to three."""
    options = task["candidates"]
    high = max(item["score"] for item in options)
    top = [item for item in options if item["score"] == high]
    return citation_result(sorted(top, key=lambda x: x["procedure_id"])[:3])


def commitment(lease: dict, result: dict, salt: str) -> str:
    return digest(
        "WWAA-COMPUTE-COMMIT-v5.3",
        [
            lease["lease_id"],
            lease["job_id"],
            lease["worker"],
            lease["task_cid"],
            result,
            salt,
        ],
    )


def make_commit(lease: dict) -> tuple[dict, dict]:
    task = lease["task"]
    if digest("WWAA-CITATION-TASK-v5.3", task) != lease["task_cid"]:
        raise ValueError("changed work assignment")
    result, salt = compute_result(task), secrets.token_hex(32)
    return (
        {"lease_id": lease["lease_id"], "commitment": commitment(lease, result, salt)},
        {"lease_id": lease["lease_id"], "result": result, "salt": salt},
    )


def check_commitments(lease: dict, commit: dict, response: dict):
    """Open only after every seat, including our own, has a fixed commitment."""

    def index(rows):
        slots = {}
        for row in rows:
            slot, sealed = row["slot"], row["commitment"]
            if (
                type(slot) is not int
                or not 0 <= slot < 8
                or slot in slots
                or not isinstance(sealed, str)
                or not re.fullmatch("[0-9a-f]{64}", sealed)
            ):
                raise ValueError("invalid committee commitment")
            slots[slot] = sealed
        return slots

    initial = index(lease["commitments"])
    final = index(response["commitments"])
    slot = lease["slot"]
    if (
        type(slot) is not int
        or slot in initial
        or len(final) != 8
        or final.get(slot) != commit["commitment"]
        or not initial.items() <= final.items()
    ):
        raise ValueError("missing or changed committee commitment")


def worker_once(remote: str, delegation: dict, hot_signer) -> dict:
    """Poll once, then commit before the server opens the reveal window."""
    import httpx

    def post(client, action, payload):
        body = signed_request(delegation, hot_signer, action, payload)
        if remote.startswith("wwap://"):
            from .wwap_wire import Op, wwap_request

            return wwap_request(
                remote,
                Op.COMPUTE_LEASE_POLL if action == "lease" else Op.COMPUTE_SUBMIT,
                body,
            )
        endpoint = "leases" if action == "lease" else "submit"
        response = client.post(
            f"{remote.rstrip('/')}/api/compute/{endpoint}",
            content=canonical_bytes(body),
            headers={"content-type": "application/json"},
        )
        response.raise_for_status()
        return strict_loads(response.content)

    with httpx.Client(timeout=15.0, trust_env=False) as client:
        lease = post(client, "lease", {})
        if "lease_id" not in lease:
            return lease
        if lease.get("worker") != delegation["claims"]["root_fp"]:
            raise ValueError("lease assigned to a different worker")
        commit, reveal = make_commit(lease)
        response = post(client, "commit", commit)
        if response.get("status") != "REVEAL":
            return response
        check_commitments(lease, commit, response)
        submitted = post(client, "reveal", reveal)
        if submitted.get("status") == "RECEIVED":
            if submitted.get("job_id") != lease["job_id"]:
                raise ValueError("mismatched job acknowledgement")
            submitted["local_commitment"] = commit["commitment"]
        return submitted
