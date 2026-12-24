"""Public cooperative compute protocol. No server or private-key imports.

A receiver has more to do than authenticate. `verify_request` checks who signed a
request and what the grant allows. `admit_request` also admits each request once,
counts cumulative spending and refuses revoked grants.
"""

from __future__ import annotations

import os
import re
import secrets
import sqlite3
import time
from collections.abc import Iterable
from contextlib import closing
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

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
MAX_GRANT_SECONDS = 365 * 86400
REQUEST_WINDOW = 30
MAX_REPLY = 2 * 1024 * 1024


def compute_audience(genesis: dict, origin: str) -> dict:
    """Bind one verified node identity, fixed transport and consultation tariff."""
    url = urlsplit(origin)
    loopback = url.hostname in {"127.0.0.1", "localhost", "::1"}
    if (
        not url.hostname
        or url.username is not None
        or url.netloc.endswith(":")
        or url.port == 0
        or origin != f"{url.scheme}://{url.netloc}"
        or any(ord(c) < 33 or c in "\\%?#" for c in origin)
        or (
            url.hostname != genesis["domain"]
            and not (loopback and genesis["test_only"])
        )
        or not (
            url.scheme == "https"
            or (url.scheme == "http" and loopback and genesis["test_only"])
            or (url.scheme == "wwap" and url.port in (None, 443))
        )
    ):
        raise ValueError(
            "compute requires a fixed HTTPS, WWAP/443 or local test origin"
        )
    return {
        "origin": origin,
        "domain": genesis["domain"],
        "genesis_id": genesis["genesis_id"],
        "policy_epoch": genesis["active_policy_epoch"],
        "node_pk": genesis["node_pk"],
        "cost_micro_knc": COST,
        "rights_micro_knc": RIGHTS_COST,
        "task": "PUBLIC_CITATION_CANDIDATES",
    }


def require_audience(claims: dict, genesis: dict, origin: str | None = None):
    """Match an independently selected endpoint, including its transport."""
    if origin is None:
        raise ValueError("scoped requests require a verified origin")
    target = claims["audience"]
    expected = compute_audience(genesis, origin)
    if isinstance(target, dict) and canonical_bytes(target) == canonical_bytes(
        expected
    ):
        return
    # Only default-port spelling is interchangeable. Derive both forms from
    # the actual endpoint and keep the signed claims byte-for-byte intact.
    url = urlsplit(origin)
    default = 80 if url.scheme == "http" else 443
    if url.port in (None, default):
        expected["origin"] = (
            f"{origin}:{default}" if url.port is None else origin.rsplit(":", 1)[0]
        )
        if isinstance(target, dict) and canonical_bytes(target) == canonical_bytes(
            expected
        ):
            return
    raise ValueError("compute destination, epoch or price changed; issue a new grant")


def funded_job_id(request: dict) -> str:
    """A payer can retain a read-only lookup handle before sending the request."""
    return digest("WWAA-FUNDED-SPEC-JOB-v5.3", request)


def funding_commitment(job_id: str, authority_cid: str | None) -> str:
    """Bind the funding source without exposing a reusable grant identifier."""
    return digest("WWAA-SPEC-FUNDING-v5.3", [job_id, authority_cid])


def _validate_payload(action: str, payload: dict):
    if not isinstance(payload, dict):
        raise TypeError("invalid compute payload")
    if action == "fund" and (
        set(payload) != {"q"}
        or not isinstance(payload["q"], str)
        or not payload["q"].strip()
        or len(payload["q"].encode()) > 2048
    ):
        raise ValueError("a funded request requires one explicit query")
    if action == "lease" and payload:
        raise ValueError("unexpected lease terms")


def delegate(
    root_signer,
    hot_signer,
    *,
    budget_micro_knc=0,
    duration=86400,
    bond_micro_knc=0,
    audience=None,
) -> dict:
    """Use compute_audience for live calls. Omission preserves legacy fixture bytes."""
    if any(
        type(n) is not int or n < 0
        for n in (budget_micro_knc, bond_micro_knc, duration)
    ):
        raise ValueError("invalid delegation limits")
    if not duration:
        raise ValueError("empty delegation lifetime")
    if duration > MAX_GRANT_SECONDS:
        raise ValueError("a compute grant can last at most 365 days")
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
        "audience": "worldwideagent.ai" if audience is None else audience,
        "actions": ["lease", "commit", "reveal"]
        + (["fund"] if budget_micro_knc else []),
    }
    return {
        "claims": claims,
        "signature": b64(root_signer.sign("128s", canonical_bytes(claims))),
    }


def signed_request(delegation, hot_signer, action, payload) -> dict:
    _validate_payload(action, payload)
    claims = delegation["claims"]
    if isinstance(claims["audience"], dict):
        # A cached file can change after issuance. Recheck its exact certificate
        # before signing or handing a query to the selected transport.
        root_pk = unb64(claims["root_pk"], 32)
        keys = hot_signer.public_keys()
        if (
            root_pk != keys.get("128s", root_pk)
            or root_fingerprint(root_pk) != claims["root_fp"]
            or b64(keys["128f"]) != claims["delegate_pk"]
        ):
            raise PermissionError("compute signer differs from grant")
        _verified_root_signature(
            root_pk, canonical_bytes(claims), unb64(delegation["signature"], 7856)
        )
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


def verify_request(
    envelope: dict,
    now: int,
    actions,
    genesis: dict | None = None,
    origin: str | None = None,
) -> tuple[dict, dict]:
    """Authenticate one request. This does not admit it.

    Scoped use requires both a trusted genesis and the actual receiving origin.
    The same bytes verify again for 30 seconds, and nothing here counts earlier
    spending. Before acting, a receiver must also refuse a repeated nonce, stop at
    the grant's cumulative budget and refuse a revoked grant, all in one durable
    step. `admit_request` does this.
    """
    from .crypto import verify

    cert, request = envelope["delegation"], envelope["request"]
    claims = cert["claims"]
    if genesis is not None:
        require_audience(claims, genesis, origin)
    elif origin is not None or claims["audience"] != "worldwideagent.ai":
        raise ValueError("scoped requests require a verified genesis")
    if (
        set(envelope) != {"delegation", "request", "signature"}
        or set(cert) != {"claims", "signature"}
        or set(claims)
        != {
            "purpose",
            "root_pk",
            "root_fp",
            "delegate_pk",
            "issued_at",
            "expires_at",
            "budget_micro_knc",
            "bond_micro_knc",
            "audience",
            "actions",
        }
        or set(request)
        != {
            "purpose",
            "delegation_cid",
            "action",
            "timestamp",
            "nonce",
            "payload",
        }
    ):
        raise ValueError("unexpected authorization fields")
    _validate_payload(request["action"], request["payload"])
    root_pk, delegate_pk = (
        unb64(claims["root_pk"], 32),
        unb64(claims["delegate_pk"], 32),
    )
    if (
        claims["purpose"] != DELEGATION
        or request["purpose"] != REQUEST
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
        or abs(now - request["timestamp"]) > REQUEST_WINDOW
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
    # The client helper checks this too, but a modified client can skip it.
    if request["action"] == "fund" and claims["budget_micro_knc"] < COST:
        raise ValueError("grant budget below one consultation")
    return claims, request


class AdmissionStore:
    """A reference record of admitted requests, in one SQLite file.

    All receivers that accept the same grants must share one store. Each call uses
    its own connection, so threads and processes can use the same file.
    """

    def __init__(self, path):
        self.path = Path(path)
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
        with closing(self._connect()) as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS admitted(
                    delegation_cid TEXT, nonce TEXT, cost INTEGER NOT NULL,
                    keep_until INTEGER NOT NULL, PRIMARY KEY(delegation_cid, nonce))"""
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS revoked(delegation_cid TEXT PRIMARY KEY)"
            )

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        # EXTRA also syncs the folder, so an admission survives a power loss.
        db.execute("PRAGMA synchronous=EXTRA")
        return db

    def admit(self, delegation_cid, nonce, cost, budget, expires_at, timestamp, *, now):
        """Record one request, or refuse it. The record is durable on return."""
        # A spending row must outlive every request that the grant could still make.
        # Others only need to outlive the time in which the same bytes verify.
        keep_until = expires_at if cost else timestamp + 2 * REQUEST_WINDOW
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "DELETE FROM admitted WHERE keep_until<?", (now - 2 * REQUEST_WINDOW,)
            )
            if db.execute(
                "SELECT 1 FROM revoked WHERE delegation_cid=?", (delegation_cid,)
            ).fetchone():
                raise ValueError("compute grant was revoked")
            if db.execute(
                "SELECT 1 FROM admitted WHERE delegation_cid=? AND nonce=?",
                (delegation_cid, nonce),
            ).fetchone():
                raise ValueError("compute request was already admitted")
            (spent,) = db.execute(
                "SELECT coalesce(sum(cost),0) FROM admitted WHERE delegation_cid=?",
                (delegation_cid,),
            ).fetchone()
            if cost and spent + cost > budget:
                raise ValueError("compute grant budget exhausted")
            db.execute(
                "INSERT INTO admitted VALUES(?,?,?,?)",
                (delegation_cid, nonce, cost, keep_until),
            )
            db.execute("COMMIT")

    def release(self, delegation_cid, nonce):
        """Return budget after a recorded refund. Never call this for a timeout."""
        with closing(self._connect()) as db:
            db.execute(
                "UPDATE admitted SET cost=0 WHERE delegation_cid=? AND nonce=?",
                (delegation_cid, nonce),
            )

    def revoke(self, delegation_cid):
        with closing(self._connect()) as db:
            db.execute("INSERT OR IGNORE INTO revoked VALUES(?)", (delegation_cid,))


def admit_request(
    envelope: dict,
    now: int,
    actions,
    genesis: dict,
    origin: str,
    store: AdmissionStore,
    *,
    max_lifetime: int = MAX_GRANT_SECONDS,
) -> tuple[dict, dict]:
    """Authenticate a request, then admit it once within its grant.

    `store` needs the admit method of AdmissionStore. A node that keeps its own
    accounts can offer the same method on its own database.
    """
    claims, request = verify_request(envelope, now, actions, genesis, origin)
    if claims["expires_at"] - claims["issued_at"] > max_lifetime:
        raise ValueError("compute grant lifetime above this receiver's limit")
    store.admit(
        request["delegation_cid"],
        request["nonce"],
        COST if request["action"] == "fund" else 0,
        claims["budget_micro_knc"],
        claims["expires_at"],
        request["timestamp"],
        now=now,
    )
    return claims, request


def ordered_folios(pages: Iterable[int | str]) -> list[int | str]:
    """Preserve typed labels, sorting each numbered page before its inserts."""
    labels = {}
    for page in pages:
        # Validate before deduplication so True or 1.0 cannot alias page 1.
        if type(page) is int and page > 0:
            key = (page, "")
        elif isinstance(page, str) and re.fullmatch(r"(?:0|[1-9][0-9]*)[a-z]", page):
            key = (int(page[:-1]), page[-1])
        else:
            raise ValueError("invalid citation folio")
        labels[key] = page
    return [labels[key] for key in sorted(labels)]


def citation_result(candidates: list[dict]) -> dict:
    ordered = sorted(candidates, key=lambda item: item["procedure_id"])
    pages = ordered_folios(p for item in ordered for p in item["cited_pages"])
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


def _post_over_wwap(remote, path, body):
    """Give a refused WWAP reply the same exception as its HTTPS counterpart."""
    import httpx

    from .wwap_wire import Op, refusal_status, wwap_request

    op = Op.COMPUTE_LEASE_POLL if path.endswith("/leases") else Op.COMPUTE_SUBMIT
    result = wwap_request(remote, op, body)
    status = refusal_status(result)
    if status:
        httpx.Response(
            status,
            content=canonical_bytes(result),
            request=httpx.Request("POST", "https://" + urlsplit(remote).netloc + path),
        ).raise_for_status()
    return result


def _post_over_http(client, url, body):
    import httpx

    with client.stream(
        "POST",
        url,
        content=canonical_bytes(body),
        headers={"content-type": "application/json"},
    ) as response:
        raw = bytearray()
        for chunk in response.iter_bytes():
            raw.extend(chunk)
            if len(raw) > MAX_REPLY:
                raise ValueError("compute reply exceeds 2 MiB")
    wait = response.headers.get("retry-after")
    reply = httpx.Response(
        response.status_code,
        headers={"Retry-After": wait} if wait else None,
        content=bytes(raw),
        request=response.request,
    )
    reply.raise_for_status()
    return strict_loads(reply.content)


def worker_once(
    remote: str, delegation: dict, hot_signer, call=None, sealed=None
) -> dict:
    """Poll once, then commit before the server opens the reveal window.

    `call(path, body)` sends one signed request. The default opens its own
    connection. `sealed` receives the job ID and commitment before the result is
    revealed, so a caller can look the job up if that last reply is lost. A
    refusal raises httpx.HTTPStatusError over HTTPS and WWAP.
    """
    import httpx

    audience = delegation["claims"]["audience"]
    if not isinstance(audience, dict) or audience.get("origin") != remote:
        raise ValueError("compute origin changed; issue a new grant")

    def post(client, action, payload):
        body = signed_request(delegation, hot_signer, action, payload)
        path = "/api/compute/" + ("leases" if action == "lease" else "submit")
        if call is not None:
            return call(path, body)
        if remote.startswith("wwap://"):
            return _post_over_wwap(remote, path, body)
        return _post_over_http(client, remote.rstrip("/") + path, body)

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
        if sealed is not None:
            sealed({"job_id": lease["job_id"], "commitment": commit["commitment"]})
        submitted = post(client, "reveal", reveal)
        if submitted.get("status") == "RECEIVED":
            if submitted.get("job_id") != lease["job_id"]:
                raise ValueError("mismatched job acknowledgement")
            submitted["local_commitment"] = commit["commitment"]
        return submitted
