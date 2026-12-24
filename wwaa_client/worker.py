"""Opt-in local worker. Poll through the network client and sign via IPC."""

from __future__ import annotations

import os
import random
import re
import time

import httpx

from wwaa_core.canonical import b64
from wwaa_core.spec_network import (
    compute_audience,
    delegate,
    require_audience,
    worker_once,
)
from wwaa_core.vouch import live_value

from .receipts import read_json, verify_portable, write_json
from .remote import (
    CONNECTION,
    Remote,
    normalize_remote,
    refusal_reason,
    retry_after,
)

# Integer share conversion and the decay between hold and settlement take a few
# micro-KNC from an honest compute leg: at most 28 for a job that lasts an hour.
ROUNDING_MICRO_KNC = 30
MAX_BACKOFF = 60


def _current_node(origin, spends):
    expected = os.getenv("WWAA_FOUNDER_FINGERPRINT")
    if spends and not expected:
        raise PermissionError(
            "set an independently verified WWAA_FOUNDER_FINGERPRINT for funding or bonds"
        )
    with Remote(origin) as remote:
        return remote.current_genesis(expected, now=time.time)


def authorize(path, root, hot, *, origin, duration, budget_micro_knc, bond_micro_knc):
    genesis = _current_node(origin, budget_micro_knc or bond_micro_knc)
    cert = delegate(
        root,
        hot,
        audience=compute_audience(genesis, origin),
        duration=duration,
        budget_micro_knc=budget_micro_knc,
        bond_micro_knc=bond_micro_knc,
    )
    write_json(path, cert)
    return {
        "delegation": str(path),
        "root_fp": cert["claims"]["root_fp"],
        "expires_at": cert["claims"]["expires_at"],
    }


def credentials(path, hot, origin):
    cert = read_json(path)
    if cert["claims"]["delegate_pk"] != b64(hot.public_keys()["128f"]):
        raise PermissionError("delegation belongs to another operational key")
    claims = cert["claims"]
    target = claims["audience"]
    if not isinstance(target, dict) or target.get("origin") != origin:
        raise PermissionError(
            "compute origin mismatch or legacy grant; issue a new grant"
        )
    genesis = _current_node(
        origin, claims["budget_micro_knc"] or claims["bond_micro_knc"]
    )
    require_audience(claims, genesis, origin)
    return cert


def lookup_result(
    remote: Remote,
    job_id: str,
    root_fp: str,
    commitment: str,
    *,
    timeout=15,
    expected_genesis_id: str | None = None,
    audience: dict | None = None,
):
    """Check the signed inclusion of this submission and its exact share payout.

    Pass the audience of the worker's own grant to check the price as well. The
    node must then have charged the granted tariff and paid out its compute leg.
    Without it, only the split of the amount that the node reports is checked.
    """
    if not re.fullmatch("[0-9a-f]{48,64}", job_id):
        raise ValueError("invalid job ID")
    end = time.monotonic() + timeout
    while True:
        result = remote.call("/api/compute/results/" + job_id)
        if result["status"] != "RESERVED":
            break
        if time.monotonic() >= end:
            return {"job_id": job_id, "status": "RESERVED", "verified": False}
        time.sleep(0.25)
    receipt = result["receipt"]
    if not receipt and result["status"] == "REFUNDED":
        # A restarted node cancels its open jobs without a receipt. Nobody was paid,
        # as far as this unsigned statement goes, and nothing here can be verified.
        return {"job_id": job_id, "status": "UNCONFIRMED", "verified": False}
    if not receipt:
        raise ValueError("missing settlement receipt")
    verify_portable(remote, receipt, expected_genesis_id=expected_genesis_id)
    if receipt.get("kind") != "SPEC_CONSULTATION":
        raise ValueError("worker settlement requires a consultation receipt")
    payload = receipt["payload"]
    settled = result["status"] == "SETTLED"
    if (
        payload["job_id"] != job_id
        or result["status"] not in ("SETTLED", "REFUNDED")
        or payload["decision"] != ("VERIFIED" if settled else "INDETERMINATE")
    ):
        raise ValueError("settlement differs from signed receipt")
    votes = [entry for entry in payload["evidence"] if entry["worker"] == root_fp]
    if len(votes) != 1 or votes[0]["commitment"] != commitment:
        raise ValueError("worker commitment is missing from the signed result")
    shares = value = pool = 0
    winners = payload["winners"]
    won = root_fp in winners
    if settled:
        postings = [
            op for op in payload["postings"] if op["hold_id"] == "compute:" + job_id
        ]
        if (
            len(postings) != 1
            or not 5 <= len(winners) <= 8
            or len(set(winners)) != len(winners)
            or payload.get("matching_votes", len(winners)) != len(winners)
        ):
            raise ValueError("invalid settlement committee or compute hold")
        posting = postings[0]
        shares = posting["deltas"].get("acct:" + root_fp, 0)
        expected = (
            ((posting["paid_shares"] * 95 // 100) // len(payload["winners"]))
            if won
            else 0
        )
        if (
            shares != expected
            or sum(posting["deltas"].values()) != 0
            or won
            and (not shares or votes[0].get("verdict", "VALID") != "VALID")
        ):
            raise ValueError("incorrect worker share payout")
        value = live_value(shares, int(posting["index_q64"]))
        pool = live_value(posting["paid_shares"], int(posting["index_q64"]))
        if audience is not None:
            _check_tariff(payload, pool, audience)
    elif winners:
        raise ValueError("refund has a winning vote")
    if (
        votes[0].get("payout_shares", shares) != shares
        or votes[0].get("payout_micro_knc", value) != value
    ):
        raise ValueError("receipt evidence contradicts payout")
    return {
        "job_id": job_id,
        "status": result["status"],
        "receipt_id": receipt["receipt_id"],
        "verified": True,
        "won": won,
        "payout_shares": shares,
        "payout_micro_knc": value,
        "pool_micro_knc": pool,
        **({"trust": remote.trust} if getattr(remote, "trust", None) else {}),
    }


def _check_tariff(payload, pool, audience):
    due = audience["cost_micro_knc"] - audience["rights_micro_knc"]
    charged = payload.get("charged_micro_knc")
    if (
        type(charged) is not int
        or charged != audience["cost_micro_knc"]
        or not due - ROUNDING_MICRO_KNC <= pool <= due
    ):
        raise ValueError(
            f"the node settled {pool} micro-KNC for compute, but your grant fixes "
            f"{due}. Keep the receipt and ask the node's operator"
        )


def _backoff(failures):
    return min(MAX_BACKOFF, 2 ** min(failures, 6)) + random.uniform(0, 1)


def _is_transient(exc):
    """A refusal that says 'later'. Every other refusal needs a person."""
    status = exc.response.status_code
    return status in (409, 429) or status >= 500


def _outcome(peer, cert, sealed):
    """Look up a submitted result, also through a short interruption."""
    claims = cert["claims"]
    for wait in (0, 1, 2, 4, 8):
        if wait:
            time.sleep(wait)
        try:
            return lookup_result(
                peer,
                sealed["job_id"],
                claims["root_fp"],
                sealed["commitment"],
                expected_genesis_id=claims["audience"]["genesis_id"],
                audience=claims["audience"],
            )
        except CONNECTION:
            continue
        except httpx.HTTPStatusError as exc:
            if not _is_transient(exc) and exc.response.status_code != 404:
                raise
    return {"job_id": sealed["job_id"], "status": "UNCONFIRMED", "verified": False}


def run(remote, path, hot, *, once, emit):
    """Take leases until a person has to act.

    Late slots, rate limits and lost connections are ordinary and only pause the
    worker. It stops, with the reason, if the grant or the node's identity is no
    longer valid, if the node refuses its authority, or if a result fails a check.
    """
    remote = normalize_remote(remote)
    failures = 0
    with Remote(remote) as peer:
        while True:
            sealed, started = {}, time.monotonic()
            try:
                cert = credentials(path, hot, remote)
                result = worker_once(remote, cert, hot, peer.call, sealed.update)
            except httpx.HTTPStatusError as exc:
                submission = exc.request.url.path == "/api/compute/submit"
                if sealed and exc.response.status_code >= 500:
                    result = {"status": "REVEAL_UNCONFIRMED"}
                elif once or not _is_transient(exc):
                    raise
                elif exc.response.status_code == 409 and submission:
                    # The session cannot reopen a sealed slot. Poll for a new lease
                    # without sending any further opening or claiming a payment.
                    result = {"status": "SUBMISSION_REJECTED", "verified": False}
                else:
                    wait = max(retry_after(exc.response), _backoff(failures))
                    failures += 1
                    reason = refusal_reason(exc.response)
                    _pause(emit, wait, f"HTTP {exc.response.status_code} {reason}")
                    continue
            except CONNECTION as exc:
                if sealed:
                    result = {"status": "REVEAL_UNCONFIRMED"}
                elif once:
                    raise
                else:
                    wait = _backoff(failures)
                    failures += 1
                    _pause(emit, wait, type(exc).__name__)
                    continue
            failures = 0
            status = result.get("status")
            if status == "RECEIVED":
                sealed = {
                    "job_id": result["job_id"],
                    "commitment": result["local_commitment"],
                }
            if status in ("RECEIVED", "REVEAL_UNCONFIRMED"):
                # Learn the outcome of this job before taking new work.
                result = _outcome(peer, cert, sealed)
            elif status == "CLOSED":
                result = {"status": "SUBMISSION_REJECTED", "verified": False}
            elif status not in ("IDLE", "SUBMISSION_REJECTED"):
                raise ValueError("worker did not receive a valid acknowledgement")
            emit(result)
            if once:
                return
            status = result["status"]
            if status not in ("IDLE", "SETTLED", "REFUNDED") or (
                # A node that answers at once instead of waiting must not be flooded.
                status == "IDLE" and time.monotonic() - started < 1
            ):
                time.sleep(1)


def _pause(emit, wait, reason):
    emit(
        {
            "status": "RETRYING",
            "reason": reason.strip(),
            "retry_in_s": round(wait),
            "verified": False,
        }
    )
    time.sleep(wait)
