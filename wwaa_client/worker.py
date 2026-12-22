"""Opt-in local worker. Poll through the network client and sign via IPC."""

from __future__ import annotations

import os
import re
import time

import httpx

from wwaa_core.canonical import b64
from wwaa_core.identity import verify_genesis
from wwaa_core.spec_network import (
    compute_audience,
    delegate,
    require_audience,
    worker_once,
)
from wwaa_core.vouch import live_value

from .receipts import read_json, verify_portable, write_json
from .remote import Remote, normalize_remote


def _current_node(origin, spends):
    expected = os.getenv("WWAA_FOUNDER_FINGERPRINT")
    if spends and not expected:
        raise PermissionError(
            "set an independently verified WWAA_FOUNDER_FINGERPRINT for funding or bonds"
        )
    with Remote(origin) as remote:
        genesis, _ = remote.genesis()
    verify_genesis(genesis, expected, active_at=int(time.time()))
    return genesis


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
):
    """Check the signed inclusion of this submission and its exact share payout."""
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
    shares = value = 0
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
    }


def run(remote, path, hot, *, once, emit):
    remote = normalize_remote(remote)
    while True:
        cert = credentials(path, hot, remote)
        try:
            result = worker_once(remote, cert, hot)
        except httpx.HTTPStatusError as exc:
            if (
                once
                or exc.response.status_code != 409
                or exc.request.url.path != "/api/compute/submit"
            ):
                raise
            # The session cannot reopen a sealed slot. Poll for a new lease
            # without sending any further opening or claiming a payment.
            result = {"status": "SUBMISSION_REJECTED", "verified": False}
        if result.get("status") == "RECEIVED":
            with Remote(remote) as client:
                result = lookup_result(
                    client,
                    result["job_id"],
                    cert["claims"]["root_fp"],
                    result["local_commitment"],
                    expected_genesis_id=cert["claims"]["audience"]["genesis_id"],
                )
        elif result.get("status") not in ("IDLE", "SUBMISSION_REJECTED"):
            raise ValueError("worker did not receive a valid acknowledgement")
        emit(result)
        if once:
            return
        if result.get("status") not in ("IDLE", "SETTLED", "REFUNDED"):
            time.sleep(1)
