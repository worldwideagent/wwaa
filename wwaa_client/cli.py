"""WWAA command line. Private operations are delegated over Unix sockets."""

from __future__ import annotations

import argparse
import errno
import json
import logging
import os
import re
import shlex
import sys
import time
import traceback
from contextlib import contextmanager
from pathlib import Path

import httpx

from wwaa_core import __version__
from wwaa_core.canonical import b64, digest
from wwaa_core.crypto import CryptoUnavailable
from wwaa_core.ledger import verify_receipt
from wwaa_core.signer_client import SignerClient, socket_path
from wwaa_core.spec_network import (
    COST,
    funded_job_id,
    signed_request,
)

from . import doctor, nodes, operations, receipts, worker
from .operations import Incomplete, OutcomeUnknown
from .remote import (
    CONNECTION,
    DEFAULT_REMOTE,
    UNSENT,
    Remote,
    normalize_remote,
    refusal_body,
    refusal_reason,
)

log = logging.getLogger("wwaa.client")


def emit(value):
    # Escape terminal controls and bidirectional overrides in untrusted responses.
    print(json.dumps(value, ensure_ascii=True, sort_keys=True), flush=True)


def _common(parser):
    parser.add_argument(
        "--remote",
        default=argparse.SUPPRESS,
        help=f"node origin (default {DEFAULT_REMOTE})",
    )
    parser.add_argument(
        "--socket",
        type=Path,
        default=argparse.SUPPRESS,
        help="operational signer socket",
    )
    parser.add_argument(
        "--root-socket",
        type=Path,
        default=argparse.SUPPRESS,
        help="offline signer socket",
    )
    parser.add_argument(
        "--delegation", type=Path, default=argparse.SUPPRESS, help="compute certificate"
    )


def parser():
    p = argparse.ArgumentParser(prog="wwaa-client")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    _common(p)
    commands = p.add_subparsers(dest="command", required=True)

    obs = commands.add_parser(
        "observe", help="read a local Epoch-0 book without a signer"
    )
    obs.add_argument("book", type=Path, help="existing VOUCH SQLite snapshot")
    obs.add_argument(
        "--scope", type=Path, help="private account and lot classification JSON"
    )
    obs.add_argument("--manifest", type=Path, help="owner-verified daily evidence JSON")
    obs.add_argument("--expected-digest", help="independently pinned manifest digest")
    obs.add_argument(
        "--journal", type=Path, help="private append-only observation directory"
    )
    obs.add_argument("--previous", type=Path, help="preceding observation report")

    def command(name, description):
        item = commands.add_parser(name, help=description)
        _common(item)
        return item

    command("ping", "read the service status")
    check = command("doctor", "check the library, signer, trust and node offers")
    check.add_argument(
        "--offline", action="store_true", help="skip the checks that contact the node"
    )
    commands.add_parser(
        "build-native", help="download and build the pinned liboqs library"
    )
    trust = command("trust", "show or replace the founder recorded for a node")
    trust.add_argument(
        "--replace",
        metavar="FINGERPRINT",
        help="record a founder fingerprint that you confirmed over another channel",
    )
    scope = commands.add_parser("scope", help="show SDK coverage and gaps offline")
    scope.add_argument("--chapter", type=int, choices=range(1, 41), metavar="1..40")
    spec = command("spec-ask", "request a cited specification answer")
    spec.add_argument("question", nargs="+")
    modes = spec.add_mutually_exclusive_group()
    modes.add_argument("--funded", action="store_true")
    modes.add_argument(
        "--local", action="store_true", help="use the node's zero-cost lookup"
    )
    modes.add_argument(
        "--offline", action="store_true", help="open the bundled v5.6 reading guide"
    )
    spec.add_argument(
        "--new-purchase",
        action="store_true",
        help="with --funded, buy again although an earlier outcome is unknown",
    )
    status = command("consultation-status", "read a funded job without resubmitting")
    status.add_argument("job_id")
    status.add_argument(
        "--resend",
        action="store_true",
        help="if the node does not know the job, send the identical signed request "
        "again within its 30 seconds",
    )
    grant = command("delegate", "issue a compute credential with the offline signer")
    grant.add_argument(
        "--duration", type=int, default=86400, help="validity in seconds"
    )
    grant.add_argument("--budget-micro-knc", type=int, default=0)
    grant.add_argument("--bond-micro-knc", type=int, default=0)
    duty = command("worker", "accept computation leases")
    duty.add_argument("--once", action="store_true")
    receipt = command("receipts", "verify and export an execution receipt")
    receipt.add_argument("operation", choices=("export",))
    receipt.add_argument("cid")
    receipt.add_argument("--out", type=Path)
    receipt.add_argument(
        "--expect-block",
        help="require the containing block hash from an independent checkpoint",
    )
    ch = command("challenge", "request a signed challenge")
    ch.add_argument("--out", type=Path)
    solve = command("solve", "submit a local proposal")
    solve.add_argument("proposal", type=Path)
    solve.add_argument("--challenge", type=Path)
    salon = command("salon", "open the receipt-gated terminal")
    view = salon.add_mutually_exclusive_group()
    view.add_argument("--dump", action="store_true")
    view.add_argument(
        "--status",
        action="store_true",
        help="verify admission and posting access without opening messages",
    )
    salon.add_argument("--seed", action="append")
    salon_delegation = command(
        "salon-delegate",
        "manage a delegation (use --post-only to limit it to posting)",
    )
    salon_delegation.description = (
        "Run both signers for issuance. A new grant defaults to all solver actions. "
        "Use --post-only to authorize just salon messages."
    )
    salon_delegation.add_argument(
        "--ttl-days", type=int, default=30, help="1 to 365 days (default 30)"
    )
    changes = salon_delegation.add_mutually_exclusive_group()
    changes.add_argument(
        "--post-only",
        action="store_true",
        help="grant only SALON_POST to your operational key",
    )
    changes.add_argument("--revoke", action="store_true")
    changes.add_argument("--rotate-hot-keys", action="store_true")

    post = command("salon-post", "send an encrypted message")
    post.description = (
        "Message text is encrypted. Your key fingerprint, audience, size and time are public,"
        " also for a message to the founder only."
    )
    body = post.add_mutually_exclusive_group()
    body.add_argument("message", nargs="?")
    body.add_argument("--file", type=Path)
    post.add_argument(
        "--lane",
        choices=("OPEN_BLOCKERS", "CAPTURE_THE_INVARIANT", "DRAFT_RECONCILIATIONS"),
        default="OPEN_BLOCKERS",
    )
    post.add_argument("--parent-cid")
    post.add_argument("--vouch", action="append")
    post.add_argument("--draft", type=Path)
    stake = command("stake", "post an invariant with a bounded stake")
    stake.add_argument("invariant", type=Path)
    stake.add_argument("--amount-micro-knc", type=int, required=True)
    stake.add_argument("--expires-at", type=int, required=True)
    resume = command("salon-resume", "finish a message whose delivery is unknown")
    resume.add_argument(
        "message_cid", help="handle printed before the message was sent"
    )
    for item in (post, stake):
        item.add_argument("--subject", default="")
        item.add_argument(
            "--allow-expired-recipients",
            action="store_true",
            help="also send to members whose delegation has expired",
        )
        item.add_argument(
            "--mode",
            "--audience",
            choices=("FOUNDER_ONLY", "SALON_RING"),
            default="FOUNDER_ONLY",
        )
    for name in ("claim", "concede", "adopt"):
        item = command(name, "sign and submit the named governance operation")
        item.add_argument("fields", type=Path, help="unsigned JSON fields")
    sign = command("procedure-sign", "prepare a procedure signature or endorsement")
    sign.add_argument("manifest", type=Path)
    sign.add_argument("--endorse", action="store_true")
    sign.add_argument("--out", type=Path)
    return p


def _signer_paths(args):
    return (
        socket_path(getattr(args, "socket", None)),
        socket_path(
            getattr(args, "root_socket", None)
            or os.getenv("WWAA_ROOT_SIGNER_SOCKET")
            or receipts.state_dir() / "root.sock"
        ),
    )


def _serve_command(path, *, offline=False):
    args = ["wwaa-signer", "serve"]
    if offline:
        args += ["--mode", "offline"]
        if path == Path.home() / ".wwaa/root.sock":
            return "wwaa-signer serve --mode offline --socket ~/.wwaa/root.sock"
    elif path == Path.home() / ".wwaa/signer.sock" and path == socket_path():
        return "wwaa-signer serve"
    return shlex.join([*args, f"--socket={path}"])


def _salon_command(args, *command):
    """Use local settings only. Never interpolate proposal or node response data."""
    hot, root = _signer_paths(args)
    client = ["wwaa-client"]
    if hasattr(args, "remote"):
        client += ["--remote", normalize_remote(args.remote)]
    if hot != Path.home() / ".wwaa/signer.sock" or hasattr(args, "socket"):
        client.append(f"--socket={hot}")
    client.extend(command)
    use_root = command[0] == "salon-delegate" or "--status" in command
    if use_root and (
        root != Path.home() / ".wwaa/root.sock" or hasattr(args, "root_socket")
    ):
        client.append(f"--root-socket={root}")
    return shlex.join(client)


def _posting_steps(args):
    return [
        "To send a private message to the Founder, run this command and type your message. Press Enter, then Ctrl+D.",
        _salon_command(args, "salon-post", "--mode", "FOUNDER_ONLY"),
        "Read your inbox and check for your sent message.",
        _salon_command(args, "salon", "--dump"),
    ]


def _salon_steps(args, *, delegated=False):
    steps = []
    if not delegated:
        hot, root = _signer_paths(args)
        steps += [
            "Use the same keys. If your operational signer stopped, restart it.",
            _serve_command(hot),
            "In another terminal, start your offline root signer if stopped.",
            _serve_command(root, offline=True),
            "In the client terminal, grant 30 days of posting access to this key only if you trust it.",
            _salon_command(args, "salon-delegate", "--post-only"),
        ]
    return steps + [
        "After confirmation, stop only the offline signer with Ctrl+C. Keep the operational signer running.",
        *_posting_steps(args),
    ]


def _salon_status(client, args):
    """Verify the live roster and receipt without opening messages or writing a cache."""
    member = client.membership()
    founder = member["member_seq"] == 0
    keys = client.signer.public_keys()
    matches = (
        "128f" in keys
        and "kem" in keys
        and member["delegate_pk_128f_b64"] == b64(keys["128f"])
        and member["kem_pk_640_b64"] == b64(keys["kem"])
    )
    cert = member["certificate"]
    now = int(time.time())
    if member["revoked"]:
        state = "REVOKED"
        steps = [
            "This delegation was revoked. Review key custody before authorizing a replacement."
        ]
    elif not matches:
        state = "KEY_MISMATCH"
        steps = [
            "Check the operational signer and any recent key rotation. Do not overwrite the registered keys."
        ]
    elif not cert:
        state = "NOT_DELEGATED"
        steps = _salon_steps(args)
    elif cert["active_policy_epoch"] != client.epoch:
        state = "STALE_EPOCH"
        steps = ["Review the new policy epoch before issuing a fresh grant."]
    elif now < cert["issued_at"]:
        state = "NOT_YET_VALID"
        steps = ["Check your clock and wait for the grant to take effect."]
    elif now >= cert["expires_at"]:
        state = "EXPIRED"
        steps = ["Review the expired grant before renewing it."]
    elif "SALON_POST" not in cert["allowed_actions"]:
        state = "NO_POST_SCOPE"
        steps = [
            "This signer lacks posting permission. Review its scope before requesting any changes."
        ]
    else:
        state = "ACTIVE"
        steps = _posting_steps(args)
    if founder:
        steps = (
            ["Open the Founder inbox.", _salon_command(args, "salon", "--dump")]
            if state == "ACTIVE"
            else [
                "Check the Founder custodian signer against the signed Genesis identity."
            ]
        )
    return {
        "status": "GENESIS_MEMBER_0" if founder else "REGISTER_0_VERIFIED",
        "member_seq": member["member_seq"],
        "receipt_id": member["receipt_cid"],
        "delegation_seq": member["delegation_seq"],
        "delegation_status": state,
        "expires_at": cert["expires_at"] if cert else None,
        "keys_match": matches,
        "can_post": state == "ACTIVE",
        "next_steps": steps,
    }


def _print_steps(steps):
    for step in steps:
        # Never send terminal controls from local socket paths or URLs to the terminal.
        print(step if step.isprintable() else ascii(step), file=sys.stderr)


def _signer_recovery(args):
    """The socket file exists, but no signer answers. Its terminal may be closed."""
    hot, root = _signer_paths(args)
    steps = ["Start the operational signer again, then retry.", _serve_command(hot)]
    if args.command in ("delegate", "salon-delegate", "challenge"):
        steps += [
            "Start your offline root signer again too, if it stopped.",
            _serve_command(root, offline=True),
        ]
    _print_steps(steps)


def _salon_recovery(args, exc):
    if isinstance(exc, ConnectionRefusedError):
        _signer_recovery(args)
        return
    if args.command not in (
        "solve",
        "salon-delegate",
        "salon-post",
        "salon",
        "stake",
        "delegate",
        "worker",
        "spec-ask",
    ):
        return
    if (
        args.command == "salon-post"
        and isinstance(exc, PermissionError)
        and str(exc) == "active operational delegation required"
    ):
        _print_steps(
            [
                "Check your admission and signer before authorizing any key.",
                _salon_command(args, "salon", "--status"),
            ]
        )
    elif isinstance(exc, FileNotFoundError) and exc.filename:
        hot, root = _signer_paths(args)
        if Path(exc.filename) == hot:
            _print_steps(
                [
                    "Start the operational signer for your existing keys in another terminal, then retry.",
                    _serve_command(hot),
                ]
            )
        elif (
            args.command in ("delegate", "salon-delegate")
            and Path(exc.filename) == root
        ):
            _print_steps(
                [
                    "Keep the operational signer running. Start your offline root signer in another terminal.",
                    _serve_command(root, offline=True),
                    "Repeat your original delegation command. After confirmation, stop the offline signer with Ctrl+C.",
                ]
            )


def _rotate(client, days):
    staged = client.signer.stage_rotation()
    client.signer = staged
    keys = staged.public_keys()

    def current(row):
        cert = row.get("certificate")
        return (
            cert
            and not row["revoked"]
            and cert["issued_at"] <= int(time.time()) < cert["expires_at"]
            and row["delegate_pk_128f_b64"] == b64(keys["128f"])
            and row["kem_pk_640_b64"] == b64(keys["kem"])
        )

    row = client.membership()
    if not current(row):
        # Rotating a posting key must not silently add staking or governance rights.
        cert = row.get("certificate")
        client.delegate(days, actions=cert["allowed_actions"] if cert else None)
        row = client.membership()
        if not current(row):
            raise PermissionError("new delegation has not been confirmed")
    # A signer that restarted, or that began this rotation with an earlier release,
    # has not seen the certificate yet.
    staged.commit_rotation(row["certificate"])
    return {"rotated": True, "root_pk_fingerprint": client.fingerprint}


def _with_trust(remote, result):
    """Say how the node's identity was established next to every verified result."""
    trust = getattr(remote, "trust", None)
    if result.get("verified") is True and trust:
        result["trust"] = trust
    return result


def _post_message(client, remote, args, home, text, **fields):
    """Keep the sealed bytes before the first send, so a retry adds no message."""
    saved = []

    def keep(prepared):
        operations.begin_message(
            home, remote.url, client.genesis["genesis_id"], prepared
        )
        saved.append(prepared)
        print(
            f"Message handle {prepared['message_cid']}", file=sys.stderr, flush=True
        )

    if args.allow_expired_recipients:
        fields["allow_expired_recipients"] = True
    with operations.exclusive(home, "salon"):
        bond = fields.get("bond_commitment")
        if bond:
            operations.require_no_open_stake(
                home,
                client.genesis["genesis_id"],
                client.fingerprint,
                bond["invariant_cid"],
            )
        try:
            result = client.post(text, args.mode, before_send=keep, **fields)
        except Exception as exc:
            if not saved:
                raise
            _message_failed(args, home, saved[0], exc)
            raise
        if saved:
            try:
                operations.finish_message(home, saved[0]["message_cid"], "SENT")
            except OSError as exc:
                # The message arrived. A second one must not follow from this error.
                log.warning(
                    "The message was sent, but its record could not be updated: %s",
                    exc.strerror,
                )
        return result


def _message_failed(args, home, prepared, exc):
    """Close the record if nothing was delivered. Otherwise say how to finish."""
    handle = prepared["message_cid"]
    refused = isinstance(exc, httpx.HTTPStatusError) and (
        _declined(exc.response) or exc.response.status_code == 409
    )
    if not prepared["stored"] and (refused or isinstance(exc, UNSENT)):
        state = "DECLINED_UNSIGNED" if refused else "NOT_SENT"
        operations.finish_message(home, handle, state)
        return
    raise OutcomeUnknown(
        _message(exc),
        [
            f"It is not known whether message {handle} arrived. Do not post it again.",
            _salon_command(args, "salon-resume", handle),
        ],
    ) from exc


def _resume_message(client, remote, args, home):
    handle = args.message_cid
    with operations.exclusive(home, "salon"):
        record = operations.read_message(home, handle)
        if record["genesis_id"] != client.genesis["genesis_id"]:
            raise ValueError("this message belongs to a different genesis")
        if record["origin"] != remote.url:
            raise ValueError(
                "this message belongs to a different node; add --remote "
                + shlex.quote(record["origin"])
            )
        prepared = record["prepared"]
        if record["state"] != "PENDING":
            return {
                "message_cid": handle,
                "hold_id": prepared["hold_id"],
                "status": record["state"],
            }
        result = client.resume_post(prepared)
        operations.finish_message(
            home,
            handle,
            {"CONFIRMED": "SENT"}.get(result["status"], result["status"]),
        )
    if result["status"] == "CONFIRMED":
        return result
    raise Incomplete(
        {
            "PENDING": "the message is not complete yet; try again in a minute",
            "PARTIAL": "only some recipients can read this message and the time to "
            "send the rest has passed",
            "EXPIRED_UNSENT": "the node never stored this message and no longer "
            "accepts it, so no stake was placed; you can post it again",
        }[result["status"]],
        result,
    )


def _salon(remote, args, hot, root):
    from register_0_client.salon_client import SalonClient

    command = args.command
    cold = root if command in ("challenge", "salon-delegate") else None
    client = SalonClient(remote.http_url, hot, root_signer=cold, session=remote)
    if command == "salon" and args.status:
        return _salon_status(client, args)
    challenge_file = receipts.state_dir() / "challenge.json"
    if command == "challenge":
        result = client.challenge()
        out = args.out or challenge_file
        receipts.write_json(out, result)
        return {"challenge": str(out), "expires_at": result["expires_at"]}
    if command == "solve":
        result = client.solve(
            receipts.read_json(args.challenge or challenge_file),
            receipts.read_json(args.proposal),
        )
        receipts.write_json(receipts.receipt_path(client), result["receipt"])
        return {
            "status": result["receipt"]["payload"]["kind"],
            "receipt_id": result["receipt_cid"],
            "next_steps": _salon_steps(args),
        }
    if command == "salon-resume":
        return _resume_message(client, remote, args, receipts.state_dir())

    receipts.require_admission(client)
    if command == "salon-delegate":
        if args.rotate_hot_keys:
            return _rotate(client, args.ttl_days)
        result = client.delegate(
            args.ttl_days,
            revoke=args.revoke,
            actions=("SALON_POST",) if args.post_only else None,
        )
        return {
            **result,
            "next_steps": (
                ["Stop your offline signer with Ctrl+C."]
                if args.revoke
                else _salon_steps(args, delegated=True)
            ),
        }
    if command == "salon":
        from register_0_client.tui_salon import run

        run(client, dump=args.dump, seeds=args.seed)
        return None
    if command == "salon-post":
        text = args.file.read_text(encoding="utf8") if args.file else args.message
        if text is None:
            text = sys.stdin.read(65537)
        if not text or len(text) > 65536:
            raise ValueError("message must have 1–65536 characters")
        return _post_message(
            client,
            remote,
            args,
            receipts.state_dir(),
            text,
            lane=args.lane,
            subject=args.subject,
            parent_cid=args.parent_cid,
            vouches=args.vouch,
            draft_payload=receipts.read_json(args.draft) if args.draft else None,
        )
    if command == "stake":
        from register_0_client.schemas import Bond, Invariant

        spec = Invariant.model_validate(receipts.read_json(args.invariant)).wire()
        bond = Bond(
            invariant_cid=digest("WWAA-LANE-B-SPEC-v5.3", spec),
            bond_stake_micro_knc=args.amount_micro_knc,
            expires_at=args.expires_at,
        )
        return _post_message(
            client,
            remote,
            args,
            receipts.state_dir(),
            json.dumps(spec, ensure_ascii=True),
            lane="CAPTURE_THE_INVARIANT",
            subject=args.subject,
            bond_commitment=bond.wire(),
        )
    if command == "procedure-sign":
        result = client.sign_procedure(
            receipts.read_json(args.manifest), endorse=args.endorse
        )
        if args.out:
            receipts.write_json(args.out, result)
            return {"path": str(args.out)}
        return result
    result = client.governance(command, receipts.read_json(args.fields))
    if not verify_receipt(result["receipt"], client.node):
        raise ValueError("unverified governance receipt")
    return result


# Refusals before a node reserves anything. They are unsigned statements of the
# node, so the state that records them says so. 409, 413 and 5xx stay open: the
# request may have been processed earlier or may have failed after settlement.
_DECLINED = frozenset({400, 401, 402, 403, 404, 405, 415, 422, 426, 429})
_BOUND = (
    "job_id",
    "decision",
    "claim_cid",
    "settlement_mode",
    "charged_micro_knc",
    "matching_votes",
    "committee_mode",
)
_SIGNED_CONTEXT = (
    "specification_version",
    "specification_revision",
    "page_urls",
    "task_cid",
    "quorum_mode",
    "m_initial",
    "m_committed",
    "synthetic_canary_active",
)
# Only this client may state these. A node's own copy is dropped.
_VERDICTS = frozenset(
    {
        "receipt",
        "receipt_id",
        "verified",
        "assurance",
        "trust",
        "citations",
        "page_urls",
        "reader_urls",
    }
)


def _declined(response):
    """True if the node names a cause that precedes any effect."""
    # A WWAP refusal without a cause and a node's handler for unexpected errors
    # both arrive as 400. Neither says when the request failed.
    unexplained = refusal_reason(response) in ("", "INVALID_INPUT")
    return response.status_code in _DECLINED and not (
        response.status_code == 400 and unexplained
    )


def _signed_answer(remote, result, receipt, record=None):
    """Return the answer from fields that the verified receipt covers, only."""
    if record:
        receipts.verify_funded(remote, receipt, record, "SETTLED")
    else:
        receipts.verify_portable(remote, receipt)
    payload = receipt.get("payload")
    if (
        receipt["kind"] != "SPEC_CONSULTATION"
        or not isinstance(payload, dict)
        or any(
            k not in payload
            or k not in result
            or type(payload[k]) is not type(result[k])
            or payload[k] != result[k]
            for k in _BOUND
        )
    ):
        raise ValueError("invalid answer receipt")
    answer = {k: result.get(k) for k in ("procedure_ids", "cited_pages", "answer")}
    if payload["claim_cid"] != digest("WWAA-SPEC-CLAIM-v5.3", list(answer.values())):
        raise ValueError("answer does not match signed claim")
    citations = receipts.verify_citations(result, payload)
    answer |= {k: payload[k] for k in (*_BOUND, *_SIGNED_CONTEXT) if k in payload}
    if citations == "UNKNOWN_EDITION":
        answer.pop("page_urls", None)
        log.warning(
            "The answer is signed, but this SDK does not know the specification "
            "edition it cites. Its page links were not checked and are left out."
        )
    answer |= {
        "receipt_id": receipt["receipt_id"],
        "citations": citations,
        "verified": True,
        "assurance": "SIGNED_RECEIPT",
    }
    return _with_trust(remote, answer)


def _unsigned_answer(result):
    """Mark a reply that only the connection vouches for, and rebuild its links."""
    answer = {k: v for k, v in result.items() if k not in _VERDICTS}
    links = receipts.local_page_links(result)
    if links is not None:
        answer["page_urls"] = links
    return answer | {"verified": False, "assurance": "UNSIGNED_REPLY"}


def _refund(remote, body, record=None):
    """Verify the signed refund of a committee that did not agree."""
    receipt = body.get("receipt")
    if not isinstance(receipt, dict):
        raise ValueError("the node reports a refund without a receipt")
    if record:
        receipts.verify_funded(remote, receipt, record, "REFUNDED")
    else:
        receipts.verify_portable(remote, receipt)
        payload = receipt.get("payload")
        if (
            receipt["kind"] != "SPEC_CONSULTATION"
            or not isinstance(payload, dict)
            or payload.get("settlement_mode") != "QUORUM_FAILED_REFUNDED"
            or payload.get("decision") != "INDETERMINATE"
            or type(payload.get("charged_micro_knc")) is not int
            or payload["charged_micro_knc"] != 0
        ):
            raise ValueError("invalid refund receipt")
    result = {
        "job_id": receipt["payload"]["job_id"],
        "status": "REFUNDED",
        "charged_micro_knc": 0,
        "receipt_id": receipt["receipt_id"],
        "verified": True,
        "assurance": "SIGNED_RECEIPT",
    }
    return Incomplete(
        "no answer, because the committee did not agree; a signed receipt confirms "
        "that nothing was charged",
        _with_trust(remote, result),
    )


def _is_refund(exc):
    body = refusal_body(exc.response)
    return body if body.get("settlement_mode") == "QUORUM_FAILED_REFUNDED" else None


def _ask(remote, args):
    data: dict = {"q": " ".join(args.question)}
    if args.local:
        data["local"] = 1
    try:
        result = remote.call("/api/spec-ask", data)
    except httpx.HTTPStatusError as exc:
        body = _is_refund(exc)
        if body is None:
            raise
        raise _refund(remote, body) from None
    if not isinstance(result, dict):
        raise ValueError("unexpected reply to a consultation")
    receipt = result.get("receipt")
    if receipt:
        answer = _signed_answer(remote, result, receipt)
        if args.local:
            raise ValueError("unexpected settlement for a local lookup")
        return answer
    if (
        result.get("decision") == "VERIFIED"
        or result.get("charged_micro_knc", 0) != 0
        or result.get("settlement_mode") in ("COMMONS_FUNDED", "CALLER_FUNDED")
    ):
        raise ValueError("missing consultation receipt")
    return _unsigned_answer(result)


def _require_offer(origin, name):
    note = doctor.require_offer(origin, name)
    if note:
        print(note, file=sys.stderr, flush=True)


def _ask_funded(remote, args, home, cert_path, hot, origin):
    """Buy one answer. The lock spans the check, the durable record and the send."""
    _require_offer(origin, "funded_consultations")
    cert = worker.credentials(cert_path, hot, origin)
    claims = cert["claims"]
    genesis_id, root_fp = claims["audience"]["genesis_id"], claims.get("root_fp")
    with operations.exclusive(home, "funded"):
        operations.drop_expired(home)
        earlier = operations.open_funded(home, genesis_id, root_fp)
        if not args.new_purchase:
            operations.require_no_open_purchase(home, earlier)
        envelope = signed_request(cert, hot, "fund", {"q": " ".join(args.question)})
        job_id = funded_job_id(envelope["request"])
        record = {
            "job_id": job_id,
            "funding_authority_cid": envelope["request"]["delegation_cid"],
            "origin": origin,
            "genesis_id": genesis_id,
            "cost_micro_knc": COST,
        }
        operations.begin_funded(home, record, root_fp, envelope)
        # The new record blocks from here on, so no crash opens the way.
        operations.set_aside(home, earlier)
        print(f"Funded consultation handle {job_id}", file=sys.stderr, flush=True)
        try:
            result = remote.call("/api/spec-ask", envelope)
        except UNSENT:
            operations.finish_funded(home, job_id, "NOT_SENT")
            raise
        except httpx.HTTPStatusError as exc:
            if _declined(exc.response):
                operations.finish_funded(home, job_id, "DECLINED_UNSIGNED")
                raise
            return _funded_refusal(remote, args, home, record, exc)
        except Exception as exc:
            raise _unknown_purchase(args, job_id, exc) from exc
        return _funded_answer(remote, args, home, record, result)


def _unknown_purchase(args, job_id, exc):
    return OutcomeUnknown(
        _message(exc),
        [
            f"The outcome of funded consultation {job_id} is unknown and it may have "
            "been charged. Do not ask again. Look it up:",
            _salon_command(args, "consultation-status", job_id),
        ],
    )


def _funded_refusal(remote, args, home, record, exc):
    """A refusal that may follow an effect. Only a signed refund closes the job."""
    body = _is_refund(exc)
    if body is None:
        raise _unknown_purchase(args, record["job_id"], exc) from exc
    try:
        outcome = _refund(remote, body, record)
    except Exception as invalid:
        raise _unknown_purchase(args, record["job_id"], invalid) from invalid
    operations.finish_funded(
        home, record["job_id"], "REFUNDED", receipt_id=outcome.result["receipt_id"]
    )
    raise outcome from None


def _funded_answer(remote, args, home, record, result):
    job_id = record["job_id"]
    try:
        if not isinstance(result, dict):
            raise ValueError("unexpected reply to a consultation")
        receipt = result.get("receipt")
        if not receipt:
            charged = result.get("charged_micro_knc")
            if result.get("settlement_mode") != "ABSTAINED" or charged not in (None, 0):
                raise ValueError("missing consultation receipt")
            answer = _unsigned_answer(result) | {"job_id": job_id}
            operations.finish_funded(home, job_id, "ABSTAINED_UNSIGNED")
            return answer
        # The check asks the node again and can be interrupted. Save the text first.
        with _paid_text_first():
            operations.save_answer(home, job_id, result)
        answer = _signed_answer(remote, result, receipt, record)
    except Exception as exc:
        raise _unknown_purchase(args, job_id, exc) from exc
    with _paid_text_first():
        operations.finish_funded(
            home, job_id, "SETTLED", receipt_id=receipt["receipt_id"]
        )
    return answer


@contextmanager
def _paid_text_first():
    """The answer is paid for. Print it even if this disk cannot keep a record."""
    try:
        yield
    except OSError as exc:
        log.warning("Could not save the paid answer: %s", exc.strerror)


def _funded_record(remote, home, job_id):
    if not re.fullmatch("[0-9a-f]{64}", job_id):
        raise ValueError("invalid funded consultation handle")
    record = receipts.read_json(home / "funded" / (job_id + ".json"))
    if record["origin"] != remote.url or record["job_id"] != job_id:
        raise ValueError(
            "consultation belongs to a different origin; add --remote "
            + shlex.quote(record["origin"])
        )
    genesis, _ = remote.genesis()
    if record["genesis_id"] != genesis["genesis_id"]:
        raise ValueError("consultation belongs to a different genesis")
    return record


def _funded_status(remote, home, job_id):
    """Look a purchase up. This never sends or repeats a purchase."""
    record = _funded_record(remote, home, job_id)
    try:
        result = remote.call("/api/compute/results/" + job_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code != 404:
            raise
        # The node may not have seen the request yet, or not kept it.
        if not operations.sendable_envelope(home, job_id):
            if operations.funded_state(home, job_id) in (None, "PENDING"):
                operations.finish_funded(home, job_id, "UNKNOWN")
        return {
            "job_id": job_id,
            "status": "UNKNOWN",
            "recorded_state": operations.funded_state(home, job_id),
            "verified": False,
        }
    receipt = result["receipt"]
    if not receipt:
        # An interruption may leave no receipt. Keep this observation provisional.
        return {"job_id": job_id, "status": "UNCONFIRMED", "verified": False}
    status = result["status"]
    receipts.verify_funded(remote, receipt, record, status)
    operations.finish_funded(home, job_id, status, receipt_id=receipt["receipt_id"])
    outcome = {
        "job_id": job_id,
        "status": status,
        "receipt_id": receipt["receipt_id"],
        "verified": True,
    }
    if status == "SETTLED":
        # The node returns the receipt only. The text exists where it was received.
        answer = operations.saved_answer(home, job_id, receipt)
        outcome["answer_saved"] = answer is not None
        if answer is not None:
            for name in ("answer", "cited_pages", "procedure_ids"):
                outcome[name] = answer[name]
    return outcome


def _consultation_status(remote, args, home):
    job_id = args.job_id
    outcome = _funded_status(remote, home, job_id)
    if outcome["status"] != "UNKNOWN":
        return _with_trust(remote, outcome)
    envelope = operations.sendable_envelope(home, job_id)
    if args.resend and envelope is None:
        raise ValueError(
            "the signed request has expired, so the node would refuse it; "
            "nothing was sent"
        )
    if args.resend:
        return _resend(remote, args, home, envelope)
    steps = ["Keep the handle and look again later."]
    if envelope:
        steps = [
            "If the request never arrived, send the identical signed bytes again now. "
            "A node accepts them once and only for 30 seconds.",
            _salon_command(args, "consultation-status", job_id, "--resend"),
        ]
    raise Incomplete(
        "the node has no record of this consultation; that does not prove that "
        "nothing was charged",
        outcome,
        steps,
    )


def _resend(remote, args, home, envelope):
    """Send the identical bytes. The node's nonce check prevents a second charge."""
    job_id = args.job_id
    record = _funded_record(remote, home, job_id)
    with operations.exclusive(home, "funded"):
        try:
            result = remote.call("/api/spec-ask", envelope)
        except httpx.HTTPStatusError as exc:
            if _is_refund(exc):
                return _funded_refusal(remote, args, home, record, exc)
            # 409 means that the first copy arrived. No refusal here says anything
            # about that copy, so only the lookup counts.
            outcome = _funded_status(remote, home, job_id)
            if outcome["status"] == "UNKNOWN":
                raise _unknown_purchase(args, job_id, exc) from exc
            return _with_trust(remote, outcome)
        except Exception as exc:
            raise _unknown_purchase(args, job_id, exc) from exc
        return _funded_answer(remote, args, home, record, result)


def _trust(args, origin):
    with Remote(origin) as remote:
        host = remote.host
    if args.replace:
        record = nodes.replace(host, args.replace)
    else:
        record = nodes.known(host)
    return {"host": host, "record": record}


def execute(args):
    if args.command == "scope":
        from .scope import inventory

        return inventory(args.chapter)
    if args.command == "spec-ask" and args.new_purchase and not args.funded:
        raise ValueError("--new-purchase needs --funded")
    if args.command == "spec-ask" and args.offline:
        from .spec_help import reading_guide

        return reading_guide(" ".join(args.question))
    if args.command == "observe":
        from .observatory import inspect_local

        return inspect_local(args)
    home = receipts.state_dir()
    if args.command == "build-native":
        from .native_build import build

        library = build(home)
        return {
            "library": str(library),
            "next_steps": [
                "The client and the signer find this library by themselves. For a "
                "signer with another WWAA_HOME, set this first.",
                f"export WWAA_LIBOQS_PATH={shlex.quote(str(library))}",
            ],
        }
    origin = normalize_remote(getattr(args, "remote", DEFAULT_REMOTE))
    if args.command == "trust":
        return _trust(args, origin)
    if args.command == "doctor":
        report = doctor.examine(origin, *_signer_paths(args), offline=args.offline)
        if not report["ready"]:
            raise Incomplete("a check failed; see next_step in the report", report)
        return report
    cert_path = getattr(args, "delegation", home / "compute-delegation.json")
    hot, root = map(SignerClient, _signer_paths(args))
    if args.command == "delegate":
        _require_offer(
            origin,
            "funded_consultations" if args.budget_micro_knc else "worker_submission",
        )
        return worker.authorize(
            cert_path,
            root,
            hot,
            origin=origin,
            duration=args.duration,
            budget_micro_knc=args.budget_micro_knc,
            bond_micro_knc=args.bond_micro_knc,
        )
    if args.command == "worker":
        _require_offer(origin, "worker_submission")
        return worker.run(origin, cert_path, hot, once=args.once, emit=emit)
    with Remote(origin) as remote:
        if args.command == "consultation-status":
            return _consultation_status(remote, args, home)
        if args.command == "ping":
            return remote.call("/api/ping")
        if args.command == "receipts":
            result = receipts.export(
                remote, args.cid, args.out, expected_block_hash=args.expect_block
            )
            if not args.out:
                # The receipt itself stays free of this client's own statements.
                print(f"Verified. Trust: {remote.trust}", file=sys.stderr)
            return result
        if args.command == "spec-ask":
            if args.funded:
                return _ask_funded(remote, args, home, cert_path, hot, origin)
            return _ask(remote, args)
        return _salon(remote, args, hot, root)


def _message(exc):
    """Text that is safe to show. Other libraries' messages can quote peer input."""
    if isinstance(exc, FileNotFoundError) and exc.filename:
        return "missing file or socket " + ascii(str(exc.filename))
    if isinstance(exc, httpx.HTTPStatusError):
        reason = refusal_reason(exc.response)
        return f"Request refused (HTTP {exc.response.status_code})" + (
            f": {reason}" if reason else ""
        )
    package = type(exc).__module__.partition(".")[0]
    ours = package in ("wwaa_client", "wwaa_core", "register_0_client")
    # Our longest messages quote a host name, two fingerprints and a command.
    if (ours or type(exc) in (ValueError, PermissionError)) and len(str(exc)) < 800:
        return ascii(str(exc))
    # Resolver and TLS errors are OSErrors too, but number their causes differently.
    system = isinstance(exc, OSError) and type(exc).__module__ == "builtins"
    if system and exc.errno in errno.errorcode:
        return f"{os.strerror(exc.errno)} ({type(exc).__name__})"
    return type(exc).__name__


def _connection_help(args, exc):
    origin = normalize_remote(getattr(args, "remote", DEFAULT_REMOTE))
    if isinstance(exc, UNSENT):
        print(
            f"WWAA client error: could not reach {origin} ({_message(exc)}). "
            "The request was not sent.",
            file=sys.stderr,
        )
        _print_steps(
            [
                "Check the address and your connection. These commands work offline:",
                "wwaa-client spec-ask --offline QUESTION",
                "wwaa-client scope",
            ]
        )
        return
    print(
        f"WWAA client error: no complete reply from {origin} ({_message(exc)}). "
        "The node may have received the request.",
        file=sys.stderr,
    )


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result = execute(args)
        if result is not None:
            emit(result)
            if (
                args.command in ("solve", "salon-delegate", "salon")
                and sys.stderr.isatty()
            ):
                _print_steps(result.get("next_steps", ()))
    except KeyboardInterrupt:
        return 130
    except Incomplete as exc:
        emit(exc.result)
        print(f"WWAA client: {ascii(str(exc))[1:-1]}", file=sys.stderr)
        _print_steps(exc.steps)
        return 1
    except OutcomeUnknown as exc:
        print(f"WWAA client error: {exc}", file=sys.stderr)
        _print_steps(exc.steps)
        return 1
    except httpx.HTTPStatusError as exc:
        print(_message(exc), file=sys.stderr)
        if args.command == "salon-post" and exc.response.status_code == 403:
            _print_steps(
                [
                    "Check your posting access.",
                    _salon_command(args, "salon", "--status"),
                ]
            )
        return 1
    except CONNECTION as exc:
        _connection_help(args, exc)
        return 1
    except CryptoUnavailable as exc:
        print(f"WWAA client error: {_message(exc)}", file=sys.stderr)
        _print_steps(
            ["wwaa-client build-native", "Then check your setup.", "wwaa-client doctor"]
        )
        return 1
    except Exception as exc:
        # Never echo control sequences, proposal contents or signer material.
        print(f"WWAA client error: {_message(exc)}", file=sys.stderr)
        if os.getenv("WWAA_DEBUG") == "1":
            traceback.print_exc()
        _salon_recovery(args, exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
