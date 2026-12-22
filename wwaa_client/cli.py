"""WWAA command line. Private operations are delegated over Unix sockets."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import sys
import time
from pathlib import Path

import httpx

from wwaa_core import __version__
from wwaa_core.canonical import b64, digest
from wwaa_core.ledger import verify_receipt
from wwaa_core.signer_client import SignerClient, socket_path
from wwaa_core.spec_network import (
    COST,
    funded_job_id,
    funding_commitment,
    signed_request,
)

from . import receipts, worker
from .remote import DEFAULT_REMOTE, Remote, normalize_remote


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

    def command(name, description):
        item = commands.add_parser(name, help=description)
        _common(item)
        return item

    command("ping", "read the service status")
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
    status = command("consultation-status", "read a funded job without resubmitting")
    status.add_argument("job_id")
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
    for item in (post, stake):
        item.add_argument("--subject", default="")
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


def _salon_recovery(args, exc):
    if args.command not in ("solve", "salon-delegate", "salon-post", "salon"):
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
        elif args.command == "salon-delegate" and Path(exc.filename) == root:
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
        if not current(client.membership()):
            raise PermissionError("new delegation has not been confirmed")
    staged.commit_rotation()
    return {"rotated": True, "root_pk_fingerprint": client.fingerprint}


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
        return client.post(
            text,
            args.mode,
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
        return client.post(
            json.dumps(spec, ensure_ascii=True),
            args.mode,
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


def _funded_status(remote, home, job_id):
    if not re.fullmatch("[0-9a-f]{64}", job_id):
        raise ValueError("invalid funded consultation handle")
    record = receipts.read_json(home / "funded" / (job_id + ".json"))
    if record["origin"] != remote.url or record["job_id"] != job_id:
        raise ValueError("consultation belongs to a different origin")
    genesis, _ = remote.genesis()
    if record["genesis_id"] != genesis["genesis_id"]:
        raise ValueError("consultation belongs to a different genesis")
    result = remote.call("/api/compute/results/" + job_id)
    receipt = result["receipt"]
    if not receipt:
        # An interruption may leave no receipt. Keep this observation provisional.
        return {"job_id": job_id, "status": "UNCONFIRMED", "verified": False}
    receipts.verify_portable(remote, receipt, expected_genesis_id=record["genesis_id"])
    payload = receipt["payload"]
    expected = {
        "SETTLED": ("VERIFIED", "CALLER_FUNDED", record["cost_micro_knc"]),
        "REFUNDED": ("INDETERMINATE", "QUORUM_FAILED_REFUNDED", 0),
    }
    status = result["status"]
    if (
        receipt["kind"] != "SPEC_CONSULTATION"
        or payload["job_id"] != job_id
        or payload["funding_commitment"]
        != funding_commitment(job_id, record["funding_authority_cid"])
        or expected.get(status)
        != (
            payload["decision"],
            payload["settlement_mode"],
            payload["charged_micro_knc"],
        )
    ):
        raise ValueError("unrelated consultation receipt")
    return {
        "job_id": job_id,
        "status": status,
        "receipt_id": receipt["receipt_id"],
        "verified": True,
    }


def execute(args):
    if args.command == "scope":
        from .scope import inventory

        return inventory(args.chapter)
    if args.command == "spec-ask" and args.offline:
        from .spec_help import reading_guide

        return reading_guide(" ".join(args.question))
    home = receipts.state_dir()
    origin = normalize_remote(getattr(args, "remote", DEFAULT_REMOTE))
    cert_path = getattr(args, "delegation", home / "compute-delegation.json")
    hot, root = map(SignerClient, _signer_paths(args))
    if args.command == "delegate":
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
        return worker.run(origin, cert_path, hot, once=args.once, emit=emit)
    with Remote(origin) as remote:
        if args.command == "consultation-status":
            return _funded_status(remote, home, args.job_id)
        if args.command == "ping":
            return remote.call("/api/ping")
        if args.command == "receipts":
            return receipts.export(remote, args.cid, args.out)
        if args.command == "spec-ask":
            data: dict = {"q": " ".join(args.question)}
            if args.local:
                data["local"] = 1
            if args.funded:
                cert = worker.credentials(cert_path, hot, origin)
                data = signed_request(cert, hot, "fund", data)
                job_id = funded_job_id(data["request"])
                authority = data["request"]["delegation_cid"]
                receipts.write_json(
                    home / "funded" / (job_id + ".json"),
                    {
                        "job_id": job_id,
                        "funding_authority_cid": authority,
                        "origin": origin,
                        "genesis_id": cert["claims"]["audience"]["genesis_id"],
                        "cost_micro_knc": COST,
                    },
                )
                print(
                    f"Funded consultation handle {job_id}", file=sys.stderr, flush=True
                )
            result = remote.call("/api/spec-ask", data)
            receipt = result.pop("receipt", None)
            if not receipt and (
                result.get("decision") == "VERIFIED"
                or result.get("charged_micro_knc", 0) != 0
                or result.get("settlement_mode") in ("COMMONS_FUNDED", "CALLER_FUNDED")
                or args.funded
                and result.get("settlement_mode") != "ABSTAINED"
            ):
                raise ValueError("missing consultation receipt")
            if receipt:
                if args.funded:
                    receipts.verify_portable(
                        remote,
                        receipt,
                        expected_genesis_id=cert["claims"]["audience"]["genesis_id"],
                    )
                else:
                    receipts.verify_portable(remote, receipt)
                payload = receipt["payload"]
                if args.local:
                    raise ValueError("unexpected settlement for a local lookup")
                if args.funded and (
                    payload["job_id"] != job_id
                    or payload["funding_commitment"]
                    != funding_commitment(job_id, authority)
                    or payload["charged_micro_knc"] != COST
                    or payload["settlement_mode"] != "CALLER_FUNDED"
                ):
                    raise ValueError("different funded consultation or price")
                signed_fields = (
                    "job_id",
                    "decision",
                    "claim_cid",
                    "settlement_mode",
                    "charged_micro_knc",
                    "matching_votes",
                    "committee_mode",
                )
                if receipt["kind"] != "SPEC_CONSULTATION" or any(
                    payload[k] != result[k] for k in signed_fields
                ):
                    raise ValueError("invalid answer receipt")
                if result.get("claim_cid") != digest(
                    "WWAA-SPEC-CLAIM-v5.3",
                    [result["procedure_ids"], result["cited_pages"], result["answer"]],
                ):
                    raise ValueError("answer does not match signed claim")
                receipts.verify_citations(result, payload)
                result["receipt_id"] = receipt["receipt_id"]
            return result
        return _salon(remote, args, hot, root)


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
    except httpx.HTTPStatusError as exc:
        print(f"Request refused (HTTP {exc.response.status_code})", file=sys.stderr)
        if args.command == "salon-post" and exc.response.status_code == 403:
            _print_steps(
                [
                    "Check your posting access.",
                    _salon_command(args, "salon", "--status"),
                ]
            )
        return 1
    except (
        ValueError,
        TypeError,
        OSError,
        KeyError,
        RuntimeError,
        httpx.HTTPError,
        EOFError,
    ) as exc:
        # Avoid echoing untrusted control sequences, proposal contents or signer material.
        if isinstance(exc, FileNotFoundError) and exc.filename:
            message = "missing file or socket " + ascii(str(exc.filename))
        elif type(exc) in (ValueError, PermissionError) and len(str(exc)) < 180:
            message = ascii(str(exc))
        else:
            message = type(exc).__name__
        print(f"WWAA client error: {message}", file=sys.stderr)
        _salon_recovery(args, exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
