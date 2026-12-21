"""WWAA command line. Private operations are delegated over Unix sockets."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import httpx

from wwaa_core import __version__
from wwaa_core.canonical import b64, digest
from wwaa_core.ledger import verify_receipt
from wwaa_core.signer_client import SignerClient
from wwaa_core.spec_network import signed_request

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
    salon.add_argument("--dump", action="store_true")
    salon.add_argument("--seed", action="append")
    salon_delegation = command("salon-delegate", "manage an operational delegation")
    salon_delegation.add_argument("--ttl-days", type=int, default=30)
    changes = salon_delegation.add_mutually_exclusive_group()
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


def _rotate(client, days):
    staged = client.signer.stage_rotation()
    client.signer = staged
    keys = staged.public_keys()

    def current():
        row = client.membership()
        cert = row.get("certificate")
        return (
            cert
            and not row["revoked"]
            and cert["issued_at"] <= int(time.time()) < cert["expires_at"]
            and row["delegate_pk_128f_b64"] == b64(keys["128f"])
            and row["kem_pk_640_b64"] == b64(keys["kem"])
        )

    if not current():
        client.delegate(days)
        if not current():
            raise PermissionError("new delegation has not been confirmed")
    staged.commit_rotation()
    return {"rotated": True, "root_pk_fingerprint": client.fingerprint}


def _salon(remote, args, hot, root):
    from register_0_client.salon_client import SalonClient

    command = args.command
    cold = root if command in ("challenge", "salon-delegate") else None
    client = SalonClient(remote.http_url, hot, root_signer=cold, session=remote)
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
        return {"status": result["status"], "receipt_id": result["receipt_cid"]}

    receipts.require_admission(client)
    if command == "salon-delegate":
        if args.rotate_hot_keys:
            return _rotate(client, args.ttl_days)
        return client.delegate(args.ttl_days, revoke=args.revoke)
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


def execute(args):
    if args.command == "spec-ask" and args.offline:
        from .spec_help import reading_guide

        return reading_guide(" ".join(args.question))
    home = receipts.state_dir()
    origin = normalize_remote(getattr(args, "remote", DEFAULT_REMOTE))
    cert_path = getattr(args, "delegation", home / "compute-delegation.json")
    hot = SignerClient(getattr(args, "socket", None))
    root = SignerClient(
        getattr(
            args,
            "root_socket",
            os.getenv("WWAA_ROOT_SIGNER_SOCKET", home / "root.sock"),
        )
    )
    if args.command == "delegate":
        return worker.authorize(
            cert_path,
            root,
            hot,
            duration=args.duration,
            budget_micro_knc=args.budget_micro_knc,
            bond_micro_knc=args.bond_micro_knc,
        )
    if args.command == "worker":
        return worker.run(origin, cert_path, hot, once=args.once, emit=emit)
    with Remote(origin) as remote:
        if args.command == "ping":
            return remote.call("/api/ping")
        if args.command == "receipts":
            return receipts.export(remote, args.cid, args.out)
        if args.command == "spec-ask":
            data = {"q": " ".join(args.question)}
            if args.local:
                data["local"] = 1
            if args.funded:
                data = signed_request(
                    worker.credentials(cert_path, hot), hot, "fund", data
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
                receipts.verify_portable(remote, receipt)
                payload = receipt["payload"]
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
                result["receipt_id"] = receipt["receipt_id"]
            return result
        return _salon(remote, args, hot, root)


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result = execute(args)
        if result is not None:
            emit(result)
    except KeyboardInterrupt:
        return 130
    except httpx.HTTPStatusError as exc:
        print(f"Request refused (HTTP {exc.response.status_code})", file=sys.stderr)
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
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
