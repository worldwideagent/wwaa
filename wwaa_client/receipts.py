"""Verified receipt exports, local capability evidence and private client state."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from wwaa_core.canonical import canonical_bytes, strict_loads
from wwaa_core.identity import verify_genesis
from wwaa_core.ledger import verify_receipt
from wwaa_core.spec_network import funding_commitment


def state_dir() -> Path:
    return Path(os.getenv("WWAA_HOME", "~/.wwaa")).expanduser()


def read_json(path):
    return strict_loads(Path(path).expanduser().read_bytes())


def _sync_directory(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _prepare_directory(folder: Path) -> None:
    """Persist each new directory entry before relying on its children."""
    pending = []
    home = state_dir()
    for directory in (folder, *folder.parents):
        # An interrupted or concurrent client can leave a directory visible
        # under WWAA_HOME before its parent entry has been synchronized.
        if directory.exists() and not directory.is_relative_to(home):
            break
        pending.append(directory)
    for directory in reversed(pending):
        directory.mkdir(mode=0o700, exist_ok=True)
        _sync_directory(directory.parent)


def write_json(path, obj):
    """Publish owner-only files on local filesystems supporting directory fsync.

    A failed final sync leaves publication uncertain. Propagate the error so a
    caller saving a lookup handle cannot proceed to funded submission.
    """
    path = Path(path).expanduser()
    _prepare_directory(path.parent)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
            temp = Path(handle.name)
            handle.write(canonical_bytes(obj))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        _sync_directory(path.parent)
    finally:
        if temp:
            temp.unlink(missing_ok=True)


def verify_portable(remote, receipt: dict, *, expected_genesis_id=None) -> None:
    """Pin past operational epochs to the current Founder and immutable block zero."""
    anchor, key = remote.genesis()
    if expected_genesis_id is not None and anchor["genesis_id"] != expected_genesis_id:
        raise ValueError("receipt belongs to a different genesis")
    epoch = receipt["block"].get("signing_epoch", 1)
    if type(epoch) is not int or not 1 <= epoch <= anchor["active_policy_epoch"]:
        raise ValueError("invalid receipt signing epoch")
    identity = anchor
    if epoch != anchor["active_policy_epoch"]:
        identity = remote.call(f"/api/identity/{epoch}")
        key = verify_genesis(identity, anchor["founder_root_pk_shake256"])
        if (
            identity["genesis_id"] != anchor["genesis_id"]
            or identity["domain"] != anchor["domain"]
            or identity["active_policy_epoch"] != epoch
        ):
            raise ValueError("conflicting historical identity")
    cert = identity["node_delegation_cert"]
    if (
        cert["active_policy_epoch"] != epoch
        or cert["revoked"]
        or not cert["issued_at"] <= receipt["timestamp"] < cert["expires_at"]
        or not verify_receipt(receipt, key)
    ):
        raise ValueError("receipt verification failed")


def export(remote, cid: str, out=None, *, expected_block_hash: str | None = None):
    """Export a public receipt or its redacted checkpoint, never a private opening."""
    if not re.fullmatch("[0-9a-f]{64}", cid):
        raise ValueError("invalid receipt CID")
    if expected_block_hash is not None and not re.fullmatch(
        "[0-9a-f]{64}", expected_block_hash
    ):
        raise ValueError("invalid block checkpoint")
    receipt = remote.call("/api/receipts/" + cid)
    if not isinstance(receipt, dict) or receipt.get("receipt_id") != cid:
        raise ValueError("unexpected receipt ID")
    verify_portable(remote, receipt)
    if expected_block_hash is not None and receipt["block_hash"] != expected_block_hash:
        raise ValueError("receipt differs from the supplied block checkpoint")
    # Inclusion and historical validity do not grant disclosure rights.
    # This public path has no recipient-specific private export mandate.
    if not receipt["public"] and ("payload" in receipt or "salt" in receipt):
        raise PermissionError("restricted opening requires separate export authority")
    if out:
        write_json(out, receipt)
        # Local result metadata only. Leave the signed receipt byte-for-byte
        # canonical, without adding observer claims to the issuer's statement.
        return {
            "receipt_id": cid,
            "verified": True,
            "scope": "signed_block_inclusion",
            "block_hash": receipt["block_hash"],
            "checkpoint_matched": expected_block_hash is not None,
            "payload_disclosed": "payload" in receipt,
            "path": str(out),
        }
    return receipt


def verify_funded(remote, receipt, record, status):
    """Verify the same authority, job and exact charge at delivery and recovery."""
    verify_portable(remote, receipt, expected_genesis_id=record["genesis_id"])
    expected = {
        "SETTLED": ("VERIFIED", "CALLER_FUNDED", record["cost_micro_knc"]),
        "REFUNDED": ("INDETERMINATE", "QUORUM_FAILED_REFUNDED", 0),
    }
    payload = receipt.get("payload")
    job = record["job_id"]
    if (
        receipt["kind"] != "SPEC_CONSULTATION"
        or not isinstance(payload, dict)
        or payload.get("job_id") != job
        or payload.get("funding_commitment")
        != funding_commitment(job, record["funding_authority_cid"])
        or type(payload.get("charged_micro_knc")) is not int
        or type(record["cost_micro_knc"]) is not int
        or not isinstance(status, str)
        or expected.get(status)
        != (
            payload.get("decision"),
            payload.get("settlement_mode"),
            payload["charged_micro_knc"],
        )
    ):
        raise ValueError("unrelated consultation receipt")


def verify_citations(result, payload):
    """Verify edition and source against an already authenticated consultation."""
    fields = ("specification_version", "specification_revision", "page_urls")
    if not any(field in payload or field in result for field in fields):
        # Original WWAP/5.3 answers bound the claim without source metadata.
        return
    if any(
        field not in payload or field not in result or result[field] != payload[field]
        for field in fields
    ):
        raise ValueError("citations differ from the signed consultation")
    version = payload["specification_version"]
    revision = payload["specification_revision"]
    pages = payload["page_urls"]
    if (
        not isinstance(version, str)
        or not re.fullmatch(r"[0-9]+\.[0-9]+", version)
        or not isinstance(revision, str)
        or not re.fullmatch("[0-9a-f]{40}", revision)
        or not isinstance(pages, dict)
        or set(pages) != {str(page) for page in result["cited_pages"]}
    ):
        raise ValueError("invalid specification reference")
    base = (
        f"https://github.com/worldwideagent/wwaa-spec/blob/{revision}/docs/v{version}/"
    )
    for number, url in pages.items():
        if not isinstance(url, str) or not re.fullmatch(
            re.escape(base) + r"[a-zA-Z0-9_-]+\.md#page-" + re.escape(number), url
        ):
            raise ValueError("citation link does not match its page and edition")


def receipt_path(client):
    return state_dir() / "receipts" / (client.fingerprint + ".json")


def require_admission(client):
    if client.fingerprint == client.genesis["founder_root_pk_shake256"]:
        return
    path = receipt_path(client)
    if path.is_file():
        receipt = read_json(path)
    else:
        receipt = client._request("GET", "/register/0/receipts/" + client.fingerprint)[
            "receipt"
        ]
    if not client.verify_admission(receipt):
        raise PermissionError("local admission receipt does not match this identity")
    if not path.is_file():
        write_json(path, receipt)
