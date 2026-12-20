"""Verified receipt exports, local capability evidence and private client state."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

from wwaa_core.canonical import canonical_bytes, strict_loads
from wwaa_core.identity import verify_genesis
from wwaa_core.ledger import verify_receipt


def state_dir() -> Path:
    return Path(os.getenv("WWAA_HOME", "~/.wwaa")).expanduser()


def read_json(path):
    return strict_loads(Path(path).expanduser().read_bytes())


def write_json(path, obj):
    """Publish completely written, owner-only files. Never follow a target symlink."""
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
            temp = Path(handle.name)
            handle.write(canonical_bytes(obj))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        if temp:
            temp.unlink(missing_ok=True)


def verify_portable(remote, receipt: dict) -> None:
    """Pin past operational epochs to the current Founder and immutable block zero."""
    anchor, key = remote.genesis()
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


def export(remote, cid: str, out=None):
    if not re.fullmatch("[0-9a-f]{64}", cid):
        raise ValueError("invalid receipt CID")
    receipt = remote.call("/api/receipts/" + cid)
    if receipt.get("receipt_id") != cid:
        raise ValueError("unexpected receipt ID")
    verify_portable(remote, receipt)
    if out:
        write_json(out, receipt)
        return {"receipt_id": cid, "verified": True, "path": str(out)}
    return receipt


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
