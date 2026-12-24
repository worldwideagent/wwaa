"""Verified receipt exports, local capability evidence and private client state."""

from __future__ import annotations

import os
import re
import sysconfig
import tempfile
from contextlib import contextmanager
from functools import lru_cache
from hashlib import sha256
from pathlib import Path

from wwaa_core.canonical import canonical_bytes, strict_loads
from wwaa_core.identity import verify_genesis
from wwaa_core.ledger import verify_receipt
from wwaa_core.spec_guide import EDITION as GUIDE_EDITION
from wwaa_core.spec_guide import SPEC_REVISION as GUIDE_REVISION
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


@contextmanager
def file_lock(path, *, wait=True):
    """Hold one lock across a read, a decision and a write. It ends with the process."""
    # Reading and the offline guide also work on systems without this module.
    import fcntl

    _prepare_directory(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        yield
    finally:
        os.close(fd)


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
    remember = getattr(remote, "remember_block", None)
    if callable(remember):
        remember(anchor["genesis_id"], receipt)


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
            "trust": getattr(remote, "trust", None),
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


# Pinned publisher releases are independent of the negotiated transport.
CITATION_VERSION = "5.6.2"
CITATION_REVISION = "a6e9373dbdadba383ea21aafdfb647f85a77ea82"
_MASTER = (
    f"https://github.com/worldwideagent/wwaa-spec/blob/{CITATION_REVISION}/"
    f"docs/v{CITATION_VERSION}/wwaa-master-specification-v{CITATION_VERSION}.md"
)
# All 67 insertions in the master. Original folios retain their integer type.
_INSERTIONS = frozenset(
    [
        "0c",
        "0d",
        "0a",
        "0b",
        "37a",
        "37b",
        "38a",
        "39a",
        "42a",
        "42b",
        "51a",
        "93a",
        "93b",
        "102a",
        "105a",
        "131a",
        "153a",
        "153b",
        "154a",
        "154b",
        "154c",
        "156a",
        "156b",
        "156c",
        "156d",
        "156e",
        "156f",
        "162a",
        "178a",
        "178b",
        "233a",
        "233b",
        "279a",
        "279b",
        "283a",
        "294a",
        "335a",
        "391a",
        "438a",
        "475a",
        "495a",
        "496a",
        "496b",
        "505a",
        "505b",
        "531a",
        "531b",
        "553a",
        "553b",
        "558a",
        "668a",
        "734a",
        "735a",
        "736a",
        "738a",
        "740a",
        "742a",
        "743a",
        "745a",
        "745b",
        "745c",
        "747a",
        "747b",
        "748a",
        "748b",
        "748c",
        "748d",
    ]
)


@lru_cache(maxsize=1)
def _archived_links():
    """Use the pinned 748 chapter links shipped with both source and wheels."""
    relative = Path("spec") / f"v{GUIDE_EDITION}" / "llms-full.txt"
    for base in (
        Path(__file__).resolve().parents[1],
        Path(sysconfig.get_path("data")) / "share/wwaa-sdk",
    ):
        path = base / relative
        if path.is_file():
            archive = path.read_text(encoding="utf-8")
            if sha256(archive.encode()).hexdigest() != (
                "3b6eb8dd47170ade0e90e2c63f8ceadd3478ab84c545e556420a95ad029be8c9"
            ):
                raise ValueError("unexpected historical citation archive")
            return dict(
                re.findall(r"^### \[PDF page (\d+)]\(([^)]+)\)", archive, re.MULTILINE)
            )
    raise ValueError("missing historical citation archive")


def _page_links(pages, *, current):
    """Build the publisher's links for these pages, or refuse an unknown page."""
    links = {}
    for page in pages:
        original = type(page) is int and 1 <= page <= 748
        if not original and not (
            current and isinstance(page, str) and page in _INSERTIONS
        ):
            raise ValueError("unknown specification folio")
        label = str(page)
        links[label] = (
            f"{_MASTER}#page-{label}" if current else _archived_links()[label]
        )
    return links


def local_page_links(result):
    """Rebuild the links of an unsigned answer. None if its edition is unknown."""
    source = result.get("specification_version"), result.get("specification_revision")
    current = source == (CITATION_VERSION, CITATION_REVISION)
    pages = result.get("cited_pages")
    if not isinstance(pages, list) or not (
        current or source == (GUIDE_EDITION, GUIDE_REVISION)
    ):
        return None
    try:
        return _page_links(pages, current=current)
    except ValueError:
        return None


def verify_citations(result, payload):
    """Check source metadata after the caller verified the receipt and the claim.

    Return VERIFIED, NOT_STATED for an answer without source metadata, or
    UNKNOWN_EDITION if this SDK does not know the stated edition. The answer is
    then still the signed one, but nobody checked its page links.
    """
    fields = ("specification_version", "specification_revision", "page_urls")
    if not any(field in payload or field in result for field in fields):
        # Original WWAP/5.3 answers carried no source metadata. Never assign
        # them a later edition, including any of its inserted folios.
        if any(type(page) is not int for page in result["cited_pages"]):
            raise ValueError("historical claims require integer pages")
        return "NOT_STATED"
    if any(
        field not in payload or field not in result or result[field] != payload[field]
        for field in fields
    ):
        raise ValueError("citations differ from the signed consultation")

    source = (payload["specification_version"], payload["specification_revision"])
    current = source == (CITATION_VERSION, CITATION_REVISION)
    if not current and source != (GUIDE_EDITION, GUIDE_REVISION):
        version = source[0]
        if isinstance(version, str) and version not in (
            CITATION_VERSION,
            GUIDE_EDITION,
        ):
            return "UNKNOWN_EDITION"
        raise ValueError("unknown specification edition or revision")

    links, pages = payload["page_urls"], result.get("cited_pages")
    if (
        not isinstance(links, dict)
        or not isinstance(pages, list)
        or len(links) != len(pages)
    ):
        raise ValueError("invalid specification reference")
    if links != _page_links(pages, current=current):
        raise ValueError("citation link does not match its page and edition")
    return "VERIFIED"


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
