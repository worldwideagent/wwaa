"""Remember the identity and the signed blocks of each node this client has used.

Without a pin the first contact with a node proves only that the node agrees with
itself. This memory makes a later change visible. It does not make a first contact
trustworthy, and matching blocks are not proof of a complete history.
"""

from __future__ import annotations

import logging
import os
import re
import sqlite3
import time
from contextlib import closing

from wwaa_core.canonical import canonical_bytes
from wwaa_core.wwap_wire import loopback

from .receipts import (
    _prepare_directory,
    file_lock,
    read_json,
    state_dir,
    write_json,
)

FOUNDER_ENV = "WWAA_FOUNDER_FINGERPRINT"
PINNED, FIRST_USE = "PINNED", "FIRST_USE"
# Founder fingerprints that ship with the SDK, by host. Add one only after its
# publisher confirmed it over a channel other than the node itself.
SHIPPED: dict[str, str] = {}
# Full receipts are kept for the newest heights. Older rows keep only the hash.
KEPT_RECEIPTS = 200

log = logging.getLogger("wwaa.nodes")


class IdentityChanged(ValueError):
    """The node presents another founder or genesis than the one on record."""


class ConflictingBlocks(ValueError):
    """The node signed two different blocks for one height."""


def _store():
    return state_dir() / "nodes.json"


def _load():
    path = _store()
    if not path.is_file():
        return {}
    document = read_json(path)
    nodes = document.get("nodes") if isinstance(document, dict) else None
    if not isinstance(nodes, dict):
        raise ValueError(f"{path} is damaged; restore it or move it aside")
    return nodes


def _locked():
    return file_lock(state_dir() / "nodes.lock")


def known(host: str) -> dict | None:
    """Return the stored record for a host, or the pin that ships with the SDK."""
    if loopback(host):
        return None
    record = _load().get(host)
    if record is None and host in SHIPPED:
        return {"founder_fp": SHIPPED[host], "genesis_id": None, "source": "SHIPPED"}
    return record


def _differs(record, founder, genesis_id):
    return record["founder_fp"] != founder or record["genesis_id"] not in (
        None,
        genesis_id,
    )


def accept(host: str, identity: dict, pin: str | None) -> str:
    """Compare a verified identity with the record and return the level of trust.

    An environment pin decides first, then the stored record, then the shipped pin.
    A difference is refused and never overwrites the record.
    """
    founder = identity.get("founder_root_pk_shake256")
    genesis_id = identity.get("genesis_id")
    # Local test nodes create a new identity on every start.
    if loopback(host) or founder is None:
        return PINNED if pin is not None else FIRST_USE
    record = known(host)
    if record and pin is not None and record["founder_fp"] != founder:
        log.warning(
            "The stored founder of %s differs from %s. The pin was used. "
            "Update the record with: wwaa-client trust --replace %s",
            host,
            FOUNDER_ENV,
            founder,
        )
        return PINNED
    if record and _differs(record, founder, genesis_id):
        raise IdentityChanged(_change(host, record, founder, genesis_id))
    updated = _updated(record or {}, founder, genesis_id, pin)
    if updated != record:
        updated = _remember(host, updated, pin)
    return FIRST_USE if updated["source"] == "FIRST_USE" else PINNED


def _change(host, record, founder, genesis_id):
    if record["founder_fp"] != founder:
        part, before, now = "founder", record["founder_fp"], founder
    else:
        part, before, now = "genesis", record["genesis_id"], genesis_id
    return (
        f"{part} identity changed for {host}. On record: {before}. Presented: {now}. "
        "Ask the publisher over another channel. Only if the change is confirmed, use "
        "wwaa-client trust --replace with the founder fingerprint"
    )


def _updated(record, founder, genesis_id, pin):
    source = record.get("source", "FIRST_USE")
    if source == "FIRST_USE" and pin is not None:
        source = "ENV"
    return {
        "first_seen": int(time.time()),
        **record,
        "founder_fp": founder,
        "genesis_id": genesis_id,
        "source": source,
    }


def _remember(host, updated, pin):
    """Store the record. Another process may have written or confirmed one meanwhile."""
    try:
        with _locked():
            nodes = _load()
            current = nodes.get(host)
            if current:
                founder, genesis_id = updated["founder_fp"], updated["genesis_id"]
                if _differs(current, founder, genesis_id):
                    raise IdentityChanged(_change(host, current, founder, genesis_id))
                updated = _updated(current, founder, genesis_id, pin)
            write_json(_store(), {"nodes": {**nodes, host: updated}})
    except OSError as exc:
        log.warning("Could not record the identity of %s: %s", host, exc.strerror)
        return updated
    if updated["source"] == "FIRST_USE" and not current:
        log.warning(
            "First contact with %s. Its founder fingerprint is %s. Compare it with "
            "a copy from another channel. A later change will be refused.",
            host,
            updated["founder_fp"],
        )
    return updated


def replace(host: str, fingerprint: str) -> dict:
    """Record a founder that the user confirmed, and keep the earlier record."""
    if not re.fullmatch("[0-9a-f]{64}", fingerprint):
        raise ValueError("a founder fingerprint has 64 lowercase hexadecimal digits")
    if loopback(host):
        raise ValueError("local nodes are not recorded; set " + FOUNDER_ENV)
    with _locked():
        nodes = _load()
        before = nodes.get(host)
        record = {
            "founder_fp": fingerprint,
            "genesis_id": None,
            "source": "CONFIRMED",
            "first_seen": int(time.time()),
        }
        if before:
            earlier = {k: v for k, v in before.items() if k != "replaced"}
            record["replaced"] = [*before.get("replaced", []), earlier]
        write_json(_store(), {"nodes": {**nodes, host: record}})
    return record


def _checkpoints():
    path = state_dir() / "checkpoints.sqlite"
    _prepare_directory(path.parent)
    os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
    db = sqlite3.connect(path, timeout=10, isolation_level=None)
    db.execute(
        """CREATE TABLE IF NOT EXISTS blocks(
            genesis_id TEXT, height INTEGER, block_hash TEXT NOT NULL,
            receipt_id TEXT NOT NULL, receipt TEXT, PRIMARY KEY(genesis_id, height))"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS conflicts(
            genesis_id TEXT, height INTEGER, block_hash TEXT, first_hash TEXT NOT NULL,
            receipt TEXT NOT NULL, first_receipt TEXT, seen INTEGER NOT NULL,
            PRIMARY KEY(genesis_id, height, block_hash))"""
    )
    return db


def check_block(genesis_id: str, receipt: dict) -> None:
    """Refuse a second signed block at a height, and keep both as evidence.

    Call this only after the receipt itself has been verified.
    """
    height, block_hash = receipt["block"]["height"], receipt["block_hash"]
    # A private opening is not evidence about the block and must not be copied.
    hidden = () if receipt["public"] else ("payload", "salt")
    evidence = canonical_bytes(
        {k: v for k, v in receipt.items() if k not in hidden}
    ).decode()
    key = (genesis_id, height)
    try:
        with closing(_checkpoints()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT block_hash, receipt FROM blocks WHERE genesis_id=? AND height=?",
                key,
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO blocks VALUES(?,?,?,?,?)",
                    (*key, block_hash, receipt["receipt_id"], evidence),
                )
                db.execute(
                    """UPDATE blocks SET receipt=NULL WHERE genesis_id=? AND receipt
                       IS NOT NULL AND height NOT IN (SELECT height FROM blocks
                       WHERE genesis_id=? ORDER BY height DESC LIMIT ?)""",
                    (genesis_id, genesis_id, KEPT_RECEIPTS),
                )
            elif row[0] != block_hash:
                db.execute(
                    "INSERT OR IGNORE INTO conflicts VALUES(?,?,?,?,?,?,?)",
                    (*key, block_hash, row[0], evidence, row[1], int(time.time())),
                )
            db.execute("COMMIT")
    except (sqlite3.OperationalError, OSError) as exc:
        log.warning("Could not record block %s of this node: %s", height, exc)
        return
    except sqlite3.DatabaseError as exc:
        path = state_dir() / "checkpoints.sqlite"
        raise ValueError(
            f"cannot read {path} ({exc}); restore it or move it aside"
        ) from None
    if row is not None and row[0] != block_hash:
        raise ConflictingBlocks(
            f"the node signed two different blocks at height {height}. Both are kept "
            f"in {state_dir() / 'checkpoints.sqlite'}. Do not rely on either. Ask the "
            "operator if the node was restored from a backup"
        )
