"""Hash-chained checkpoints and portable receipt openings.

A receipt discloses its whole payload or nothing. One salted commitment covers
the complete payload, so a holder cannot show a single field. The receipt also
names no holder, audience, nonce or expiry. Anyone with a copy can present it.

Every inclusion proof covers one block. To check that a later checkpoint extends
an earlier one, walk the block headers between them. For each next header:

* height is one more than before and previous_hash equals the earlier block_hash
* history_root equals digest("WWAA-HISTORY-v5.3",
  [earlier history_root, receipt_id, height])
* block_hash equals digest("WWAA-OMNI-BLOCK-v5.3", header) over the header
  without block_hash and signature, and the signature verifies

The work grows with the number of blocks. There is no short consistency proof.
"""

from __future__ import annotations

import json
import re
import secrets
from contextlib import contextmanager

from .book import add_table, require_host
from .canonical import canonical_bytes, digest, unb64
from .crypto import verify


def _leaf(content: str) -> str:
    return digest("WWAA-OMNI-LEAF-v5.3", content)


def _pair(left: str, right: str) -> str:
    return digest("WWAA-OMNI-PAIR-v5.3", [left, right])


def _root(count: int, tree: str) -> str:
    return digest("WWAA-OMNI-ROOT-v5.3", [count, tree])


def merkle(values: list[str], position: int = 0) -> tuple[str, dict]:
    """Promote an unmatched rightmost leaf unchanged and bind the leaf count."""
    if not 0 <= position < len(values):
        raise ValueError("invalid leaf")
    level = [_leaf(v) for v in values]
    proof = {"position": position, "count": len(values), "path": []}
    while len(level) > 1:
        if position ^ 1 < len(level):
            proof["path"].append(level[position ^ 1])
        level = [
            _pair(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
            for i in range(0, len(level), 2)
        ]
        position //= 2
    return _root(len(values), level[0]), proof


def verify_inclusion(value: str, proof: dict, root: str) -> bool:
    try:
        i, count = proof["position"], proof["count"]
        if (
            type(i) is not int
            or type(count) is not int
            or not 0 <= i < count <= 2**53 - 1
        ):
            return False
        path = iter(proof["path"])
        node, n = _leaf(value), count
        while n > 1:
            if i ^ 1 < n:
                sib = next(path)
                node = _pair(sib, node) if i % 2 else _pair(node, sib)
            i, n = i // 2, (n + 1) // 2
        return not list(path) and _root(count, node) == root
    except (KeyError, TypeError, StopIteration, ValueError):
        return False


def _payload_commitment(body: dict, salt: str) -> str:
    return digest("WWAA-PER-PAYLOAD-v5.3", [salt, body])


def _statement(receipt):
    return {
        key: receipt[key]
        for key in (
            "height",
            "timestamp",
            "kind",
            "payload_digest",
            "previous_hash",
            "public",
        )
    }


def _block_header(block):
    header = {
        key: block[key]
        for key in (
            "height",
            "timestamp",
            "kind",
            "previous_hash",
            "receipt_id",
            "omniroot",
            "history_root",
        )
    }

    if "signing_epoch" in block:
        header["signing_epoch"] = block["signing_epoch"]
    return header


def verify_receipt(receipt: dict, node_pk: bytes, *, algorithm="128f") -> bool:
    """Verify a self-contained signed PER with a trusted delegated public key.

    True means that this node signed this receipt in this block. It says nothing
    about who presents it, to whom or when.
    """
    try:
        statement, block = _statement(receipt), receipt["block"]
        if (
            not isinstance(block, dict)
            or type(receipt["public"]) is not bool
            or type(statement["height"]) is not int
            or statement["height"] < 1
            or type(statement["timestamp"]) is not int
            or statement["timestamp"] < 0
            or type(block.get("signing_epoch", 1)) is not int
            or block.get("signing_epoch", 1) < 1
            or not isinstance(statement["kind"], str)
            or not re.fullmatch("[0-9a-f]{64}", statement["payload_digest"])
            or not re.fullmatch("[0-9a-f]{64}", statement["previous_hash"])
            or not re.fullmatch("[0-9a-f]{64}", block["history_root"])
        ):
            return False
        if receipt["public"]:
            if "payload" not in receipt or "salt" in receipt:
                return False
        elif (
            receipt["kind"] != "RESTRICTED"
            or ("payload" in receipt) != ("salt" in receipt)
            or ("salt" in receipt and not re.fullmatch("[0-9a-f]{64}", receipt["salt"]))
        ):
            return False
        if (
            "payload" in receipt
            and _payload_commitment(receipt["payload"], receipt.get("salt", ""))
            != statement["payload_digest"]
        ):
            return False
        cid = digest("WWAA-PER-v5.3", statement)
        if cid != receipt["receipt_id"] or cid != block["receipt_id"]:
            return False
        root, proof = merkle([cid, block["history_root"]])
        if root != block["omniroot"] or canonical_bytes(
            receipt["proof"]
        ) != canonical_bytes(proof):
            return False
        if any(
            type(statement[k]) is not type(block[k]) or statement[k] != block[k]
            for k in ("height", "timestamp", "kind", "previous_hash")
        ):
            return False
        header = _block_header(block)
        if set(block) != set(header) | {"block_hash", "signature"}:
            return False
        if set(receipt) - (
            set(statement)
            | {
                "block_hash",
                "receipt_id",
                "signature",
                "block",
                "proof",
                "payload",
                "salt",
            }
        ):
            return False
        block_hash = digest("WWAA-OMNI-BLOCK-v5.3", header)
        if block_hash != receipt["block_hash"] or block_hash != block["block_hash"]:
            return False
        signed = {**statement, "receipt_id": cid, "block_hash": block_hash}
        return verify(
            algorithm,
            node_pk,
            canonical_bytes({**signed, "purpose": "RECEIPT_MINT"}),
            unb64(receipt["signature"]),
        ) and verify(
            algorithm,
            node_pk,
            canonical_bytes({**header, "purpose": "OMNIROOT_BLOCK_SIGN"}),
            unb64(block["signature"]),
        )
    except (KeyError, TypeError, ValueError):
        return False


def genesis_header(genesis):
    block_hash = genesis.get("genesis_id") or digest("WWAA-GENESIS-BLOCK-v5.3", genesis)
    return {
        "height": 0,
        "timestamp": genesis["t0"],
        "kind": "GENESIS",
        "block_hash": block_hash,
        "previous_hash": "0" * 64,
        "omniroot": genesis.get("omniroot", block_hash),
        "history_root": block_hash,
        "receipt_id": None,
        "signature": genesis.get("founder_genesis_attestation_sig_b64"),
    }


def _request(salt: str, kind: str, payload: dict) -> str:
    # The salt keeps a small restricted payload from being guessed from this
    # digest once its opening is forgotten.
    return digest("WWAA-OMNI-REQUEST", [salt, kind, payload])


@contextmanager
def _together(conn):
    """Keep the rows of one receipt together inside the caller's transaction."""
    if not conn.in_transaction:
        yield
        return
    conn.execute("SAVEPOINT omni_append")
    try:
        yield
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK TO omni_append")
            conn.execute("RELEASE omni_append")
        raise
    conn.execute("RELEASE omni_append")


class Ledger:
    """A chain of signed receipts in the host's database.

    db is a host object with the members of wwaa_core.book.SigningBookHost. A
    host that only reads can leave out sign.

    max_step_seconds refuses an append when the clock has moved further than
    this since the last block. A block dated years ahead would stop every later
    append until that time arrives. After a planned pause, append one block
    through a Ledger that was created without the limit.
    """

    def __init__(self, db, *, max_step_seconds: int | None = None):
        require_host(db, "Ledger", "genesis", "conn", "tx", "now")
        if max_step_seconds is not None and (
            type(max_step_seconds) is not int or max_step_seconds <= 0
        ):
            raise ValueError("max_step_seconds must be a positive integer")
        self.db = db
        self.max_step_seconds = max_step_seconds
        db.conn.execute("""CREATE TABLE IF NOT EXISTS omni_blocks (
            height INTEGER PRIMARY KEY, block_hash TEXT UNIQUE, header TEXT NOT NULL,
            receipt_id TEXT UNIQUE, receipt TEXT)""")
        add_table(
            db.conn,
            """CREATE TABLE IF NOT EXISTS omni_ops (
            op_id TEXT PRIMARY KEY, request_digest TEXT NOT NULL,
            receipt_id TEXT NOT NULL)""",
        )
        add_table(
            db.conn,
            """CREATE TABLE IF NOT EXISTS omni_openings (
            receipt_id TEXT PRIMARY KEY, payload TEXT NOT NULL, salt TEXT NOT NULL)""",
        )
        with db.tx() as conn:
            genesis = db.genesis
            header = genesis_header(genesis)
            block_hash = header["block_hash"]
            row = conn.execute(
                "SELECT block_hash FROM omni_blocks WHERE height=0"
            ).fetchone()
            if row and row[0] != block_hash:
                raise ValueError("stored genesis differs from signed deployment")
            if not row:
                conn.execute(
                    "INSERT INTO omni_blocks VALUES (0,?,?,NULL,NULL)",
                    (block_hash, canonical_bytes(header).decode()),
                )

    @staticmethod
    def _saved(conn, op_id, kind, payload, public):
        """Return the receipt that this operation already produced, if any."""
        row = conn.execute(
            "SELECT request_digest,receipt_id FROM omni_ops WHERE op_id=?", (op_id,)
        ).fetchone()
        if row is None:
            return None
        request, receipt_id = row
        receipt = json.loads(
            conn.execute(
                "SELECT receipt FROM omni_blocks WHERE receipt_id=?", (receipt_id,)
            ).fetchone()[0]
        )
        salt = ""
        if not receipt["public"]:
            opening = conn.execute(
                "SELECT salt FROM omni_openings WHERE receipt_id=?", (receipt_id,)
            ).fetchone()
            if opening is None and not public:
                # Forgotten on purpose. Without the salt nothing can be compared.
                return receipt
            salt = opening[0] if opening else ""
        if receipt["public"] != public or request != _request(salt, kind, payload):
            raise ValueError("operation ID reused with a different payload")
        if not public:
            receipt.update(payload=payload, salt=salt)
        return receipt

    def append(
        self,
        conn,
        kind: str,
        payload: dict,
        *,
        public: bool = True,
        op_id: str | None = None,
        keep_opening: bool = False,
    ) -> dict:
        """Sign one receipt in the caller's transaction and return it.

        Without op_id every call makes a new receipt, also when it repeats a call
        whose reply was lost. With op_id a repeat returns the saved receipt, and
        a different payload under the same ID is refused.

        For public=False the ledger stores only a commitment. The payload and its
        random salt are in the return value and nowhere else. Without them nobody
        can open the receipt later. Either store them yourself in the same
        transaction, or pass keep_opening=True. That writes the private payload
        into this database in clear text, in the table omni_openings, so protect
        the file and its backups. op_id with public=False needs keep_opening=True,
        because a repeat could not return the opening otherwise.
        """
        require_host(self.db, "Ledger.append", "sign")
        if op_id is not None or keep_opening:
            if not conn.in_transaction:
                raise ValueError("a ledger transaction is required")
        if op_id is not None:
            if type(op_id) is not str or not op_id:
                raise ValueError("op_id must be a nonempty string")
            if not public and not keep_opening:
                raise ValueError(
                    "op_id with public=False needs keep_opening=True. To keep the "
                    "payload out of this database, store the returned payload and "
                    "salt with your own operation ID in the same transaction"
                )
            saved = self._saved(conn, op_id, kind, payload, public)
            if saved:
                return saved
        last = json.loads(
            conn.execute(
                "SELECT header FROM omni_blocks ORDER BY height DESC LIMIT 1"
            ).fetchone()[0]
        )
        height, now = last["height"] + 1, self.db.now()
        if now < last["timestamp"]:
            raise ValueError("ledger clock rollback")
        limit, step = self.max_step_seconds, now - last["timestamp"]
        if limit is not None and step > limit:
            raise ValueError(
                f"ledger clock step refused: {step} seconds since the last block, "
                f"limit {limit}. Check the host clock"
            )
        salt = "" if public else secrets.token_hex(32)
        statement = {
            "height": height,
            "timestamp": now,
            "kind": kind if public else "RESTRICTED",
            "public": public,
            "payload_digest": _payload_commitment(payload, salt),
            "previous_hash": last["block_hash"],
        }
        cid = digest("WWAA-PER-v5.3", statement)
        # The receipt opening and the history accumulator are separate compartments.
        history = digest("WWAA-HISTORY-v5.3", [last["history_root"], cid, height])
        root, proof = merkle([cid, history])
        header = {
            "height": height,
            "timestamp": now,
            "kind": statement["kind"],
            "previous_hash": last["block_hash"],
            "receipt_id": cid,
            "omniroot": root,
            "history_root": history,
        }
        if self.db.genesis.get("active_policy_epoch", 1) > 1:
            header["signing_epoch"] = self.db.genesis["active_policy_epoch"]
        block_hash = digest("WWAA-OMNI-BLOCK-v5.3", header)
        block = dict(
            header,
            block_hash=block_hash,
            signature=self.db.sign(header, "OMNIROOT_BLOCK_SIGN"),
        )
        attestation = dict(statement, receipt_id=cid, block_hash=block_hash)
        receipt = dict(
            attestation,
            block=block,
            proof=proof,
            signature=self.db.sign(attestation, "RECEIPT_MINT"),
        )
        if public:
            receipt["payload"] = payload
        with _together(conn):
            conn.execute(
                "INSERT INTO omni_blocks VALUES (?,?,?,?,?)",
                (
                    height,
                    block_hash,
                    canonical_bytes(block).decode(),
                    cid,
                    canonical_bytes(receipt).decode(),
                ),
            )
            if op_id is not None:
                conn.execute(
                    "INSERT INTO omni_ops VALUES (?,?,?)",
                    (op_id, _request(salt, kind, payload), cid),
                )
            if keep_opening and not public:
                conn.execute(
                    "INSERT INTO omni_openings VALUES (?,?,?)",
                    (cid, canonical_bytes(payload).decode(), salt),
                )
        if not public:
            receipt.update(payload=payload, salt=salt)
        return receipt

    def opening(self, receipt_id) -> dict | None:
        """Return the kept payload and salt of a restricted receipt, if any."""
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT payload,salt FROM omni_openings WHERE receipt_id=?",
                (receipt_id,),
            ).fetchone()
            return {"payload": json.loads(row[0]), "salt": row[1]} if row else None

    def forget_opening(self, conn, receipt_id) -> bool:
        """Delete a kept opening in the caller's transaction.

        The receipt stays valid and closed. A repeat of its append returns it
        without the opening. Without the salt the ledger can no longer check that
        the repeat carries the same payload. SQLite can leave deleted bytes in the
        file unless PRAGMA secure_delete is on, and backups keep their own copies.
        """
        return bool(
            conn.execute(
                "DELETE FROM omni_openings WHERE receipt_id=?", (receipt_id,)
            ).rowcount
        )

    def blocks(self, limit=20, before=None):
        if not 1 <= limit <= 100:
            raise ValueError("limit outside 1..100")
        with self.db.tx() as conn:
            return [
                json.loads(row[0])
                for row in conn.execute(
                    "SELECT header FROM omni_blocks WHERE height<? ORDER BY height DESC LIMIT ?",
                    (2**63 - 1 if before is None else before, limit),
                )
            ]

    def block(self, height):
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT header FROM omni_blocks WHERE height=?", (height,)
            ).fetchone()
            return json.loads(row[0]) if row else None

    def receipt(self, receipt_id):
        with self.db.tx() as conn:
            row = conn.execute(
                "SELECT receipt FROM omni_blocks WHERE receipt_id=?", (receipt_id,)
            ).fetchone()
            return json.loads(row[0]) if row else None

    def proof(self, receipt_id):
        receipt = self.receipt(receipt_id)
        return receipt["proof"] if receipt else None
