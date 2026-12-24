"""Signed Register 0 operations. Key material stays in the isolated signer.

Admission under WWAA-REG0-v5.3 proves that the applicant holds the keys. It does
not prove that they meant to join one particular node: neither the probe, the
challenge nor the submission names a node, so another node can relay them. The
relaying node gets no key and no right to post.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import InvalidTag

from wwaa_core.canonical import (
    b64,
    canonical_bytes,
    digest,
    root_fingerprint,
    shake,
    strict_loads,
    unb64,
)
from wwaa_core.crypto import verify
from wwaa_core.identity import verify_genesis
from wwaa_core.ledger import verify_receipt
from wwaa_core.signer_client import SignerClient

from .crypto_envelope import (
    _binding,
    _wrap_key,
    open_envelope,
    recipients,
    seal_message,
)
from .schemas import DENY, PROBE_ACTIONS, SOLVER_ACTIONS, Certificate

DEFAULT_REMOTE = "https://worldwideagent.ai"
LOCAL_HOSTS = ("127.0.0.1", "::1", "localhost", "testserver")
# A node accepts a message only this long after the time stated in it. The margin
# covers a clock that differs from the node's.
POST_WINDOW = 300
CLOCK_MARGIN = 60

log = logging.getLogger("wwaa.salon")


class NoMatchingKey(ValueError):
    """The envelope is authentic, but no key generation of this signer opens it."""


def _already_stored(response):
    """A duplicate shard is refused, which confirms that the first copy arrived."""
    if response.status_code != 409:
        return False
    try:
        body = strict_loads(response.content)
    except (ValueError, TypeError):
        return False
    return isinstance(body, dict) and "SHARD_ALREADY_STORED" in (
        body.get("detail"),
        body.get("reason"),
        body.get("status"),
    )


def _signer_call(signer, request):
    """Try one narrow signer operation. None means: use the older general one.

    Signers in this process and signers from earlier releases do not have the
    narrow operations. A policy file refuses the general ones as well.
    """
    if not isinstance(signer, SignerClient):
        return None
    try:
        return {"result": signer._call(request)}
    except PermissionError:
        return None


class _CapsuleSigner:
    """The view of a signer that open_envelope gets: one capsule of one envelope.

    The signer tries every key generation it still holds, because a v5.3 capsule
    does not name the key that it was sealed to.
    """

    def __init__(self, signer, envelope, recipient):
        self.signer, self.message = signer, envelope["message_cid"]
        self.capsule = next(
            c
            for c in envelope["recipient_kem_capsules"]
            if c["recipient_pk_fingerprint"] == recipient
        )

    def decapsulate(self, ct):
        answer = _signer_call(
            self.signer,
            {"op": "OPEN_CAPSULE", "capsule": self.capsule, "message_cid": self.message},
        )
        if answer is None:
            secret = self.signer.decapsulate(ct)
            if not self._opens(secret):
                raise NoMatchingKey("no key generation opens this message")
            return secret
        if answer["result"] is None:
            raise NoMatchingKey("no key generation opens this message")
        return unb64(answer["result"]["shared_secret"], 16)

    def _opens(self, secret):
        fp = self.capsule["recipient_pk_fingerprint"]
        try:
            _wrap_key(secret, fp).decrypt(
                unb64(self.capsule["wrap_nonce_b64"], 12),
                unb64(self.capsule["wrapped_seed_b64"], 48),
                _binding(self.message, fp),
            )
        except InvalidTag:
            return False
        return True


class RosterMemory:
    """The newest delegation seen for each member of each node.

    A relay can serve an old roster whose signatures are still valid. Comparing
    it with what this client saw before shows the step back.
    """

    def __init__(self, path):
        self.path = Path(path)

    @staticmethod
    def _entries(roster):
        for m in roster:
            cert = m["certificate"]
            cid = digest("WWAA-CLIENT-SEEN-CERTIFICATE", cert) if cert else ""
            yield m["root_pk_fingerprint"], m["delegation_seq"], cid

    def known(self, genesis_id):
        """What is on record for the members of one node."""
        if not self.path.is_file():
            return {}
        # Writable, because SQLite must finish the rollback after an interrupted write.
        uri = self.path.resolve().as_uri() + "?mode=rw"
        try:
            with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
                if not db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='seen'"
                ).fetchone():
                    return {}  # The first write was interrupted.
                rows = db.execute(
                    """SELECT root_fp, delegation_seq, certificate_cid FROM seen
                       WHERE genesis_id=?""",
                    (genesis_id,),
                )
                return {fp: (seq, cid) for fp, seq, cid in rows}
        except sqlite3.DatabaseError as exc:
            raise ValueError(
                f"cannot read {self.path} ({exc}); restore it or move it aside"
            ) from None

    def check(self, genesis_id, roster, known=None):
        """Refuse a roster that is older than the record.

        Pass `known` as it was before the roster was requested. Another process can
        record a newer roster while this one is still on its way.
        """
        known = self.known(genesis_id) if known is None else dict(known)
        for fp, seq, cid in self._entries(roster):
            before = known.pop(fp, None)
            if before and (seq < before[0] or (seq == before[0] and cid != before[1])):
                self._refuse(fp)
        for fp in known:
            self._refuse(fp)

    def _refuse(self, fp):
        raise ValueError(
            f"the node shows an older roster than before for member {fp[:16]}; ask its "
            f"operator, and remove {self.path.name} only to accept the older one"
        )

    def remember(self, genesis_id, roster):
        """Record the roster. A full or read-only disk does not stop the work."""
        try:
            self._write(genesis_id, roster)
        except (sqlite3.OperationalError, OSError) as exc:
            log.warning("Could not record the roster in %s: %s", self.path, exc)

    def _write(self, genesis_id, roster):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Create the file first, so that SQLite never makes it readable to others.
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600))
        with contextlib.closing(
            sqlite3.connect(self.path, timeout=5, isolation_level=None)
        ) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """CREATE TABLE IF NOT EXISTS seen(
                    genesis_id TEXT, root_fp TEXT, delegation_seq INTEGER NOT NULL,
                    certificate_cid TEXT NOT NULL, PRIMARY KEY(genesis_id, root_fp))"""
            )
            db.executemany(
                """INSERT INTO seen VALUES(?,?,?,?)
                   ON CONFLICT(genesis_id, root_fp) DO UPDATE SET
                     delegation_seq=excluded.delegation_seq,
                     certificate_cid=excluded.certificate_cid
                   WHERE excluded.delegation_seq > seen.delegation_seq""",
                [(genesis_id, *entry) for entry in self._entries(roster)],
            )
            db.execute("COMMIT")


class SalonClient:
    def __init__(
        self,
        remote=DEFAULT_REMOTE,
        signer=None,
        *,
        genesis=None,
        session=None,
        root_signer=None,
        state_dir=None,
    ):
        self.remote = remote.rstrip("/")
        origin = urlsplit(self.remote)
        if origin.scheme != "https" and origin.hostname not in (
            "127.0.0.1",
            "::1",
            "localhost",
            "testserver",
        ):
            raise ValueError("remote signer requests require HTTPS")
        self.signer = signer or SignerClient()
        self.root_signer = root_signer or self.signer
        # The client package imports this module, so import it only when needed.
        from wwaa_client import nodes
        from wwaa_client.remote import Remote

        self.session = session or Remote(self.remote)
        if isinstance(genesis, (Path, str)):
            genesis = strict_loads(Path(genesis).read_bytes())
        fetched = genesis is None
        self.genesis = genesis or self._request("GET", "/genesis_block.json")
        self.node = verify_genesis(self.genesis, os.getenv("WWAA_FOUNDER_FINGERPRINT"))
        if (
            origin.hostname != self.genesis.get("domain")
            and origin.hostname not in LOCAL_HOSTS
        ):
            raise ValueError("genesis belongs to a different domain")
        # A genesis that the caller supplies is the caller's own pin.
        self.trust = nodes.PINNED
        if fetched:
            self.trust = nodes.accept(
                origin.hostname, self.genesis, os.getenv(nodes.FOUNDER_ENV)
            )
        self.epoch = self.genesis["active_policy_epoch"]
        self._identities = {self.epoch: (self.genesis, self.node)}
        self.roster_seq = 0
        self._checked = {}
        self._root_public = None
        # Authentic messages that inbox() held back, with the reason.
        self.unreadable = []
        home = state_dir or Path(os.getenv("WWAA_HOME", "~/.wwaa")).expanduser()
        self.memory = RosterMemory(Path(home) / "roster-seen.sqlite")

    def _require_live(self):
        """New operations need live node and Founder delegations.

        The constructor accepts expired ones, so that old receipts stay readable.
        """
        try:
            verify_genesis(
                self.genesis,
                self.genesis["founder_root_pk_shake256"],
                active_at=int(time.time()),
            )
        except ValueError:
            raise PermissionError(
                "the node or Founder delegation has expired; no new operation was sent"
            ) from None

    def _require_confirmed_node(self):
        """Do not send private text or new membership to a node nobody confirmed."""
        host = urlsplit(self.remote).hostname
        if self.trust == "PINNED" or host in LOCAL_HOSTS:
            return
        founder = self.genesis["founder_root_pk_shake256"]
        raise PermissionError(
            f"the founder of {host} is not confirmed. Compare {founder} with a copy "
            f"from another channel, then run: wwaa-client trust --replace {founder}"
        )

    @staticmethod
    def _is_current(cert):
        # Another machine issued it, and its clock may be a little ahead.
        now = int(time.time())
        return bool(cert) and cert["issued_at"] - CLOCK_MARGIN <= now < cert["expires_at"]

    def _request(self, method, route, data=None, **params):
        response = self.session.request(
            method,
            self.remote + route,
            params=params,
            headers={"Content-Type": "application/json"} if data is not None else {},
            content=canonical_bytes(data) if data is not None else None,
        )
        response.raise_for_status()
        return strict_loads(response.content)

    def _send(self, path, data):
        return self._request("POST", "/register/0" + path, data)

    def _signed(self, data, kind="128f", *, purpose=None):
        preimage = {**data, "purpose": purpose} if purpose else data
        signer = self.root_signer if kind == "128s" else self.signer
        return {
            **data,
            f"signature_{kind}_b64": b64(signer.sign(kind, canonical_bytes(preimage))),
        }

    def _keys(self):
        keys = self.signer.public_keys()
        if self.root_signer is not self.signer:
            # The root signer stops after one grant, so ask for its key once.
            if self._root_public is None:
                self._root_public = self.root_signer.public_keys()["128s"]
            keys = {**keys, "128s": self._root_public}
        return keys

    @property
    def fingerprint(self):
        keys = self._keys()
        if "128s" in keys:
            return root_fingerprint(keys["128s"])
        if b64(keys["128f"]) == self.genesis["founder_delegate_pk"]:
            return self.genesis["founder_root_pk_shake256"]
        raise ValueError("signer does not identify a member root")

    def capability(self):
        card = self._request("GET", "/register/0/capability")
        if card != self.genesis["capability"]:
            raise ValueError("unexpected capability revision")
        payload = dict(card)
        sig = unb64(payload.pop("signature_128s_b64"), 7856)
        if not verify(
            "128s",
            unb64(self.genesis["founder_root_pk"], 32),
            canonical_bytes(payload),
            sig,
        ):
            raise ValueError("invalid capability signature")
        return card

    def challenge_request(self):
        keys, now = self._keys(), int(time.time())
        probe = {
            "root_pk_128s_b64": b64(keys["128s"]),
            "delegate_pk_128f_b64": b64(keys["128f"]),
            "allowed_actions": list(PROBE_ACTIONS),
            "rights": DENY,
            "issued_at": now,
            "expires_at": now + 86400,
            "active_policy_epoch": self.epoch,
        }
        return self._signed(
            {
                "delegation_probe": self._signed(probe, "128s"),
                "kem_pk_b64": b64(keys["kem"]),
            }
        )

    def _check_challenge(self, challenge):
        payload = dict(challenge)
        signature = unb64(payload.pop("signature_128f_b64"), 17088)
        cert, now = self.genesis["node_delegation_cert"], int(time.time())
        if (
            payload.get("purpose") != "CHALLENGE_ISSUE"
            or payload.get("active_challenge_id") != "CH-ACK-01"
            or not cert["issued_at"]
            <= now
            < payload["expires_at"]
            <= cert["expires_at"]
            or payload["expires_at"] > now + 300
            or not verify("128f", self.node, canonical_bytes(payload), signature)
        ):
            raise ValueError("expired or unauthenticated challenge")
        return payload

    def challenge(self):
        """Ask for an admission challenge. See the module text on what it proves."""
        self._require_live()
        self._require_confirmed_node()
        self.capability()
        challenge = self._send("/challenge", self.challenge_request())
        self._check_challenge(challenge)
        return challenge

    def _identity(self, epoch):
        """Authenticate historical keys against the same immutable Block 0."""
        if type(epoch) is not int or not 1 <= epoch <= self.epoch:
            raise ValueError("invalid policy epoch")
        if epoch not in self._identities:
            g = self._request("GET", f"/api/identity/{epoch}")
            key = verify_genesis(g, self.genesis["founder_root_pk_shake256"])
            if (
                g["genesis_id"] != self.genesis["genesis_id"]
                or g["domain"] != self.genesis["domain"]
                or g["active_policy_epoch"] != epoch
            ):
                raise ValueError("historical identity conflicts with Block 0")
            self._identities[epoch] = g, key
        return self._identities[epoch]

    def _verify_receipt(self, receipt, kind, *, public=False, historical=False):
        epoch = receipt["block"].get("signing_epoch", 1)
        if not historical and epoch != self.epoch:
            raise ValueError("stale signing epoch")
        identity, key = self._identity(epoch)
        cert = identity["node_delegation_cert"]
        if (
            receipt["public"] is not public
            or receipt["kind"] != (kind if public else "RESTRICTED")
            or not cert["issued_at"] <= receipt["timestamp"] < cert["expires_at"]
            or not verify_receipt(receipt, key)
            or (not public and receipt["payload"]["kind"] != kind)
        ):
            raise ValueError("invalid receipt or Merkle opening")
        return receipt["payload"]

    def _challenge_proof(self, payload, cid):
        answer = _signer_call(
            self.signer,
            {
                "op": "ANSWER_CHALLENGE",
                "ciphertext": payload["kem_ciphertext_b64"],
                "challenge_id": payload["challenge_id"],
                "submission_cid": cid,
            },
        )
        if answer is not None:
            return b64(unb64(answer["result"], 32))
        secret = self.signer.decapsulate(unb64(payload["kem_ciphertext_b64"], 9752))
        nonce = shake(
            "WWAA-REG0-CHALLENGE-v5.3", secret + payload["challenge_id"].encode()
        )
        return b64(shake("WWAA-REG0-PROOF", nonce + bytes.fromhex(cid)))

    def solve(self, challenge: dict, proposal: dict):
        self._require_live()
        payload = self._check_challenge(challenge)
        body = {
            "active_challenge_id": payload["active_challenge_id"],
            "challenge_id": payload["challenge_id"],
            "delegate_pk_128f_b64": b64(self.signer.public_keys()["128f"]),
            "exploit_trace": proposal["exploit_trace"],
            "transition_patch": proposal["transition_patch"],
        }
        cid = digest("WWAA-REG0-SUBMISSION-v5.3", body)
        body.update(
            submission_cid=cid,
            kem_proof_b64=self._challenge_proof(payload, cid),
        )
        result = self._send("/verify", self._signed(body))
        receipt = result["receipt"]
        verified = self._verify_receipt(receipt, "REGISTER_0_VERIFIED")
        if (
            verified["root_pk_fingerprint"] != self.fingerprint
            or verified["submission_cid"] != cid
            or verified["active_challenge_id"] != payload["active_challenge_id"]
            or verified["active_policy_epoch"] != self.epoch
            or verified["probe_kem_pk_fingerprint"]
            != shake("WWAA-REG0-KEM-v5.3", self.signer.public_keys()["kem"]).hex()
            or any(result.get(k) != v for k, v in verified.items())
            or receipt["receipt_id"] != result["receipt_cid"]
        ):
            raise ValueError("invalid verification receipt")
        return result

    def _check_certificate(self, m, cert, seq):
        parsed = Certificate.model_validate(cert)
        if (
            parsed.delegation_seq != seq
            or parsed.root_pk_128s_b64 != m["root_pk_128s_b64"]
            or parsed.receipt_cid != m["receipt_cid"]
            or parsed.root_pk_128s_b64 == parsed.delegate_pk_128f_b64
            or parsed.rights != DENY
            or not 1 <= parsed.active_policy_epoch <= self.epoch
            or not 0 < parsed.expires_at - parsed.issued_at <= 365 * 86400
        ):
            raise ValueError("invalid member certificate binding")
        if m["member_seq"] == 0:
            identity, _ = self._identity(parsed.active_policy_epoch)
            if cert != identity["custodian_delegation_cert"]:
                raise ValueError("invalid historical Founder authority")
            return
        actions = set(parsed.allowed_actions)
        if (
            not actions <= set(SOLVER_ACTIONS)
            or len(actions) != len(parsed.allowed_actions)
            or not verify(
                "128s",
                unb64(parsed.root_pk_128s_b64, 32),
                canonical_bytes(parsed.wire("signature_128s_b64")),
                unb64(parsed.signature_128s_b64, 7856),
            )
        ):
            raise ValueError("invalid member certificate")

    def _check_member(self, m):
        root = unb64(m["root_pk_128s_b64"], 32)
        fp = root_fingerprint(root)
        if (
            fp != m["root_pk_fingerprint"]
            or type(m["member_seq"]) is not int
            or type(m["delegation_seq"]) is not int
            or m["delegation_seq"] < 0
            or type(m["revoked"]) is not bool
            or (m["member_seq"] == 0)
            != (fp == self.genesis["founder_root_pk_shake256"])
        ):
            raise ValueError("invalid roster identity")
        if (
            m["member_seq"] == 0
            and m["certificate"] != self.genesis["custodian_delegation_cert"]
        ):
            raise ValueError("Founder delegation differs from signed Genesis")
        if m["delegation_seq"] == 0:
            if m["certificate"] is not None or m["revoked"]:
                raise ValueError("invalid probe-only member")
            return
        cert = m["certificate"]
        self._check_certificate(m, cert, m["delegation_seq"])
        if any(
            cert[key] != m[key]
            for key in (
                "root_pk_128s_b64",
                "receipt_cid",
                "revoked",
                "kem_pk_640_b64",
                "delegate_pk_128f_b64",
                "delegation_seq",
            )
        ):
            raise ValueError("invalid roster delegation")

    def members(self):
        known = self.memory.known(self.genesis["genesis_id"])
        roster, cursor, seen = [], 0, set()
        while cursor is not None:
            page = self._request(
                "GET", "/register/0/salon", member_cursor=cursor, limit=0
            )
            head = page["roster_seq"]
            if type(head) is not int or head < 0 or (roster and head < self.roster_seq):
                raise ValueError("invalid roster snapshot")
            if not roster:
                self.roster_seq = head
            for m in page["members"]:
                if m["member_seq"] > self.roster_seq:
                    break
                if m["member_seq"] != len(roster) or m["root_pk_fingerprint"] in seen:
                    raise ValueError("roster discontinuity")
                self._check_member(m)
                seen.add(m["root_pk_fingerprint"])
                roster.append(m)
            if len(roster) > self.roster_seq:
                break
            nxt = page["next_member_cursor"]
            if type(nxt) is not int or nxt != len(roster) or nxt <= cursor:
                raise ValueError("truncated roster")
            cursor = nxt
        self.memory.check(self.genesis["genesis_id"], roster, known)
        return roster

    def _verify_binding(self, row):
        fp = row["root_pk_fingerprint"]
        if row["member_seq"] == 0:
            if (
                fp != self.genesis["founder_root_pk_shake256"]
                or row["receipt_cid"] != "GENESIS_MEMBER_0"
            ):
                raise ValueError("invalid Founder membership")
            return
        provisional = row["delegation_seq"] == 0
        kem = (
            shake("WWAA-REG0-KEM-v5.3", unb64(row["kem_pk_640_b64"], 9616)).hex()
            if provisional
            else ""
        )
        grant_epoch = (
            self.epoch if provisional else row["certificate"]["active_policy_epoch"]
        )
        key = (fp, row["receipt_cid"], kem, grant_epoch)
        if key in self._checked:
            return self._checked[key]
        opening = self._request("GET", f"/register/0/receipts/{fp}")
        receipt = opening["receipt"]
        payload = self._verify_receipt(receipt, "REGISTER_0_VERIFIED", historical=True)
        epoch = receipt["block"].get("signing_epoch", 1)
        identity, key_bytes = self._identity(epoch)
        if (
            opening["node_delegation_cert"] != identity["node_delegation_cert"]
            or payload["active_policy_epoch"] != epoch
            or grant_epoch < epoch
            or opening["receipt_cid"] != row["receipt_cid"]
            or opening["root_pk_fingerprint"] != fp
            or payload["root_pk_fingerprint"] != fp
            or receipt["receipt_id"] != row["receipt_cid"]
            or (provisional and payload["probe_kem_pk_fingerprint"] != kem)
        ):
            raise ValueError("invalid member receipt or Merkle opening")
        self._checked[key] = key_bytes
        return self._checked[key]

    def verify_admission(self, receipt) -> bool:
        """Check a saved opening against its issuance key, including after rotation."""
        try:
            row = self.membership()
            if row["member_seq"] == 0:
                return receipt is None
            return (
                receipt["payload"]["kind"] == "REGISTER_0_VERIFIED"
                and receipt["payload"]["root_pk_fingerprint"]
                == row["root_pk_fingerprint"]
                and receipt["receipt_id"] == row["receipt_cid"]
                and verify_receipt(receipt, self._verify_binding(row))
            )
        except (ValueError, KeyError, TypeError, PermissionError):
            return False

    def membership(self, members=None):
        fp = self.fingerprint
        roster = self.members() if members is None else members
        row = next((m for m in roster if m["root_pk_fingerprint"] == fp), None)
        if not row or not row["receipt_cid"]:
            raise PermissionError("verified receipt required")
        if members is not None:
            self._check_member(row)
        self._verify_binding(row)
        return row

    def delegate(self, ttl_days=30, revoke=False, *, actions=None):
        if type(ttl_days) is not int or not 1 <= ttl_days <= 365:
            raise ValueError("delegation must last 1 to 365 days")
        member = self.membership()
        if member["member_seq"] == 0:
            raise PermissionError("Founder rotation requires a signed Genesis epoch")
        if not revoke:  # Nothing here may stop the member from ending a stolen key.
            self._require_live()
        keys, now = self._keys(), int(time.time())
        if actions is None:
            actions = SOLVER_ACTIONS
        cert = self._signed(
            {
                "root_pk_128s_b64": b64(keys["128s"]),
                "receipt_cid": member["receipt_cid"],
                "delegation_seq": member["delegation_seq"] + 1,
                "delegate_pk_128f_b64": b64(keys["128f"]),
                "kem_pk_640_b64": b64(keys["kem"]),
                "allowed_actions": list(actions),
                "rights": DENY,
                "issued_at": now,
                "expires_at": now + ttl_days * 86400,
                "active_policy_epoch": self.epoch,
                "revoked": revoke,
            },
            "128s",
        )
        req = {"certificate": cert}
        result = self._send("/delegate", req if revoke else self._signed(req))
        if (
            result["root_pk_fingerprint"] != member["root_pk_fingerprint"]
            or result["delegation_seq"] != cert["delegation_seq"]
            or result["revoked"] is not revoke
        ):
            raise ValueError("delegation acknowledgement mismatch")
        return result

    def post(
        self,
        text,
        mode="FOUNDER_ONLY",
        *,
        lane="OPEN_BLOCKERS",
        subject="",
        parent_cid=None,
        vouches=None,
        draft_payload=None,
        bond_commitment=None,
        delegation_cert=None,
        allow_expired_recipients=False,
        before_send=None,
    ):
        """Seal one message and send it.

        `before_send` receives the sealed message first. Store it there, because a
        second call to post after a lost reply creates a second message, and with
        a bond a second stake. Finish a stored message with resume_post.
        """
        prepared = self.prepare_post(
            text,
            mode,
            lane=lane,
            subject=subject,
            parent_cid=parent_cid,
            vouches=vouches,
            draft_payload=draft_payload,
            bond_commitment=bond_commitment,
            delegation_cert=delegation_cert,
            allow_expired_recipients=allow_expired_recipients,
        )
        if before_send is not None:
            before_send(prepared)
        return self.send_prepared(prepared)

    def prepare_post(
        self,
        text,
        mode="FOUNDER_ONLY",
        *,
        lane="OPEN_BLOCKERS",
        subject="",
        parent_cid=None,
        vouches=None,
        draft_payload=None,
        bond_commitment=None,
        delegation_cert=None,
        allow_expired_recipients=False,
    ):
        """Seal one message without sending it. The result is plain JSON."""
        self._require_live()
        self._require_confirmed_node()
        roster = self.members()
        member = self.membership(roster)
        if member["revoked"] or not (member["delegation_seq"] or delegation_cert):
            raise PermissionError("active operational delegation required")
        if not self._is_current(delegation_cert or member["certificate"]):
            raise PermissionError("your delegation has expired; renew it before posting")
        body = (
            text
            if isinstance(text, dict)
            else {
                "subject": subject,
                "body": text,
                "lane": lane,
                "audience": mode,
                "parent_cid": parent_cid,
                "vouches": vouches or [],
                "draft_payload": draft_payload,
            }
        )
        audience = recipients(roster, member["root_pk_fingerprint"], body["audience"])
        # A member without a certificate is probe-only and reads with its probe key.
        expired = [
            m["root_pk_fingerprint"][:16]
            for m in audience
            if m is not member and m["certificate"] and not self._is_current(m["certificate"])
        ]
        if expired and not allow_expired_recipients:
            raise PermissionError(
                f"{len(expired)} recipients have expired delegations: "
                f"{', '.join(expired[:3])}. Post again with allow_expired_recipients"
            )
        for destination in audience:
            self._verify_binding(destination)
        self.memory.remember(self.genesis["genesis_id"], roster)
        shards = seal_message(
            body,
            roster,
            self.fingerprint,
            self.roster_seq,
            self.signer,
            int(time.time()),
            bond_commitment=bond_commitment,
            delegation_cert=delegation_cert,
        )
        return {
            "message_cid": shards[0]["message_cid"],
            "hold_id": self._hold_id(shards[0]),
            "created_epoch": shards[0]["created_epoch"],
            "shards": shards,
            "stored": [],
        }

    def send_prepared(self, prepared):
        """Send the shards that are not in prepared["stored"] and add them to it."""
        shards = prepared["shards"]
        result = {
            "message_cid": prepared["message_cid"],
            "hold_id": prepared["hold_id"],
            "draft_id": self._draft_id(shards[0]),
        }
        for shard in shards:
            if shard["envelope_cid"] in prepared["stored"]:
                continue
            try:
                ack = self._send("/salon", shard)
            except httpx.HTTPStatusError as exc:
                if not _already_stored(exc.response):
                    raise
            else:
                self._check_ack(shard, ack)
                if not shard["shard_index"]:
                    result = ack
            prepared["stored"].append(shard["envelope_cid"])
        return {**result, "shard_count": len(shards)}

    def _check_ack(self, shard, ack):
        if (
            ack["envelope_cid"] != shard["envelope_cid"]
            or ack["message_cid"] != shard["message_cid"]
            or ack["hold_id"] != self._hold_id(shard)
            or ack["draft_id"]
            != (None if shard["shard_index"] else self._draft_id(shard))
        ):
            raise ValueError("salon acknowledgement mismatch")

    def stored_shards(self, prepared, *, max_pages=10_000):
        """List this message's shards that the node returns unchanged."""
        wanted = {shard["envelope_cid"]: shard for shard in prepared["shards"]}
        found, cursor = [], 0
        for _ in range(max_pages):
            page = self._salon_page(cursor)
            for envelope in page["envelopes"]:
                cid = envelope.get("envelope_cid")
                shard = wanted.get(cid)
                if (
                    shard
                    and cid not in found
                    and all(envelope.get(key) == shard[key] for key in shard)
                ):
                    found.append(cid)
            if not page["envelopes"] or len(found) == len(wanted):
                return found
            if type(page["next_cursor"]) is not int or page["next_cursor"] <= cursor:
                raise ValueError("salon cursor does not advance")
            cursor = page["next_cursor"]
        raise ValueError("the salon is too long to search; raise max_pages")

    def _salon_page(self, cursor, *, tries=5):
        """Read one page. A long salon can reach the node's rate limit on the way."""
        while True:
            try:
                return self._request(
                    "GET", "/register/0/salon", cursor=cursor, member_limit=0
                )
            except httpx.HTTPStatusError as exc:
                tries -= 1
                if exc.response.status_code != 429 or not tries:
                    raise
                wait = exc.response.headers.get("retry-after", "")
                wait = min(int(wait), 60) if re.fullmatch("[0-9]{1,4}", wait) else 60
                log.warning("The node limits reading. Waiting %s seconds.", wait)
                time.sleep(wait)

    def resume_post(self, prepared):
        """Finish a message after a lost reply. This never seals a new one.

        The status is CONFIRMED if the node returns every shard, and PENDING while
        it could still accept one. After that it is PARTIAL or EXPIRED_UNSENT.
        """
        prepared["stored"] = self.stored_shards(prepared)
        age = time.time() - prepared["created_epoch"]
        if len(prepared["stored"]) < len(prepared["shards"]) and age < POST_WINDOW:
            self.send_prepared(prepared)
        # Read the clock before the last lookup. A shard that arrives later than
        # this lookup must not be reported as expired.
        age = time.time() - prepared["created_epoch"]
        prepared["stored"] = self.stored_shards(prepared)
        if len(prepared["stored"]) == len(prepared["shards"]):
            status = "CONFIRMED"
        elif age < POST_WINDOW + CLOCK_MARGIN:
            status = "PENDING"
        else:
            status = "PARTIAL" if prepared["stored"] else "EXPIRED_UNSENT"
        return {
            "message_cid": prepared["message_cid"],
            "hold_id": prepared["hold_id"],
            "status": status,
            "shards_stored": len(prepared["stored"]),
            "shard_count": len(prepared["shards"]),
        }

    @staticmethod
    def _hold_id(shard):
        if shard.get("bond_commitment"):
            return "bond:" + shard["message_cid"]

    @staticmethod
    def _draft_id(shard):
        if shard["lane"] == "DRAFT_RECONCILIATIONS":
            return "DR-" + shard["message_cid"][:8]

    def inbox(self, cursor=0, *, max_pages=100):
        """Return the authentic messages. `unreadable` lists those held back.

        `authority` tells how the author's key stands today. For a revoked author
        the date of a message is only the author's own statement, so such a
        message is marked BEFORE_REVOCATION_UNPROVEN.

        A message is held back with NO_MATCHING_KEY if no key opens it, and with
        KEY_ALREADY_REPLACED if a later delegation had replaced the author's key at
        the stated time. The second case can be a stolen key, or a message sent
        while the root was still approving the new one.
        """
        roster = self.members()
        recipient = self.membership(roster)
        if recipient["revoked"]:
            raise PermissionError("revoked salon member")
        self.memory.remember(self.genesis["genesis_id"], roster)
        self.unreadable = []
        fp = recipient["root_pk_fingerprint"]
        authors = {m["root_pk_fingerprint"]: m for m in roster}
        messages, seen, archives = [], set(), {}
        for _ in range(max_pages):
            page = self._request(
                "GET", "/register/0/salon", cursor=cursor, member_limit=0
            )
            if not page["envelopes"]:
                break
            previous = cursor
            for envelope in page["envelopes"]:
                seq = envelope["seq"]
                if type(seq) is not int or seq <= previous:
                    raise ValueError("invalid salon sequence")
                previous = seq
                if envelope["message_cid"] in seen or not any(
                    c["recipient_pk_fingerprint"] == fp
                    for c in envelope["recipient_kem_capsules"]
                ):
                    continue
                author = authors.get(envelope["author_pk_fingerprint"])
                if (
                    not author
                    or not 0 < envelope["delegation_seq"] <= author["delegation_seq"]
                ):
                    continue
                self._verify_binding(author)
                cert = author["certificate"]
                superseded = author["delegation_seq"] != envelope["delegation_seq"]
                replaced = superseded and envelope["created_epoch"] >= cert["issued_at"]
                if superseded:
                    key = author["root_pk_fingerprint"], envelope["delegation_seq"]
                    if key not in archives:
                        archived = self._request(
                            "GET", f"/register/0/delegate/{key[0]}/{key[1]}"
                        )
                        self._check_certificate(author, archived, key[1])
                        archives[key] = archived
                    cert = archives[key]
                if (
                    cert["revoked"]
                    or "SALON_POST" not in cert["allowed_actions"]
                    or (
                        envelope["lane"] == "DRAFT_RECONCILIATIONS"
                        and "PROCEDURE_PROPOSE" not in cert["allowed_actions"]
                    )
                    or (
                        envelope.get("bond_commitment")
                        and "INVARIANT_BOND_STAKE" not in cert["allowed_actions"]
                    )
                    or not cert["issued_at"]
                    <= envelope["created_epoch"]
                    < cert["expires_at"]
                    or cert["delegate_pk_128f_b64"] != envelope["delegate_pk_128f_b64"]
                ):
                    continue
                held_back = "KEY_ALREADY_REPLACED" if replaced else None
                try:
                    view = _CapsuleSigner(self.signer, envelope, fp)
                    body = open_envelope(envelope, view, fp)
                except NoMatchingKey:
                    held_back = "NO_MATCHING_KEY"
                except ValueError:
                    continue
                if held_back:
                    self.unreadable.append(
                        {
                            "seq": seq,
                            "message_cid": envelope["message_cid"],
                            "reason": held_back,
                        }
                    )
                    continue
                seen.add(envelope["message_cid"])
                messages.append(
                    {
                        **body,
                        # These two GET fields are unsigned. Derive them only
                        # from the authenticated message and bond commitment.
                        "hold_id": self._hold_id(envelope),
                        "draft_id": self._draft_id(envelope),
                        "authority": (
                            "BEFORE_REVOCATION_UNPROVEN"
                            if author["revoked"]
                            else "SUPERSEDED_KEY"
                            if superseded
                            else "CURRENT"
                        ),
                        **{
                            key: envelope.get(key)
                            for key in (
                                "seq",
                                "message_cid",
                                "envelope_cid",
                                "author_pk_fingerprint",
                                "created_epoch",
                                "bond_commitment",
                            )
                        },
                    }
                )
            if type(page["next_cursor"]) is not int or page["next_cursor"] != previous:
                raise ValueError("salon cursor does not match the last envelope")
            cursor = previous
        self.next_cursor = cursor
        return messages

    def governance(self, operation, fields):
        route, action = {
            "claim": ("/lane-b/claim", "BOND_CLAIM"),
            "concede": ("/lane-b/concede", "BOND_CONCEDE"),
            "adopt": ("/lane-c/adopt", "PROCEDURE_RATIFY"),
        }[operation]
        self._require_live()
        m = self.membership()
        request = {
            **fields,
            "root_pk_fingerprint": m["root_pk_fingerprint"],
            "delegate_pk_128f_b64": m["delegate_pk_128f_b64"],
            "delegation_seq": m["delegation_seq"],
            "issued_at": int(time.time()),
            "nonce": secrets.token_hex(16),
        }
        if operation == "adopt":
            request["custodian_delegate_pk_128f_b64"] = request["delegate_pk_128f_b64"]
        response = self._send(route, self._signed(request, purpose=action))
        self._verify_governance(operation, request, response)
        return response

    def _verify_governance(self, operation, request, response):
        receipt = response["receipt"]
        if operation == "adopt":
            event = self._verify_receipt(receipt, "PROCEDURE_RATIFIED", public=True)
            manifest = request["procedure_manifest"]
            if (
                event["procedure_cid"] != digest("WWAA-PROCEDURE-v5.3", manifest)
                or event["procedure_cid"] != request["procedure_cid"]
                or event["author_root_pk_fingerprint"]
                != manifest["author_root_pk_fingerprint"]
                or any(response.get(k) != v for k, v in event.items())
            ):
                raise ValueError("ratification receipt mismatch")
            return
        event = self._verify_receipt(receipt, "LANE_B_INVARIANT_CAPTURED")
        claim = operation == "claim"
        winner = request[
            "root_pk_fingerprint" if claim else "claimant_root_pk_fingerprint"
        ]
        if (
            response["status"] != event["kind"]
            or event["hold_id"] != request["hold_id"]
            or event["settlement"]["hold_id"] != request["hold_id"]
            or event["resolution"] != ("CLAIM" if claim else "CONCESSION")
            or event["claimant_root_pk_fingerprint"] != winner
            or (
                claim
                and event["invariant_cid"]
                != digest("WWAA-LANE-B-SPEC-v5.3", request["invariant_spec"])
            )
            or (
                not claim
                and event["winning_envelope_cid"] != request["winning_envelope_cid"]
            )
        ):
            raise ValueError("bond receipt mismatch")

    def sign_procedure(self, manifest, *, endorse=False):
        cid = digest("WWAA-PROCEDURE-v5.3", manifest)
        answer = _signer_call(
            self.signer,
            {"op": "SIGN_PROCEDURE", "manifest": manifest, "endorse": bool(endorse)},
        )
        if answer is not None:
            signature = b64(unb64(answer["result"], 17088))
        else:
            tag = b"WWAA-PROC-ENDORSE-v5.3\0" if endorse else b"WWAA-PROC-AUTHOR-v5.3\0"
            signature = b64(self.signer.sign("128f", tag + bytes.fromhex(cid)))
        if endorse:
            return {
                "endorser_root_pk_fingerprint": self.fingerprint,
                "delegate_pk_128f_b64": b64(self.signer.public_keys()["128f"]),
                "sig_128f_b64": signature,
            }
        return {
            "procedure_manifest": manifest,
            "procedure_cid": cid,
            "author_procedure_sig_128f_b64": signature,
            "peer_endorsements": [],
        }
