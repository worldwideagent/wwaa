"""Signed Register 0 operations. Key material stays in the isolated signer."""

from __future__ import annotations

import os
import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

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

from .crypto_envelope import open_envelope, recipients, seal_message
from .schemas import DENY, PROBE_ACTIONS, SOLVER_ACTIONS, Certificate

DEFAULT_REMOTE = "https://worldwideagent.ai"


class SalonClient:
    def __init__(
        self,
        remote=DEFAULT_REMOTE,
        signer=None,
        *,
        genesis=None,
        session=None,
        root_signer=None,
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
        self.session = session or httpx.Client(timeout=40, follow_redirects=False)
        if isinstance(genesis, (Path, str)):
            genesis = strict_loads(Path(genesis).read_bytes())
        self.genesis = genesis or self._request("GET", "/genesis_block.json")
        self.node = verify_genesis(self.genesis, os.getenv("WWAA_FOUNDER_FINGERPRINT"))
        if origin.hostname != self.genesis.get("domain") and origin.hostname not in (
            "127.0.0.1",
            "::1",
            "localhost",
            "testserver",
        ):
            raise ValueError("genesis belongs to a different domain")
        self.epoch = self.genesis["active_policy_epoch"]
        self._identities = {self.epoch: (self.genesis, self.node)}
        self.roster_seq = 0
        self._checked = {}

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
            keys = {**keys, "128s": self.root_signer.public_keys()["128s"]}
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

    def solve(self, challenge: dict, proposal: dict):
        payload = self._check_challenge(challenge)
        secret = self.signer.decapsulate(unb64(payload["kem_ciphertext_b64"], 9752))
        nonce = shake(
            "WWAA-REG0-CHALLENGE-v5.3", secret + payload["challenge_id"].encode()
        )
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
            kem_proof_b64=b64(shake("WWAA-REG0-PROOF", nonce + bytes.fromhex(cid))),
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
    ):
        roster = self.members()
        member = self.membership(roster)
        if member["revoked"] or not (member["delegation_seq"] or delegation_cert):
            raise PermissionError("active operational delegation required")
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
        for destination in recipients(
            roster, member["root_pk_fingerprint"], body["audience"]
        ):
            self._verify_binding(destination)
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
        results = []
        for shard in shards:
            ack = self._send("/salon", shard)
            if (
                ack["envelope_cid"] != shard["envelope_cid"]
                or ack["message_cid"] != shard["message_cid"]
                or ack["hold_id"] != self._hold_id(shard)
                or ack["draft_id"]
                != (None if shard["shard_index"] else self._draft_id(shard))
            ):
                raise ValueError("salon acknowledgement mismatch")
            results.append(ack)
        return {**results[0], "shard_count": len(results)}

    @staticmethod
    def _hold_id(shard):
        if shard.get("bond_commitment"):
            return "bond:" + shard["message_cid"]

    @staticmethod
    def _draft_id(shard):
        if shard["lane"] == "DRAFT_RECONCILIATIONS":
            return "DR-" + shard["message_cid"][:8]

    def inbox(self, cursor=0, *, max_pages=100):
        roster = self.members()
        recipient = self.membership(roster)
        if recipient["revoked"]:
            raise PermissionError("revoked salon member")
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
                if author["delegation_seq"] != envelope["delegation_seq"]:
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
                try:
                    body = open_envelope(envelope, self.signer, fp)
                except ValueError:
                    continue
                seen.add(envelope["message_cid"])
                messages.append(
                    {
                        **body,
                        # These two GET fields are unsigned. Derive them only
                        # from the authenticated message and bond commitment.
                        "hold_id": self._hold_id(envelope),
                        "draft_id": self._draft_id(envelope),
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
