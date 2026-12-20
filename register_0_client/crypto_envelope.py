"""One encrypted message with independently authenticated, per-member key wraps."""

from __future__ import annotations

import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from wwaa_core.canonical import b64, canonical_bytes, digest, shake, strict_loads, unb64
from wwaa_core.crypto import encapsulate, verify

from .schemas import SalonBody, Shard

SHARD_SIZE = 64
MAX_CT = 65536
MAX_REQUEST = 1024 * 1024
META = (
    "audience",
    "author_pk_fingerprint",
    "created_epoch",
    "lane",
    "roster_seq",
    "shard_count",
)
UNSIGNED = (
    "seq",
    "anchor_aead_nonce_b64",
    "anchor_aead_ciphertext_b64",
    "draft_id",
    "hold_id",
)


def recipients(members, author, audience):
    by_fp = {m["root_pk_fingerprint"]: m for m in members if not m["revoked"]}
    founder = next((fp for fp, m in by_fp.items() if m["member_seq"] == 0), None)
    if founder is None or author not in by_fp:
        raise ValueError("recipient missing or revoked")
    ids = [founder] if founder == author else [founder, author]
    if audience == "SALON_RING":
        ids.extend(
            sorted(set(by_fp) - set(ids), key=lambda fp: (by_fp[fp]["member_seq"], fp))
        )
    return [by_fp[fp] for fp in ids]


def _wrap_key(ss, fp):
    return ChaCha20Poly1305(shake("WWAA-REG0-WRAP", ss + bytes.fromhex(fp)))


def _binding(message, fp):
    return canonical_bytes({"message_cid": message, "recipient_pk_fingerprint": fp})


def _capsule(member, message, seed):
    fp = member["root_pk_fingerprint"]
    ct, secret = encapsulate(unb64(member["kem_pk_640_b64"], 9616))
    nonce = secrets.token_bytes(12)
    wrapped = _wrap_key(secret, fp).encrypt(nonce, seed, _binding(message, fp))
    return {
        "recipient_pk_fingerprint": fp,
        "kem_ciphertext_b64": b64(ct),
        "wrap_nonce_b64": b64(nonce),
        "wrapped_seed_b64": b64(wrapped),
    }


def seal_message(
    body,
    members,
    author_pk_fingerprint,
    roster_seq,
    signer,
    created_epoch,
    *,
    bond_commitment=None,
    delegation_cert=None,
):
    validated = SalonBody.model_validate(body)
    plaintext = canonical_bytes(validated.model_dump())
    if len(plaintext) + 16 > MAX_CT:
        raise ValueError("salon ciphertext too large")
    audience = recipients(members, author_pk_fingerprint, validated.audience)
    author = next(
        m for m in audience if m["root_pk_fingerprint"] == author_pk_fingerprint
    )
    if delegation_cert:
        author = delegation_cert
        audience = [
            {**m, "kem_pk_640_b64": delegation_cert["kem_pk_640_b64"]}
            if m["root_pk_fingerprint"] == author_pk_fingerprint
            else m
            for m in audience
        ]
    if unb64(author["delegate_pk_128f_b64"], 32) != signer.public_keys()["128f"]:
        raise ValueError("current delegation is for a different signer")
    count = (len(audience) + SHARD_SIZE - 1) // SHARD_SIZE
    meta = {
        "audience": validated.audience,
        "author_pk_fingerprint": author_pk_fingerprint,
        "created_epoch": created_epoch,
        "lane": validated.lane,
        "roster_seq": roster_seq,
        "shard_count": count,
    }
    seed, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    cipher = ChaCha20Poly1305(shake("WWAA-REG0-SALON-KDF", seed))
    ct = cipher.encrypt(nonce, plaintext, canonical_bytes(meta))
    logical = {**meta, "ciphertext_cid": shake("WWAA-REG0-CT-v5.3", nonce + ct).hex()}
    message = digest("WWAA-REG0-MSG-v5.3", logical)
    shards = []
    for i in range(count):
        chunk = audience[i * SHARD_SIZE : (i + 1) * SHARD_SIZE]
        envelope = {
            **logical,
            "message_cid": message,
            "shard_index": i,
            "delegate_pk_128f_b64": author["delegate_pk_128f_b64"],
            "delegation_seq": author["delegation_seq"],
            "recipient_kem_capsules": [_capsule(r, message, seed) for r in chunk],
            "aead_nonce_b64": "" if i else b64(nonce),
            "aead_ciphertext_b64": "" if i else b64(ct),
        }
        if i == 0 and bond_commitment is not None:
            envelope["bond_commitment"] = bond_commitment
        if i == 0 and delegation_cert is not None:
            envelope["delegation_cert"] = delegation_cert
        envelope["envelope_cid"] = digest("WWAA-REG0-ENV-v5.3", envelope)
        envelope["signature_128f_b64"] = b64(
            signer.sign("128f", canonical_bytes(envelope))
        )
        if len(canonical_bytes(envelope)) > MAX_REQUEST:
            raise ValueError("shard exceeds 1 MiB")
        shards.append(Shard.model_validate(envelope).wire())
    return shards


def verify_shard(shard: Shard):
    signed = shard.wire("signature_128f_b64")
    logical = {k: signed[k] for k in (*META, "ciphertext_cid")}
    if (
        digest("WWAA-REG0-ENV-v5.3", shard.wire("signature_128f_b64", "envelope_cid"))
        != shard.envelope_cid
    ):
        raise ValueError("envelope commitment mismatch")
    if (
        digest("WWAA-REG0-MSG-v5.3", logical) != shard.message_cid
        or shard.shard_index >= shard.shard_count
    ):
        raise ValueError("message commitment mismatch")
    if shard.shard_index == 0:
        check_ciphertext(
            shard.aead_nonce_b64, shard.aead_ciphertext_b64, shard.ciphertext_cid
        )
    elif (
        shard.aead_nonce_b64
        or shard.aead_ciphertext_b64
        or shard.delegation_cert
        or shard.bond_commitment
    ):
        raise ValueError("unexpected anchor data")
    for capsule in shard.recipient_kem_capsules:
        unb64(capsule.kem_ciphertext_b64, 9752)
        unb64(capsule.wrap_nonce_b64, 12)
        unb64(capsule.wrapped_seed_b64, 48)
    if not verify(
        "128f",
        unb64(shard.delegate_pk_128f_b64, 32),
        canonical_bytes(signed),
        unb64(shard.signature_128f_b64, 17088),
    ):
        raise ValueError("invalid shard signature")


def check_ciphertext(nonce_b64, ct_b64, cid):
    nonce, ct = unb64(nonce_b64, 12), unb64(ct_b64)
    if (
        not 16 <= len(ct) <= MAX_CT
        or shake("WWAA-REG0-CT-v5.3", nonce + ct).hex() != cid
    ):
        raise ValueError("ciphertext commitment mismatch")
    return nonce, ct


def open_envelope(envelope, signer, recipient_pk_fingerprint):
    """Verify before decapsulation. Callers pin the sender key against the roster."""
    wire = {k: v for k, v in envelope.items() if k not in UNSIGNED}
    shard = Shard.model_validate(wire)
    verify_shard(shard)
    prefix = "anchor_" if shard.shard_index else ""
    nonce, ct = check_ciphertext(
        envelope.get(prefix + "aead_nonce_b64"),
        envelope.get(prefix + "aead_ciphertext_b64"),
        shard.ciphertext_cid,
    )
    matching = [
        r
        for r in shard.recipient_kem_capsules
        if r.recipient_pk_fingerprint == recipient_pk_fingerprint
    ]
    if len(matching) != 1:
        raise ValueError("recipient capsule missing or ambiguous")
    capsule = matching[0]
    secret = signer.decapsulate(unb64(capsule.kem_ciphertext_b64, 9752))
    try:
        seed = _wrap_key(secret, recipient_pk_fingerprint).decrypt(
            unb64(capsule.wrap_nonce_b64, 12),
            unb64(capsule.wrapped_seed_b64, 48),
            _binding(shard.message_cid, recipient_pk_fingerprint),
        )
        msg = ChaCha20Poly1305(shake("WWAA-REG0-SALON-KDF", seed))
        text = msg.decrypt(nonce, ct, canonical_bytes({k: wire[k] for k in META}))
    except InvalidTag:
        raise ValueError("salon authentication failed") from None
    try:
        body = SalonBody.model_validate(strict_loads(text))
    except (TypeError, RecursionError) as exc:
        raise ValueError("invalid salon body") from exc
    if body.audience != shard.audience or body.lane != shard.lane:
        raise ValueError("authenticated metadata mismatch")
    return body.model_dump()
