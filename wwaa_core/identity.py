"""Verify public trust anchors before using a delegated node key."""

from .canonical import canonical_bytes, digest, root_fingerprint, unb64
from .crypto import verify

UNIT = "KNC-GENESIS (Non-redeemable WWAA v5.3 Epoch-0 protocol clearing & demurrage accounting unit; no fiat value, sale, or redemption)"
NODE_ACTIONS = [
    "ROUTE_CARD_SIGN",
    "CHALLENGE_ISSUE",
    "OMNIROOT_BLOCK_SIGN",
    "RECEIPT_MINT",
]
CUSTODIAN_ACTIONS = [
    "SALON_POST",
    "INVARIANT_BOND_STAKE",
    "BOND_CLAIM",
    "BOND_CONCEDE",
    "PROCEDURE_RATIFY",
    "DISPUTE_SUBMIT",
]
RIGHTS = {"AI_TRAINING": "DENY", "REDISTRIBUTE": "DENY"}


def verify_genesis(genesis, expected_fp=None, *, active_at=None):
    """Authenticate a signed identity. Supply active_at for live key usage.

    Archives remain verifiable after the signing certificates have expired.
    """
    g = dict(genesis)
    sig = unb64(g.pop("founder_genesis_attestation_sig_b64"), 7856)
    pk = unb64(g["founder_root_pk"], 32)
    fp = root_fingerprint(pk)
    if g["founder_root_pk_shake256"] != fp or (
        expected_fp is not None and expected_fp != fp
    ):
        raise ValueError("untrusted founder fingerprint")
    if not verify("128s", pk, canonical_bytes(g), sig):
        raise ValueError("invalid genesis attestation")
    epoch = g["active_policy_epoch"]
    if type(epoch) is not int or epoch < 1 or type(g["test_only"]) is not bool:
        raise ValueError("invalid identity epoch or environment")
    card = dict(g["capability"])
    signature = unb64(card.pop("signature_128s_b64"), 7856)
    if card["node_pk"] != g["node_pk"] or not verify(
        "128s", pk, canonical_bytes(card), signature
    ):
        raise ValueError("invalid discovery signature")
    fields = [
        "domain",
        "protocol",
        "t0",
        "height",
        "genesis_supply",
        "unit",
        "accounts",
        "founder_root_pk_shake256",
        "founder_root_pk",
        "sentinel",
        "test_only",
    ]
    header = {k: g[k] for k in fields}
    if digest("WWAA-BLOCK-ZERO", header) != g["genesis_id"] or not verify(
        "128s",
        pk,
        canonical_bytes({**header, "genesis_id": g["genesis_id"]}),
        unb64(g["root_attestation"], 7856),
    ):
        raise ValueError("invalid Block 0 commitment")
    if (
        g["protocol"] != "WWAA-v5.3"
        or g["height"] != 0
        or card["protocol"] != g["protocol"]
        or card["founder_root_pk_shake256"] != fp
        or card["founder_root_pk"] != g["founder_root_pk"]
        or card["founder_genesis_attestation"] != g["root_attestation"]
        or card["node_delegation_cert"] != g["node_delegation_cert"]
        or card["purpose"] != "WWAP-ROUTE"
        or card["kem_ciphertext_bytes"] != 9752
    ):
        raise ValueError("invalid discovery binding")
    unb64(g["founder_kem_pk"], 9616)
    custodian = g["custodian_delegation_cert"]
    if (
        custodian["kem_pk_640_b64"] != g["founder_kem_pk"]
        or custodian["receipt_cid"] != "GENESIS_MEMBER_0"
        or type(custodian["delegation_seq"]) is not int
        or custodian["delegation_seq"] != epoch
    ):
        raise ValueError("wrong custodian binding")
    for key, field, actions in [
        ("node_pk", "node_delegation_cert", NODE_ACTIONS),
        ("founder_delegate_pk", "custodian_delegation_cert", CUSTODIAN_ACTIONS),
    ]:
        cert = dict(g[field])
        unb64(g[key], 32)
        cs = unb64(cert.pop("signature_128s_b64"), 7856)
        issued, expires = cert["issued_at"], cert["expires_at"]
        if (
            type(cert["active_policy_epoch"]) is not int
            or cert["active_policy_epoch"] != epoch
            or type(issued) is not int
            or type(expires) is not int
            or issued < 0
            or not 0 < expires - issued <= 365 * 86400
            or (active_at is not None and not issued <= active_at < expires)
            or cert["revoked"] is not False
            or cert["allowed_actions"] != actions
            or cert["rights"] != RIGHTS
            or cert["root_pk_128s_b64"] != g["founder_root_pk"]
            or cert["delegate_pk_128f_b64"] != g[key]
            or not verify("128s", pk, canonical_bytes(cert), cs)
        ):
            raise ValueError("invalid delegation")
    if len({g["founder_root_pk"], g["node_pk"], g["founder_delegate_pk"]}) != 3:
        raise ValueError("identity collision")
    return unb64(g["node_pk"], 32)
