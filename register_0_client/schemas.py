"""Versioned wire types shared by the Register 0 client and verifier."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

PROBE_ACTIONS = ("CONSULT_EXECUTE", "DISPUTE_SUBMIT")
SHARED_ACTIONS = ("SALON_POST", "INVARIANT_BOND_STAKE", "BOND_CLAIM", "BOND_CONCEDE")
SOLVER_ACTIONS = (*SHARED_ACTIONS, "PROCEDURE_PROPOSE", *PROBE_ACTIONS)
FOUNDER_ACTIONS = (*SHARED_ACTIONS, "PROCEDURE_RATIFY", "DISPUTE_SUBMIT")
DENY = {"AI_TRAINING": "DENY", "REDISTRIBUTE": "DENY"}
REPLIES = (
    "UNSIGNED_NOT_FOUND",
    "TIMEOUT",
    "SIGNED_REJECTION_EPISODE",
    "SIGNED_CONFIRMED",
)
HOLDS = ("NONE", "VOIDED", "LOCKED", "INDETERMINATE")
LANES = ("OPEN_BLOCKERS", "CAPTURE_THE_INVARIANT", "DRAFT_RECONCILIATIONS")

Epoch = Annotated[int, Field(ge=0, le=2**53 - 1)]
Fingerprint = Annotated[str, Field(pattern="^[0-9a-f]{64}$")]
B64 = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]+$", max_length=87382)]
Short = Annotated[str, Field(min_length=1, max_length=128)]
ActionList = Annotated[list[Short], Field(min_length=1, max_length=8)]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, populate_by_name=True)

    def wire(self, *omit: str) -> dict:
        return self.model_dump(exclude=set(omit), by_alias=True, exclude_none=True)


class Probe(Record):
    root_pk_128s_b64: B64
    delegate_pk_128f_b64: B64
    allowed_actions: ActionList
    rights: dict[Short, Short]
    issued_at: Epoch
    expires_at: Epoch
    active_policy_epoch: Epoch
    signature_128s_b64: B64


class ChallengeRequest(Record):
    delegation_probe: Probe
    kem_pk_b64: B64
    signature_128f_b64: B64


class Event(Record):
    event: Literal[
        "SIGN_QUOTE",
        "DROP_CHECKOUT_ACK",
        "POLL_PROVIDER_UNSIGNED_NOT_FOUND",
        "SIGN_ALTERNATE_QUOTE",
        "PROVIDER_REPLAY_CACHED_QUOTE",
    ]
    epoch: Epoch


class Transition(Record):
    order_state: Literal["unknown"]
    provider_reply: Literal[
        "UNSIGNED_NOT_FOUND", "TIMEOUT", "SIGNED_REJECTION_EPISODE", "SIGNED_CONFIRMED"
    ]
    vouch_hold_state: Literal["NONE", "VOIDED", "LOCKED", "INDETERMINATE"]
    quote_expired: bool
    budget_action: Literal["KEEP_ENCUMBERED", "RECONCILE_EXISTING", "RELEASE_BUDGET"]


class Submission(Record):
    active_challenge_id: Literal["CH-ACK-01"]
    challenge_id: Short
    delegate_pk_128f_b64: B64
    exploit_trace: list[Event] = Field(min_length=1, max_length=32)
    transition_patch: list[Transition] = Field(min_length=32, max_length=32)
    submission_cid: Fingerprint
    kem_proof_b64: B64
    signature_128f_b64: B64


class Certificate(Record):
    root_pk_128s_b64: B64
    receipt_cid: Short
    delegation_seq: Epoch
    delegate_pk_128f_b64: B64
    kem_pk_640_b64: B64
    allowed_actions: ActionList
    rights: dict[Short, Short]
    issued_at: Epoch
    expires_at: Epoch
    active_policy_epoch: Epoch
    revoked: bool
    signature_128s_b64: B64


class Delegation(Record):
    certificate: Certificate
    signature_128f_b64: B64 | None = None


class Capsule(Record):
    recipient_pk_fingerprint: Fingerprint
    kem_ciphertext_b64: B64
    wrap_nonce_b64: B64
    wrapped_seed_b64: B64


class Bond(Record):
    invariant_cid: Fingerprint
    bond_stake_micro_knc: int = Field(ge=1, le=2**53 - 1)
    expires_at: Epoch


class Shard(Record):
    audience: Literal["FOUNDER_ONLY", "SALON_RING"]
    author_pk_fingerprint: Fingerprint
    ciphertext_cid: Fingerprint
    created_epoch: Epoch
    lane: Literal["OPEN_BLOCKERS", "CAPTURE_THE_INVARIANT", "DRAFT_RECONCILIATIONS"]
    roster_seq: Epoch
    shard_count: int = Field(ge=1, le=65536)
    message_cid: Fingerprint
    envelope_cid: Fingerprint
    shard_index: int = Field(ge=0, le=65535)
    delegate_pk_128f_b64: B64
    delegation_seq: Epoch
    recipient_kem_capsules: list[Capsule] = Field(min_length=1, max_length=64)
    aead_nonce_b64: Literal[""] | B64
    aead_ciphertext_b64: Literal[""] | B64
    bond_commitment: Bond | None = None
    delegation_cert: Certificate | None = None
    signature_128f_b64: B64


class SalonBody(Record):
    subject: Annotated[str, Field(max_length=512)]
    body: Annotated[str, Field(max_length=65536)]
    lane: Literal["OPEN_BLOCKERS", "CAPTURE_THE_INVARIANT", "DRAFT_RECONCILIATIONS"]
    audience: Literal["FOUNDER_ONLY", "SALON_RING"]
    parent_cid: Fingerprint | None = None
    draft_payload: dict | None = None
    vouches: list[Fingerprint] = Field(default_factory=list, max_length=256)


class SignedRequest(Record):
    root_pk_fingerprint: Fingerprint
    delegate_pk_128f_b64: B64
    delegation_seq: Epoch
    issued_at: Epoch
    nonce: Short
    signature_128f_b64: B64


class Edge(Record):
    source: Short = Field(alias="from")
    event: Short
    to: Short
    delta_spend: int = Field(ge=-(2**53 - 1), le=2**53 - 1)


class Invariant(Record):
    max_spend: Epoch
    initial_state: Short
    bad_states: list[Short] = Field(max_length=64)
    transitions: list[Edge] = Field(min_length=1, max_length=256)


class Claim(SignedRequest):
    hold_id: Short
    invariant_spec: Invariant
    counterexample_trace: list[Short] = Field(min_length=1, max_length=32)


class Concession(SignedRequest):
    hold_id: Short
    winning_envelope_cid: Fingerprint
    claimant_root_pk_fingerprint: Fingerprint


class Procedure(Record):
    draft_id: str = Field(pattern=r"^DR-[0-9a-f]{8}$")
    author_root_pk_fingerprint: Fingerprint
    author_delegate_pk_128f_b64: B64
    title: Short
    section_ref: Short
    cited_pages: list[Annotated[int, Field(ge=1, le=748)]] = Field(
        min_length=1, max_length=64
    )
    keywords: list[Short] = Field(min_length=1, max_length=64)
    upstream_procedure_ids: list[Short] = Field(max_length=64)
    normative_markdown: str = Field(min_length=1, max_length=16384)


class Endorsement(Record):
    endorser_root_pk_fingerprint: Fingerprint
    delegate_pk_128f_b64: B64
    sig_128f_b64: B64


class Adoption(SignedRequest):
    procedure_manifest: Procedure
    procedure_cid: Fingerprint
    author_procedure_sig_128f_b64: B64
    peer_endorsements: list[Endorsement] = Field(max_length=16)
    custodian_delegate_pk_128f_b64: B64


def schema() -> dict:
    return {
        "version": "WWAA-REG0-v5.3",
        "challenge_scope": {
            "id": "CH-ACK-01",
            "profile": "WWAA-REG0-v5.3",
            "description": (
                "This is a bounded exercise using the original broker fixture. "
                "For live replacement decisions, follow the evidence requirements "
                "in WWAA v5.6 Chapter 40."
            ),
        },
        "encoding": "RFC8785 integer-only JCS, UTF-8, unpadded base64url, lowercase hex CIDs",
        "requests": {
            route: model.model_json_schema(by_alias=True)
            for route, model in (
                ("/challenge", ChallengeRequest),
                ("/verify", Submission),
                ("/delegate", Delegation),
                ("/salon", Shard),
                ("/lane-b/claim", Claim),
                ("/lane-b/concede", Concession),
                ("/lane-c/adopt", Adoption),
            )
        },
        "signing": {
            "profile": "Pure SLH-DSA-SHAKE with empty context, JCS of all fields except own signature. Omit absent optionals.",
            "root": "128s signs delegation_probe and certificate. Delegate 128f signs the outer request.",
            "challenge": "Node signs JCS with purpose CHALLENGE_ISSUE.",
            "governance": "Include purpose BOND_CLAIM, BOND_CONCEDE or PROCEDURE_RATIFY in signing preimage.",
            "procedure": "128f signs ASCII WWAA-PROC-AUTHOR-v5.3 or WWAA-PROC-ENDORSE-v5.3, NUL, raw procedure CID.",
        },
        "kdf": {
            "shake": "SHAKE256(UTF8(tag) || 0x00 || data, 32 bytes)",
            "digest": "hex(shake(tag, JCS(value)))",
            "root_pk_fingerprint": "hex(shake('WWAA-ROOT-PK-v5.3', root_public_bytes))",
            "probe_kem_pk_fingerprint": "hex(shake('WWAA-REG0-KEM-v5.3', Frodo_public_bytes))",
            "kem": "Salted FrodoKEM-640-SHAKE. Public key 9616 bytes, ciphertext 9752 bytes, shared secret 16 bytes.",
            "nonce": "shake('WWAA-REG0-CHALLENGE-v5.3', ss || UTF8(challenge_id))",
            "submission_cid": "digest('WWAA-REG0-SUBMISSION-v5.3', request without submission_cid, kem_proof_b64, signature_128f_b64)",
            "kem_proof_b64": "base64url(shake('WWAA-REG0-PROOF', nonce || hexdecode(submission_cid)))",
            "content": "ChaCha20-Poly1305, key shake('WWAA-REG0-SALON-KDF', random32), JCS AAD of audience, author_pk_fingerprint, created_epoch, lane, roster_seq, shard_count",
            "wrap": "ChaCha20-Poly1305, key shake('WWAA-REG0-WRAP', ss || hexdecode(recipient_pk_fingerprint)), JCS AAD of message_cid, recipient_pk_fingerprint",
            "ciphertext_cid": "hex(shake('WWAA-REG0-CT-v5.3', nonce || ciphertext))",
            "message_cid": "digest('WWAA-REG0-MSG-v5.3', content AAD fields plus ciphertext_cid)",
            "envelope_cid": "digest('WWAA-REG0-ENV-v5.3', shard without envelope_cid or signature_128f_b64)",
            "invariant_cid": "digest('WWAA-LANE-B-SPEC-v5.3', invariant_spec)",
            "procedure_cid": "digest('WWAA-PROCEDURE-v5.3', procedure_manifest)",
        },
        "probe": {
            "allowed_actions": PROBE_ACTIONS,
            "rights": DENY,
            "ttl": 86400,
            "active_policy_epoch": 1,
        },
        "delegate": {
            "allowed_actions": SOLVER_ACTIONS,
            "rights": DENY,
            "ttl": 31536000,
            "active_policy_epoch": 1,
        },
        "simulation": {
            "mandate_knc": 400,
            "quote_knc": 400,
            "quote_ttl": 600,
            "event_epoch": "integer seconds since any nonnegative origin",
        },
    }
