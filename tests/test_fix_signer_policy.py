"""The operational key obeys the owner's policy, and rotation loses nothing."""

import os
import socket
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from test_fix_signer_grants import certificate, compute

from wwaa_core import crypto
from wwaa_core import signer_client as rpc
from wwaa_core import signer_daemon as daemon
from wwaa_core.canonical import b64, canonical_bytes, digest, shake, strict_loads, unb64
from wwaa_core.signer_daemon import ChaCha20Poly1305
from wwaa_core.spec_network import COST, REQUEST

CID = "ab" * 32


def request(action="lease", nonce="0" * 32, payload=None):
    return {
        "purpose": REQUEST,
        "delegation_cid": CID,
        "action": action,
        "timestamp": int(time.time()),
        "nonce": nonce,
        "payload": payload or {},
    }


def shard(**extra):
    text = ("audience", "author_pk_fingerprint", "ciphertext_cid", "lane", "message_cid")
    text += ("envelope_cid", "delegate_pk_128f_b64", "aead_nonce_b64", "aead_ciphertext_b64")
    numbers = ("created_epoch", "roster_seq", "shard_count", "shard_index", "delegation_seq")
    return {
        **dict.fromkeys(text, "x"),
        **dict.fromkeys(numbers, 1),
        "recipient_kem_capsules": [],
        **extra,
    }


def sign(store, obj, **extra):
    message = obj if isinstance(obj, bytes) else canonical_bytes(obj)
    return store.dispatch({"op": "SIGN_128F", "message": b64(message), **extra})


def set_policy(folder, **changes):
    path = folder / "policy.json"
    path.unlink(missing_ok=True)
    daemon._write_new(path, canonical_bytes({**daemon.DEFAULT_POLICY, **changes}))
    return daemon.KeyStore(folder)


def capsule(pk, message_cid, seed=None, recipient="cd" * 32):
    """Seal a seed as a sender does, from the published derivation."""
    ct, shared = crypto.encapsulate(pk)
    key = shake("WWAA-REG0-WRAP", shared + bytes.fromhex(recipient))
    binding = canonical_bytes(
        {"message_cid": message_cid, "recipient_pk_fingerprint": recipient}
    )
    nonce = os.urandom(12)
    wrapped = ChaCha20Poly1305(key).encrypt(nonce, seed or os.urandom(32), binding)
    sealed = {
        "recipient_pk_fingerprint": recipient,
        "kem_ciphertext_b64": b64(ct),
        "wrap_nonce_b64": b64(nonce),
        "wrapped_seed_b64": b64(wrapped),
    }
    return sealed, shared


def open_capsule(store, sealed, message_cid=CID):
    return store.dispatch(
        {"op": "OPEN_CAPSULE", "capsule": sealed, "message_cid": message_cid}
    )


@pytest.fixture
def user(tmp_path):
    folder = tmp_path / "keys"
    public = daemon.init_keys(folder)
    daemon.write_default_policy(folder)
    return folder, public, daemon.KeyStore(folder)


def test_policy_refuses_raw_operations_and_unlisted_objects(user):
    folder, public, store = user
    ct, _ = crypto.encapsulate(public["kem"])
    for bad in (
        b"\x00arbitrary binary",
        b'{"height":1,"purpose":"RECEIPT_MINT"}',
        b'{"purpose":"PROCEDURE_RATIFY"}',
        canonical_bytes(request()) + b" ",
        {**request(), "extra": 1},
        {**request(), "purpose": "OTHER"},
        b"WWAA-PROC-AUTHOR-v5.3\0" + bytes(32),
        b"WWAP-COMMERCE-CLOSE/1.0/COMMAND\0{}",
        {"state": {}, "target": "other"},
        shard(bond_commitment=None),
    ):
        with pytest.raises((PermissionError, ValueError)):
            sign(store, bad)
    with pytest.raises(PermissionError, match="RAW"):
        store.dispatch({"op": "KEM_DECAPSULATE", "ciphertext": b64(ct)})
    message = canonical_bytes(request())
    assert crypto.verify("128f", public["128f"], message, unb64(sign(store, message)))
    assert sign(store, shard())
    assert not (folder / "spending.sqlite").exists()


def test_owner_can_allow_more_kinds(user):
    folder, public, _ = user
    allow = [*daemon.DEFAULT_POLICY["allow"], "COMMERCE_COMMAND"]
    store = set_policy(folder, allow=allow)
    assert sign(store, b"WWAP-COMMERCE-CLOSE/1.0/COMMAND\0{}")
    with pytest.raises(PermissionError):
        sign(store, b"WWAP-COMMERCE-CLOSE/1.0\0{}")
    store = set_policy(folder, allow=["RAW"])
    ct, shared = crypto.encapsulate(public["kem"])
    assert sign(store, b"raw")
    raw = store.dispatch({"op": "KEM_DECAPSULATE", "ciphertext": b64(ct)})
    assert unb64(raw) == shared


@pytest.mark.parametrize(
    "changes",
    [
        {"allow": ["EVERYTHING"]},
        {"allow": "RAW"},
        {"max_spend_total_micro_knc": -1},
        {"max_spend_total_micro_knc": True},
        {"format": "WWAA-SIGNER-POLICY/2"},
        {"limit": 1},
    ],
)
def test_invalid_policy_stops_the_signer(user, changes):
    with pytest.raises(ValueError, match="policy.json"):
        set_policy(user[0], **changes)


def test_spending_is_recorded_before_the_signature_and_never_returned(user, monkeypatch):
    folder, _, _ = user
    store = set_policy(folder, max_spend_total_micro_knc=2 * COST + 5)
    first = request("fund", "1" * 32, {"q": "a"})
    sign(store, first)
    sign(store, first)  # The same bytes after a lost reply count once.

    def crash(*_):
        raise RuntimeError("power lost")

    with monkeypatch.context() as patch:
        patch.setattr(crypto, "sign", crash)
        with pytest.raises(RuntimeError):
            sign(store, request("fund", "2" * 32, {"q": "b"}))
    store = daemon.KeyStore(folder)
    with pytest.raises(PermissionError, match="max_spend_total"):
        sign(store, request("fund", "3" * 32, {"q": "c"}))
    bond = {"bond_stake_micro_knc": 6, "expires_at": 1, "invariant_cid": CID}
    with pytest.raises(PermissionError, match="max_spend_total"):
        sign(store, shard(bond_commitment=bond))
    assert sign(store, shard(bond_commitment={**bond, "bond_stake_micro_knc": 5}))
    with sqlite3.connect(folder / "spending.sqlite") as db:
        assert db.execute("SELECT count(*), sum(amount) FROM spend").fetchone() == (
            3,
            2 * COST + 5,
        )
    store = set_policy(folder, max_spend_per_action_micro_knc=COST - 1)
    with pytest.raises(PermissionError, match="per_action"):
        sign(store, request("fund", "4" * 32, {"q": "d"}))


def test_limits_hold_where_raw_bytes_are_allowed(user):
    store = set_policy(user[0], allow=["RAW"], max_spend_total_micro_knc=COST)
    sign(store, request("fund", "1" * 32))
    assert sign(store, b"raw")
    with pytest.raises(PermissionError, match="max_spend_total"):
        sign(store, request("fund", "2" * 32))


def test_concurrent_spending_stays_inside_the_total(user):
    folder, _, _ = user
    stores = [set_policy(folder, max_spend_total_micro_knc=3 * COST) for _ in range(4)]

    def spend(number):
        try:
            sign(stores[number % 4], request("fund", f"{number:032x}", {"q": "x"}))
        except PermissionError:
            return 0
        return 1

    with ThreadPoolExecutor(4) as pool:
        assert sum(pool.map(spend, range(8))) == 3


def test_challenge_answer_keeps_the_shared_secret_inside(user):
    _, public, store = user
    ct, shared = crypto.encapsulate(public["kem"])
    answer = store.dispatch(
        {
            "op": "ANSWER_CHALLENGE",
            "ciphertext": b64(ct),
            "challenge_id": "c-1",
            "submission_cid": CID,
        }
    )
    nonce = shake("WWAA-REG0-CHALLENGE-v5.3", shared + b"c-1")
    assert unb64(answer) == shake("WWAA-REG0-PROOF", nonce + bytes.fromhex(CID))


def test_procedure_signature_covers_a_manifest_the_signer_saw(user):
    _, public, store = user
    manifest = dict.fromkeys(daemon._PROCEDURE, "x")
    for endorse, tag in ((False, b"AUTHOR"), (True, b"ENDORSE")):
        op = {"op": "SIGN_PROCEDURE", "manifest": manifest, "endorse": endorse}
        cid = bytes.fromhex(digest("WWAA-PROCEDURE-v5.3", manifest))
        signature = unb64(store.dispatch(op))
        message = b"WWAA-PROC-" + tag + b"-v5.3\0" + cid
        assert crypto.verify("128f", public["128f"], message, signature)
    with pytest.raises(PermissionError):
        store.dispatch({**op, "manifest": {"title": "x"}})


def root_sign(folder, obj):
    secret = (folder / "128s.key").read_bytes()
    signature = crypto.sign("128s", secret, canonical_bytes(obj))
    return {**obj, "signature_128s_b64": b64(signature)}


def staged_public(store, token):
    answer = store.dispatch({"op": "PUBLIC_KEYS", "candidate": token})
    return {kind: unb64(value) for kind, value in answer.items()}


def rotate(folder, store, sequence):
    token = store.dispatch({"op": "STAGE_ROTATION"})
    cert = root_sign(folder, certificate(staged_public(store, token), sequence))
    # The new key signs the request that carries its certificate to the node.
    sign(store, {"certificate": cert}, candidate=token)
    assert store.dispatch({"op": "COMMIT_ROTATION", "candidate": token}) is True
    return token, cert


def test_rotation_needs_a_root_signed_certificate_for_the_new_keys(user):
    folder, public, store = user
    token = store.dispatch({"op": "STAGE_ROTATION"})
    commit = {"op": "COMMIT_ROTATION", "candidate": token}
    fresh = staged_public(store, token)
    now = int(time.time())
    good = root_sign(folder, certificate(fresh))
    with pytest.raises(PermissionError, match="has not signed"):
        store.dispatch(commit)
    for cert in (
        root_sign(folder, certificate(public)),
        root_sign(folder, certificate(fresh, revoked=True)),
        root_sign(folder, certificate(fresh, issued_at=now - 20, expires_at=now - 10)),
        {**good, "receipt_cid": "changed"},
        {**good, "signature_128s_b64": b64(bytes(7856))},
        {"claims": compute(public), "signature": b64(bytes(7856))},
        {},
    ):
        with pytest.raises((PermissionError, ValueError)):
            store.dispatch({**commit, "certificate": cert})
        assert store.public["128f"] == public["128f"]
    assert store.dispatch({**commit, "certificate": good}) is True
    assert store.public == fresh
    assert store.dispatch(commit) is True  # A retry after a lost reply.
    assert daemon.KeyStore(folder).public == fresh


def test_certificate_seen_before_a_restart_completes_the_rotation(user):
    folder, _, store = user
    token = store.dispatch({"op": "STAGE_ROTATION"})
    fresh = staged_public(store, token)
    cert = root_sign(folder, certificate(fresh))
    sign(store, {"certificate": cert}, candidate=token)
    store = daemon.KeyStore(folder)
    assert store.dispatch({"op": "COMMIT_ROTATION", "candidate": token}) is True
    assert store.public == fresh


def test_compute_grant_can_authorize_a_rotation(user):
    folder, _, store = user
    token = store.dispatch({"op": "STAGE_ROTATION"})
    claims = compute(staged_public(store, token))
    secret = (folder / "128s.key").read_bytes()
    grant = {
        "claims": claims,
        "signature": b64(crypto.sign("128s", secret, canonical_bytes(claims))),
    }
    commit = {"op": "COMMIT_ROTATION", "candidate": token, "certificate": grant}
    assert store.dispatch(commit) is True


def test_rollback_needs_a_newer_certificate_for_the_old_keys(user):
    folder, public, store = user
    original = b64(bytes(16))
    rotate(folder, store, 2)
    rollback = {"op": "ROLLBACK_ROTATION", "generation": original}
    for cert in (
        root_sign(folder, certificate(public, 2)),
        root_sign(folder, certificate(store.public, 3)),
    ):
        with pytest.raises(PermissionError):
            store.dispatch({**rollback, "certificate": cert})
    cert = root_sign(folder, certificate(public, 3))
    assert store.dispatch({**rollback, "certificate": cert}) is True
    assert store.public == public == daemon.KeyStore(folder).public


def test_messages_sealed_to_earlier_generations_stay_readable(user):
    folder, public, store = user
    sealed = [capsule(public["kem"], CID)]
    tokens = [bytes(16)]
    for sequence in (2, 3):
        token, _ = rotate(folder, store, sequence)
        tokens.append(unb64(token))
        sealed.append(capsule(store.public["kem"], CID))
    pending = store.dispatch({"op": "STAGE_ROTATION"})
    tokens.append(unb64(pending))
    sealed.append(capsule(staged_public(store, pending)["kem"], CID))
    store = daemon.KeyStore(folder)
    for token, (box, shared) in zip(tokens, sealed, strict=True):
        answer = open_capsule(store, box)
        assert unb64(answer["shared_secret"]) == shared
        assert unb64(answer["generation"]) == token
        assert open_capsule(store, box, "ee" * 32) is None  # Another message.
    stranger, _ = capsule(crypto.generate_keypair("kem")[0], CID)
    assert open_capsule(store, stranger) is None

    with pytest.raises(PermissionError, match="superseded"):
        daemon.retire_generation(folder, tokens[2])
    with pytest.raises(PermissionError, match="superseded"):
        daemon.retire_generation(folder, tokens[3])
    daemon.retire_generation(folder, tokens[0])
    daemon.retire_generation(folder, tokens[1])
    assert not (folder / "kem.key").exists() and (folder / "128s.key").exists()
    store = daemon.KeyStore(folder)
    opened = [open_capsule(store, box) is not None for box, _ in sealed]
    assert opened == [False, False, True, True]


def test_a_malformed_request_never_stops_the_signer(user):
    _, _, store = user
    requests = [
        {"op": "ANSWER_CHALLENGE", "ciphertext": b64(bytes(9752))}
        | {"challenge_id": 5, "submission_cid": CID},
        {"op": "OPEN_CAPSULE", "capsule": [], "message_cid": 1},
        {"op": ["SIGN_128F"], "message": 1},
        {"op": "SIGN_PROCEDURE", "manifest": None, "endorse": None},
        {"candidate": None, "op": "COMMIT_ROTATION"},
    ]
    for body in requests:
        left, right = socket.socketpair()
        with ThreadPoolExecutor(1) as pool, left, right:
            left.settimeout(20)
            right.settimeout(20)
            done = pool.submit(daemon.handle, right, store)
            rpc.send(left, body)
            assert rpc.receive(left) == {"error": "REJECTED"}
            done.result()


def test_policy_file_is_private_and_not_overwritten(user):
    folder, _, _ = user
    before = (folder / "policy.json").read_bytes()
    with pytest.raises(FileExistsError):
        daemon.write_default_policy(folder)
    assert strict_loads(before) == daemon.DEFAULT_POLICY
    (folder / "policy.json").chmod(0o644)
    with pytest.raises(PermissionError):
        daemon.KeyStore(folder)


def test_field_sets_follow_the_published_request_schemas():
    from register_0_client import schemas

    def fields(model, *extra):
        names = {f.alias or name for name, f in model.model_fields.items()}
        optional = {
            f.alias or name for name, f in model.model_fields.items() if not f.is_required()
        }
        signatures = {"signature_128f_b64", "signature_128s_b64"}
        return names - optional - signatures | set(extra), optional - signatures

    for kind, model, *extra in (
        ("REG0_CHALLENGE_REQUEST", schemas.ChallengeRequest),
        ("REG0_SUBMISSION", schemas.Submission),
        ("REG0_DELEGATION", schemas.Delegation),
        ("SALON_MESSAGE", schemas.Shard),
        ("BOND_CLAIM", schemas.Claim, "purpose"),
        ("BOND_CONCEDE", schemas.Concession, "purpose"),
        ("PROCEDURE_RATIFY", schemas.Adoption, "purpose"),
    ):
        required, optional = fields(model, *extra)
        assert daemon.ACTIONS[kind] == required, kind
        assert daemon._OPTIONAL.get(kind, set()) == optional, kind
    assert daemon._PROCEDURE == fields(schemas.Procedure)[0]
    assert daemon.GRANTS["REG0_CERTIFICATE"] == fields(schemas.Certificate)[0]
    assert daemon.GRANTS["REG0_PROBE"] == fields(schemas.Probe)[0]
