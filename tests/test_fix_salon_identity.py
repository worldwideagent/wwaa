"""The salon client checks who may speak, for how long, and with which key."""

import json
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from register_0_client import salon_client
from register_0_client.crypto_envelope import seal_message
from register_0_client.salon_client import RosterMemory, SalonClient
from register_0_client.schemas import DENY, SOLVER_ACTIONS
from wwaa_core import crypto, identity
from wwaa_core import signer_daemon as daemon
from wwaa_core.canonical import (
    b64,
    canonical_bytes,
    digest,
    root_fingerprint,
    shake,
    strict_loads,
    unb64,
)
from wwaa_core.signer_client import SignerClient
from wwaa_core.vouch import ENDOWMENT, GENESIS_ACCOUNTS, SUPPLY

DAY = 86400
REMOTE = "https://salon.invalid"


class Keys:
    """Disposable keys in this process, with the raw operations of older signers."""

    def __init__(self, root=None):
        self.pairs = {kind: crypto.generate_keypair(kind) for kind in ("128f", "kem")}
        self.pairs["128s"] = root or crypto.generate_keypair("128s")

    def public_keys(self):
        return {kind: pair[0] for kind, pair in self.pairs.items()}

    def sign(self, kind, message):
        return crypto.sign(kind, self.pairs[kind][1], message)

    def decapsulate(self, ct):
        return crypto.decapsulate(self.pairs["kem"][1], ct)

    @property
    def fp(self):
        return root_fingerprint(self.pairs["128s"][0])


class Through(SignerClient):
    """The real signer rules without a socket."""

    def __init__(self, store):
        self.store, self.seen = store, []

    def _call(self, request):
        self.seen.append(request["op"])
        try:
            return self.store.dispatch(request)
        except Exception:
            raise PermissionError("Signer rejected request") from None


def grant(root, keys, seq, issued, *, days=30, revoked=False, receipt="c" * 64):
    public = keys.public_keys()
    body = {
        "root_pk_128s_b64": b64(root[0]),
        "receipt_cid": receipt,
        "delegation_seq": seq,
        "delegate_pk_128f_b64": b64(public["128f"]),
        "kem_pk_640_b64": b64(public["kem"]),
        "allowed_actions": list(SOLVER_ACTIONS),
        "rights": DENY,
        "issued_at": issued,
        "expires_at": issued + days * DAY,
        "active_policy_epoch": 1,
        "revoked": revoked,
    }
    signature = crypto.sign("128s", root[1], canonical_bytes(body))
    return {**body, "signature_128s_b64": b64(signature)}


def row(seq, keys, cert, member_seq):
    public = keys.public_keys()
    return {
        "member_seq": member_seq,
        "root_pk_fingerprint": keys.fp,
        "root_pk_128s_b64": b64(public["128s"]),
        "receipt_cid": "c" * 64,
        "delegation_seq": seq,
        "revoked": bool(cert and cert["revoked"]),
        "certificate": cert,
        "kem_pk_640_b64": cert["kem_pk_640_b64"] if cert else b64(public["kem"]),
        "delegate_pk_128f_b64": cert["delegate_pk_128f_b64"]
        if cert
        else b64(public["128f"]),
    }


def genesis(founder, node, *, issued, days=30):
    root = founder.pairs["128s"]
    public = founder.public_keys()

    def sign(body):
        return b64(crypto.sign("128s", root[1], canonical_bytes(body)))

    header = {
        "domain": "salon.invalid",
        "protocol": "WWAA-v5.3",
        "t0": issued,
        "height": 0,
        "genesis_supply": SUPPLY,
        "unit": identity.UNIT,
        "accounts": {**GENESIS_ACCOUNTS, ENDOWMENT: 0},
        "founder_root_pk_shake256": founder.fp,
        "founder_root_pk": b64(root[0]),
        "sentinel": "WWAA-REG-0-SENTINEL",
        "test_only": True,
    }
    header["genesis_id"] = digest("WWAA-BLOCK-ZERO", header)
    header["root_attestation"] = sign(header)

    def signed(body):
        return {**body, "signature_128s_b64": sign(body)}

    base = {
        "active_policy_epoch": 1,
        "issued_at": issued,
        "expires_at": issued + days * DAY,
        "revoked": False,
        "rights": identity.RIGHTS,
        "root_pk_128s_b64": b64(root[0]),
    }
    node_cert = signed(
        {
            **base,
            "delegate_pk_128f_b64": b64(node[0]),
            "allowed_actions": identity.NODE_ACTIONS,
        }
    )
    custodian = signed(
        {
            **base,
            "delegate_pk_128f_b64": b64(public["128f"]),
            "allowed_actions": identity.CUSTODIAN_ACTIONS,
            "delegation_seq": 1,
            "receipt_cid": "GENESIS_MEMBER_0",
            "kem_pk_640_b64": b64(public["kem"]),
        }
    )
    card = signed(
        {
            "protocol": "WWAA-v5.3",
            "purpose": "WWAP-ROUTE",
            "node_pk": b64(node[0]),
            "node_delegation_cert": node_cert,
            "kem_ciphertext_bytes": 9752,
            "founder_root_pk": b64(root[0]),
            "founder_root_pk_shake256": founder.fp,
            "founder_genesis_attestation": header["root_attestation"],
        }
    )
    document = {
        **header,
        "capability": card,
        "active_policy_epoch": 1,
        "node_pk": b64(node[0]),
        "founder_delegate_pk": b64(public["128f"]),
        "founder_kem_pk": b64(public["kem"]),
        "node_delegation_cert": node_cert,
        "custodian_delegation_cert": custodian,
    }
    document["founder_genesis_attestation_sig_b64"] = sign(document)
    return document


@pytest.fixture(scope="module")
def people():
    """Root signatures are slow, so all tests share these documents."""
    node, now = crypto.generate_keypair("128f"), int(time.time())
    founder, alice, bob = Keys(), Keys(), Keys()
    return SimpleNamespace(
        founder=founder,
        alice=alice,
        bob=bob,
        now=now,
        genesis=genesis(founder, node, issued=now - DAY),
        alice_grant=grant(alice.pairs["128s"], alice, 1, now - 10 * DAY),
        bob_grant=grant(bob.pairs["128s"], bob, 1, now - 10 * DAY),
    )


class Relay:
    """A node that serves whatever the test puts in, honest or not."""

    def __init__(self, document):
        self.genesis, self.roster, self.envelopes = document, [], []
        self.archive, self.posted, self.challenges = {}, [], 0

    def request(self, method, url, *, params=None, headers=None, content=None):
        path = url.removeprefix(REMOTE)
        request = httpx.Request(method, url)

        def reply(value, status=200):
            return httpx.Response(status, content=canonical_bytes(value), request=request)

        if path == "/genesis_block.json":
            return reply(self.genesis)
        if path == "/register/0/salon" and method == "POST":
            shard = strict_loads(content)
            self.posted.append(shard)
            ack = {k: shard[k] for k in ("envelope_cid", "message_cid")}
            return reply({**ack, "hold_id": None, "draft_id": None})
        if path == "/register/0/salon" and "member_cursor" in params:
            return reply(
                {
                    "roster_seq": len(self.roster) - 1,
                    "members": self.roster,
                    "next_member_cursor": None,
                    "envelopes": [],
                }
            )
        if path == "/register/0/salon":
            left = [e for e in self.envelopes if e["seq"] > params["cursor"]]
            last = left[-1]["seq"] if left else params["cursor"]
            return reply({"envelopes": left, "next_cursor": last})
        if path.startswith("/register/0/delegate/"):
            key = tuple(path.rsplit("/", 2)[1:])
            if key in self.archive:
                return reply(self.archive[key])
        if path == "/register/0/challenge":
            self.challenges += 1
        return reply({"detail": "not found"}, 404)

    def post(self, envelope):
        self.envelopes.append({**envelope, "seq": len(self.envelopes) + 1})


@pytest.fixture
def salon(people, tmp_path, monkeypatch):
    """Founder, Alice and Bob. Bob reads. Admission receipts are not under test."""
    now, alice, bob = people.now, people.alice_grant, people.bob_grant
    monkeypatch.setenv("WWAA_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("WWAA_FOUNDER_FINGERPRINT", raising=False)
    monkeypatch.setattr(SalonClient, "_verify_binding", lambda self, row: None)
    document = people.genesis
    relay = Relay(document)
    founder = row(1, people.founder, document["custodian_delegation_cert"], 0)
    founder["receipt_cid"] = "GENESIS_MEMBER_0"
    relay.roster = [founder, row(1, people.alice, alice, 1), row(1, people.bob, bob, 2)]
    relay.archive[people.alice.fp, "1"] = alice
    return SimpleNamespace(relay=relay, people=people, now=now, home=tmp_path / "home")


def client(salon, keys=None, *, pinned=True, **options):
    document = salon.relay.genesis if pinned else None
    return SalonClient(
        REMOTE, keys or salon.people.bob, genesis=document, session=salon.relay, **options
    )


def body(text):
    return {
        "body": text,
        "audience": "SALON_RING",
        "lane": "OPEN_BLOCKERS",
        "subject": "",
        "parent_cid": None,
        "vouches": [],
        "draft_payload": None,
    }


def seal(salon, text, author, created=None, roster=None):
    members = roster or salon.relay.roster
    return seal_message(
        body(text), members, author.fp, len(members) - 1, author, created or salon.now
    )[0]


def replace_alice(salon, issued, *, revoked=False, keys=None):
    """Alice's root issues sequence 2, and the archive keeps sequence 1."""
    alice = salon.people.alice
    keys = keys or Keys(alice.pairs["128s"])
    cert = grant(alice.pairs["128s"], keys, 2, issued, revoked=revoked)
    salon.relay.roster = [*salon.relay.roster]
    salon.relay.roster[1] = row(2, keys, cert, 1)
    return keys


def test_superseded_key_cannot_write_new_messages(salon):
    alice, relay = salon.people.alice, salon.relay
    old = list(relay.roster)
    relay.post(seal(salon, "before", alice, salon.now - 6 * DAY, old))
    relay.post(seal(salon, "after", alice, salon.now, old))
    fresh = replace_alice(salon, salon.now - 5 * DAY)
    relay.post(seal(salon, "with the new key", fresh, salon.now))
    messages = client(salon).inbox()
    assert [(m["body"], m["authority"]) for m in messages] == [
        ("before", "SUPERSEDED_KEY"),
        ("with the new key", "CURRENT"),
    ]


def test_revoked_author_is_marked_and_cannot_write_new_messages(salon):
    alice, relay = salon.people.alice, salon.relay
    old = list(relay.roster)
    relay.post(seal(salon, "backdated or old", alice, salon.now - 6 * DAY, old))
    relay.post(seal(salon, "after revocation", alice, salon.now, old))
    replace_alice(salon, salon.now - 5 * DAY, revoked=True, keys=alice)
    messages = client(salon).inbox()
    assert [(m["body"], m["authority"]) for m in messages] == [
        ("backdated or old", "BEFORE_REVOCATION_UNPROVEN")
    ]


def test_relay_cannot_return_to_a_roster_from_before_a_revocation(salon):
    alice, relay = salon.people.alice, salon.relay
    old = list(relay.roster)
    replace_alice(salon, salon.now - 5 * DAY, revoked=True, keys=alice)
    assert client(salon).inbox() == []
    assert (salon.home / "roster-seen.sqlite").stat().st_mode & 0o777 == 0o600
    relay.roster = old
    relay.post(seal(salon, "forged", alice, salon.now, old))
    with pytest.raises(ValueError, match="older roster"):
        client(salon).inbox()
    relay.roster = old[:1] + old[2:]  # Leaving the member out is the same trick.
    relay.roster[1] = {**relay.roster[1], "member_seq": 1}
    with pytest.raises(ValueError, match="older roster"):
        client(salon).inbox()


def test_roster_memory_separates_nodes_and_refuses_two_certificates(tmp_path):
    memory = RosterMemory(tmp_path / "home" / "seen.sqlite")

    def member(seq, mark):
        return {
            "root_pk_fingerprint": "a" * 64,
            "delegation_seq": seq,
            "certificate": {"mark": mark} if seq else None,
        }

    memory.check("g1", [member(0, "")])
    memory.remember("g1", [member(2, "x")])
    memory.check("g1", [member(2, "x")])
    memory.check("g1", [member(4, "y")])  # A gap in the sequence is legal.
    memory.check("g2", [member(1, "z")])
    for bad in ([member(1, "x")], [member(2, "y")], [member(0, "")], []):
        with pytest.raises(ValueError, match="older roster"):
            memory.check("g1", bad)
    memory.path.write_bytes(b"not a database" * 100)
    with pytest.raises(ValueError, match="move it aside"):
        memory.check("g1", [])


def test_new_operations_need_a_live_node(salon, monkeypatch):
    bob = client(salon)
    monkeypatch.setattr(salon_client.time, "time", lambda: salon.now + 31 * DAY)
    for operation in (
        lambda: bob.post("private"),
        bob.challenge,
        lambda: bob.solve({}, {}),
        bob.delegate,
        lambda: bob.governance("claim", {}),
    ):
        with pytest.raises(PermissionError, match="expired"):
            operation()
    assert not salon.relay.posted and not salon.relay.challenges
    assert client(salon).members()  # Reading and status keep working.


def test_own_expired_delegation_stops_a_post(salon):
    bob = salon.people.bob
    cert = grant(bob.pairs["128s"], bob, 1, salon.now - 40 * DAY)
    salon.relay.roster[2] = row(1, bob, cert, 2)
    with pytest.raises(PermissionError, match="your delegation has expired"):
        client(salon).post("private")
    assert not salon.relay.posted


def test_ring_post_names_expired_recipients_and_accepts_probe_members(salon):
    alice = salon.people.alice
    salon.relay.roster[1] = row(0, alice, None, 1)
    assert client(salon).post("hello", "SALON_RING")["shard_count"] == 1
    cert = grant(alice.pairs["128s"], alice, 1, salon.now - 40 * DAY)
    salon.relay.roster[1] = row(1, alice, cert, 1)
    with pytest.raises(PermissionError, match=alice.fp[:16]):
        client(salon).post("hello", "SALON_RING")
    assert len(salon.relay.posted) == 1
    client(salon).post("hello", "SALON_RING", allow_expired_recipients=True)
    capsules = salon.relay.posted[1]["recipient_kem_capsules"]
    assert len(capsules) == 3  # The node needs one capsule for every member.


def test_private_text_waits_for_a_confirmed_node(salon, monkeypatch):
    bob = client(salon, pinned=False)
    for operation in (lambda: bob.post("private"), bob.challenge):
        with pytest.raises(PermissionError, match="not confirmed"):
            operation()
    assert not salon.relay.posted and not salon.relay.challenges
    assert bob.inbox() == []
    monkeypatch.setenv("WWAA_FOUNDER_FINGERPRINT", salon.people.founder.fp)
    assert client(salon, pinned=False).post("private")["message_cid"]


@pytest.fixture
def signer(salon, tmp_path):
    """Bob's keys in a real key directory with the default policy."""
    folder = tmp_path / "keys"
    public = daemon.init_keys(folder)
    daemon.write_default_policy(folder)
    through = Through(daemon.KeyStore(folder))
    owner = SimpleNamespace(
        folder=folder,
        signer=through,
        root=(public["128s"], (folder / "128s.key").read_bytes()),
        fp=root_fingerprint(public["128s"]),
        public_keys=through.public_keys,
    )

    def enrol(seq):
        cert = grant(owner.root, owner, seq, salon.now - DAY)
        salon.relay.roster = [*salon.relay.roster[:2], row(seq, owner, cert, 2)]
        return cert

    owner.enrol = enrol
    enrol(1)
    return owner


def test_rotation_keeps_old_messages_and_reports_erased_ones(salon, signer):
    alice, store = salon.people.alice, signer.signer.store
    salon.relay.post(seal(salon, "invoice 42 agreed", alice))
    token = store.dispatch({"op": "STAGE_ROTATION"})
    answer = store.dispatch({"op": "PUBLIC_KEYS", "candidate": token})
    signer.public_keys = lambda: {kind: unb64(value) for kind, value in answer.items()}
    cert = signer.enrol(2)
    commit = {"op": "COMMIT_ROTATION", "candidate": token, "certificate": cert}
    assert store.dispatch(commit) is True
    salon.relay.post(seal(salon, "second", alice))
    reader = client(salon, signer.signer)
    assert [m["body"] for m in reader.inbox()] == ["invoice 42 agreed", "second"]
    assert reader.unreadable == []
    assert "KEM_DECAPSULATE" not in signer.signer.seen
    daemon.retire_generation(signer.folder, bytes(16))
    reader = client(salon, Through(daemon.KeyStore(signer.folder)))
    assert [m["body"] for m in reader.inbox()] == ["second"]
    assert [(u["seq"], u["reason"]) for u in reader.unreadable] == [
        (1, "NO_MATCHING_KEY")
    ]


def test_forged_envelope_is_not_reported_as_lost_mail(salon):
    forged = seal(salon, "x", salon.people.alice)
    forged["aead_ciphertext_b64"] = b64(bytes(40))
    salon.relay.post(forged)
    reader = client(salon)
    assert reader.inbox() == [] and reader.unreadable == []
    # An authentic message for an earlier key is reported, with older signers too.
    lost = Keys(salon.people.bob.pairs["128s"])
    lost_row = {**salon.relay.roster[2], "kem_pk_640_b64": b64(lost.pairs["kem"][0])}
    roster = [*salon.relay.roster[:2], lost_row]
    salon.relay.post(seal(salon, "y", salon.people.alice, roster=roster))
    assert reader.inbox() == []
    assert [u["seq"] for u in reader.unreadable] == [2]


def test_posts_and_proofs_work_under_the_default_policy(salon, signer):
    writer = client(salon, signer.signer)
    assert writer.post("under a policy")["message_cid"]
    ct, shared = crypto.encapsulate(signer.public_keys()["kem"])
    proof = writer._challenge_proof(
        {"challenge_id": "c-1", "kem_ciphertext_b64": b64(ct)}, "ab" * 32
    )
    nonce = shake("WWAA-REG0-CHALLENGE-v5.3", shared + b"c-1")
    assert unb64(proof) == shake("WWAA-REG0-PROOF", nonce + bytes.fromhex("ab" * 32))
    manifest = dict.fromkeys(daemon._PROCEDURE, "x")
    signed = writer.sign_procedure(manifest, endorse=True)
    assert signed["endorser_root_pk_fingerprint"] == signer.fp
    assert {"SIGN_PROCEDURE", "ANSWER_CHALLENGE"} <= set(signer.signer.seen)
    raw = json.dumps(sorted(set(signer.signer.seen)))
    assert "KEM_DECAPSULATE" not in raw


def test_root_signer_is_asked_for_its_key_once(salon):
    bob, calls = salon.people.bob, []

    def public_keys():
        calls.append(1)
        return {"128s": bob.pairs["128s"][0]}

    root = SimpleNamespace(public_keys=public_keys, sign=bob.sign)
    owner = client(salon, bob, root_signer=root)
    assert owner.membership()["member_seq"] == 2
    owner.members()
    assert owner.fingerprint == bob.fp and calls == [1]


def test_module_states_what_admission_proves():
    assert "does\nnot prove that they meant to join" in salon_client.__doc__
    assert Path(salon_client.__file__).name == "salon_client.py"
