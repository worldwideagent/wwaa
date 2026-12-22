"""Local cross-authority traces with real clients and synthetic transport.

Only the six named subsets run here. No live rail, external archival service,
replicated coordinator, autonomous discovery, or remote worker is involved.
"""

import sqlite3
from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace

import httpx
import pytest
from commerce_schedule import World, rows
from test_protocol_invariants import TestSigner

from wwaa_client import cli, receipts, worker
from wwaa_client.remote import Remote
from wwaa_core import crypto, identity, spec_network
from wwaa_core.active_state import WorkerLease
from wwaa_core.canonical import (
    b64,
    canonical_bytes,
    digest,
    root_fingerprint,
    strict_loads,
)
from wwaa_core.commerce import Owner, OwnerJournal, Refused
from wwaa_core.ledger import Ledger
from wwaa_core.vouch import ENDOWMENT, GENESIS_ACCOUNTS, Q64, SUPPLY

ORIGIN = "https://reader.invalid"
START = 1_900_000_000


@pytest.fixture(scope="module")
def epochs():
    """Two ordinary local issuance epochs under the same disposable test root."""
    founder = TestSigner()
    root = founder.public_keys()["128s"]
    header = {
        "domain": "reader.invalid",
        "protocol": "WWAA-v5.3",
        "t0": START,
        "height": 0,
        "genesis_supply": SUPPLY,
        "unit": identity.UNIT,
        "accounts": {**GENESIS_ACCOUNTS, ENDOWMENT: 0},
        "founder_root_pk_shake256": root_fingerprint(root),
        "founder_root_pk": b64(root),
        "sentinel": "WWAA-REG-0-SENTINEL",
        "test_only": True,
    }

    def sign(body):
        return b64(founder.sign("128s", canonical_bytes(body)))

    def signed(body):
        return dict(body, signature_128s_b64=sign(body))

    header["genesis_id"] = digest("WWAA-BLOCK-ZERO", header)
    header["root_attestation"] = sign(header)
    custodian = b64(founder.public_keys()["128f"])
    kem = b64(crypto.generate_keypair("kem")[0])
    issued = {}
    for epoch in (1, 2):
        signer = TestSigner()
        key = b64(signer.public_keys()["128f"])
        grant = {
            "active_policy_epoch": epoch,
            "issued_at": START + (epoch - 1) * 100,
            "expires_at": START + epoch * 100,
            "revoked": False,
            "rights": identity.RIGHTS,
            "root_pk_128s_b64": b64(root),
        }
        node = signed(
            dict(grant, delegate_pk_128f_b64=key, allowed_actions=identity.NODE_ACTIONS)
        )
        service = signed(
            dict(
                grant,
                delegate_pk_128f_b64=custodian,
                allowed_actions=identity.CUSTODIAN_ACTIONS,
                delegation_seq=epoch,
                receipt_cid="GENESIS_MEMBER_0",
                kem_pk_640_b64=kem,
            )
        )
        card = signed(
            {
                "protocol": header["protocol"],
                "purpose": "WWAP-ROUTE",
                "node_pk": key,
                "node_delegation_cert": node,
                "kem_ciphertext_bytes": 9752,
                "founder_root_pk": b64(root),
                "founder_root_pk_shake256": root_fingerprint(root),
                "founder_genesis_attestation": header["root_attestation"],
            }
        )
        document = dict(
            header,
            capability=card,
            active_policy_epoch=epoch,
            node_pk=key,
            founder_delegate_pk=custodian,
            founder_kem_pk=kem,
            node_delegation_cert=node,
            custodian_delegation_cert=service,
        )
        document["founder_genesis_attestation_sig_b64"] = sign(document)
        issued[epoch] = (document, signer)
    return issued


@pytest.fixture
def site(epochs, monkeypatch, tmp_path):
    """Local transport responses with a file-backed, independently readable ledger."""
    origin = epochs[1][0]
    clock = SimpleNamespace(time=lambda: node.now(), monotonic=lambda: 0)
    node = SimpleNamespace(
        epoch=1,
        now=lambda: START + 10,
        genesis=origin,
        requests=[],
        responses={},
        offline=set(),
    )
    monkeypatch.setattr(worker, "time", clock)
    monkeypatch.setattr(spec_network, "time", clock)
    monkeypatch.setenv("WWAA_FOUNDER_FINGERPRINT", origin["founder_root_pk_shake256"])
    monkeypatch.setenv("WWAA_HOME", str(tmp_path))
    node.sign = lambda body, purpose: b64(
        epochs[node.epoch][1].sign("128f", canonical_bytes(dict(body, purpose=purpose)))
    )

    def serve(request):
        path = request.url.path
        node.requests.append((str(request.url), request.method))
        if path in node.offline:
            return httpx.Response(503)
        if path == "/genesis_block.json":
            value = epochs[node.epoch][0]
        elif path.startswith("/api/identity/"):
            value = epochs[int(path.rsplit("/", 1)[1])][0]
        elif path in node.responses:
            value = node.responses[path]
            if callable(value):
                value = value(request)
        elif path.startswith("/api/receipts/"):
            value = node.ledger.receipt(path.rsplit("/", 1)[1])
        else:
            pytest.fail("unexpected client operation " + path)
        return httpx.Response(200, json=value) if value else httpx.Response(404)

    client = httpx.Client
    monkeypatch.setattr(
        httpx, "Client", lambda **kw: client(transport=httpx.MockTransport(serve), **kw)
    )
    with closing(sqlite3.connect(tmp_path / "journal.db")) as node.conn:
        node.tx = lambda: node.conn
        node.ledger = Ledger(node)
        yield node


def issue(path, signer, origin=ORIGIN):
    worker.authorize(
        path,
        signer,
        signer,
        origin=origin,
        duration=180,
        budget_micro_knc=10_000_000,
        bond_micro_knc=0,
    )
    return worker.credentials(path, signer, origin)


def append(site, body, kind="SPEC_CONSULTATION", public=True):
    with site.tx() as conn:
        return site.ledger.append(conn, kind, body, public=public)


def test_cmp_route_001_endpoint_change_requires_a_fresh_scoped_grant(site, tmp_path):
    user = TestSigner()
    selected = ORIGIN + ":8443"
    path = tmp_path / "user.json"
    issue(path, user)
    calls = []
    site.responses["/api/spec-ask"] = lambda req: (
        calls.append((str(req.url), req.read())) or {"settlement_mode": "ABSTAINED"}
    )

    def send(origin, signer):
        cert = worker.credentials(path, signer, origin)
        envelope = spec_network.signed_request(cert, signer, "fund", {"q": "public"})
        with Remote(origin) as client:
            client.call("/api/spec-ask", envelope)

    send(ORIGIN, user)
    before = list(site.requests)
    with pytest.raises(PermissionError):
        send(selected, user)
    with pytest.raises(PermissionError):
        send(ORIGIN, TestSigner())
    assert site.requests == before
    assert len(calls) == 1
    issue(path, user, selected)
    send(selected, user)
    assert [url for url, _ in calls] == [
        ORIGIN + "/api/spec-ask",
        selected + "/api/spec-ask",
    ]


def test_cmp_identity_001_rotation_keeps_history_separate_from_authority(
    site, epochs, tmp_path
):
    signer = TestSigner()
    path = tmp_path / "cert.json"
    grant = issue(path, signer)
    original = append(site, {"epoch": 1}, kind="HISTORY")
    envelope = spec_network.signed_request(grant, signer, "fund", {"q": "public"})
    assert spec_network.verify_request(
        envelope, site.now(), {"fund"}, site.genesis, ORIGIN
    )
    site.now = lambda: START + 100
    with pytest.raises(ValueError, match="delegation"):
        worker.credentials(path, signer, ORIGIN)
    site.epoch = 2
    site.genesis = epochs[2][0]
    with pytest.raises(ValueError, match="epoch"):
        worker.credentials(path, signer, ORIGIN)
    with Remote(ORIGIN) as remote:
        restored = receipts.export(remote, original["receipt_id"])
        assert restored == original
    new = issue(path, signer)
    assert new["claims"]["audience"]["policy_epoch"] == 2
    current = spec_network.signed_request(new, signer, "fund", {"q": "public"})
    assert spec_network.verify_request(
        current, site.now(), {"fund"}, site.genesis, ORIGIN
    )
    assert site.conn.execute("SELECT count(*) FROM omni_blocks").fetchone() == (2,)


def test_cmp_exit_001_public_export_preserves_only_the_authorized_view(site, tmp_path):
    opening = append(site, {"private": "resident"}, kind="HISTORY", public=False)
    cid = opening["receipt_id"]
    path = tmp_path / "copy.json"
    route = "/api/receipts/" + cid
    with Remote(ORIGIN) as remote:
        summary = receipts.export(remote, cid, path)
        redacted = path.read_bytes()
        assert b"resident" not in redacted and b'"salt"' not in redacted
        assert summary["scope"] == "signed_block_inclusion"
        assert summary["payload_disclosed"] is False
        assert summary["block_hash"] == opening["block_hash"]
        assert not summary["checkpoint_matched"]
        with pytest.raises(ValueError, match="checkpoint"):
            receipts.export(remote, cid, path, expected_block_hash="0" * 64)
        assert path.read_bytes() == redacted
        site.offline.add(route)
        with pytest.raises(httpx.HTTPStatusError):
            receipts.export(remote, cid, path)
        site.offline.clear()
        site.responses[route] = opening
        receipts.verify_portable(remote, opening)
        with pytest.raises(PermissionError):
            receipts.export(remote, cid, path)
        assert path.read_bytes() == redacted
        site.responses.clear()
        summary = receipts.export(
            remote, cid, path, expected_block_hash=opening["block_hash"]
        )
        assert summary["checkpoint_matched"]
        assert path.read_bytes() == redacted
        assert receipts.read_json(path) == site.ledger.receipt(cid)


def test_signed_consultation_distinguishes_refund_from_observation(site, tmp_path):
    job = "1" * 64
    authority = "2" * 64
    route = "/api/compute/results/" + job
    record = {
        "job_id": job,
        "funding_authority_cid": authority,
        "origin": ORIGIN,
        "genesis_id": site.genesis["genesis_id"],
        "cost_micro_knc": spec_network.COST,
    }
    receipts.write_json(tmp_path / "funded" / (job + ".json"), record)
    refund = {
        "job_id": job,
        "funding_commitment": spec_network.funding_commitment(job, authority),
        "decision": "INDETERMINATE",
        "settlement_mode": "QUORUM_FAILED_REFUNDED",
        "charged_micro_knc": 0,
    }
    with Remote(ORIGIN) as remote:
        site.responses[route] = {"status": "REFUNDED", "receipt": None}
        assert cli._funded_status(remote, tmp_path, job)["status"] == "UNCONFIRMED"
        for bad in [
            dict(refund, charged_micro_knc=False),
            dict(refund, job_id="3" * 64),
            dict(refund, funding_commitment="4" * 64),
            dict(refund, decision="VERIFIED"),
        ]:
            site.responses[route] = {"status": "REFUNDED", "receipt": append(site, bad)}
            with pytest.raises(ValueError, match="unrelated consultation"):
                cli._funded_status(remote, tmp_path, job)
        receipt = append(site, refund)
        site.responses[route] = {"status": "REFUNDED", "receipt": receipt}
        assert cli._funded_status(remote, tmp_path, job) == {
            "job_id": job,
            "status": "REFUNDED",
            "receipt_id": receipt["receipt_id"],
            "verified": True,
        }
        with pytest.raises(ValueError, match="unrelated consultation"):
            receipts.verify_funded(remote, receipt, record, "SETTLED")


def test_cmp_compute_001_reassigned_unit_requires_own_commitment_and_payout(
    site, tmp_path
):
    signer = TestSigner()
    path = tmp_path / "grant.json"
    grant = issue(path, signer)
    root = grant["claims"]["root_fp"]
    job = "f" * 48
    task = {
        "candidates": [
            {"procedure_id": "p1", "answer": "Public", "score": 2, "cited_pages": [1]}
        ]
    }
    seats = [{"slot": n, "commitment": f"{n:064x}"} for n in range(7)]
    lease = {
        "lease_id": "1" * 48,
        "job_id": job,
        "worker": root,
        "task": task,
        "task_cid": digest("WWAA-CITATION-TASK-v5.3", task),
        "commitments": seats,
        "slot": 7,
    }
    committed, opened = {}, []
    results = "/api/compute/results/" + job

    def accept(request):
        envelope = strict_loads(request.content)
        message = envelope["request"]
        body = message["payload"]
        token = body["lease_id"]
        if message["action"] == "commit":
            committed[token] = body["commitment"]
            if len(committed) == 1:
                return {"status": "REVEAL", "commitments": seats}
            return {
                "status": "REVEAL",
                "commitments": [*seats, {"slot": 7, "commitment": committed[token]}],
            }
        assert message["action"] == "reveal"
        assert body["result"]["answer"] == "Public"
        opened.append(token)
        return {"status": "RECEIVED", "job_id": job}

    site.responses["/api/compute/leases"] = lease
    site.responses["/api/compute/submit"] = accept
    with pytest.raises(ValueError, match="commitment"):
        spec_network.worker_once(ORIGIN, grant, signer)
    assert opened == []
    lease["lease_id"] = "2" * 48
    ack = spec_network.worker_once(ORIGIN, grant, signer)
    assert opened == ["2" * 48]
    assert ack["local_commitment"] == committed["2" * 48]
    settlement = {
        "job_id": job,
        "decision": "VERIFIED",
        "winners": [root, *[str(i) for i in range(7)]],
        "evidence": [
            {
                "worker": root,
                "commitment": committed["2" * 48],
                "verdict": "VALID",
                "payout_shares": 950000,
                "payout_micro_knc": 950000,
            }
        ],
        "postings": [
            {
                "hold_id": "compute:" + job,
                "paid_shares": 8000000,
                "index_q64": str(Q64),
                "deltas": {"acct:" + root: 950000, "pool": -950000},
            }
        ],
    }
    receipt = append(site, settlement)
    site.responses[results] = {"status": "SETTLED", "receipt": receipt}
    with Remote(ORIGIN) as client:

        def payout(token, anchor=grant["claims"]["audience"]["genesis_id"]):
            return worker.lookup_result(
                client, job, root, committed[token * 48], expected_genesis_id=anchor
            )

        verified = payout("2")
        assert verified["payout_shares"] == verified["payout_micro_knc"] == 950000
        with pytest.raises(ValueError, match="genesis"):
            payout("2", "0" * 64)
        with pytest.raises(ValueError, match="commitment"):
            payout("1")
        site.responses[results]["receipt"] = append(site, settlement, kind="NOTICE")
        with pytest.raises(ValueError, match="consultation"):
            payout("2")
        site.responses[results]["receipt"] = receipt
        assert payout("2") == verified
    assert opened == ["2" * 48]


def test_cmp_client_001_resolve_offline_use_before_transfer(tmp_path):
    world = World(tmp_path)
    slot = Owner("child", "OTHER", "delegated", parent="A-PAYMENT")
    world.p = replace(world.p, owners=(*world.p.owners, slot))
    command, close = world.wait_payment()
    old = world.owner(3)
    copy = tmp_path / "old.db"
    with (
        closing(sqlite3.connect(old.path)) as db,
        closing(sqlite3.connect(copy)) as replica,
    ):
        db.backup(replica)
    key = bytes(32)
    saved = world.b.export(key)
    used = old.process(world.p, command, 4)
    world.send(2, close)
    assert world.attempt("B", 0) == "REFUSED"
    restored = OwnerJournal(
        copy, slot, world.sign(slot.issuer), world.verify, lambda _: False
    )
    with pytest.raises(Refused):
        restored.process(world.p, command, 6)
    importer = world.broker()
    with pytest.raises(Refused):
        importer.resume(saved, key)
    world.b.receive("A", used)
    assert world.attempt("B", 0) == "REFUSED"
    assert world.b.remaining == 92
    undo = world.close(refund=0)
    world.send(3, undo, 7)
    assert old.process(world.p, command, 8) == used
    world.b.receive("A", used)
    assert rows(old.path, "SELECT action, units FROM business ORDER BY rowid") == [
        ("EXECUTE", 8),
        ("REVERSE", 0),
    ]
    with pytest.raises(Refused):
        world.replace(importer)
    importer.resume(world.b.export(key), key)
    assert world.replace(importer) == "RESERVED"
    assert rows(world.b.path, "SELECT op,spent FROM purchases ORDER BY generation") == [
        ("A", 0),
        ("B", 7),
    ]


def test_cmp_migration_001_reconcile_new_obligations_and_pin_old_terms():
    signer = TestSigner()
    terms = {"edition": "5.3", "ceiling": 10}
    lease = WorkerLease(
        "job", "first", terms, budget=10, grants=["use"], recovery_ref="vault"
    )
    op = {
        "A": {
            "intent_cid": "room",
            "amount": 8,
            "provider": "A",
            "status": "unknown",
            "source_epoch": 1,
        }
    }
    lease.record("first", 0, op, {"A": 8}, ["pending"])
    prior = lease.export("first", 0, "second", signer)
    key = signer.public_keys()["128f"]
    contract = digest("WWAA-TERMS-v5.3", terms)
    lease.record("first", 0, op, {"A": 8, "carry": 2}, ["funded"])
    with pytest.raises(ValueError, match="stale"):
        lease.migrate(prior, "second", key, supported_terms_cid=contract)
    latest = lease.export("first", 0, "second", signer)
    with pytest.raises(PermissionError):
        lease.migrate(
            latest,
            "second",
            key,
            supported_terms_cid=digest("WWAA-TERMS-v5.3", dict(terms, edition="5.6.1")),
        )
    after = lease.migrate(latest, "second", key, supported_terms_cid=contract)
    assert (after["watermark"], after["fence"]) == (3, 1)
    assert after["operations"] == op and after["terms"] == terms
    assert after["receipts"] == ["pending", "funded"]
    assert after["holds"] == {"A": 8, "carry": 2}
    with pytest.raises(PermissionError):
        lease.record("first", 0, op, after["holds"], [])
    with pytest.raises(ValueError, match="prior operation"):
        lease.record(
            "second", 1, {"A": dict(op["A"], source_epoch=True)}, after["holds"], []
        )
    lease.record("second", 1, op, after["holds"], ["observed"])
    proof = lease.export("second", 1, "third", signer)["body"]["state"]
    assert proof["watermark"] == 4
    assert proof["receipts"] == ["pending", "funded", "observed"]
