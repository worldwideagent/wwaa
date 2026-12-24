"""Offline SDK checks with disposable signers, no live compute operations."""

import time
from copy import deepcopy
from types import SimpleNamespace

import pytest
from test_protocol_invariants import TestSigner

from wwaa_client import cli, receipts, remote, worker
from wwaa_core.spec_network import (
    COST,
    compute_audience,
    delegate,
    funded_job_id,
    require_audience,
    signed_request,
    verify_request,
    worker_once,
)

ORIGIN = "https://reader.invalid"
GENESIS = {
    "domain": "reader.invalid",
    "test_only": True,
    "genesis_id": "b" * 64,
    "active_policy_epoch": 1,
    "node_pk": "fixture",
}


@pytest.fixture(scope="module")
def grant():
    signer = TestSigner()
    cert = delegate(
        signer,
        signer,
        budget_micro_knc=COST,
        audience=compute_audience(GENESIS, ORIGIN),
    )
    return signer, cert


def test_live_request_rechecks_scope_after_certificate_cache_hit(grant):
    hot, cert = grant
    envelope = signed_request(cert, hot, "fund", {"q": "SPINE"})
    now = int(time.time())
    claims, body = verify_request(envelope, now, {"fund"}, GENESIS, ORIGIN)
    assert claims == cert["claims"]
    assert funded_job_id(body) == funded_job_id(deepcopy(body))
    second = signed_request(cert, hot, "fund", {"q": "SPINE"})
    assert funded_job_id(body) != funded_job_id(second["request"])
    for changed in (
        {"genesis_id": "c" * 64},
        {"domain": "other.invalid"},
        {"active_policy_epoch": 2},
        {"node_pk": "rotated"},
    ):
        with pytest.raises(ValueError):
            verify_request(envelope, now, {"fund"}, {**GENESIS, **changed}, ORIGIN)
    for key, changed in (
        ("cost_micro_knc", COST + 1),
        ("policy_epoch", True),
        ("task", "PRIVATE"),
        ("rights_micro_knc", 1),
    ):
        altered = deepcopy(claims)
        altered["audience"][key] = changed
        with pytest.raises(ValueError):
            require_audience(altered, GENESIS, ORIGIN)
    with pytest.raises(ValueError):
        verify_request({**envelope, "local": True}, now, {"fund"}, GENESIS, ORIGIN)
    with pytest.raises(ValueError):
        signed_request(cert, hot, "fund", {"q": "SPINE", "local": True})
    with pytest.raises(ValueError):
        signed_request(cert, hot, "lease", {"draft": "change fee"})


def test_verifier_requires_the_actual_transport_even_for_a_cached_grant(grant):
    hot, cert = grant
    envelope = signed_request(cert, hot, "fund", {"q": "SPINE"})
    now = int(time.time())
    assert verify_request(envelope, now, {"fund"}, GENESIS, ORIGIN + ":443")
    for origin in (None, "wwap://reader.invalid", ORIGIN + ":8443"):
        with pytest.raises(ValueError):
            verify_request(envelope, now, {"fund"}, GENESIS, origin)
    with pytest.raises(ValueError):
        verify_request(envelope, now, {"fund"}, origin=ORIGIN)


def test_wrong_endpoint_is_refused_before_contact_or_signing(
    grant, tmp_path, monkeypatch
):
    hot, cert = grant
    path = tmp_path / "cert.json"
    receipts.write_json(path, cert)
    monkeypatch.setattr(
        worker, "_current_node", lambda *_: pytest.fail("contacted peer")
    )
    for target in ("https://reader.invalid:8443", "https://other.invalid"):
        with pytest.raises(PermissionError):
            worker.credentials(path, hot, target)
        with pytest.raises(ValueError):
            worker_once(target, cert, None)
    for target in (
        "wwap://reader.invalid:8443",
        "wwap://reader.invalid:9754",
        "http://reader.invalid",
    ):
        with pytest.raises(ValueError):
            compute_audience(GENESIS, target)
    changed = deepcopy(cert)
    changed["claims"]["budget_micro_knc"] += COST
    with pytest.raises(ValueError, match="signature"):
        signed_request(changed, hot, "fund", {"q": "SPINE"})


def test_unpinned_spending_stops_before_discovery(monkeypatch):
    monkeypatch.delenv("WWAA_FOUNDER_FINGERPRINT", raising=False)
    monkeypatch.setattr(worker, "Remote", lambda *_: pytest.fail("contacted peer"))
    with pytest.raises(PermissionError):
        worker._current_node(ORIGIN, COST)


def test_current_node_verifies_once_at_response_time_and_history_stays_readable(
    monkeypatch,
):
    checks = []
    now = 9

    def fetch(self, path):
        nonlocal now
        assert path == "/genesis_block.json"
        now += 1
        return GENESIS

    def verify(identity, pin, *, active_at=None):
        assert identity == GENESIS
        checks.append((pin, active_at))
        if active_at is not None and active_at >= 11:
            raise ValueError("expired delegation")
        return b"node"

    monkeypatch.setenv("WWAA_FOUNDER_FINGERPRINT", "founder")
    monkeypatch.setattr(worker, "time", SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(remote.Remote, "call", fetch)
    monkeypatch.setattr(remote, "verify_genesis", verify)
    assert worker._current_node(ORIGIN, COST) == GENESIS
    with pytest.raises(ValueError, match="expired delegation"):
        worker._current_node(ORIGIN, COST)
    with remote.Remote(ORIGIN) as client:
        assert client.genesis() == (GENESIS, b"node")
    assert checks == [("founder", 10), ("founder", 11), ("founder", None)]


def test_founder_change_during_discovery_cannot_replace_the_original_pin(monkeypatch):
    def fetch(self, path):
        monkeypatch.setenv("WWAA_FOUNDER_FINGERPRINT", "replacement")
        return GENESIS

    monkeypatch.setenv("WWAA_FOUNDER_FINGERPRINT", "original")
    monkeypatch.setattr(remote.Remote, "call", fetch)
    monkeypatch.setattr(remote, "verify_genesis", lambda *a, **kw: b"node")
    with pytest.raises(ValueError, match="founder fingerprint"):
        worker._current_node(ORIGIN, COST)


def test_lost_reply_preserves_only_the_bound_read_handle(grant, monkeypatch, tmp_path):
    hot, cert = grant
    monkeypatch.setenv("WWAA_HOME", str(tmp_path))
    monkeypatch.setattr(cli, "SignerClient", lambda *_: hot)
    monkeypatch.setattr(worker, "_current_node", lambda *_: GENESIS)
    monkeypatch.setattr(cli.doctor, "require_offer", lambda *_: None)
    receipts.write_json(tmp_path / "compute-delegation.json", cert)
    seen = []

    class Origin:
        def __init__(self, origin):
            self.url = origin

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def genesis(self):
            return GENESIS, None

        def call(self, path, data=None):
            seen.append(path)
            if data is not None:
                handle = funded_job_id(data["request"])
                assert (tmp_path / "funded" / (handle + ".json")).exists()
                raise EOFError
            return {"status": "REFUNDED", "receipt": None}

    monkeypatch.setattr(cli, "Remote", Origin)
    assert cli.main(["--remote", ORIGIN, "spec-ask", "--funded", "SPINE"]) == 1
    (saved,) = (tmp_path / "funded").glob("*.json")
    assert "SPINE" not in saved.read_text()
    assert set(receipts.read_json(saved)) == {
        "job_id",
        "funding_authority_cid",
        "cost_micro_knc",
        "genesis_id",
        "origin",
    }
    command = ["consultation-status", saved.stem]
    assert cli.main(["--remote", "https://other.invalid", *command]) == 1
    assert cli.execute(cli.parser().parse_args(["--remote", ORIGIN, *command])) == {
        "job_id": saved.stem,
        "status": "UNCONFIRMED",
        "verified": False,
    }
    assert seen == ["/api/spec-ask", "/api/compute/results/" + saved.stem]
