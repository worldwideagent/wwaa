"""Receiver checks that authentication alone does not provide."""

import threading
import time

import pytest
from test_protocol_invariants import TestSigner

from wwaa_core import spec_network
from wwaa_core.spec_network import (
    COST,
    compute_audience,
    delegate,
    signed_request,
    verify_request,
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
def signer():
    return TestSigner()


def grant(signer, budget=COST, **limits):
    return delegate(
        signer,
        signer,
        budget_micro_knc=budget,
        audience=compute_audience(GENESIS, ORIGIN),
        **limits,
    )


def forged_request(cert, signer, action="fund", payload=None):
    """A modified client can skip the helper's own budget check."""
    body = {
        "purpose": spec_network.REQUEST,
        "delegation_cid": spec_network.digest(spec_network.DELEGATION, cert["claims"]),
        "action": action,
        "timestamp": int(time.time()),
        "nonce": "a" * 32,
        "payload": payload or {"q": "SPINE"},
    }
    return {
        "delegation": cert,
        "request": body,
        "signature": spec_network.b64(
            signer.sign("128f", spec_network.canonical_bytes(body))
        ),
    }


def test_verifier_refuses_a_fund_request_above_its_grant(signer):
    small = grant(signer, budget=1)
    with pytest.raises(ValueError, match="budget"):
        verify_request(
            forged_request(small, signer), int(time.time()), {"fund"}, GENESIS, ORIGIN
        )


def test_admission_is_once_within_budget_and_revocable(signer, tmp_path):
    from wwaa_core.spec_network import AdmissionStore, admit_request

    store = AdmissionStore(tmp_path / "admission.sqlite")
    assert (tmp_path / "admission.sqlite").stat().st_mode & 0o777 == 0o600
    cert, now = grant(signer, budget=2 * COST), int(time.time())

    def admit(envelope, book=store):
        return admit_request(envelope, now, {"fund", "lease"}, GENESIS, ORIGIN, book)

    first = signed_request(cert, signer, "fund", {"q": "one"})
    claims, request = admit(first)
    assert claims == cert["claims"] and request == first["request"]
    # The same bytes are refused, also by another process that opens the file.
    for book in (store, AdmissionStore(tmp_path / "admission.sqlite")):
        with pytest.raises(ValueError, match="already admitted"):
            admit(first, book)
    second = signed_request(cert, signer, "fund", {"q": "two"})
    admit(second)
    third = signed_request(cert, signer, "fund", {"q": "three"})
    with pytest.raises(ValueError, match="budget"):
        admit(third)
    # Only an explicit, verified refund returns budget. The nonce stays used.
    store.release(request["delegation_cid"], request["nonce"])
    with pytest.raises(ValueError, match="already admitted"):
        admit(first)
    admit(third)
    admit(signed_request(cert, signer, "lease", {}))
    store.revoke(request["delegation_cid"])
    with pytest.raises(ValueError, match="revoked"):
        admit(signed_request(cert, signer, "lease", {}))


def test_concurrent_admission_never_exceeds_the_grant(signer, tmp_path):
    from wwaa_core.spec_network import AdmissionStore

    path = tmp_path / "admission.sqlite"
    AdmissionStore(path)
    outcomes = []

    def spend(number):
        try:
            AdmissionStore(path).admit(
                "c" * 64, f"{number:032x}", COST, 3 * COST, 2**40, 2**40, now=1
            )
            outcomes.append("ADMITTED")
        except ValueError:
            outcomes.append("REFUSED")

    threads = [threading.Thread(target=spend, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(outcomes) == ["ADMITTED"] * 3 + ["REFUSED"] * 5


def test_new_grants_and_admission_have_a_maximum_lifetime(signer, tmp_path):
    from wwaa_core.spec_network import AdmissionStore, admit_request

    year = 365 * 86400
    with pytest.raises(ValueError, match="365 days"):
        grant(signer, duration=year + 1)
    cert, now = grant(signer, duration=year), int(time.time())
    envelope = signed_request(cert, signer, "fund", {"q": "one"})
    # Authentication still accepts it. A receiver may set a shorter limit.
    assert verify_request(envelope, now, {"fund"}, GENESIS, ORIGIN)
    store = AdmissionStore(tmp_path / "admission.sqlite")
    with pytest.raises(ValueError, match="lifetime"):
        admit_request(
            envelope, now, {"fund"}, GENESIS, ORIGIN, store, max_lifetime=86400
        )
    assert admit_request(envelope, now, {"fund"}, GENESIS, ORIGIN, store)


def test_admission_survives_a_power_loss_after_return(tmp_path):
    """FULL does not sync the folder when the journal is removed. EXTRA does."""
    from contextlib import closing

    from wwaa_core.spec_network import AdmissionStore

    store = AdmissionStore(tmp_path / "admission.sqlite")
    with closing(store._connect()) as db:
        assert db.execute("PRAGMA synchronous").fetchone() == (3,)
