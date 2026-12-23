"""Local discovery controls. No network, private identities, or paid trials."""
from dataclasses import replace

import pytest

from wwaa_core import crypto
from wwaa_core.canonical import b64, unb64, canonical_bytes, strict_loads
from wwaa_core.service_evidence import Use
from wwaa_core.service_starter import demo_callbacks, template
from wwaa_core.services import Directory, publish, withdraw, validate

CAP = "any.vendor.skill"
ARGS = dict(scope="demo:proof-v1", observer="local", audience="demo", now=10)


def directory():
    sign, verify = demo_callbacks()
    return Directory(verify), lambda body: publish(body, lambda m: sign(body["issuer"], m))


def offers():
    return template("service", CAP), template("settlement", "payment.settle")


def test_origins_are_contacted_only_by_policy_before_any_business_calls():
    d, issue = directory()
    service, rail = offers()
    service["transport"] = "MCP"
    called = []
    data = {"https://a.example/wwap/manifest": service, "https://b.example/wwap/manifest": rail}

    def get(url):
        called.append(url)
        return canonical_bytes({"service_catalog": [strict_loads(issue(data[url]))]})

    origins = ["https://a.example", "https://b.example"]
    with pytest.raises(ValueError):
        d.refresh(origins, get, max_contacts=1)
    assert not called
    assert d.refresh(origins * 2, get) == ("CURRENT", "CURRENT")
    assert not d.find(CAP, **ARGS)
    match, = d.find(CAP, trials=True, required=["refund"], **ARGS)
    assert match.state == "TRIAL" and match.settler.issuer == rail["issuer"]
    assert d.offer(match.offer_id, audience="demo", now=10) == service
    assert d.offer(match.settlement_id, audience="demo", now=10) == rail
    assert not d.find(CAP, trials=True, **(ARGS | {"audience": "elsewhere"}))
    assert not d.find(CAP, trials=True, required=["clawback"], **ARGS)
    assert not d.find(CAP, trials=True, settlement_capability="unrelated", **ARGS)
    assert not d.find(CAP, trials=True, asset_id="EUR", **ARGS)
    assert not d.find(CAP, trials=True, proof="unrelated", **ARGS)
    assert not d.find(CAP, trials=True, effect="execute", **ARGS)
    assert not d.find(CAP, trials=True, settlers=["alien"], **ARGS)
    assert not d.find(CAP, trials=True, issuers=["alien"], **ARGS)
    assert match.as_dict()["provider"]["role"] == "service"
    assert list(data) == called


@pytest.mark.parametrize("state", ["PAYMENT_UNKNOWN", "ACCEPTED", "PENDING", "DISPUTED", "VOID"])
def test_no_replacement_from_directory(state):
    with pytest.raises(ValueError, match="reconcile"):
        Directory(None).find(CAP, operation_state=state, trials=True, **ARGS)


@pytest.mark.parametrize("key,value", [
    ("rail_id", "alternate"), ("proof_policy", "unverified"), ("finality", "pending"),
    ("asset_id", "KNC-Internal"), ("operations", ["status", "reconcile"]),
])
def test_no_mixed_terms(key, value):
    s, rail = offers()
    d, issue = directory()
    rail["rails"][0][key] = value
    d.ingest(issue(s))
    d.ingest(issue(rail))
    assert not d.find(CAP, trials=True, **ARGS)


@pytest.mark.parametrize("change", [
    {"sponsored": 0}, {"sequence": True}, {"expires": -3}, {"exempt": True},
    {"role": "admin"}, {"endpoint": "http://not-for-use.example"},
    {"endpoint": "https://host.example/?token=private"}, {"profile": "wwap-old"},
    {"endpoint": "https://user@host.example"}, {"capability": "with spaces"},
])
def test_malformed_offer(change):
    with pytest.raises(ValueError):
        validate(offers()[0] | change)


def test_free_sponsored_and_typed_gates():
    d, issue = directory()
    ad, _ = offers()
    ad.update(rails=[], sponsored=True)
    d.ingest(issue(ad))
    assert not d.find(CAP, trials=True, **ARGS)
    assert d.find(CAP, trials=True, include_sponsored=True, **ARGS)[0].sponsored
    assert not d.find(CAP, trials=True, include_sponsored=True, required=["reserve"], **ARGS)
    assert not d.find(CAP, trials=True, include_sponsored=True, role="adapter", **ARGS)


def test_real_issuer_verification_and_rotation():
    pk, sk = crypto.generate_keypair("128f")
    active = {"demo:service": pk}

    def verify(issuer, msg, sig):
        return issuer in active and crypto.verify("128f", active[issuer], msg, unb64(sig))

    d = Directory(verify)
    s = offers()[0] | {"rails": []}
    raw = publish(s, lambda msg: b64(crypto.sign("128f", sk, msg)))
    for bad in (raw + b" ", raw.replace(b"demo:service", b"other"),
                raw.replace(b"proof-v1", b"proof-v2"), b'{"issuer":"a","issuer":"b"}'):
        with pytest.raises(ValueError):
            d.ingest(bad)
    assert not d.snapshot()
    assert d.ingest(raw) == "CURRENT"
    assert d.find(CAP, trials=True, **ARGS)
    active.clear()
    assert not d.find(CAP, trials=True, **ARGS)
    with pytest.raises(ValueError):
        Directory(lambda *_: 1).ingest(raw)


def test_withdrawal_replay_conflicts_and_restart():
    sign, verify = demo_callbacks()
    d = Directory(verify)
    s = offers()[0] | {"rails": []}
    signer = lambda m: sign(s["issuer"], m)
    old = publish(s, signer)
    d.ingest(old)
    d.ingest(publish(s, signer))
    assert len(d.snapshot()) == 1
    ref = d.find(CAP, trials=True, **ARGS)[0].offer_id
    assert d.ingest(publish(s | {"terms": "other"}, signer)) == "CONFLICT"
    assert not d.find(CAP, trials=True, **ARGS)
    with pytest.raises(ValueError):
        d.offer(ref, audience="demo", now=10)
    assert d.ingest(withdraw(s, 2, signer)) == "WITHDRAWN"
    fresh = Directory(verify)
    for raw in d.snapshot():
        fresh.ingest(raw)
    assert fresh.ingest(old) == "STALE"
    assert not fresh.find(CAP, trials=True, **ARGS)
    fresh.ingest(publish(s | {"sequence": 3, "expires": 10}, signer))
    assert not fresh.find(CAP, trials=True, **ARGS)


def test_rank_admitted_roles_maturity_and_no_implicit_carry_over():
    d, issue = directory()
    s, rail = offers()
    for ad in (s, rail, s | {"issuer": "another"}):
        d.ingest(issue(ad))
    a, b = d.find(CAP, trials=True, **ARGS)

    def good(sub, root):
        return Use(sub, ARGS["observer"], ARGS["scope"], "owner", root, "u",
                   "KNC-GENESIS", 1, 5, 90, outcome="useful", independent=True)

    rows = [good(a.provider, "a"), good(b.provider, "b")]
    assert not d.find(CAP, rows=rows, **ARGS)  # no rail outcome
    rows.append(good(a.settler, "settlement-fee"))
    assert d.find(CAP, rows=rows, **ARGS)[0].provider == a.provider
    rows[1] = replace(rows[1], final=True, group="unrelated", funding="independent_knc", net_micro=1)
    assert d.find(CAP, rows=rows * 4, **ARGS)[0].provider == b.provider
    rows.append(rows[1].correct(observed=6, net_micro=0))
    assert d.find(CAP, rows=rows, **ARGS)[0].provider == a.provider
    rows.append(replace(rows[0], root="failure", outcome="adverse"))
    assert [m.provider for m in d.find(CAP, rows=rows, trials=True, **ARGS)] == [b.provider]
    d.ingest(issue(s | {"issuer": b.provider.issuer, "release": "v2", "sequence": 2}))
    assert not d.find(CAP, rows=rows, **ARGS)
    assert d.find(CAP, rows=rows, trials=True, **ARGS)[0].track.useful == 0


def test_offer_semantics_renewal_and_evidence_window():
    d, issue = directory()
    s = offers()[0] | {"rails": []}
    d.ingest(issue(s))
    a, = d.find(CAP, trials=True, **ARGS)
    good = Use(a.provider, "local", "demo:proof-v1", "auth", "live", "u", "KNC-GENESIS",
               1, 5, 12, outcome="useful", independent=True)
    rows = [good, replace(good, expires=7, root="old")]
    d.ingest(issue(s | {"sequence": 2, "expires": 200}))
    renewal, = d.find(CAP, rows=rows, **ARGS)
    assert renewal.state == "OBSERVED" and renewal.track.expired == 1
    assert renewal.offer_id != a.offer_id and renewal.provider == a.provider
    d.ingest(issue(s | {"sequence": 3, "proof": "proof-v2", "effect": "execute"}))
    assert not d.find(CAP, rows=rows, effect="execute", **ARGS)
    assert d.find(CAP, rows=rows, trials=True, **ARGS)[0].provider != a.provider


def test_rail_observations_stay_with_selected_asset():
    d, issue = directory()
    rail = offers()[1]
    rail["rails"].append(dict(rail["rails"][0], asset_id="fiat:USD"))
    d.ingest(issue(rail))
    a, b = d.find("payment.settle", role="settlement", trials=True, **ARGS)
    assert a.provider != b.provider
    u = Use(a.provider, "local", "demo:proof-v1", "auth", "live", "u", "KNC-GENESIS",
            1, 1, 22, outcome="useful", independent=True)
    result, = d.find("payment.settle", role="settlement", rows=[u], **ARGS)
    assert result.provider == a.provider


def test_local_coverage_does_not_imply_mesh_completeness():
    d, issue = directory()
    s = offers()[0] | {"rails": []}
    d.ingest(issue(s))
    d.ingest(issue(s | {"issuer": "second"}))
    page = d.search(CAP, limit=1, trials=True, **ARGS)
    assert len(page.matches) == 1 and page.eligible == 2
    assert page.truncated and page.coverage == "LOCAL_SNAPSHOT_ONLY"
