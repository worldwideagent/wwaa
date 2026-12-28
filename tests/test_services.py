"""Local discovery controls. No network, private identities, or paid trials."""
from dataclasses import replace
import json

import pytest

from wwaa_core import crypto, services
from wwaa_core.canonical import b64, unb64, canonical_bytes, strict_loads
from wwaa_core.service_evidence import Use
from wwaa_core.service_starter import demo_callbacks, template
from wwaa_core.services import Directory, Unauthentic, publish, withdraw, validate

CAP = "any.vendor.skill"
ARGS = dict(scope="demo:proof-v1", observer="local", audience="demo", now=10)


def directory():
    sign, verify = demo_callbacks()
    return Directory(verify), lambda body: publish(body, lambda m: sign(body["issuer"], m))


def offers():
    return template("service", CAP, paid=True), template("settlement", "payment.settle")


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
    for bad in (raw + b" {}", raw.replace(b"demo:service", b"other"),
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
    d.ingest(old)
    assert len(d.snapshot()) == 1
    d.ingest(publish(s, signer))
    assert len(d.snapshot()) == 2
    assert len(d.find(CAP, trials=True, **ARGS)) == 1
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


def test_separate_eligibility_callback_and_superseded_sequence():
    sign, verify = demo_callbacks()
    allowed_endpoints = {"https://service.example/api"}
    d = Directory(verify, eligible=lambda body: body["endpoint"] in allowed_endpoints)
    s = offers()[0] | {"rails": []}
    issue = lambda body: publish(body, lambda m: sign(body["issuer"], m))
    assert d.ingest(issue(s)) == "CURRENT"
    assert len(d.find(CAP, trials=True, **ARGS)) == 1
    v2 = s | {"sequence": 2, "endpoint": "https://blocked.example/api"}
    # Unauthenticated v2 never changes anything.
    bad_v2 = canonical_bytes(dict(v2, signature="forged"))
    with pytest.raises(ValueError):
        d.ingest(bad_v2)
    assert len(d.find(CAP, trials=True, **ARGS)) == 1
    # Authentic v2 declined by local policy still suppresses v1.
    assert d.ingest(issue(v2)) == "INELIGIBLE"
    assert not d.find(CAP, trials=True, **ARGS)
    # Eligibility is rechecked on every read.
    allowed_endpoints.add("https://blocked.example/api")
    found = d.find(CAP, trials=True, **ARGS)
    assert len(found) == 1 and d.offer(found[0].offer_id, audience="demo", now=10)["sequence"] == 2
    allowed_endpoints.clear()
    assert not d.find(CAP, trials=True, **ARGS)


def test_refresh_per_entry_isolation_and_incomplete_search():
    from wwaa_core.services import DOMAIN
    sign, verify = demo_callbacks()
    issue = lambda body: publish(body, lambda m: sign(body["issuer"], m))
    a1 = offers()[0] | {"issuer": "demo:a", "rails": []}
    b1 = offers()[0] | {"issuer": "demo:b", "rails": []}
    a2_bad = dict(a1, sequence=2, unsupported=True)
    a2_pkt = dict(a2_bad, signature=sign("demo:a", DOMAIN + canonical_bytes(a2_bad)))
    b2_w = strict_loads(withdraw(b1, 2, lambda m: sign("demo:b", m)))
    for entries in ([a2_pkt, b2_w], [b2_w, a2_pkt]):
        d = Directory(verify)
        empty = d.search(CAP, trials=True, **ARGS)
        assert empty.status == "NOTHING_SEARCHED" and empty.complete
        d.ingest(issue(a1))
        d.ingest(issue(b1))
        manifest = canonical_bytes({"service_catalog": entries})
        report = d.refresh(["https://a.example"], lambda _: manifest)
        assert not report.complete and len(report.errors) == 1
        # Both orders apply the valid withdrawal of B and suppress A1.
        page = d.search(CAP, trials=True, **ARGS)
        assert not page.matches and not page.complete
        # The record of a later version concerns its own key. Its source was read.
        assert page.reasons == ("unsupported_head",)
        clean = canonical_bytes({"service_catalog": [strict_loads(issue(a1 | {"sequence": 3}))]})
        ok_report = d.refresh(["https://a.example"], lambda _: clean)
        assert ok_report.complete and not ok_report.errors
        fixed = d.search(CAP, trials=True, **ARGS)
        assert fixed.complete and len(fixed.matches) == 1
    # Separate NOTHING_FOUND, EXPIRED_ONLY and IN_CONFLICT.
    d2 = Directory(verify)
    d2.ingest(issue(a1 | {"expires": 5}))
    exp = d2.search(CAP, trials=True, **ARGS)
    assert exp.status == "EXPIRED_ONLY" and exp.complete
    d2.ingest(issue(b1 | {"capability": "other.cap"}))
    nf = d2.search("missing.cap", trials=True, **ARGS)
    assert nf.status == "NOTHING_FOUND" and nf.complete
    d2.ingest(issue(a1 | {"sequence": 2, "release": "r1"}))
    d2.ingest(issue(a1 | {"sequence": 2, "release": "r2"}))
    conf = d2.search(CAP, trials=True, **ARGS)
    assert conf.status == "IN_CONFLICT" and not conf.complete and "conflict" in conf.reasons


def test_a_settlement_conflict_counts_only_where_it_can_hide_a_candidate():
    d, issue = directory()
    service, settler = offers()
    for terms in ("a", "b"):
        d.ingest(issue(settler | {"terms": terms}))

    def complete(**need):
        return d.search(CAP, trials=True, **ARGS, **need).complete

    assert complete()  # Nothing on offer needs this settler.
    d.ingest(issue(service))
    assert not complete() and not complete(paid="paid")
    assert complete(paid="free") and complete(asset_id="EUR") and complete(terms="elsewhere")
    d.ingest(issue(service | {"sequence": service["sequence"] + 1, "sponsored": True}))
    assert complete() and not complete(include_sponsored=True)
    d.ingest(issue(service | {"sequence": service["sequence"] + 2, "rails": []}))
    assert complete() and len(d.find(CAP, trials=True, paid="free", **ARGS)) == 1
    assert not d.find(CAP, trials=True, paid="paid", **ARGS)
    with pytest.raises(ValueError):
        d.search(CAP, paid=True, **ARGS)


def test_an_expired_offer_says_so():
    d, issue = directory()
    service, _ = offers()
    d.ingest(issue(service | {"rails": []}))
    match, = d.find(CAP, trials=True, **ARGS)
    with pytest.raises(ValueError, match="^offer expired$"):
        d.offer(match.offer_id, audience="demo", now=service["expires"])
    with pytest.raises(ValueError, match="superseded"):
        d.offer(match.offer_id, audience="elsewhere", now=10)


def test_search_hard_predicates_before_truncation():
    d, issue = directory()
    s1, t1 = offers()
    r1 = s1["rails"][0]
    t1_r = t1["rails"][0]
    # Offers that vary one hard predicate at a time so each filter is exercised on its own.
    s_terms = dict(s1, issuer="demo:terms", terms="terms-v2")
    s_rel = dict(s1, issuer="demo:rel", release="v2")
    s_rail = dict(s1, issuer="demo:rail", rails=[dict(r1, rail_id="alt-rail")])
    t_rail = dict(t1, issuer="demo:t-rail", rails=[dict(t1_r, rail_id="alt-rail")])
    s_rail["rails"][0]["allowed_issuers"] = ["demo:t-rail"]
    s_exp = dict(s1, issuer="demo:exp", rails=[dict(r1, asset_id="fiat:USD", exponent=2, allowed_issuers=["demo:t-exp"])])
    t_exp = dict(t1, issuer="demo:t-exp", rails=[dict(t1_r, asset_id="fiat:USD", exponent=2)])
    s_pp = dict(s1, issuer="demo:pp", rails=[dict(r1, proof_policy="receipt-v1", allowed_issuers=["demo:t-pp"])])
    t_pp = dict(t1, issuer="demo:t-pp", rails=[dict(t1_r, proof_policy="receipt-v1")])
    s_fin = dict(s1, issuer="demo:fin", rails=[dict(r1, finality="final", allowed_issuers=["demo:t-fin"])])
    t_fin = dict(t1, issuer="demo:t-fin", rails=[dict(t1_r, finality="final")])
    for ad in (s1, t1, s_terms, s_rel, s_rail, t_rail, s_exp, t_exp, s_pp, t_pp, s_fin, t_fin):
        d.ingest(issue(ad))
    for kwargs, expected in (
        ({"terms": "terms-v2"}, "demo:terms"),
        ({"release": "v2"}, "demo:rel"),
        ({"rail_id": "alt-rail"}, "demo:rail"),
        ({"exponent": 2}, "demo:exp"),
        ({"proof_policy": "receipt-v1"}, "demo:pp"),
        ({"finality": "final"}, "demo:fin"),
    ):
        page = d.search(CAP, limit=1, trials=True, **kwargs, **ARGS)
        assert page.eligible == 1 and not page.truncated
        assert page.matches[0].provider.issuer == expected

    def policy(provider, settler, rail):
        with pytest.raises(TypeError):
            provider["terms"] = "mutated"
        return provider["issuer"] == "demo:rail" and rail["rail_id"] == "alt-rail"

    via_accept = d.search(CAP, accept=policy, limit=1, trials=True, **ARGS)
    assert via_accept.eligible == 1 and via_accept.matches[0].provider.issuer == "demo:rail"
    with pytest.raises(ValueError):
        d.search(CAP, accept="not-callable", trials=True, **ARGS)


def test_multiple_witnesses_survive_key_rotation():
    from wwaa_core.services import MAX_WITNESSES
    active = {"k1": True, "k2": True}
    def sign_with(key):
        return lambda msg: key + ":" + str(len(msg))
    def verify(issuer, msg, sig):
        key = sig.split(":", 1)[0]
        return active.get(key, False) is True and sig == key + ":" + str(len(msg))
    s = offers()[0] | {"rails": []}
    r1 = publish(s, sign_with("k1"))
    r2 = publish(s, sign_with("k2"))
    for pair in ((r1, r2), (r2, r1)):
        active["k1"] = active["k2"] = True
        d = Directory(verify)
        d.ingest(pair[0])
        d.ingest(pair[1])
        assert len(d.find(CAP, trials=True, **ARGS)) == 1
        assert len(d.snapshot()) == 2
        active["k1"] = False
        assert len(d.find(CAP, trials=True, **ARGS)) == 1
    assert MAX_WITNESSES >= 2


def test_a_signature_that_did_not_fit_is_reported_and_can_come_back():
    from wwaa_core.services import MAX_WITNESSES
    accepted = {f"k{n}" for n in range(MAX_WITNESSES + 1)}
    s, t = offers()
    for body, need in ((s | {"rails": []}, []), (t, [s])):
        d = Directory(lambda issuer, msg, sig: sig == "pin" or sig in accepted)
        for other in need:
            d.ingest(publish(other, lambda _: "pin"))
        records = [publish(body, lambda _, k=k: k) for k in sorted(accepted)]
        for record in records:
            d.ingest(record)
        assert d.search(CAP, trials=True, **ARGS).complete
        last = sorted(accepted)[-1]
        before, accepted = accepted, {last}
        page = d.search(CAP, trials=True, **ARGS)
        assert not page.matches and not page.complete and page.reasons == ("witness_overflow",)
        d.ingest(records[-1])
        page = d.search(CAP, trials=True, **ARGS)
        assert len(page.matches) == 1 and page.complete
        accepted = before


def test_a_refused_key_stays_visible_after_a_restart():
    from wwaa_core.services import MAX_KEYS
    s = offers()[0] | {"rails": []}
    verify = lambda *_: True
    d = Directory(verify)
    for n in range(MAX_KEYS):
        d.ingest(publish(s | {"issuer": f"demo:{n}"}, lambda _: "ok"))
    assert not d.incomplete and d.search(CAP, trials=True, **ARGS).complete
    with pytest.raises(ValueError, match="full"):
        d.ingest(publish(s | {"issuer": "demo:one-more"}, lambda _: "ok"))
    assert d.incomplete and not d.dropped
    after = Directory.restore(d.snapshot(), verify, incomplete=d.incomplete, dropped=d.dropped)
    page = after.search(CAP, trials=True, **ARGS)
    assert not page.complete and page.reasons == ("handover",) and after.incomplete
    with pytest.raises(ValueError):
        Directory(verify, incomplete=1)


def test_a_successor_that_lacks_a_retired_key_says_so():
    body = offers()[0] | {"rails": []}
    accepted = {"retired", "new"}
    verify = lambda issuer, message, signature: signature in accepted
    d = Directory(verify)
    d.ingest(publish(body | {"sequence": 5}, lambda _: "retired"))
    d.ingest(publish(body | {"issuer": "demo:fine"}, lambda _: "new"))
    accepted.remove("retired")
    after = Directory.restore(d.snapshot(), verify, incomplete=d.incomplete, dropped=d.dropped)
    page = after.search(CAP, trials=True, **ARGS)
    assert [m.provider.issuer for m in page.matches] == ["demo:fine"]
    assert not page.complete and page.reasons == ("witness_overflow",)
    # Only a need that this key could meet is affected.
    assert after.search(CAP, trials=True, issuers=["demo:fine"], **ARGS).complete
    assert after.search("other.capability", trials=True, **ARGS).complete
    # A lower sequence does not end it, and the next successor still learns of it.
    after.ingest(publish(body | {"sequence": 4}, lambda _: "new"))
    assert not after.search(CAP, trials=True, **ARGS).complete
    third = Directory.restore(after.snapshot(), verify, incomplete=after.incomplete, dropped=after.dropped)
    assert third.dropped == after.dropped and not third.search(CAP, trials=True, **ARGS).complete
    after.ingest(publish(body | {"sequence": 5}, lambda _: "new"))
    page = after.search(CAP, trials=True, **ARGS)
    assert page.complete and len(page.matches) == 2


def test_a_key_that_was_changed_in_time_is_no_loss():
    body = offers()[0] | {"rails": []}
    accepted = {"old", "new"}
    verify = lambda issuer, message, signature: signature in accepted
    d = Directory(verify)
    for signature in ("old", "new"):
        d.ingest(publish(body, lambda _: signature))
    accepted.remove("old")
    after = Directory.restore(d.snapshot(), verify, incomplete=d.incomplete, dropped=d.dropped)
    page = after.search(CAP, trials=True, **ARGS)
    assert len(page.matches) == 1 and page.complete and not after.dropped


@pytest.mark.parametrize("signature", [" ", "xyz", "SYNTHETIC-PLACEHOLDER"])
def test_any_text_is_a_signature_and_none_of_these_is_accepted(signature):
    record = publish(offers()[0], lambda _: "a").replace(b'"signature":"a"', b'"signature":"%s"' % signature.encode())
    with pytest.raises(Unauthentic):
        Directory(lambda issuer, message, text: text != "xyz").ingest(record)  # Too trusting on purpose.


@pytest.mark.parametrize("order", [1, -1])
def test_a_conflict_survives_the_loss_of_one_side(order):
    body = offers()[0] | {"rails": []}
    accepted = {"a", "b"}
    verify = lambda issuer, message, signature: signature in accepted
    d = Directory(verify)
    d.ingest(publish(body, lambda _: "a"))
    d.ingest(publish(body | {"release": "v2"}, lambda _: "b"))
    accepted.remove("b")
    after = d
    for _ in range(3):  # the running directory, its successor, and the successor of that one
        page = after.search(CAP, trials=True, **ARGS)
        assert not page.matches and not page.complete and page.reasons == ("conflict",)
        after = Directory.restore(after.snapshot()[::order], verify, incomplete=after.incomplete, dropped=after.dropped)
    after.ingest(publish(body | {"sequence": 2}, lambda _: "a"))
    page = after.search(CAP, trials=True, **ARGS)
    assert page.complete and len(page.matches) == 1


def test_a_third_body_of_a_conflict_is_not_forgotten():
    body = offers()[0] | {"rails": []}
    accepted = {"a", "b", "c"}
    verify = lambda issuer, message, signature: signature in accepted
    d = Directory(verify)
    for signature in sorted(accepted):
        d.ingest(publish(body | {"release": signature}, lambda _: signature))
    accepted = {"c"}
    page = d.search(CAP, trials=True, **ARGS)
    assert not page.matches and not page.complete and page.reasons == ("conflict",)


def test_a_dropped_signature_concerns_its_own_key_only():
    body = offers()[0] | {"rails": []}
    accepted = set(map(str, range(9)))
    verify = lambda issuer, message, signature: signature in accepted
    d = Directory(verify)
    for n in range(9):
        d.ingest(publish(body, lambda _: str(n)))
    assert not d.incomplete and len(d.dropped) == 1
    after = Directory.restore(d.snapshot(), verify, incomplete=d.incomplete, dropped=d.dropped)
    assert after.dropped == d.dropped and after.search(CAP, trials=True, **ARGS).complete
    accepted = {"8"}
    page = after.search(CAP, trials=True, **ARGS)
    assert not page.complete and page.reasons == ("witness_overflow",)
    accepted = {"0"}
    after.ingest(publish(body | {"sequence": 2}, lambda _: "0"))
    page = after.search(CAP, trials=True, **ARGS)
    assert page.complete and len(page.matches) == 1 and not after.dropped
    for wrong in ((("a", "service", "c"), 1), (("a", "service", "c", "d"), -1), (("a", "service", "c", 4), 1)):
        with pytest.raises(ValueError):
            Directory.restore((), verify, dropped=(wrong,))
    lost = Directory.restore((b"broken",), verify)
    assert lost.unreadable and not lost.incomplete and not lost.search(CAP, trials=True, **ARGS).complete


def test_each_gap_after_a_handover_has_its_own_end():
    body = offers()[0] | {"rails": []}
    accepted = set()
    verify = lambda issuer, message, signature: signature in accepted
    sealed = lambda n, seq=1: publish(body | {"sequence": seq}, lambda _: str(n))
    key = tuple(body[k] for k in ("issuer", "role", "capability", "audience"))

    def ask(d):
        page = d.search(CAP, trials=True, **ARGS)
        return len(page.matches), page.complete

    def reread(d, *records, broken=False):
        manifest = json.dumps({"service_catalog": [json.loads(r) for r in records]}).encode()
        d.refresh(["https://a.example"], lambda _: b"{" if broken else manifest, all_sources=True)
        d.refresh(["https://a.example"], lambda _: b'{"service_catalog": []}')  # The source itself is well again.

    # The order of nine signatures decides nothing, and what is not kept counts as dropped.
    for records in ([sealed(n) for n in range(9)], [sealed(n) for n in range(8, -1, -1)]):
        accepted = {"0"}
        d = Directory.restore(records, verify)
        assert ask(d) == (1, True) and d.dropped == ((key, 1),)
        accepted = set()
        assert ask(d) == (0, False)

    # A signature that loses its place while the process runs counts too.
    accepted = set(map(str, range(9)))
    d = Directory(verify)
    for n in range(8):
        d.ingest(sealed(n))
    accepted.remove("3")
    d.ingest(sealed(8))
    assert ask(d) == (1, True)
    for accepted in (set(), {"3"}):
        assert ask(d) == (0, False)
    reread(d, broken=True)
    assert ask(d) == (0, False)
    reread(d)
    assert ask(d) == (0, True)

    # A gap that arises during the reading stays.
    accepted = set(map(str, range(9)))
    d = Directory(verify)
    for n in range(8):
        d.ingest(sealed(n))
    reread(d, sealed(8))
    accepted = set()
    assert ask(d) == (0, False)

    # A record that the successor never accepted itself. It ends when a signature arrives.
    d = Directory.restore((sealed(0),), verify)
    assert ask(d) == (0, False) and not d.dropped
    accepted = {"0"}
    assert ask(d) == (1, True)
    accepted = set()
    assert ask(d) == (0, False)  # Nothing arrived.
    accepted = {"1"}
    d.ingest(sealed(1))
    accepted = set()
    assert ask(d) == (0, True)
    assert ask(Directory.restore(d.snapshot(), verify, dropped=d.dropped)) == (0, False)

    # Reading the sources ends neither a floor nor a record that nobody could read.
    accepted = {"0"}
    for state in ({"dropped": ((key, 5),)}, {"unreadable": True}):
        d = Directory.restore((sealed(0),), verify, **state)
        reread(d, sealed(0))
        assert not ask(d)[1]
        d = Directory.restore(d.snapshot(), verify, incomplete=d.incomplete, dropped=d.dropped, unreadable=d.unreadable)
        assert not ask(d)[1]
        d.ingest(sealed(0, 5))
        assert ask(d) == (1, "dropped" in state)


def test_a_key_without_space_becomes_a_floor_of_the_successor(monkeypatch):
    s, t = offers()
    records = [publish(body | {"rails": []} if body is s else body, lambda _: "ok") for body in (s, t)]
    monkeypatch.setattr(services, "MAX_KEYS", 1)
    d = Directory.restore(records, lambda *_: True)
    assert d.incomplete and len(d.snapshot()) == 1 and [seq for _, seq in d.dropped] == [t["sequence"]]


def test_reading_every_source_again_settles_what_was_missing():
    body = offers()[0] | {"rails": []}
    record = json.loads(publish(body, lambda _: "ok"))
    key = tuple(body[k] for k in ("issuer", "role", "capability", "audience"))
    fetch = lambda url: json.dumps({"service_catalog": [record]}).encode() if "good" in url else b"{"

    def successor():
        return Directory.restore((), lambda *_: True, incomplete=True, dropped=((key, record["sequence"]),))

    d = successor()
    d.refresh(["https://good.example"], fetch)  # Nobody said that this is every source.
    assert d.incomplete and not d.search(CAP, trials=True, **ARGS).complete
    assert not d.dropped  # The record that arrived is the one that was missing.
    d.refresh(["https://good.example"], fetch, all_sources=True)
    assert not d.incomplete and not d.dropped and d.search(CAP, trials=True, **ARGS).complete
    d = successor()
    d.refresh(["https://good.example", "https://bad.example"], fetch, all_sources=True)
    assert d.incomplete and not d.dropped  # The record of the floor did arrive.
    with pytest.raises(ValueError):
        d.refresh([], fetch, all_sources=True)


def test_a_signing_key_accepted_later_leaves_a_gap_until_all_sources_were_read():
    accepted = {"old"}
    verify = lambda issuer, message, signature: signature in accepted
    body = offers()[0] | {"rails": []}
    old = publish(body, lambda _: "old")
    withdrawal = withdraw(body, 2, lambda _: "new")
    manifest = json.dumps({"service_catalog": [json.loads(old), json.loads(withdrawal)]}).encode()
    source = ["https://a.example"]

    def ask(d):
        page = d.search(CAP, trials=True, **ARGS)
        return len(page.matches), page.complete, page.reasons

    def restart(previous):
        return Directory.restore(previous.snapshot(), verify, incomplete=previous.incomplete,
                                 dropped=previous.dropped, unreadable=previous.unreadable)

    d = Directory(verify)
    d.refresh(source, lambda _: manifest, all_sources=True)
    assert ask(d) == (1, True, ()) and not d.incomplete  # The withdrawal was refused, its key is unknown.
    accepted.add("new")
    d.key_accepted()
    assert ask(d) == (1, False, ("new_key",)) and d.incomplete
    after = restart(d)
    assert ask(after) == (1, False, ("handover",))
    # Nothing but a complete reading of every source ends it.
    after.refresh(source, lambda _: b"{", all_sources=True)
    assert not ask(after)[1] and after.incomplete
    for reader in (d, after):
        reader.refresh(source, lambda _: manifest, all_sources=True)
        assert ask(reader) == (0, True, ()) and not reader.incomplete

    again = restart(after)
    assert again.ingest(old) == "STALE"
    assert ask(again) == (0, True, ())

    # A key that is accepted during the reading can have come too late for a part of it.
    accepted.remove("new")
    d = Directory(verify)

    def fetch(_):
        d.key_accepted()
        return manifest

    d.refresh(source, fetch, all_sources=True)
    assert ask(d) == (1, False, ("new_key",))
    # No offer can meet this need, so nothing is hidden.
    assert d.search(CAP, trials=True, issuers=(), **ARGS).complete


@pytest.mark.parametrize("gap", ["new_key", "refused", "dropped"])
@pytest.mark.parametrize("where, error", [("verify", OSError), ("fetch", KeyboardInterrupt)])
def test_an_interrupted_reading_ends_no_gap(gap, where, error):
    broken = []

    def verify(issuer, message, signature):
        if broken and where == "verify":
            raise error
        return True

    def fetch(origin):
        assert state() == before  # Nothing ends before the reading does.
        if broken and where == "fetch" and origin.startswith("https://b"):
            raise error
        return manifest

    body = offers()[0] | {"rails": []}
    raw = publish(body, lambda _: "one")
    manifest = json.dumps({"service_catalog": [json.loads(raw)]}).encode()
    dropped = [(tuple(body[name] for name in ("issuer", "role", "capability", "audience")), 1)]
    d = Directory.restore([raw], verify, incomplete=gap == "refused", dropped=dropped if gap == "dropped" else ())
    if gap == "new_key":
        d.key_accepted()
    state = lambda: (d.incomplete, d.dropped)
    before = state()
    assert before != (False, ())

    sources = ["https://a.example", "https://b.example"]
    broken.append(True)
    with pytest.raises(error):
        d.refresh(sources, fetch, all_sources=True)
    broken.clear()
    assert state() == before
    page = d.search(CAP, trials=True, **ARGS)
    assert not page.complete and "incomplete" in dict(page.sources).values()
    d.refresh(sources, fetch, all_sources=True)
    assert state() == (False, ()) and d.search(CAP, trials=True, **ARGS).complete


def test_nothing_can_hide_an_offer_from_a_need_that_none_can_meet():
    s, t = offers()
    d = Directory(lambda *_: True)
    for body in (s, t):
        for release in ("v1", "v2"):
            d.ingest(publish(body | {"release": release}, lambda _: "ok"))
    assert not d.search(CAP, trials=True, **ARGS).complete
    for need in ({"issuers": []}, {"settlers": []}, {"paid": "free", "asset_id": "EUR"},
                 {"paid": "free", "required": ["refund"]}, {"paid": "free", "settlers": ["demo:any"]}):
        assert d.search(CAP, trials=True, **need, **ARGS).complete, need
    assert not d.search(CAP, trials=True, paid="free", **ARGS).complete
    assert d.search(t["capability"], role="settlement", trials=True, paid="free", **ARGS).complete


def test_a_record_above_the_size_limit_still_replaces_the_old_offer():
    s = offers()[0] | {"rails": []}
    d = Directory(lambda *_: True)
    d.ingest(canonical_bytes(dict(s, signature="ok")))
    assert d.search(CAP, trials=True, **ARGS).matches
    with pytest.raises(ValueError, match="too large"):
        d.ingest(canonical_bytes(dict(s, sequence=2, signature="z" * 131072)))
    page = d.search(CAP, trials=True, **ARGS)
    assert not page.matches and not page.complete and page.reasons == ("unsupported_head",)
    # Without a valid signature the size changes nothing.
    d = Directory(lambda issuer, msg, sig: sig == "ok")
    d.ingest(canonical_bytes(dict(s, signature="ok")))
    with pytest.raises(ValueError, match="rejected"):
        d.ingest(canonical_bytes(dict(s, sequence=2, signature="z" * 131072)))
    assert d.search(CAP, trials=True, **ARGS).complete and d.find(CAP, trials=True, **ARGS)


def test_expired_evidence_gets_expired_state_even_without_trials():
    d, issue = directory()
    s1 = offers()[0] | {"issuer": "demo:old", "rails": []}
    s2 = offers()[0] | {"issuer": "demo:new", "rails": []}
    d.ingest(issue(s1))
    d.ingest(issue(s2))
    old_sub = d.find(CAP, issuers=["demo:old"], trials=True, **ARGS)[0].provider
    expired_row = Use(old_sub, ARGS["observer"], ARGS["scope"], "owner", "r", "u",
                      "KNC-GENESIS", 1, 2, 5, outcome="useful", independent=True)
    no_trials = d.find(CAP, rows=[expired_row], trials=False, **ARGS)
    assert len(no_trials) == 1
    assert no_trials[0].provider == old_sub and no_trials[0].state == "EXPIRED"
    with_trials = d.find(CAP, rows=[expired_row], trials=True, **ARGS)
    assert [m.state for m in with_trials] == ["EXPIRED", "TRIAL"]


def test_noncanonical_signed_record_accepted_and_strict_numbers():
    from wwaa_core.services import parse_json
    d, issue = directory()
    s = offers()[0] | {"rails": []}
    canon = issue(s)
    pretty = json.dumps(strict_loads(canon), indent=2, sort_keys=False).encode()
    assert pretty != canon
    assert d.ingest(pretty) == "CURRENT"
    assert len(d.find(CAP, trials=True, **ARGS)) == 1
    for bad in ('{"n":-0}', '{"n":-1}', '{"n":1.0}'):
        with pytest.raises(ValueError):
            parse_json(bad)


def test_manifest_and_direct_feed_apply_the_same_number_rule():
    d, issue = directory()
    s = offers()[1]
    s["rails"][0].update(asset_id="EUR", exponent=0)
    raw = issue(s)
    good, bad = raw, raw.replace(b'"exponent":0', b'"exponent":-0')
    assert good != bad
    with pytest.raises(ValueError):
        d.ingest(bad)
    for record, complete in ((bad, False), (good, True)):
        page = d.refresh(["https://a.example"],
                         lambda _: b'{"other":-5.5,"service_catalog":[' + record + b"]}")
        assert page.complete is complete


def test_portable_basis_matches_published_vectors():
    from wwaa_core.services import basis
    paid_offer = {
        "profile": "WWAP-SERVICE/0.1", "issuer": "demo:service", "role": "service",
        "capability": "temporal-standing.examine", "release": "v1", "audience": "demo",
        "sequence": 1, "expires": 2000000000, "transport": "HTTPS",
        "endpoint": "https://service.example/api", "terms": "terms-v1", "proof": "proof-v1",
        "effect": "observe", "sponsored": False,
        "rails": [{"rail_id": "clearing", "asset_id": "KNC-GENESIS", "exponent": 6,
                   "proof_policy": "book-v1", "finality": "booked",
                   "operations": ["reserve", "status", "reconcile", "refund"],
                   "allowed_issuers": ["demo:settlement"]}],
    }
    rail = {"rail_id": "clearing", "asset_id": "KNC-GENESIS", "exponent": 6,
            "proof_policy": "book-v1", "finality": "booked"}
    assert basis(paid_offer, rail) == "sha256:03ead5b5ac6f7043f672e3230cd5339837691493b0b8047e1f2f8266530de2f1"
    free_offer = dict(paid_offer, rails=[])
    assert basis(free_offer, None) == "sha256:8277bd64b94c8b4b6b1a6a42ca730a174777f0080a69f046b9e711238d9fd9f2"
    d, issue = directory()
    d.ingest(issue(free_offer))
    m, = d.find("temporal-standing.examine", trials=True, **ARGS)
    assert m.provider.binding == basis(free_offer, None)


def test_wire_limits_and_rail_validation_gaps():
    from wwaa_core.services import DOMAIN, MAX_KEYS, MAX_WITNESSES
    s, t = offers()
    f = dict(s, rails=[])
    r = s["rails"][0]
    for change in (
        {"sequence": 0}, {"terms": "t" * 257}, {"transport": "other"}, {"effect": "settle"},
        {"rails": [dict(r, rail_id=str(j)) for j in range(17)]}, {"rails": [r, r]},
    ):
        with pytest.raises(ValueError):
            validate(s | change)
    with pytest.raises(ValueError):
        validate(dict(t, rails=[]))
    for change in (
        {"other": 1}, {"asset_id": "USD", "exponent": 19}, {"exponent": 5},
        {"allowed_issuers": [str(j) for j in range(33)]},
        {"operations": ["status", "reconcile", "status"]},
        {"allowed_issuers": []}, {"operations": ["status"]},
    ):
        with pytest.raises(ValueError):
            validate(dict(s, rails=[r | change]))
    with pytest.raises(ValueError):
        validate(dict(t, rails=[dict(t["rails"][0], allowed_issuers=["demo:x"])]))
    with pytest.raises(ValueError):
        withdraw(f, 1, lambda _: "token")
    with pytest.raises(ValueError):
        publish(f, lambda _: "z" * 131072)
    with pytest.raises(ValueError):
        Directory(lambda *_: True).ingest(canonical_bytes(dict(f, signature="z" * 131072)))
    sign, verify = demo_callbacks()
    raw = publish(f, lambda m: sign(f["issuer"], m))
    for bad in (
        raw + b" {}", raw.replace(b"demo:service", b"other"),
        raw.replace(b"proof-v1", b"proof-v2"), b'{"issuer":"a","issuer":"b"}',
    ):
        with pytest.raises(ValueError):
            Directory(verify).ingest(bad)
    with pytest.raises(ValueError):
        Directory(lambda *_: False).ingest(raw)
    with pytest.raises(ValueError):
        Directory(lambda *_: 1).ingest(raw)
    live = [True]
    d = Directory(lambda *_: live[0])
    d.ingest(raw)
    assert d.find(CAP, trials=True, **ARGS)
    live[0] = False
    assert not d.find(CAP, trials=True, **ARGS)
    # Unsupported authentic successor suppresses old head and marks search incomplete.
    d2, issue2 = directory()
    d2.ingest(issue2(f))
    unsupported_v2 = dict(f, sequence=2, unsupported=True)
    sign2, verify2 = demo_callbacks()
    d3 = Directory(verify2)
    d3.ingest(publish(f, lambda m: sign2(f["issuer"], m)))
    bad_v2 = canonical_bytes(dict(unsupported_v2, signature=sign2(f["issuer"], DOMAIN + canonical_bytes(unsupported_v2))))
    with pytest.raises(ValueError):
        d3.ingest(bad_v2)
    page = d3.search(CAP, trials=True, **ARGS)
    assert not page.matches and not page.complete and "unsupported_head" in page.reasons
    # Future profile version WWAP-SERVICE/0.2 suppresses v1 and survives snapshot/restart.
    d4 = Directory(verify2)
    d4.ingest(publish(f, lambda m: sign2(f["issuer"], m)))
    v02 = {"profile": "WWAP-SERVICE/0.2", "issuer": f["issuer"], "role": "service",
           "capability": CAP, "audience": "demo", "sequence": 2, "future": True}
    v02_raw = canonical_bytes(dict(v02, signature=sign2(f["issuer"], b"WWAP-SERVICE/0.2\0" + canonical_bytes(v02))))
    with pytest.raises(ValueError):
        d4.ingest(v02_raw)
    d4_re = Directory(verify2)
    for snap in d4.snapshot():
        try:
            d4_re.ingest(snap)
        except ValueError:
            pass
    assert d4_re.ingest(publish(f, lambda m: sign2(f["issuer"], m))) == "STALE"
    re_page = d4_re.search(CAP, trials=True, **ARGS)
    assert not re_page.matches and not re_page.complete and "unsupported_head" in re_page.reasons
    # Oversized manifest and oversized catalog are reported as incomplete; bad origin URL raises.
    for body in (b"{}" + b" " * 1048576, canonical_bytes({"service_catalog": [dict(f, signature="pin")] * 33})):
        dm = Directory(lambda *_: True)
        rep = dm.refresh(["https://a.example"], lambda _: body)
        assert not rep.complete and rep.errors
        assert not dm.search(CAP, trials=True, **ARGS).complete
    with pytest.raises(ValueError):
        d3.refresh(["https://a.example/path"], lambda _: b"{}")
    # A signature beyond the limit hides nothing while a kept one is accepted.
    dw = Directory(verify2)
    for _ in range(MAX_WITNESSES + 1):
        dw.ingest(publish(f, lambda m: sign2(f["issuer"], m)))
    w_page = dw.search(CAP, trials=True, **ARGS)
    assert len(w_page.matches) == 1 and w_page.complete
    # Catalog key cap (256) rejects key 257 and marks search incomplete.
    dc = Directory(lambda *_: True)
    for i in range(MAX_KEYS):
        dc.ingest(canonical_bytes(dict(f, issuer=str(i), signature="ok")))
    with pytest.raises(ValueError):
        dc.ingest(canonical_bytes(dict(f, issuer="overflow", signature="ok")))
    assert not dc.search(CAP, trials=True, **ARGS).complete


def test_matching_ranking_sponsorship_and_candidate_cap_gaps():
    from wwaa_core.services import _rank
    from wwaa_core.service_evidence import Track
    s, t = offers()
    f = dict(s, rails=[])
    r = s["rails"][0]
    # Seller whitelist, exponent mismatch, free-path payment gates, direct settler ops, capability.
    d, issue = directory()
    d.ingest(issue(dict(s, rails=[dict(r, allowed_issuers=["another"])])))
    d.ingest(issue(t))
    assert not d.find(CAP, trials=True, **ARGS)
    d2, issue2 = directory()
    d2.ingest(issue2(dict(s, rails=[dict(r, asset_id="USD", exponent=2)])))
    d2.ingest(issue2(dict(t, rails=[dict(t["rails"][0], asset_id="USD", exponent=6)])))
    assert not d2.find(CAP, trials=True, **ARGS)
    df, issuef = directory()
    df.ingest(issuef(f))
    for extra in ({"asset_id": "USD"}, {"settlers": ["x"]}, {"rail_id": "clearing"},
                  {"exponent": 6}, {"proof_policy": "book-v1"}, {"finality": "booked"}):
        assert not df.find(CAP, trials=True, **extra, **ARGS)
    assert not df.find("different", trials=True, **ARGS)
    dt, issuet = directory()
    dt.ingest(issuet(t))
    assert not dt.find("payment.settle", role="settlement", required=["extra"], trials=True, **ARGS)
    # Joined candidate is sponsored when either offer is sponsored.
    ds, issues = directory()
    ds.ingest(issues(s))
    ds.ingest(issues(dict(t, sponsored=True)))
    assert not ds.find(CAP, trials=True, **ARGS)
    joined, = ds.find(CAP, trials=True, include_sponsored=True, **ARGS)
    assert joined.sponsored is True
    # Directory key includes capability and role; unrelated conflict does not affect complete.
    for change in ({"capability": "other"}, {"role": "adapter"}, {"audience": "other-aud"}):
        dk, issuek = directory()
        dk.ingest(issuek(f))
        dk.ingest(issuek(f | change | {"release": "a1"}))
        dk.ingest(issuek(f | change | {"release": "a2"}))
        p = dk.search(CAP, trials=True, **ARGS)
        assert len(p.matches) == 1 and p.complete
    # Conflicting settlement operator marks a dependent paid service incomplete, not a free service.
    dcs, issuecs = directory()
    dcs.ingest(issuecs(s))
    dcs.ingest(issuecs(t | {"release": "s1"}))
    dcs.ingest(issuecs(t | {"release": "s2"}))
    assert not dcs.search(CAP, trials=True, **ARGS).complete
    dcs_free, issuecsf = directory()
    dcs_free.ingest(issuecsf(f))
    dcs_free.ingest(issuecsf(t | {"release": "s1"}))
    dcs_free.ingest(issuecsf(t | {"release": "s2"}))
    assert dcs_free.search(CAP, trials=True, **ARGS).complete
    # Terms and endpoint are bound into Subject.binding; unknown evidence holds TRIAL.
    m = df.find(CAP, trials=True, **ARGS)[0]
    for change in ({"terms": "other"}, {"endpoint": "https://new.example"}):
        d_alt, issue_alt = directory()
        d_alt.ingest(issue_alt(f | change))
        assert d_alt.find(CAP, trials=True, **ARGS)[0].provider != m.provider
    u = Use(m.provider, ARGS["observer"], ARGS["scope"], "owner", "op", "unit", "USD",
            1, 1, 20, "useful", True)
    assert df.find(CAP, rows=[u, replace(u, unit="other", outcome="unknown")],
                   trials=True, **ARGS)[0].state == "TRIAL"
    # Ranking caps and order.
    assert _rank(replace(m, track=Track(useful=8))) == _rank(replace(m, track=Track(useful=9)))
    assert _rank(replace(m, track=Track(knc_backers=3))) == _rank(replace(m, track=Track(knc_backers=4)))
    assert _rank(replace(m, track=Track(useful=2))) < _rank(replace(m, track=Track(useful=1)))
    assert _rank(replace(joined, settlement_track=Track(useful=1))) < _rank(joined)
    assert _rank(m) < _rank(replace(m, sponsored=True))
    assert _rank(replace(m, state="OBSERVED")) < _rank(replace(m, state="EXPIRED")) < _rank(m)
    # Candidate cap (4096) raises on overflow.
    dp = Directory(lambda *_: True)
    for j in range(32):
        dp.ingest(canonical_bytes(dict(t, issuer=str(j), signature="ok")))
    for j in range(129):
        dp.ingest(canonical_bytes(dict(
            s, issuer=f"s{j}",
            rails=[dict(r, allowed_issuers=[str(i) for i in range(32)])],
            signature="ok",
        )))
    with pytest.raises(ValueError):
        dp.find(CAP, trials=True, **ARGS)




@pytest.mark.parametrize("raw", [
    b"\xef\xbb\xbf{}",
    b'{"x":"\xed\xa0\x80"}',
    b'{"x":"\\ud800"}',
    b'{"x":{"y":1,"y":2}}',
    b'{"x":9007199254740992}',
    b'{"x":-0}',
    b'{"x":-1}',
    b'{"x":1.0}',
    b'{"x":1e0}',
    b'{"x":01}',
    b'{} {}',
])
def test_every_profile_reading_rule_is_enforced(raw):
    from wwaa_core.services import parse_json
    with pytest.raises((TypeError, ValueError, UnicodeError)):
        parse_json(raw)


def test_reading_depth_counts_containers_and_not_the_scalar_inside_one():
    from wwaa_core.services import parse_json
    at_limit = "[" * 64 + "0" + "]" * 64
    too_deep = "[" * 65 + "]" * 65
    assert parse_json(at_limit) == strict_loads(at_limit)
    for read in (parse_json, strict_loads):
        with pytest.raises(ValueError, match="nesting"):
            read(too_deep)
    assert parse_json('{"x":"\\ud83d\\ude00"}') == {"x": "😀"}


@pytest.mark.parametrize("endpoint", [
    "https://example.com",
    "https://letters-123_under.example:65535/path",
    "https://999.999.999.999",
    "https://[2001:db8::1]",
    "https://[::ffff:192.0.2.1]:443/a/%2f%20%FF",
])
def test_endpoint_form_accepts_the_new_valid_boundaries(endpoint):
    assert validate(offers()[0] | {"endpoint": endpoint})["endpoint"] == endpoint


@pytest.mark.parametrize("endpoint", [
    "http://example.com", "HTTPS://example.com", "https://", "https://host%25.example",
    "https://host:", "https://host:0", "https://host:65536", "https://host:01",
    "https://host:+1", "https://2001:db8::1", "https://[not-ipv6]",
    "https://[fe80::1%25eth0]", "https://user@host", "https://host/path?x=1",
    "https://host/path#x", "https://host/path\\x", "https://host/%",
    "https://host/%0", "https://host/%GG", "https://host:443x",
])
def test_endpoint_form_rejects_each_new_invalid_boundary(endpoint):
    with pytest.raises(ValueError):
        validate(offers()[0] | {"endpoint": endpoint})


def test_origins_use_endpoint_host_port_and_percent_rules_without_a_path():
    from wwaa_core.services import _url
    for origin in ("https://host_name:1", "https://[2001:db8::1]:65535"):
        _url(origin, origin=True)
    for origin in ("https://host/", "https://host/path", "https://host:01", "https://[::1%25x]"):
        with pytest.raises(ValueError):
            _url(origin, origin=True)


def test_received_record_limit_is_separate_and_changes_nothing(monkeypatch):
    from wwaa_core import services
    s = offers()[0] | {"rails": []}
    d = Directory(lambda *_: True)
    d.ingest(canonical_bytes(dict(s, signature="ok")))
    before = d.snapshot()
    too_long = b" " * (services.RECORD_LIMIT + 1)

    def must_not_read(_):
        raise AssertionError("oversized record was parsed")

    monkeypatch.setattr(services, "parse_json", must_not_read)
    with pytest.raises(ValueError, match="record text too long"):
        d.ingest(too_long)
    assert Directory.restore([too_long], lambda *_: True).unreadable
    assert d.snapshot() == before
    assert services.RECORD_LIMIT == services.MANIFEST_LIMIT
    assert services.RECORD_LIMIT != services.LIMIT


def test_a_retired_withdrawal_remains_the_floor_after_two_restarts():
    body = offers()[0] | {"rails": []}
    accepted = {"k1", "k2"}
    verify = lambda issuer, message, signature: signature in accepted
    old = publish(body, lambda _: "k1")
    withdrawal = withdraw(body, 2, lambda _: "k2")
    d = Directory(verify)
    assert d.ingest(old) == "CURRENT"
    assert d.ingest(withdrawal) == "WITHDRAWN"
    accepted.remove("k2")
    assert d.search(CAP, trials=True, **ARGS).complete
    after = Directory.restore(d.snapshot(), verify, incomplete=d.incomplete, dropped=d.dropped)
    for _ in range(2):
        assert after.ingest(old) == "STALE"
        page = after.search(CAP, trials=True, **ARGS)
        assert not page.matches and not page.complete and page.reasons == ("witness_overflow",)
        after = Directory.restore(after.snapshot(), verify, incomplete=after.incomplete, dropped=after.dropped)


def test_an_unaccepted_head_keeps_its_body_for_repair_conflict_and_replacement():
    body = offers()[0] | {"rails": []}
    accepted = {"old", "new"}
    verify = lambda issuer, message, signature: signature in accepted
    d = Directory(verify)
    d.ingest(publish(body, lambda _: "old"))
    accepted.remove("old")
    repaired = Directory.restore(d.snapshot(), verify)
    assert repaired.ingest(publish(body, lambda _: "new")) == "CURRENT"
    assert len(repaired.find(CAP, trials=True, **ARGS)) == 1
    assert repaired.search(CAP, trials=True, **ARGS).complete

    conflicted = Directory.restore(d.snapshot(), verify)
    assert conflicted.ingest(publish(body | {"terms": "other"}, lambda _: "new")) == "CONFLICT"
    assert not conflicted.find(CAP, trials=True, **ARGS)
    assert conflicted.search(CAP, trials=True, **ARGS).reasons == ("conflict",)
    assert conflicted.ingest(publish(body | {"sequence": 2}, lambda _: "new")) == "CURRENT"
    assert conflicted.search(CAP, trials=True, **ARGS).complete


def test_a_conflict_survives_when_none_of_its_keys_is_accepted_after_restore():
    body = offers()[0] | {"rails": []}
    verify = lambda issuer, message, signature: False
    records = [publish(body | {"release": release}, lambda _: signature)
               for release, signature in (("v1", "a"), ("v2", "b"))]
    after = Directory.restore(records, verify)
    for _ in range(2):
        page = after.search(CAP, trials=True, **ARGS)
        assert not page.matches and not page.complete and page.reasons == ("conflict",)
        assert len(after.snapshot()) == 2
        after = Directory.restore(after.snapshot(), verify, dropped=after.dropped)


def test_a_dropped_sequence_above_a_held_record_is_a_floor():
    body = offers()[0] | {"rails": []}
    key = tuple(body[k] for k in ("issuer", "role", "capability", "audience"))
    records = [publish(body | {"sequence": 2}, lambda _: "ok")]
    d = Directory.restore(records, lambda *_: True, dropped=((key, 4),))
    page = d.search(CAP, trials=True, **ARGS)
    assert not page.matches and not page.complete
    assert d.ingest(publish(body | {"sequence": 3}, lambda _: "ok")) == "STALE"
    assert d.ingest(publish(body | {"sequence": 4}, lambda _: "ok")) == "CURRENT"
    assert len(d.find(CAP, trials=True, **ARGS)) == 1
    again = Directory.restore(d.snapshot(), lambda *_: True, dropped=d.dropped)
    assert again.ingest(publish(body | {"sequence": 3}, lambda _: "ok")) == "STALE"
    assert len(again.find(CAP, trials=True, **ARGS)) == 1


@pytest.mark.parametrize("role,effect", [
    ("service", "observe"), ("service", "execute"), ("adapter", "observe"),
    ("adapter", "execute"), ("settlement", "settle"),
])
def test_a_need_accepts_only_the_three_effects(role, effect):
    d = Directory(lambda *_: True)
    assert d.search(CAP, role=role, effect=effect, trials=True, **ARGS).complete
    with pytest.raises(ValueError):
        d.search(CAP, role=role, effect="other", trials=True, **ARGS)


def test_a_need_that_no_offer_fits_is_no_malformed_need():
    d = Directory(lambda *_: True)
    for release in ("v1", "v2"):
        d.ingest(publish(offers()[0] | {"release": release}, lambda _: "ok"))
    for need in ({"effect": "settle"}, {"asset_id": "KNC-GENESIS", "exponent": 2}):
        page = d.search(CAP, trials=True, **ARGS, **need)
        assert not page.matches and not page.complete


def test_reading_every_source_again_keeps_a_floor_without_its_record():
    body = offers()[0] | {"rails": []}
    old = publish(body | {"sequence": 1}, lambda _: "ok")
    key = tuple(body[f] for f in ("issuer", "role", "capability", "audience"))
    d = Directory.restore([], lambda *_: True, dropped=[(key, 2)])
    manifest = b'{"service_catalog":[' + old + b"]}"
    d.refresh(["https://a.example"], lambda _: manifest, all_sources=True)
    page = d.search(CAP, trials=True, **ARGS)
    assert not page.matches and not page.complete
    assert d.ingest(publish(body | {"sequence": 3}, lambda _: "ok")) == "CURRENT"
    assert d.search(CAP, trials=True, **ARGS).complete


@pytest.mark.parametrize("option", ["required", "issuers", "settlers"])
def test_need_lists_are_distinct_bounded_identifiers(option):
    d = Directory(lambda *_: True)
    for value in (["a", "a"], [str(n) for n in range(33)], ["has space"], "a"):
        with pytest.raises(ValueError):
            d.search(CAP, trials=True, **ARGS, **{option: value})


def test_empty_operations_ask_for_nothing_and_all_rail_members_close_free_needs():
    s, t = offers()
    d = Directory(lambda *_: True)
    for body in (s, t):
        for release in ("v1", "v2"):
            d.ingest(publish(body | {"release": release}, lambda _: "ok"))
    clean = Directory(lambda *_: True)
    clean.ingest(publish(s, lambda _: "ok"))
    clean.ingest(publish(t, lambda _: "ok"))
    assert clean.search(CAP, required=[], trials=True, **ARGS).eligible == 1
    for option in ({"asset_id": "KNC-GENESIS"}, {"rail_id": "clearing"}, {"exponent": 6},
                   {"proof_policy": "book-v1"}, {"finality": "booked"}):
        need = {"paid": "free", **option}
        assert d.search(CAP, trials=True, **need, **ARGS).complete, need
    assert not d.search(CAP, paid="free", trials=True, **ARGS).complete


def test_profile_version_names_are_exact():
    for profile in ("WWAP-SERVICE/00.1", "WWAP-SERVICE/0.2", "WWAP-SERVICE/1", "WWAP-SERVICE/1.0"):
        with pytest.raises(ValueError):
            validate(offers()[0] | {"profile": profile})
    for profile in ("WWAP-SERVICE/1.", "WWAP-SERVICE/.1", "WWAP-SERVICE/1..0", "WWAP-SERVICE/"):
        with pytest.raises(ValueError):
            validate(offers()[0] | {"profile": profile})
