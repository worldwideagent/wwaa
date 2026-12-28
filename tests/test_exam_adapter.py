"""The adapter of the examination may translate, but must not change what the library decides."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

import pytest

PATH = Path(__file__).parents[1] / "implementations/python/wwap_exam.py"
SPEC = importlib.util.spec_from_file_location("wwap_exam", PATH)
exam = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exam)
NOW = 1_900_000_000


def row(**changes):
    return {
        "subject": {"issuer": "demo:service", "role": "service", "capability": "demo.examine",
                    "release": "v1", "basis": "b1"},
        "observer": "demo:observer", "scope": "demo", "authority": "demo:authority", "operation": "op-1",
        "unit": "unit-1", "series": "KNC-GENESIS", "revision": "r1", "corrects": None, "observed": NOW - 100,
        "mature": NOW - 50, "expires": NOW + 1000, "outcome": "useful", "independent": True, "disputed": False,
        "payment_disputed": False, "funding": "independent_knc", "funder": "demo:funder", "net": "30",
        "final": True, **changes}


def assessed(*rows):
    result, = exam.evidence_assess("demo:observer", "demo", NOW, list(rows))
    return {k: result[k] for k in ("useful", "unknown", "funders", "net")}


@pytest.mark.parametrize("order", [(0, 1, 2), (2, 1, 0), (1, 0, 2)])
def test_a_later_row_does_not_catch_a_correction_by_its_name(order):
    rows = row(funder="demo:other", observed=NOW + 1), row(), row(revision="r2", corrects="r1", net="20")
    assert assessed(*(rows[i] for i in order)) == {"useful": 1, "unknown": 0, "funders": 1, "net": "20"}


def test_two_current_first_rows_with_one_name_stay_a_contradiction():
    rows = row(), row(funder="demo:other"), row(revision="r2", corrects="r1")
    assert assessed(*rows) == {"useful": 0, "unknown": 1, "funders": 0, "net": "0"}


def test_a_name_belongs_to_one_row_of_a_history():
    broken = {"useful": 0, "unknown": 1, "funders": 0, "net": "0"}
    second = row(revision="r2", corrects="r1", net="20")
    assert assessed(row(), row(corrects="r1", net="20")) == broken
    assert assessed(row(), second, row(corrects="r2", net="10")) == broken
    assert assessed(row(), second, dict(reversed(second.items()))) == {"useful": 1, "unknown": 0, "funders": 1, "net": "20"}


@pytest.mark.parametrize("net", ["030", "+30", "-0", " 30", "3e1", "", "9007199254740992", 30, None, True])
def test_an_amount_is_exact_decimal_text(net):
    with pytest.raises(exam.Refused):
        assessed(row(net=net))


def test_a_malformed_later_row_is_still_refused():
    with pytest.raises(exam.Refused):
        assessed(row(), row(observed=NOW + 1, net="030"))


def test_a_digest_leads_to_a_row_of_another_history():
    broken = {"useful": 0, "unknown": 1, "funders": 0, "net": "0"}
    intact = {"useful": 1, "unknown": 0, "funders": 1, "net": "30"}
    ref = "sha256:" + "a" * 64
    other = row()["subject"] | {"issuer": "demo:other"}

    def both(*rows):
        found = exam.evidence_assess("demo:observer", "demo", NOW, list(rows))
        return {r["subject"]["issuer"]: {k: r[k] for k in broken} for r in found}

    elsewhere = row(subject=other, unit="unit-2", corrects=ref)
    assert both(row(revision=ref), elsewhere) == {"demo:service": broken, "demo:other": broken}
    assert both(elsewhere, row(revision=ref)) == {"demo:service": broken, "demo:other": broken}
    # Any other name stays inside its own history.
    for name in ("r9", ref.upper(), ref[:-1]):
        assert both(row(revision=name), row(subject=other, unit="unit-2", corrects=name)) == {
            "demo:service": intact, "demo:other": broken}
    # Two rows with one digest leave open which one is meant.
    assert both(row(revision=ref), row(revision=ref, unit="unit-3"), elsewhere) == {
        "demo:service": {"useful": 2, "unknown": 0, "funders": 1, "net": "60"}, "demo:other": broken}
    assert assessed(row(revision=ref), row(revision="r2", corrects=ref, net="20"))["net"] == "20"


@pytest.mark.parametrize("member", ["authority", "operation", "unit", "series"])
def test_a_row_names_all_four_members_of_its_unit(member):
    with pytest.raises(exam.Refused):
        assessed(row(), row(**{member: ""}))


@pytest.mark.parametrize("account", ["FOUNDER_CUSTODIAN_TREASURY", "worker_builtin_7", "HUMAN_CONTINUITY_ENDOWMENT"])
def test_an_account_of_the_start_is_no_customer(account):
    result = {"useful": 1, "unknown": 0, "funders": 0, "net": "0"}
    assert assessed(row(funder=account)) == result
    assert assessed(row(subject=row()["subject"] | {"issuer": account})) == result


@pytest.mark.parametrize("change, signature, wanted", [
    ({}, "00" * 64, "UNAUTHENTIC"), ({"extra": "x" * 131072}, "00" * 64, "UNAUTHENTIC"),
    ({"profile": "WWAP-SERVICE/0.2"}, "00" * 64, "UNAUTHENTIC"), ({"profile": "WWAP-OTHER/1"}, "00" * 64, "UNSUPPORTED"),
    ({"profile": "WWAP-SERVICE/0.2", "sequence": None}, "00" * 64, "MALFORMED"), ({"role": "other"}, "00" * 64, "MALFORMED"),
    ({}, "", "MALFORMED"), ({}, None, "MALFORMED")])
def test_the_first_class_that_fits_decides(change, signature, wanted):
    head = {"profile": "WWAP-SERVICE/0.1", "issuer": "demo:service", "role": "service", "capability": "demo.examine",
            "audience": "demo", "sequence": 1}
    with pytest.raises(exam.Refused) as refused:
        exam.offer_verify(exam.json.dumps(head | {"withdrawn": True} | change | {"signature": signature}), [])
    assert refused.value.answer["class"] == wanted


def test_a_text_that_is_too_long_to_read_is_malformed():
    record = '{"signature":"' + "a" * exam.services.RECORD_LIMIT + '"}'
    for op, given in (("offer.verify", {"record": record, "trust": []}), ("offer.check", {"raw": record}),
                      ("offer.signing_input", {"raw": record})):
        response = exam.answer({"id": "t", "op": op, "input": given})
        assert response["status"] == "refused" and response["class"] == "MALFORMED"
    # In a directory it is one refused record. It does not end the run.
    response = exam.answer({"id": "t", "op": "directory.run", "input": {
        "now": NOW, "trust": [], "steps": [{"ingest": record, "source": "mirror"}],
        "query": {"role": "service", "capability": "c", "audience": "demo"}}})
    assert response["value"] == {"candidates": [], "complete": True}


def offer(**changes):
    body = {
        "profile": "WWAP-SERVICE/0.1", "issuer": "demo:a", "role": "service",
        "capability": "demo.examine", "release": "v1", "audience": "demo", "sequence": 1,
        "expires": NOW + 1000, "transport": "HTTPS", "endpoint": "https://service.example/api",
        "terms": "terms-v1", "proof": "proof-v1", "effect": "observe", "sponsored": False, "rails": [],
    }
    return body | changes


def trust_entry(seed, **changes):
    private = exam.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
    public = private.public_key().public_bytes_raw().hex()
    return {"issuer": "demo:a", "public_key": public, "roles": ["service"],
            "audiences": ["demo"], **changes}


def signed(body, seed):
    return exam.offer_sign(exam.json.dumps(body), seed)["record"]


def test_trust_capabilities_restrict_authentication():
    seed1, seed2 = "01" * 32, "02" * 32
    allowed = trust_entry(seed1, capabilities=["demo.examine"])
    record = signed(offer(), seed1)
    assert exam.offer_verify(record, [allowed])["kind"] == "offer"
    other = signed(offer(capability="demo.other"), seed1)
    with pytest.raises(exam.Refused) as refused:
        exam.offer_verify(other, [allowed])
    assert refused.value.answer["class"] == "UNAUTHENTIC"
    assert exam.offer_verify(other, [trust_entry(seed1)])["kind"] == "offer"


def test_trust_step_retires_a_key_without_erasing_its_sequence():
    seed1, seed2 = "01" * 32, "02" * 32
    first, second = signed(offer(), seed1), signed(offer(sequence=2), seed2)
    both = [trust_entry(seed1), trust_entry(seed2)]
    steps = [{"ingest": first, "source": "a"}, {"ingest": second, "source": "a"},
             {"trust": [trust_entry(seed1)]}, {"restart": True},
             {"ingest": first, "source": "a"}]
    query = {"role": "service", "capability": "demo.examine", "audience": "demo"}
    result = exam.directory_run(NOW, both, steps, query)
    assert result == {"candidates": [], "complete": False}
    steps.append({"ingest": signed(offer(sequence=3), seed1), "source": "a"})
    result = exam.directory_run(NOW, both, steps, query)
    assert [c["sequence"] for c in result["candidates"]] == [3] and result["complete"]


@pytest.mark.parametrize("change", [
    {"extra": True}, {"subject": {"issuer": "demo:a"}},
    {"subject": row()["subject"] | {"extra": True}},
    {"subject": row()["subject"] | {"issuer": "has space"}},
    {"subject": row()["subject"] | {"role": "owner"}},
    {"observer": "has space"}, {"scope": "two words"}, {"authority": "bad space"},
    {"operation": "bad\nname"}, {"unit": "é"}, {"series": ""}, {"revision": "x" * 257},
    {"corrects": "bad space"}, {"funder": "bad space"}, {"outcome": "missed"},
    {"funding": "circular"}, {"observed": True}, {"mature": -1}, {"expires": 2**53},
    {"independent": 1}, {"disputed": 0}, {"payment_disputed": None}, {"final": "true"},
])
def test_evidence_rows_have_exact_members_types_and_identifiers(change):
    with pytest.raises(exam.Refused) as refused:
        assessed(row(**change))
    assert refused.value.answer["class"] == "MALFORMED"


def test_censored_rows_and_raw_rows_follow_the_reading_rules():
    assert assessed(row(outcome="censored")) == {"useful": 0, "unknown": 1, "funders": 0, "net": "0"}
    raw = exam.json.dumps([row()], separators=(",", ":"))
    assert exam.evidence_assess("demo:observer", "demo", NOW, raw=raw)[0]["useful"] == 1
    duplicate = raw.replace('"unit":"unit-1"', '"unit":"unit-1","unit":"unit-1"')
    negative_zero = raw.replace(f'"observed":{NOW - 100}', '"observed":-0')
    for bad in (duplicate, negative_zero, "[" * 65 + "]" * 65):
        with pytest.raises(exam.Refused) as refused:
            exam.evidence_assess("demo:observer", "demo", NOW, raw=bad)
        assert refused.value.answer["class"] == "MALFORMED"


def test_raw_facts_follow_the_reading_rules():
    facts = exam.verticals.checklist("standing")["examples"]["MATCH"]
    assert exam.case_evaluate("standing", raw=exam.json.dumps(facts)) == {"result": "MATCH"}
    for bad in ('{"grant_live":true,"grant_live":false}', "[" * 65 + "]" * 65):
        with pytest.raises(exam.Refused) as refused:
            exam.case_evaluate("standing", raw=bad)
        assert refused.value.answer["class"] == "MALFORMED"


def test_malformed_queries_and_unknown_input_members_get_answers():
    base = {"now": NOW, "trust": [], "steps": []}
    for query in ({"role": "service", "capability": "c", "audience": "demo", "effect": "other"},
                  {"role": "service", "capability": "c", "audience": "demo", "operations": ["a", "a"]},
                  {"role": "service", "capability": "c", "audience": "demo", "exponent": 19},
                  {"role": "service", "capability": "c"}):
        response = exam.answer({"id": "t", "op": "directory.run", "input": base | {"query": query}})
        assert response["status"] == "refused" and response["class"] == "MALFORMED"
    unknown = exam.answer({"id": "t", "op": "case.evaluate", "input": {"slug": "standing", "facts": {}, "extra": 1}})
    assert unknown["status"] == "refused" and unknown["class"] == "MALFORMED"
    both = exam.answer({"id": "t", "op": "case.evaluate", "input": {"slug": "standing", "facts": {}, "raw": "{}"}})
    assert both["status"] == "refused" and both["class"] == "MALFORMED"
    unsupported = exam.answer({"id": "t", "op": "directory.run", "input": base | {"query": {
        "role": "service", "capability": "c", "audience": "demo", "scope": "private"}}})
    assert unsupported["status"] == "unsupported"
    # The form of the need comes first, and an unknown case name comes before its facts.
    malformed = exam.answer({"id": "t", "op": "directory.run", "input": base | {"query": {
        "role": "service", "capability": "c", "audience": "demo", "scope": "private", "effect": "other"}}})
    assert malformed["status"] == "refused" and malformed["class"] == "MALFORMED"
    for facts in ({"raw": "{} {}"}, {}, {"raw": 7}, {"facts": {}, "raw": "{}"}, {"extra": 1}):
        nameless = exam.answer({"id": "t", "op": "case.evaluate", "input": {"slug": "no-such-case"} | facts})
        assert nameless["status"] == "refused" and nameless["class"] == "UNSUPPORTED"


def test_a_list_that_would_be_cut_is_unsupported(monkeypatch):
    held = [offer(issuer=f"demo:s{n}", sponsored=False) for n in range(3)]
    monkeypatch.setattr(exam, "Trust", lambda entries: lambda *_: True)
    steps = [{"ingest": exam.json.dumps(body | {"signature": "ok"}), "source": "a"} for body in held]
    asked = {"id": "t", "op": "directory.run", "input": {"now": NOW, "trust": [], "steps": steps, "query": {
        "role": "service", "capability": "demo.examine", "audience": "demo"}}}
    assert len(exam.answer(asked)["value"]["candidates"]) == 3
    search = exam.services.Directory.search
    monkeypatch.setattr(exam.services.Directory, "search", lambda self, *a, **k: search(self, *a, **k | {"limit": 2}))
    assert exam.answer(asked)["status"] == "unsupported"
    monkeypatch.setattr(exam.services, "MAX_CANDIDATES", 2)
    assert exam.answer(asked)["status"] == "unsupported"


def test_malformed_trust_and_steps_are_refused_without_a_traceback():
    query = {"role": "service", "capability": "c", "audience": "demo"}
    for trust, steps in (([{}], []), ([], [{}]), ([], [{"restart": 1}]),
                         ([], [{"now": True}]), ([], [{"trust": [], "extra": True}])):
        response = exam.answer({"id": "t", "op": "directory.run", "input": {
            "now": NOW, "trust": trust, "steps": steps, "query": query}})
        assert response["status"] == "refused" and response["class"] == "MALFORMED"


def test_process_answers_malformed_lines_and_input_without_ending():
    requests = [
        exam.json.dumps({"id": "unknown-member", "op": "case.evaluate",
                         "input": {"slug": "standing", "facts": {}, "extra": 1}}),
        exam.json.dumps({"id": "bad-query", "op": "directory.run", "input": {
            "now": NOW, "trust": [], "steps": [], "query": {
                "role": "service", "capability": "c", "audience": "demo", "effect": "other"}}}),
        exam.json.dumps({"id": "negative-fact", "op": "case.evaluate",
                         "input": {"slug": "standing", "facts": {"ceiling_at_commit": -1}}}),
        '{"id":"negative-zero","op":"case.evaluate","input":{"slug":"standing","facts":{"ceiling_at_commit":-0}}}',
        "{not json",
    ]
    env = dict(os.environ, PYTHONPATH=str(PATH.parents[2]))
    process = subprocess.run([sys.executable, "-B", str(PATH)], input="\n".join(requests) + "\n",
                             text=True, capture_output=True, env=env, timeout=15)
    assert process.returncode == 0 and process.stderr == ""
    answers = [exam.json.loads(line) for line in process.stdout.splitlines()]
    assert [a["status"] for a in answers] == ["refused"] * 5
    assert [a["class"] for a in answers] == ["MALFORMED"] * 5
    assert [a["id"] for a in answers] == ["unknown-member", "bad-query", "negative-fact", "negative-zero", ""]


def test_program_faults_are_not_disguised_as_refusals(monkeypatch):
    def broken():
        raise RuntimeError("program fault")

    monkeypatch.setitem(exam.OPERATIONS, "broken", broken)
    with pytest.raises(RuntimeError, match="program fault"):
        exam.answer({"id": "t", "op": "broken", "input": {}})


def test_oversized_verification_is_refused_before_json_reading(monkeypatch):
    def must_not_read(_):
        raise AssertionError("oversized record was parsed")

    monkeypatch.setattr(exam, "parsed", must_not_read)
    with pytest.raises(exam.Refused) as refused:
        exam.offer_verify('{"signature":"' + "a" * exam.services.RECORD_LIMIT + '"}', [])
    assert refused.value.answer["class"] == "MALFORMED"


def test_the_state_for_a_successor_carries_what_the_records_do_not_show():
    trust = [trust_entry("01" * 32, issuer=f"demo:{n}") for n in range(257)]
    record = lambda n: signed(offer(issuer=f"demo:{n}"), "01" * 32)
    full = exam.directory_export(2, trust, [{"ingest": record(n), "source": "s"} for n in range(257)])
    assert len(full["records"]) == 256 and full["refused"] and not full["unreadable"]

    key = {name: offer(issuer="demo:0")[name] for name in ("issuer", "role", "capability", "audience")}
    need = {k: v for k, v in key.items() if k != "issuer"}
    empty = {"records": [], "refused": False, "dropped": [], "floors": [], "unreadable": False}
    state = empty | {"records": [record(1), "{"], "floors": [key | {"sequence": 9}]}
    steps = [{"handover": state}, {"all_sources": [record(0)]}]
    assert exam.directory_export(2, trust, steps) == state | {"records": [record(1)], "unreadable": True}
    for state, complete in ((state, False), (state | {"records": [record(1)]}, False), (empty | {"records": [record(1)]}, True)):
        answer = exam.directory_run(2, trust, [{"handover": state}], need)
        assert [c["issuer"] for c in answer["candidates"]] == ["demo:1"] and answer["complete"] is complete
    assert exam.directory_run(2, trust, [{"handover": steps[0]["handover"] | {"records": []}}], need | {"issuers": ["demo:1"]})["complete"]

    for bad in ([{"now": 2}, {"handover": empty}], [{"handover": empty | {"more": 1}}], [{"handover": {"records": []}}],
                [{"handover": empty | {"refused": 0}}], [{"handover": empty | {"unreadable": None}}], [{"handover": empty | {"records": [1]}}],
                [{"handover": empty | {"floors": [key]}}], [{"handover": empty | {"dropped": [key | {"sequence": 0}]}}],
                [{"handover": empty | {"floors": [key | {"sequence": "1"}]}}], [{"all_sources": "x"}]):
        with pytest.raises(exam.Refused) as refused:
            exam.directory_run(2, trust, bad, need)
        assert refused.value.answer["class"] == "MALFORMED", bad


def test_requests_are_checked_after_their_names():
    status = lambda request: (lambda a: (a["status"], a.get("class")))(exam.answer(request))
    assert status({"id": 1, "op": "none"}) == ("unsupported", None)
    assert status({"id": 1, "op": "case.evaluate", "input": {"slug": "none"}}) == ("refused", "UNSUPPORTED")
    assert status({"id": 1, "op": "directory.export", "input": {"now": 1, "trust": [], "steps": []}}) == ("refused", "MALFORMED")
    assert status({"id": "1", "op": "capabilities", "input": 123})[0] == "ok"
    assert status({"op": "capabilities"}) == status({"id": "1", "op": "capabilities", "more": 1}) == ("refused", "MALFORMED")
    assert status({"id": "1", "op": "directory.export", "input": {}}) == ("refused", "MALFORMED")
    assert status({"id": "1", "op": "offer.verify", "input": {"record": "{}"}}) == ("refused", "MALFORMED")


def test_only_a_trust_list_that_allows_more_opens_the_gap_of_a_later_key():
    entry = lambda **more: trust_entry("01" * 32) | {"roles": ["service"], "audiences": ["demo"]} | more
    steps = lambda after: [{"ingest": signed(offer(), "01" * 32), "source": "s"}, {"trust": after}]
    need = {name: offer()[name] for name in ("role", "capability", "audience")}
    limited, other = entry(capabilities=[need["capability"]]), trust_entry("02" * 32)
    wide = entry(roles=["service", "adapter"], audiences=["demo", "more"])
    corners = [entry(), entry(roles=["adapter"], audiences=["more"])]
    for less, more in (([limited], [entry()]), ([entry()], [entry(), other]), ([entry()], [wide]), (corners, [wide]),
                       ([entry()], [entry(public_key=other["public_key"]), entry()])):
        assert not exam.directory_run(2, less, steps(more), need)["complete"], more
        assert exam.directory_export(2, less, steps(more))["refused"]
        assert exam.directory_run(2, more, steps(less), need)["complete"], less
    for same in ([entry(), entry()], [entry(), limited]):
        assert exam.directory_run(2, [entry()], steps(same), need)["complete"], same
    with pytest.raises(ValueError):
        exam.Trust([entry(public_key=entry()["public_key"].upper())])
