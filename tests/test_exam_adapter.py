"""The adapter of the examination may translate, but must not change what the library decides."""
import importlib.util
from pathlib import Path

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


@pytest.mark.parametrize("net", ["030", "+30", " 30", "3e1", "", 30, None, True])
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


def test_a_text_that_is_too_long_to_read_has_no_class():
    record = '{"signature":"' + "a" * exam.services.MANIFEST_LIMIT + '"}'
    for op, given in (("offer.verify", {"record": record, "trust": []}),
                      ("directory.run", {"now": NOW, "trust": [], "steps": [{"ingest": record}], "query": {}})):
        assert exam.answer({"op": op, "input": given})["status"] == "unsupported"
