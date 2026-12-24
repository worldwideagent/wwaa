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
