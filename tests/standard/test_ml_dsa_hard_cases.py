"""ML-DSA-65 signatures that come close to a limit or break exactly one rule of FIPS 204.

The cases of NIST leave out the largest allowed value of z, the order of the hints and the unused bytes behind them. A verifier
that forgets one of these rules accepts a second signature for the same message, so two honest programs would disagree.
"""
import json
from pathlib import Path

import pytest

from wwaa.standard import ml_dsa, suites

DATA = json.loads(Path(__file__).with_name("ml_dsa_hard_cases.json").read_text())


def parts(case):
    return [bytes.fromhex(case.get(name, DATA.get(name, ""))) for name in ("public", "message", "signature")]


@pytest.mark.parametrize("case", DATA["cases"], ids=lambda case: case["name"].replace(" ", "-"))
def test_plain_python_decides_the_hard_cases(case):
    assert ml_dsa.verify(*parts(case)) is case["valid"]


@pytest.mark.skipif(suites.backend("ml-dsa-65") != "liboqs", reason="needs liboqs")
@pytest.mark.parametrize("case", DATA["cases"], ids=lambda case: case["name"].replace(" ", "-"))
def test_liboqs_decides_the_same(case):
    assert suites.verify("ml-dsa-65", *parts(case)) is case["valid"]


def hint_bytes(places, ends):
    return bytes(places) + bytes(55 - len(places)) + bytes(ends)


def test_a_set_of_hints_has_one_encoding():
    assert ml_dsa._hints(hint_bytes([3, 9, 9], [2, 2, 3, 3, 3, 3])) == [{3, 9}, set(), {9}, set(), set(), set()]
    # The end of a row lies before the end of the row above it, and the same place is read twice.
    assert ml_dsa._hints(hint_bytes([3, 9], [2, 1, 2, 2, 2, 2])) is None
    # The end of the last row lies behind the 55 places, inside the list of ends.
    assert ml_dsa._hints(hint_bytes(range(1, 56), [55, 55, 55, 55, 55, 56])) is None
