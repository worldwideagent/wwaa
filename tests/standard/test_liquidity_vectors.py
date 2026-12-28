"""Replay every published WWAP Liquidity case, without the reference implementation."""
import json
from pathlib import Path

import pytest

from wwaa.standard import liquidity, records
from wwaa.standard.encoding import canonical, digest
from wwaa.standard.errors import Refused

ROOT = Path(__file__).parents[1] / "vectors" / "liquidity"
GROUPS = {path.stem: json.loads(path.read_bytes()) for path in sorted(ROOT.glob("*.json"))}
CASES = [(k, c) for k, group in GROUPS.items() for c in group["cases"]]


def test_selection():
    index = json.loads((ROOT.parent / "index.json").read_bytes())
    expected = {row["file"]: row["cases"] for row in index["files"] if row["file"].startswith("liquidity/")}
    assert {f"liquidity/{k}.json": len(doc["cases"]) for k, doc in GROUPS.items()} == expected
    assert len(CASES) == len({(k, c["id"]) for k, c in CASES})


def answer(group, case):
    if group == "labels":
        return {"label": liquidity.group_label(case["identities"])}
    if group == "comparisons":
        return {"outcome": liquidity.compare(*case["observations"])}
    if group == "forms":
        records.check(case["record"], case["expected_type"])
        return {"accepted": True}
    if group == "books":
        return liquidity.book_evidence(case["book"], tuple(case["asset"]), case["entries"],
                                       covered_at=case["covered_at"], after=case["after"], start=case["start"],
                                       end=case["end"], together=case.get("together", ()))
    policy = GROUPS[group]["records"][case["policy"]]
    if group == "observations":
        liquidity.check_observation(policy, case["observation"], case.get("input"))
        return {"accepted": True}
    assert group == "results"
    return {"input_digest": digest(case["input"]), "result": liquidity.compute(policy, case["input"])}


@pytest.mark.parametrize(("group", "case"), [pytest.param(k, c, id=f"{k}-{c['id']}") for k, c in CASES])
def test_case(group, case):
    before = canonical(case)
    try:
        actual = answer(group, case)
    except Refused as error:
        actual = {"error": error.code}
    assert canonical(case) == before
    assert actual == case["expect"]
