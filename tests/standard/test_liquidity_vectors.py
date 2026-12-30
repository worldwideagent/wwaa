"""Replay every published WWAP Liquidity case, without the reference implementation."""
import json
import sys
from pathlib import Path

from wwaa.standard import liquidity, records
from wwaa.standard.encoding import canonical, digest
from wwaa.standard.errors import Refused

if __name__ != "__main__":
    import pytest


def answer(group, case, shared):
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
    policy = shared[case["policy"]]
    if group == "observations":
        liquidity.check_observation(policy, case["observation"], case.get("input"))
        return {"accepted": True}
    assert group == "results"
    return {"input_digest": digest(case["input"]), "result": liquidity.compute(policy, case["input"])}


def reply(group, case, shared):
    try:
        return answer(group, case, shared)
    except Refused as error:
        return {"error": error.code}


if __name__ == "__main__":
    inputs = json.load(sys.stdin)
    if not inputs or not all(name.startswith("liquidity/") for name in inputs):
        raise SystemExit("Supply an export of liquidity or a group such as liquidity/observations")
    replies = {name: {case["id"]: reply(name.removeprefix("liquidity/"), case, data.get("records", {}))
                      for case in data["cases"]} for name, data in inputs.items()}
    print(json.dumps(replies, allow_nan=False))
    raise SystemExit


ROOT = Path(__file__).parents[1] / "vectors" / "liquidity"
GROUPS = {path.stem: json.loads(path.read_bytes()) for path in sorted(ROOT.glob("*.json"))}
CASES = [(k, c) for k, group in GROUPS.items() for c in group["cases"]]


def test_selection():
    index = json.loads((ROOT.parent / "index.json").read_bytes())
    expected = {row["file"]: row["cases"] for row in index["files"] if row["file"].startswith("liquidity/")}
    assert {f"liquidity/{k}.json": len(doc["cases"]) for k, doc in GROUPS.items()} == expected
    assert len(CASES) == len({(k, c["id"]) for k, c in CASES})


@pytest.mark.parametrize(("group", "case"), [pytest.param(k, c, id=f"{k}-{c['id']}") for k, c in CASES])
def test_case(group, case):
    question = dict(case)
    expected = question.pop("expect")
    before = canonical(question)
    actual = reply(group, question, GROUPS[group].get("records", {}))
    assert canonical(question) == before
    assert json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True, allow_nan=False)
