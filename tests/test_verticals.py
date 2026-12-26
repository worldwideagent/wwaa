"""Offline examples check discovery and examiner comparisons separately."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from wwaa_core import service_starter, verticals


SLUGS = ("standing", "memory", "discovery", "interop", "payment",
         "commerce", "science", "enterprise", "economics", "inference")


@pytest.mark.parametrize("slug", SLUGS)
def test_generated_offers_match_via_sdk_and_keep_checklist_separate(tmp_path, slug):
    folder = tmp_path / slug
    verticals.initialize(slug, folder)
    observed = service_starter.inspect_folder(
        folder, 1900000000, *service_starter.demo_callbacks()
    )
    offers = {offer["role"]: offer for offer in observed["offers"]}
    assert observed["active"] == 3 and observed["mode"] == "local_trial_only"
    assert set(offers) == {"service", "adapter", "settlement"}
    for row in offers.values():
        assert row["state"] == "TRIAL"
    for role in ("service", "adapter"):
        assert offers[role]["settlers"] == [offers["settlement"]["issuer"]]
    assert offers["adapter"]["capability"] == f"{slug}.translate"
    checklist = json.loads((folder / "examination/checklist.json").read_text())
    assert checklist == verticals.checklist(slug)
    assert checklist["mode"] == "synthetic_only"
    assert checklist["capability"] == offers["service"]["capability"]
    # The checklist cannot make an incompatible rail usable.
    path = folder / "settlement.json"
    ad = json.loads(path.read_text())
    ad["rails"][0]["asset_id"] = "OTHER"
    path.write_text(json.dumps(ad))
    with pytest.raises(ValueError):
        service_starter.inspect_folder(folder, 1900000000, *service_starter.demo_callbacks())


@pytest.mark.parametrize("slug", SLUGS)
def test_all_facts_required_and_individually_falsifiable(slug):
    fixture = verticals.checklist(slug)
    examples = fixture["examples"]
    assert set(examples) == {"MATCH", "CONTRADICTION", "INCONCLUSIVE"}
    for verdict, facts in examples.items():
        assert verticals.evaluate(slug, facts)["status"] == verdict
    expected = examples["MATCH"]
    assert len(expected) == len(fixture["required"])
    assert len({row["authority"] for row in fixture["required"]}) > 1
    for field, value in expected.items():
        partial = expected.copy()
        del partial[field]
        result = verticals.evaluate(slug, partial)
        assert result == dict(status="INCONCLUSIVE", missing=[field], contradicted=[])
        partial[field] = None
        assert verticals.evaluate(slug, partial) == result
        partial[field] = {str: "OTHER", int: 78, bool: False}[type(value)]
        assert verticals.evaluate(slug, partial) == dict(
            status="CONTRADICTION", missing=[], contradicted=[field]
        )


@pytest.mark.parametrize("facts", [
    None, [], {"other": True}, {"postings_at_commit": False},
    {"postings_at_commit": -1}, {"postings_at_commit": 2**53},
    {"postings_at_commit": 0.0}, {"grant_live": 1}, {"enforcement": ""},
])
def test_reject_malformed_facts(facts):
    with pytest.raises(ValueError):
        verticals.evaluate("standing", facts)


def test_refusal_does_not_establish_reason_or_outcome():
    facts = verticals.checklist("standing")["examples"]["MATCH"]
    facts.update(reason=None, postings_at_commit=1)
    assert verticals.evaluate("standing", facts) == dict(
        status="CONTRADICTION", contradicted=["postings_at_commit"], missing=["reason"]
    )


def test_inference_offer_requires_paid_execution_and_separate_capacity_evidence(tmp_path):
    folder = tmp_path / "compute"
    verticals.initialize("inference", folder)
    offer = json.loads((folder / "service.json").read_text())
    assert (offer["capability"], offer["effect"]) == ("inference.text.generate", "execute")
    assert (offer["terms"], offer["proof"]) == ("inference-terms-v1", "inference-proof-v1")
    assert (folder / "examination/README.md").is_file()
    facts = verticals.checklist("inference")["examples"]["MATCH"]
    assert offer["release"] == facts["model_revision"]
    for name in ("service", "adapter", "settlement"):
        rail, = json.loads((folder / f"{name}.json").read_text())["rails"]
        assert rail["rail_id"] == "demo:member-book"
        assert rail["asset_id"] == facts["asset_id"] == "MEMBER-CREDIT"
        assert rail["exponent"] == 6
        assert {"reserve", "status", "reconcile", "refund"} <= set(rail["operations"])
    due, remainder = divmod(
        facts["input_tokens"] * 1_800_000 + facts["output_tokens"] * 5_750_000, 1_000_000
    )
    assert remainder == 0
    assert due == facts["debited_microcredits"] == 29_500 < facts["ceiling_microcredits"]
    assert facts["job_id"] == facts["reconciled_job_id"] == facts["debited_job_id"]
    assert facts["lease_id"] == facts["released_lease_id"]
    assert facts["delivered_result"] == facts["useful_result"]


def test_billing_does_not_establish_utility_or_justify_duplicate_execution():
    facts = verticals.checklist("inference")["examples"]["MATCH"]
    facts["useful_result"] = None
    assert verticals.evaluate("inference", facts) == dict(
        status="INCONCLUSIVE", missing=["useful_result"], contradicted=[]
    )
    facts["executions_through_retry"] = 2
    assert verticals.evaluate("inference", facts) == dict(
        status="CONTRADICTION", missing=["useful_result"], contradicted=["executions_through_retry"]
    )


def test_cli_does_not_overwrite(tmp_path, capsys):
    folder = tmp_path / "kit"
    args = ["init", "science", str(folder)]
    assert verticals.main(args) == 0
    record = json.loads(capsys.readouterr().out)
    path = folder / record["checklist"]
    path.write_text("retained")
    assert verticals.main(args) == 1
    assert path.read_text() == "retained"


def test_module_commands():
    def run(*args):
        return json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "wwaa_core.verticals", *args],
            cwd=Path(__file__).resolve().parents[1], timeout=20,
        ))

    assert set(run("list")) == set(verticals.PROFILES) == set(SLUGS)
    demo = run("demo")
    assert demo["mode"] == "synthetic_only" and set(demo["results"]) == set(SLUGS)
    for row in demo["results"].values():
        assert row["discovery"]["offline_ready"]
        assert {entry["status"] for entry in row["controls"].values()} == {
            "MATCH", "CONTRADICTION", "INCONCLUSIVE",
        }


@pytest.mark.parametrize("slug", ["payment", "inference"])
def test_observe_cli_compares_independent_input_without_attesting_it(slug):
    args = [sys.executable, "-B", "-m", "wwaa_core.verticals", "examine", slug]
    examples = verticals.checklist(slug)["examples"]
    for status, code in (("MATCH", 0), ("CONTRADICTION", 2), ("INCONCLUSIVE", 3)):
        result = subprocess.run(args, input=json.dumps(examples[status]).encode(),
                                capture_output=True, timeout=15)
        assert result.returncode == code
        record = json.loads(result.stdout)
        assert record["status"] == status and record["independently_verified"] is False
    for raw in (b'{"deliveries":1,"deliveries":2}', b" " * 65537, b'{"amount":false}'):
        assert subprocess.run(args, input=raw, capture_output=True, timeout=15).returncode == 1
    with pytest.raises(ValueError, match="expected_answers"):
        verticals.evaluate("standing", {"expected_answers": {}})


@pytest.mark.parametrize("slug", SLUGS)
def test_vertical_integration_maps_native_fields_and_runs_controls(tmp_path, slug):
    import os
    folder = tmp_path / slug
    verticals.initialize(slug, folder)
    for case in ("correct", "contradicting", "incomplete"):
        assert (folder / "native" / f"{case}.json").is_file()
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
    raw = subprocess.check_output([sys.executable, "-B", str(folder / "integration.py")],
                                  env=env, cwd=tmp_path, timeout=15)
    result = json.loads(raw)
    assert result["implementation_verified"] is False
    assert result["terms_resolved"] is False
    assert result["independently_verified"] is False
    assert result["native_controls"]["correct"]["status"] == "MATCH"
    assert result["native_controls"]["contradicting"]["status"] == "CONTRADICTION"
    assert result["native_controls"]["incomplete"]["status"] == "INCONCLUSIVE"


def test_text_that_holds_only_a_space_differs_and_empty_text_is_malformed():
    facts = {r["field"]: r["expected"] for r in verticals.checklist("standing")["required"]}
    assert verticals.evaluate("standing", facts)["status"] == "MATCH"
    assert verticals.evaluate("standing", facts | {"reason": " "})["status"] == "CONTRADICTION"
    with pytest.raises(ValueError):
        verticals.evaluate("standing", facts | {"reason": ""})
