"""The demo exercises local discovery with simulated external observations."""

import json
import subprocess
import sys

from wwaa_core.service_demo import run


def test_trial_to_settled_to_refunded():
    report = run()
    trial, pending, settled, refunded, withdrawn = report["stages"].values()
    assert {r["state"] for r in trial["candidates"]} == {"TRIAL"}
    assert {r["state"] for r in pending["candidates"]} == {"OBSERVED"}
    assert {r["role"] for r in settled["candidates"]} == {"service", "adapter", "settlement"}
    assert {r["settler"] for r in settled["candidates"] if r["role"] != "settlement"} == {
        "demo:settlement"
    }
    assert all(t["useful"] == 1 for t in settled["evidence"].values())
    assert [t["total_fee_support_micro"] for t in report["stages"].values()] == [0, 0, 100, 0, 0]
    assert settled["evidence"]["service"]["knc_backers"] == 1
    assert settled["evidence"]["service"]["knc_micro"] == report["fee_micro"]
    assert report["principal_micro"] == 100_000_000
    assert pending["evidence"] == refunded["evidence"] == withdrawn["evidence"]
    beneficiary = report["examiner_service"]
    assert pending["rank"].index(beneficiary) == 1
    assert settled["rank"][0] == beneficiary
    assert refunded["rank"] == pending["rank"]
    assert beneficiary not in withdrawn["rank"] and len(withdrawn["rank"]) == 1


def test_offline_cli_reproducible():
    raw = subprocess.check_output([sys.executable, "-B", "-m", "wwaa_core.service_demo"],
                                  timeout=15)
    assert json.loads(raw) == run()


def test_the_demo_refuses_options_that_it_does_not_have():
    done = subprocess.run([sys.executable, "-B", "-m", "wwaa_core.service_demo", "--stage", "2"], capture_output=True, text=True)
    assert done.returncode == 2 and not done.stdout and "usage" in done.stderr
