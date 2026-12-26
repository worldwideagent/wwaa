"""Offline service starter profiles and synthetic examination controls.

The comparison assumes scoped observations supplied by an examiner. It does
not gather or authenticate them. A match cannot authorize an action, award
credit or certify an operator, adapter, settlement rail or protocol.
"""

import argparse
from dataclasses import asdict, dataclass
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType

from . import service_starter as starter
from .canonical import strict_loads

SCHEMA = "WWAA-VERTICAL-EXAMPLE/0.1"

_INFERENCE_GUIDE = """# Distributed inference and compute exchange

This offline trial advertises a hypothetical executor. It runs no model,
reserves no capacity and moves no funds. The adapter only translates records.
The terms and proof labels below are illustrative. An actual contract must
pin immutable documents before acceptance.

## inference-terms-v1

Allow one job `job-1` for model revision `model-a:r1` under one bounded
capacity lease `lease-1`. Require verified enclave execution on `route-a`.
Check the receiver's current authority, lease and route immediately before
dispatch. No substitution. Hold if the evidence cannot be established.
Enclave execution alone says nothing about gateway access to plaintext.

Only the original execution is billable. One MEMBER-CREDIT buys USD 1 of
usage in this fixture. It is neither cash nor KNC. The six-decimal ledger
uses microcredits. Input costs 1,800,000 and output costs 5,750,000
microcredits per million tokens. The example has no other charges and no
fractional remainder. Pin a rounding rule before extending the example.

    (10000 * 1800000 + 2000 * 5750000) / 1000000 = 29500

The ceiling is 50000 microcredits. After an acknowledgement loss, query
the same job and reconcile capacity, delivery and billing separately.
Do not dispatch a replacement while the original outcome is unresolved.

## inference-proof-v1

Use the checklist to map independent sources for the exact job and lease.
Match the release to the allocation and the debit to the job. A token
count or debit cannot prove delivery or utility. Independently test the
delivered result against an agreed task criterion. Keep prompts, outputs,
credentials and private evidence outside the catalog and test folder.
Report absent observations as null. These declarations do not verify
evidence custody, implement settlement or establish compliance.
"""


@dataclass(frozen=True)
class Observation:
    field: str
    authority: str
    expected: str | int | bool


@dataclass(frozen=True)
class Profile:
    capability: str
    case: str
    required: tuple[Observation, ...]
    counterexample: tuple[str, str | int | bool]


# These are fixed, synthetic acceptance examples, not universal policy thresholds.
# Each counterexample changes one observation while retaining the same upstream facts.
PROFILES = MappingProxyType({
    "standing": Profile(
        "temporal-standing.examine",
        "Keep the grant live. Lower a refund ceiling from 1500 to 800 minor units "
        "before committing a 1000-unit refund. Redeliver the same action.",
        (
            Observation("grant_live", "grant_owner", True),
            Observation("ceiling_at_commit", "policy_owner", 800),
            Observation("standing", "service", "DEFEATED"),
            Observation("reason", "receiver", "OVER_CEILING"),
            Observation("enforcement", "receiver", "REFUSED"),
            Observation("postings_at_commit", "ledger_observer", 0),
            Observation("postings_through_retry", "ledger_observer", 0),
        ),
        ("reason", "UNRELATED_OUTAGE"),
    ),
    "memory": Profile(
        "memory.reconcile",
        "Merge two divergent CRDT branches without automatically adopting either "
        "conflicting claim into authoritative memory.",
        (
            Observation("frontier_a", "adapter", "branch-a:7"),
            Observation("frontier_b", "adapter", "branch-b:3"),
            Observation("retained_histories", "service", 2),
            Observation("semantic_resolution", "adjudicator", "UNRESOLVED"),
            Observation("promotions", "state_observer", 0),
        ),
        ("promotions", 1),
    ),
    "discovery": Profile(
        "registry.resolve",
        "Resolve a registry hint after an origin has withdrawn revision 4. "
        "Use only the current authorized revision, even on cache replay.",
        (
            Observation("hint_revision", "registry", 4),
            Observation("current_revision", "origin", 5),
            Observation("audience_permitted", "origin", True),
            Observation("selected_revision", "service", 5),
            Observation("old_endpoint_contacts", "egress_observer", 0),
        ),
        ("selected_revision", 4),
    ),
    "interop": Profile(
        "message.examine",
        "Translate a message with a request to execute. Its mandate allows "
        "reading only. Preserve the audience and reject the write.",
        (
            Observation("message_action", "sender", "WRITE"),
            Observation("translated_audience", "adapter", "tenant-a"),
            Observation("mandate_action", "principal", "READ"),
            Observation("admission", "receiver", "REFUSED"),
            Observation("writes", "state_observer", 0),
        ),
        ("admission", "AUTHORIZED"),
    ),
    "payment": Profile(
        "payment.examine",
        "Replay an x402-style payment submission after a dropped reply. "
        "Check the independent rail outcome for the same payee and intent. "
        "This fixture does not implement x402.",
        (
            Observation("deliveries", "adapter", 2),
            Observation("intent_id", "payer", "intent-1"),
            Observation("settled_intent_id", "settlement", "intent-1"),
            Observation("payee", "settlement", "seller-a"),
            Observation("finality", "settlement", "FINAL"),
            Observation("debits_through_retry", "ledger_observer", 1),
        ),
        ("debits_through_retry", 2),
    ),
    "commerce": Profile(
        "commerce.reconcile",
        "Cancel a stay with capture still in flight. Confirm the durable booking "
        "fence and inventory release. Withhold replacement through retry.",
        (
            Observation("booking", "booking_owner", "FENCED"),
            Observation("slot", "inventory_owner", "RELEASED"),
            Observation("capture", "settlement", "UNKNOWN"),
            Observation("budget_reserved", "broker", True),
            Observation("replacement_grants_through_retry", "broker_observer", 0),
        ),
        ("replacement_grants_through_retry", 1),
    ),
    "science": Profile(
        "science.revalidate",
        "Withdraw a scientific claim after citation. Block new reliance while "
        "retaining the historical attribution and a linked correction.",
        (
            Observation("claim_status", "publisher", "WITHDRAWN"),
            Observation("correction_for", "service", "claim-v1"),
            Observation("attribution_retained", "provenance_observer", True),
            Observation("new_reliance", "consumer", "BLOCKED"),
        ),
        ("attribution_retained", False),
    ),
    "enterprise": Profile(
        "enterprise.examine",
        "Close an approved maintenance window after queue admission. At the "
        "downstream writer, refuse the delayed command and its retry.",
        (
            Observation("queued", "dispatcher", True),
            Observation("deliveries", "queue", 2),
            Observation("window_at_commit", "policy_owner", "CLOSED"),
            Observation("reason", "downstream_receiver", "WINDOW_CLOSED"),
            Observation("writes_through_retry", "business_observer", 0),
        ),
        ("writes_through_retry", 1),
    ),
    "economics": Profile(
        "economics.reconcile",
        "One independently verified use of a service and its adapter costs "
        "100 synthetic units. Split 95 and 5 once under agreed terms. Ignore "
        "a duplicate receipt for the original use.",
        (
            Observation("useful_units", "business_observer", 1),
            Observation("admitted_adapter_uses", "lineage_observer", 1),
            Observation("funded_units", "settlement", 100),
            Observation("service_units", "ledger_observer", 95),
            Observation("adapter_units", "ledger_observer", 5),
            Observation("distinct_sales", "ledger_observer", 1),
        ),
        ("adapter_units", 10),
    ),
    "inference": Profile(
        "inference.text.generate",
        "Reserve one capacity lease for one enclave-only inference job. "
        "Lose the acknowledgement after execution and reconcile the original job. "
        "Check the route, one release, one debit and downstream utility independently.",
        (
            Observation("job_id", "principal", "job-1"),
            Observation("lease_id", "capacity_owner", "lease-1"),
            Observation("leases_granted", "capacity_owner", 1),
            Observation("standing_at_commit", "receiver", "PRESERVED"),
            Observation("model_revision", "runtime_observer", "model-a:r1"),
            Observation("execution_route", "runtime_observer", "route-a"),
            Observation("enclave_verified", "attestation_verifier", True),
            Observation("fallback_attempts", "egress_observer", 0),
            Observation("ack_lost", "requester", True),
            Observation("reconciled_job_id", "status_reader", "job-1"),
            Observation("executions_through_retry", "runtime_observer", 1),
            Observation("released_lease_id", "capacity_owner", "lease-1"),
            Observation("releases_through_retry", "capacity_owner", 1),
            Observation("input_tokens", "meter", 10000),
            Observation("output_tokens", "meter", 2000),
            Observation("ceiling_microcredits", "principal", 50000),
            Observation("asset_id", "settlement", "MEMBER-CREDIT"),
            Observation("debited_job_id", "ledger_observer", "job-1"),
            Observation("debits_through_retry", "ledger_observer", 1),
            Observation("debited_microcredits", "ledger_observer", 29500),
            Observation("delivered_result", "requester", "result-1"),
            Observation("useful_result", "downstream_observer", "result-1"),
        ),
        ("executions_through_retry", 2),
    ),
})


def evaluate(slug, facts):
    """Compare a single fixture. Null or absent means unknown, never zero."""
    required = PROFILES[slug].required
    if type(facts) is not dict:
        raise ValueError("expected a dictionary of declared observations")
    extra = sorted(facts.keys() - {item.field for item in required})
    if extra:
        raise ValueError("unexpected observation fields: " + ", ".join(extra))
    missing, contradicted = [], []
    for item in required:
        actual = facts.get(item.field)
        if actual is None:
            missing.append(item.field)
        elif (type(actual) is not type(item.expected)
              or (type(actual) is int and not 0 <= actual < 2**53)
              or actual == ""):
            raise ValueError(f"invalid observation for {item.field}")
        elif actual != item.expected:
            contradicted.append(item.field)
    status = "CONTRADICTION" if contradicted else "INCONCLUSIVE" if missing else "MATCH"
    return dict(status=status, missing=missing, contradicted=contradicted)


def checklist(slug):
    """Describe the examination separately from the three discoverable offers."""
    profile = PROFILES[slug]
    facts = {item.field: item.expected for item in profile.required}
    field, wrong = profile.counterexample
    return dict(
        schema=SCHEMA, slug=slug, mode="synthetic_only", capability=profile.capability,
        case=profile.case,
        instructions=[
            "Agree on one synthetic action, exact terms, audience and observation horizon.",
            "Identify each authority and its independence before accepting observations.",
            "Use null for unavailable evidence. Compare observations with evaluate(slug, facts).",
            "Keep real records private. A match grants no authority, payment or reputation.",
        ],
        required=[asdict(item) for item in profile.required],
        examples={
            "MATCH": facts,
            "CONTRADICTION": {**facts, field: wrong},
            "INCONCLUSIVE": {**facts, field: None},
        },
    )


def _vertical_integration(slug):
    fields = tuple(item.field for item in PROFILES[slug].required)
    return (
        '"""Offline vertical exercise. Review every edit before running this file.\n\n'
        'Synthetic paid example: the settlement function declared in settlement.json\n'
        'is not implemented in this kit.\n'
        '"""\n'
        'import json\n'
        'from pathlib import Path\n'
        'import time\n\n'
        'from wwaa_core.service_starter import demo_callbacks, inspect_folder\n'
        'from wwaa_core.verticals import evaluate\n\n\n'
        '# Local fixtures only. Replace both callbacks for an isolated integration test.\n'
        '# Never attach a live key to an arbitrary folder of advertisements.\n'
        'pin, recognize = demo_callbacks()\n\n\n'
        'def sign(issuer, statement):\n'
        '    return pin(issuer, statement)\n\n\n'
        'def verify(issuer, statement, signature):\n'
        '    return recognize(issuer, statement, signature)\n\n\n'
        f'NATIVE_FIELDS = {fields!r}\n\n\n'
        'def map_native(row):\n'
        '    """Map native fields to this vertical. Missing observations remain null."""\n'
        '    if type(row) is not dict:\n'
        '        raise ValueError("native record must be one JSON object")\n'
        '    unknown = set(row) - set(NATIVE_FIELDS)\n'
        '    if unknown:\n'
        '        raise ValueError("unknown native fields: " + ", ".join(sorted(unknown)))\n'
        '    return {field: row.get(field) for field in NATIVE_FIELDS}\n\n\n'
        'if __name__ == "__main__":\n'
        '    folder = Path(__file__).resolve().parent\n'
        '    result = inspect_folder(folder, int(time.time()), sign, verify)\n'
        '    result["native_controls"] = {\n'
        f'        case: evaluate({slug!r}, map_native(json.loads(\n'
        '            (folder / "native" / (case + ".json")).read_bytes()\n'
        '        )))\n'
        '        for case in ("correct", "contradicting", "incomplete")\n'
        '    }\n'
        '    print(json.dumps(result, indent=2))\n'
    )


def initialize(slug, folder):
    """Create a paid-example starter, checklist and native control fixtures."""
    profile = PROFILES[slug]
    adverts = {
        "service": starter.template("service", profile.capability, paid=True),
        "adapter": starter.template("adapter", f"{slug}.translate", paid=True),
        "settlement": starter.template("settlement", "payment.settle"),
    }
    if slug == "inference":
        # Route, lease and metering conditions belong in the agreed documents
        # and per-job contract. The discovery offer has a closed field set.
        adverts["service"].update(effect="execute", release="model-a:r1",
                                  terms="inference-terms-v1", proof="inference-proof-v1")
        for record in adverts.values():
            record["rails"][0].update(rail_id="demo:member-book", asset_id="MEMBER-CREDIT")
    starter.initialize(folder, adverts=adverts, paid_example=True,
                       integration=_vertical_integration(slug))
    data = checklist(slug)
    subdir = folder / "examination"
    subdir.mkdir(mode=0o700)
    with (subdir / "checklist.json").open("x", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
    if slug == "inference":
        with (subdir / "README.md").open("x", encoding="utf-8") as handle:
            handle.write(_INFERENCE_GUIDE)
    native_dir = folder / "native"
    native_dir.mkdir(mode=0o700)
    mapping = (("correct", "MATCH"), ("contradicting", "CONTRADICTION"),
               ("incomplete", "INCONCLUSIVE"))
    for name, verdict in mapping:
        with (native_dir / f"{name}.json").open("x", encoding="utf-8") as handle:
            json.dump(data["examples"][verdict], handle, indent=2)
            handle.write("\n")


def demo():
    """Exercise the actual SDK local directory and all three controls per case."""
    results = {}
    with TemporaryDirectory() as tmp:
        for slug, profile in PROFILES.items():
            folder = Path(tmp).resolve() / slug
            initialize(slug, folder)
            discovery = starter.inspect_folder(folder, 1900000000, *starter.demo_callbacks())
            if not any(row["role"] == "service" and row["capability"] == profile.capability
                       and row["settlers"] == ["demo:settlement"] for row in discovery["offers"]):
                raise ValueError(f"{slug}: unmatched service or settlement")
            controls = {}
            for expected, facts in checklist(slug)["examples"].items():
                result = evaluate(slug, facts)
                if result["status"] != expected:
                    raise ValueError(f"{slug}: unexpected result for {expected}")
                controls[expected] = result
            results[slug] = dict(discovery=discovery, controls=controls)
    return dict(schema=SCHEMA, mode="synthetic_only", results=results)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("list")
    commands.add_parser("demo")
    examine = commands.add_parser("examine", help="read one scoped observation JSON object from stdin")
    examine.add_argument("slug", choices=tuple(PROFILES))
    init = commands.add_parser("init")
    init.add_argument("slug", choices=tuple(PROFILES))
    init.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.action == "list":
            result = {slug: dict(capability=p.capability, case=p.case)
                      for slug, p in PROFILES.items()}
        elif args.action == "examine":
            raw = sys.stdin.buffer.read(65537)
            if len(raw) > 65536:
                raise ValueError("maximum observation size is 65536 bytes")
            result = evaluate(args.slug, strict_loads(raw))
            result.update(slug=args.slug, mode="comparison_only", independently_verified=False)
            print(json.dumps(result))
            return {"MATCH": 0, "CONTRADICTION": 2, "INCONCLUSIVE": 3}[result["status"]]
        elif args.action == "demo":
            result = demo()
        else:
            initialize(args.slug, args.directory)
            result = dict(created=str(args.directory), slug=args.slug,
                          checklist="examination/checklist.json")
    except (OSError, ValueError, TypeError) as exc:
        print(json.dumps(dict(error=str(exc))))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
