# Connect an existing service to WWAP

**CORE-104 review build.** Keep your API, business logic and settlement arrangements. Publish a scoped description under your own authority, or wrap your own authorized integration. A client can discover your capability without knowing your name. No registry, wallet, KNC balance, external account or specific model is needed to run these examples.

[Protocol proposal](https://github.com/worldwideagent/wwaa-spec/tree/review/core-104-service-discovery/docs/proposals/service-discovery) · [Wire and evidence rules](https://github.com/worldwideagent/wwaa-spec/blob/review/core-104-service-discovery/docs/proposals/service-discovery/PROFILE.md) · [Scope](SCOPE.md)

## 1. Run a local integration

Use Python 3.11 or later from this checkout. The first installation downloads dependencies. The service modules use only the standard library and the SDK's existing canonical JSON dependency. Native signing tests require the existing native build. For a quick offline exercise after installation, no daemon or service credentials are required.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[test]"
python -m wwaa_core.verticals list
python -m wwaa_core.verticals init standing ./my-examiner
python -m wwaa_core.service_starter check ./my-examiner
python ./my-examiner/integration.py
```

Use an unused directory. Review generated code before running it. The checker reads bounded JSON and does not execute files from that directory. Replace `standing` with any other example or generate a generic kit with `python -m wwaa_core.service_starter init ./my-kit`. The provided offers expire at Unix second 2000000000. Choose a new expiry for real offers. For exact local fixture replay use `check ./my-examiner --now 1900000000`.

| Starter | Capability in the example | What the negative control changes |
| --- | --- | --- |
| `standing` | temporal-standing.examine | Wrong refusal reason despite zero effects |
| `memory` | memory.reconcile | Merge silently promotes a contested claim |
| `discovery` | registry.resolve | Stale origin wins over the current revision |
| `interop` | message.examine | Successful message delivery becomes unauthorized write authority |
| `payment` | payment.examine | Retry debits twice |
| `commerce` | commerce.reconcile | Replacement issued before payment closure |
| `science` | science.revalidate | Withdrawal erases historical attribution |
| `enterprise` | enterprise.examine | Deferred work bypasses the closed change window |
| `economics` | economics.reconcile | Replayed evidence doubles the adapter share |

These are examples of the same open role contract. None is a required vendor, hosted connection, approved credential or reserved namespace. Change the capability and terms to reflect what you actually implement.

## 2. Adapt the generated files

| Generated artifact | What to keep or change |
| --- | --- |
| `service.json` | Set your stable scoped issuer, actual immutable release, capability, endpoint, audience, effect, proof and terms references. Use a different offer for execution. |
| `adapter.json` | Identify the bridge under its own authority. Bind source, target, data rights, transformation, exact version and actual use in its agreed terms. Delete this file if you do not need an adapter. |
| `settlement.json` | Model a separately authorized provider. The example is synthetic. A real service consumes the provider's verified advertisement. Never sign on its behalf. Match the rail domain, asset, exponent, proof policy, finality and required operations. |
| `integration.py` | Replace the local pins with approved signing and verification callbacks. Replace the `map_native` field mapping while retaining the exact native bytes privately. A missing list of effects and a reported empty list are different observations. |
| `examination/checklist.json` | Vertical kits only. Identify the actual source for each observation and preserve unknowns. The expected answer is a fixture for the examiner. Do not put it in the challenge. |

For a free trial set `rails` to an empty array on the service and remove unused roles. For a fiat deployment use the same agreed asset, exponent and settlement profile on both sides. KNC-GENESIS uses integer micro-KNC. Internal credits and external KNC have separate identities.

For a custom vertical, use a new capability name and own the predicate, evidence mapping and acceptance tests. Existing APIs can remain behind the adapter. A publisher who implements only observation should never advertise execution. An uncooperative downstream writer limits the guarantee your integration can claim.

## 3. Publish and discover without invoking a service

The following is integration pseudocode. The application supplies the named callbacks. Use an authorized transport and keep signing keys outside the agent.

```python
from wwaa_core.canonical import strict_loads
from wwaa_core.services import Directory, publish, withdraw

# Service operator. Serve this section in your existing GET /wwap/manifest.
record = publish(approved_offer, isolated_signer)
section = {"service_catalog": [strict_loads(record)]}

# Relying client. No URL from a returned service descriptor is fetched here.
directory = Directory(verify_scoped_issuer)
directory.refresh(approved_origins, bounded_get_bytes, max_contacts=4)
page = directory.search(
    "temporal-standing.examine", audience="demo", observer="my-client",
    scope="tenant-A:refund-review:policy-v1:window-1", now=now,
    required=["refund", "status"], effect="observe", proof="proof-v1",
    trials=True, rows=admitted_local_history,
)
for match in page.matches:
    offer = directory.offer(match.offer_id, audience="demo", now=now)
    if match.settlement_id is not None:
        driver = directory.offer(match.settlement_id, audience="demo", now=now)
    # Inspect both records and request a separately authorized quote.
```

- `isolated_signer(message_bytes) -> str` signs the exact domain-separated body. `verify_scoped_issuer(issuer, message_bytes, signature) -> bool` must return literal True only for an authorized, currently valid issuer, key, role, audience and endpoint policy. Independent key and namespace authorization are application inputs. The generated in-memory pins are test doubles.
- `bounded_get_bytes(url) -> bytes` uses caller-approved origins only. Enforce access, network policy, redirects, authentication, timeouts, limits and privacy independently. Supply a bounded read of at most 1 MiB. Enforce contact and fee budgets across the whole request tree. A failed or partial refresh never establishes completeness or freshness. Fail closed when a required source is unavailable. Recheck status and signed terms before each real effect.
- `directory.ingest(record)` supports push feeds and private catalogs. `withdraw(approved_offer, higher_sequence, isolated_signer)` returns a signed tombstone. Checkpoint `directory.snapshot()` and the trusted highest revision privately under rollback protection. Replay signed bytes through ingest before refreshing. Retain verified withdrawal history even after a key changes. A restored snapshot alone is insufficient proof of current authority.
- Results cover one local cache. The reference limits are 256 issuer-role-capability-audience keys, 32 origins, 32 offers per returned manifest and 4,096 eligible combinations. `page.eligible` and `page.truncated` show selection bounds. Inspect sponsorship separately. There is no completeness claim across the network.
- `role="adapter"` and `role="settlement"` query those roles directly. `issuers`, `settlers`, `settlement_capability`, `asset_id`, `proof`, `required` and `effect` narrow selection. A direct search does not authenticate every step of a composite path. Pin the matched records, permitted transformations, payee and price before contracting.
- TRIAL means the caller explicitly requested potential trial candidates. OBSERVED means this local policy found current useful evidence for the roles in that match. Neither grants a mandate. This SDK does not invoke discovered URLs. Use the [existing broker and closure flow](COMMERCE.md). Never supply NEW for an accepted, disputed or uncertain prior operation.

## 4. Record contributions and qualify KNC evidence

Use `match.provider` and `match.settler` from an authorized selection. Keep the adapter's subject from its own lookup. [Use and Track](wwaa_core/service_evidence.py) accept evidence after verification by your application. No untrusted provider can designate its own performance or financial independence through a manifest.

```sh
python -m wwaa_core.service_demo
```

The offline exercise joins two origins. Two providers have equal observed utility. One gains an independent backer when its 100 micro-KNC examination fee matures. The 100 KNC customer principal is excluded. A replay adds nothing. A full fee refund removes the backer and preserves the separate finding of useful work. A withdrawal wins over a stale mirror. The service, translator and settlement operator have distinct histories. The demo creates no entitlement or posting.

Supply complete, independently admitted histories. Use the same scope and observer across input and query, and include tenant, authority, domain, cohort, permitted use, policy version and a fixed evidence window in scope. One Subject includes the offer semantics and selected rail. Evidence cannot be replayed across changed terms or actions. Bind current operator control separately. Retain original observations and append `row.correct(...)` for a permitted successor. Retain negative and incomplete outcomes. Expired rows remain visible without disqualifying fresh work.

Use the same (series, authority, root, unit) for every mirror of one economic unit. Supply `funding="independent_knc"` only after verifying source, independent control, delivery, rights, assignment, net retained fee and fee floor under the chosen policy. A pending row is ineligible until final. `payment_disputed` suspends paid support. `disputed` suspends the underlying evidence. VOUCH remains the only payment owner. Reconcile aggregate accounting with [observatory rules](ECONOMIC-OBSERVATORY.md) before any statistical use. The local projection cannot verify outside control or undisclosed rebates, detect every cycle or reconstruct omitted observations. Do not use it for automatic adverse action.

## 5. Test a developer's or coding agent's mapping

```sh
python -m wwaa_core.verticals demo
python -m wwaa_core.verticals examine standing < independently-collected-facts.json
python -m pytest -q tests/test_service*.py tests/test_verticals.py
```

Supply a single JSON object using the checklist field names. Missing or null means unknown. The CLI returns 0 for MATCH, 1 for malformed data, 2 for CONTRADICTION and 3 for INCONCLUSIVE. A single decisive contradiction can coexist with missing facts. `examine` compares against the built-in example only. Editing the exported example does not silently change the comparison. Never treat a match as evidence of actual execution. Use a real reader outside the adapter to collect observations.

For cross-repository checks, from the SDK root with the companion spec in a sibling checkout named `wwaa-spec`, run the following.

```sh
python - <<'PY'
import json
from pathlib import Path
from wwaa_core.verticals import PROFILES, checklist
from wwaa_core.canonical import canonical_bytes
cases = json.loads(Path("../wwaa-spec/docs/proposals/service-discovery/vectors.json").read_text())
if canonical_bytes(cases) != canonical_bytes({k: checklist(k) for k in PROFILES}):
    raise SystemExit("SDK and specification disagree")
print("Matched", len(cases), "vertical profiles")
PY
```

Test the [optional x402 example](examples/x402/probe.mjs) separately. In a disposable copy of `examples/x402` with Node 24, run `npm ci --ignore-scripts --no-audit --no-fund` and `npm test --silent`. Only the codecs and structural schemas come from the official package. All agreements, verification results and ledger data are simulated. No live payment is made. This example adds no mandatory JavaScript dependency.

### Brief for a coding agent

> Inspect my existing service and identify the actual owner of each effect. Generate the nearest vertical kit in a new directory. Keep existing APIs and commercial terms. Use test data and bind real field names to their authorities. Advertise only implemented roles, effects, settlement capabilities and disclosure rights. Demonstrate one permitted action, one refusal for the correct reason, one missing-authority hold and recovery after a lost acknowledgement. Verify the state outside the adapter. Demonstrate withdrawal, version mismatch and fee reversal. Record the commands, evidence limitations and every unresolved prerequisite. Keep all credentials, personal data, calls to live systems and payment actions outside the exercise.
