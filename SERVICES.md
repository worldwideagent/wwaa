# Connect an existing service to WWAP

**CORE-104 review build.** Keep your API, business logic and settlement arrangements. Publish a scoped description under your own authority, or wrap your own authorized integration. A client can discover your capability without knowing your name. No registry, wallet, KNC balance, external account or specific model is needed to run these examples.

[CORE-104 proposal](https://github.com/worldwideagent/wwaa-spec/blob/f6d1910a432809473092597f7bf0f1ea5898c0dd/docs/proposals/service-discovery/README.md) · [Wire and evidence rules](https://github.com/worldwideagent/wwaa-spec/blob/f6d1910a432809473092597f7bf0f1ea5898c0dd/docs/proposals/service-discovery/PROFILE.md) · [Scope](SCOPE.md)

## 1. Try service discovery offline

Start at the root of this checkout with Python 3.11 or later. If you already
installed the SDK, skip setup. Only the installation needs a package source.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install rfc8785==0.1.4
```

An issuer publishes a free offer and then withdraws it with a different key.
The reader initially accepts only the first key. This example uses the
[starter kit's in-memory callbacks](wwaa_core/service_starter.py) and a single
local manifest. It opens no network connections and uses no real keys.

```sh
python - <<'PY'
import json
from wwaa_core.service_starter import demo_callbacks, template
from wwaa_core.services import Directory, publish, withdraw

offer = template("service", "refund.examine")
sign1, check1 = demo_callbacks()
sign2, check2 = demo_callbacks()
old = publish(offer, lambda msg: sign1(offer["issuer"], msg))
new = withdraw(offer, 2, lambda msg: sign2(offer["issuer"], msg))
manifest = json.dumps({"service_catalog": [json.loads(old), json.loads(new)]}).encode()
origins = ["https://offers.example"]
trusted = [check1]

def verify(issuer, msg, sig):
    return any(check(issuer, msg, sig) for check in trusted)

def restart(previous):
    return Directory.restore(previous.snapshot(), verify,
                             incomplete=previous.incomplete,
                             dropped=previous.dropped,
                             unreadable=previous.unreadable)

def show():
    page = directory.search("refund.examine", audience="demo", observer="reader",
                            scope="demo:refund", now=10, trials=True)
    print(len(page.matches), page.complete, page.reasons)

directory = Directory(verify)
directory.refresh(origins, lambda url: manifest, all_sources=True)
show()
trusted.append(check2)
directory.key_accepted()
show()
directory = restart(directory)
show()
directory.refresh(origins, lambda url: manifest, all_sources=True)
show()
directory = restart(directory)
replay = directory.ingest(old)
assert replay == "STALE"
show()
PY
```

The columns show the match count, whether the answer is complete, and the reasons for any gaps.

```text
1 True ()
1 False ('new_key',)
1 False ('handover',)
0 True ()
0 True ()
```

Both incomplete answers still list the offer. Check `page.complete` before relying
on a match or an empty result. Call `key_accepted()` whenever the reader starts
accepting previously refused signatures. Use `all_sources=True` only when
the list includes every source, including those of a predecessor. A later
refresh must finish reading all of them to clear this gap. Here that refresh
finds the withdrawal. The second restart retains it, so replaying the old
offer cannot bring it back.

`restart` simulates a handover in memory. For a real restart, save the four
[directory values](#state-hand-over-and-local-limits) together in private,
authenticated storage protected against rollback. The records alone cannot
tell the next reader that it still needs to check for a withdrawal. Keep the
source list and authentication policy separately. The directory snapshot
omits source failures. Retry any failed reads before relying on the result.

### Generate a starter kit

Install the full SDK in the active environment so the generated script can
import it. Choose an unused directory and review the generated files before
running the integration. The example uses simulated settlement.

```sh
python -m pip install -e ".[test]"
python -m wwaa_core.verticals list
python -m wwaa_core.verticals init standing ./my-examiner
python -m wwaa_core.service_starter check ./my-examiner --now 1900000000
```

Expect `offline_ready: true` and three offers in `TRIAL` state. After reviewing
`integration.py`, run it to compare the three sample observations.

```sh
python ./my-examiner/integration.py
```

The checker treats every top-level `.json` file as an offer and does not execute files from that directory. Put non-offer terms and observations in a subdirectory such as `examination/`.

A generic kit created with `python -m wwaa_core.service_starter init ./my-kit` writes one free observing service (`rails: []`) with no adapter or settlement role. Pass `--paid-example` to include the synthetic adapter and settlement example. The nine vertical starters and `service_demo` use that example. The settlement function is not implemented. The provided offers expire at Unix second 2000000000. Choose a new expiry for real offers.

The folder check reports `offer_sponsored` for each offer, `routes` with the combined sponsorship of each matched route, and `implementation_verified: false`, `terms_resolved: false` and `independently_verified: false`.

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
| `service.json` | Set your stable scoped issuer, actual immutable release, capability, endpoint, audience, effect, proof and terms references. Prefer a content digest (`sha256:...`) for the release and terms. The offline checker does not resolve these references or verify immutability. Use a different offer for execution. |
| `adapter.json` | Paid example and vertical kits only. Identify the bridge under its own authority. Bind source, target, data rights, transformation, exact version and actual use in its agreed terms. Delete this file if you do not need an adapter. |
| `settlement.json` | Paid example and vertical kits only. Synthetic placeholder whose settlement function is not implemented. A real service consumes a separately authorized settlement operator's verified offer. Never sign on its behalf. Match the rail domain, asset, exponent, proof policy, finality and required operations. |
| `integration.py` | Replace the local pins with approved signing and verification callbacks. In vertical kits, `map_native` maps that vertical's declared fields and runs the three fixtures in `native/` through `evaluate`. Keep the original native bytes privately and preserve missing observations as `null`. |
| `examination/checklist.json` | Vertical kits only. Identify the actual source for each observation and preserve unknowns. The expected answer is a fixture for the examiner. Do not put it in the challenge. The examiner accepts only declared observation keys and rejects extra keys. Collect values independently; copying expected values into declared keys cannot be detected. |
| `native/*.json` | Vertical kits only. Synthetic `correct.json`, `contradicting.json` and `incomplete.json` observation inputs without expected answers. Replace with independently collected native observations. |

For a free service keep `rails: []` and omit `adapter.json` and `settlement.json`. For a fiat deployment use the same agreed asset, exponent and settlement profile on both sides. KNC-GENESIS uses integer micro-KNC. Internal credits and external KNC have separate identities.

For a custom vertical, use a new capability name and own the predicate, evidence mapping and acceptance tests. Existing APIs can remain behind the adapter. A publisher who implements only observation should never advertise execution. An uncooperative downstream writer limits the guarantee your integration can claim.

## 3. Publish and discover without invoking a service

The following is integration pseudocode. The application supplies the named callbacks. Use an authorized transport and keep signing keys outside the agent.

```python
from wwaa_core.canonical import strict_loads
from wwaa_core.services import Directory, basis, publish, withdraw

# isolated_signer(message) takes one argument. The generated kits have sign(issuer, message):
# publish(approved_offer, lambda message: sign(approved_offer["issuer"], message)).
# Service operator. Serve this section in your existing GET /wwap/manifest.
record = publish(approved_offer, isolated_signer)
section = {"service_catalog": [strict_loads(record)]}

# Relying client. No URL from a returned service descriptor is fetched here.
# Origins are bare, for example ["https://refunddesk.example"]. The SDK asks the
# callback for https://refunddesk.example/wwap/manifest.
directory = Directory(verify_scoped_issuer, eligible=local_offer_policy)
report = directory.refresh(approved_origins, bounded_get_bytes, max_contacts=4)
page = directory.search(
    "temporal-standing.examine", audience="demo", observer="my-client",
    scope="tenant-A:refund-review:policy-v1:window-1", now=now,
    required=["refund", "status"], effect="observe", proof="proof-v1",
    terms="terms-v1", release="v1", rail_id="clearing", exponent=6,
    proof_policy="book-v1", finality="booked",
    paid="paid", accept=local_pair_policy, trials=True, rows=admitted_local_history,
)
if not page.complete:
    raise RuntimeError("Incomplete service search", page.reasons)
for match in page.matches:
    offer = directory.offer(match.offer_id, audience="demo", now=now)
    if match.settlement_id is not None:
        driver = directory.offer(match.settlement_id, audience="demo", now=now)
    # Inspect both records and request a separately authorized quote.
```

### Two callbacks: authentication and local eligibility

- `isolated_signer(message_bytes) -> str` signs the exact domain-separated canonical body. `publish` emits canonical UTF-8 JSON bytes. `ingest` accepts a signed record in any valid JSON serialization under the profile's reading rules. These rules reject invalid UTF-8, a byte order mark, an unpaired surrogate, duplicate members, unsafe or negative numbers, trailing data, and more than 64 levels of arrays and objects. The outermost container is level 1.
- `verify(issuer, message_bytes, signature) -> bool` answers only whether the signer is authorized to update this `(issuer, role, capability, audience)`. It must return literal `True` only for an authorized, currently valid key and scope. Independent key and namespace authorization are application inputs. The generated in-memory pins are test doubles.
- When `verify` starts to accept a signature that it refused before, call `directory.key_accepted()`. That is a new key, a key accepted again, or one with a wider scope, also when it happened between `snapshot()` and `restore()`. The directory refused what this key signed until then, and that can be a withdrawal. The directory cannot see this change by itself. Afterwards read every source with `refresh(origins, fetch, all_sources=True)`. A retired key needs no call.
- When `verify` cannot decide, for example since a key service does not answer, let it raise an `OSError` or another exception that is no `ValueError`, `TypeError` or `KeyError`. Those count as a refusal. `refresh` then stops with this exception, calls the source `incomplete`, and ends no gap.
- `eligible(body) -> bool` (optional) answers whether local policy wants to use a valid offer (for example endpoint allow-lists or local release rules). It receives a read-only view of the validated offer body and must return literal `True` to allow use.
- Authentication runs first and advances the held sequence before local eligibility or 0.1 body validation. An authentic higher sequence always suppresses its predecessor, even when it is withdrawn, expired, unsupported (such as a later profile version) or declined by `eligible`. An unauthenticated record never changes directory state. Both `verify` and `eligible` are called again on every read (`search` and `offer`).
- Endpoints use the profile's explicit host, port and path form. Bracketed IPv6 addresses are checked as addresses and cannot have zones. Ports have no leading zero. Every `%` in a path has two hexadecimal digits. Refresh origins use the same form without a path.
- Several distinct valid signatures over the same canonical body are retained as witnesses up to `MAX_WITNESSES`. They count as one offer and keep the body usable while at least one retained witness is still accepted by `verify`. When the limit is reached, a newly accepted signature replaces one that `verify` no longer accepts. If there is none to replace, the new one is not kept. Either way one signature was dropped, and searches say so (`witness_overflow`) while no retained signature is accepted.
- An authentic record above the 131,072-byte canonical limit is refused and still replaces the older offer. The search then reports `unsupported_head`. A received record above the separate 1,048,576-byte limit is malformed. It is not parsed and changes nothing.

### Partial refresh and incomplete answers

- `bounded_get_bytes(url) -> bytes` uses caller-approved origins only. Enforce access, network policy, redirects, authentication, timeouts, limits and privacy independently.
- `directory.refresh(...)` processes each origin and each catalog entry on its own. One malformed or rejected entry does not stop other entries or valid withdrawals in the same manifest. It returns a `Refresh` tuple of outcomes with `.errors`, `.sources` and `.complete`.
- `Search` reports `complete` (`True` or `False`), `reasons`, `status` and `sources`. `complete` is `False` whenever a failed source, a relevant conflict, a relevant authentic unsupported head, a catalog key overflow, a signing key accepted after the last complete reading (`new_key`) or a dropped signature could hide a candidate for the query. A settlement record counts for a service or an adapter only when a usable offer meets the query and one of its rails fits and allows that settler. An unrelated capability, role or audience does not make `complete` false, and neither does an expired, withdrawn or policy-declined record. `Search.sources` names only origins that `refresh` contacted, as `searched`, `incomplete` or `unreachable`. The caller has to add which approved origins it did not ask, and how old an answer is. A record that `ingest` refuses is listed in the errors of `refresh`. Its source was read all the same, so it is no failed source. A source failure stays visible in `Search.complete` and `Search.sources` until a later refresh of that origin succeeds.
- `Search.status` separates `MATCHED`, `NOTHING_SEARCHED` (no held records and no origin searched), `IN_CONFLICT`, `EXPIRED_ONLY` (matching offers exist but all are expired) and `NOTHING_FOUND`.
- No gap can hide a candidate from a need that no offer can meet. These needs are exactly free settlement, a free service or adapter with a rail identifier, another identifying rail member, an operation or a settlement operator, and an empty issuer or settler allow-list. Their empty answers are complete. For every other need, an unseen offer is assumed possible.
- Hard query requirements (`terms`, `release`, `proof`, `effect`, `asset_id`, `rail_id`, `exponent`, `proof_policy`, `finality`, `required`, `issuers`, `settlers`, `settlement_capability`, `paid` with `"free"` or `"paid"`, and optional `accept(provider, settler, rail)` over read-only copies) run before counting, ranking and `limit` truncation. Need identifiers and numbers follow the offer rules. Each value is checked by itself: a need for a service with the effect `settle` is valid and finds nothing. Every need list has at most 32 distinct identifiers. An empty `required` list asks for no additional operation. `page.eligible` counts only candidates that passed all supplied requirements.

### State hand-over and local limits

- To hand over directory state to a successor implementation, export `directory.snapshot()`, `directory.incomplete`, `directory.dropped` and `directory.unreadable`. The first holds the signed records of every key: the latest record with all retained signatures, or the conflicting records. The other three say what the records do not show: that a key was refused or a signing key was accepted later, the keys with a missing signature or record and their sequence, and that a handed-over record could not be read. The successor continues with `Directory.restore(records, verify, eligible, incomplete=..., dropped=..., unreadable=...)` under the same authentication profile. A restart of the same program works the same way.
- After that, a record without an accepted signature stays held and offers nothing. Its sequence and body still govern stale arrivals, same-body repairs and conflicts. A conflict stays a conflict. A dropped sequence above a held record is a floor: lower arrivals are stale, and the lower held record offers nothing. When not every signature fits, the accepted ones are kept first. A key without space becomes a floor.
- Each gap ends in its own way. A refused key ends with `refresh(origins, fetch, all_sources=True)`, when the given origins are every source there is and each one was read completely. So does a signing key that was accepted later. So does a dropped signature, or with a higher sequence. A held record that the successor never accepted itself needs an accepted record of its key to arrive, or the same `refresh`. A floor ends only when its record or a higher one arrives. An unreadable record ends only with a new handover. `Search.complete` is false only for a query that the gap could answer. A refused key, a signing key accepted later and an unreadable record concern every query. After a handover the reason is `handover`.
- Profile limits enforced by this SDK: 131,072 bytes per canonical record (`LIMIT`), 1,048,576 bytes per received record (`RECORD_LIMIT`), 64 array or object levels, 256 characters per identifier, 16 rails per offer, 32 identifiers per `operations` or `allowed_issuers` list, exponents 0 to 18 (6 for `KNC-GENESIS`), 1,048,576 bytes per manifest (`MANIFEST_LIMIT`) and 32 records per manifest (`MAX_CATALOG`). Stopping at the manifest limit reports the source as incomplete.
- Local SDK limits (not wire limits of the profile): `MAX_KEYS = 256` keys per directory, `MAX_WITNESSES = 8` distinct valid signatures per body, `MAX_ORIGINS = 32` origins per refresh (`max_contacts` default 8), `MAX_CANDIDATES = 4096` combinations per search, `limit <= 256` per page, and starter folder limits of 65,536 bytes per JSON file, 16 top-level JSON offers and 64 directory entries.
- `OBSERVED` means current independent utility on each selected role. `EXPIRED` means the offer's evidence has run out; it is shown even when `trials=False` and is never labelled like `TRIAL`. `TRIAL` requires `trials=True`. A joined candidate is sponsored when either offer is sponsored. Neither `OBSERVED`, `EXPIRED` nor `TRIAL` grants a mandate. Use the [existing broker and closure flow](COMMERCE.md) and never supply `NEW` for an accepted, disputed or uncertain prior operation.

## 4. Record contributions and qualify KNC evidence

Use `match.provider` and `match.settler` from an authorized selection, or compute the portable evidentiary basis directly with `basis(offer, rail)`. Keep the adapter's subject from its own lookup. [Use and Track](wwaa_core/service_evidence.py) accept evidence after verification by your application. No untrusted provider can designate its own performance or financial independence through a manifest.

```sh
python -m wwaa_core.service_demo
```

The offline exercise joins two origins using the paid example option (its synthetic settlement role is not implemented). Two providers have equal observed utility. One gains an independent backer when its 100 micro-KNC examination fee matures. The 100 KNC customer principal is excluded. A replay adds nothing: the stage `settled` already holds a second delivery of the same payment. A full fee refund removes the backer and preserves the separate finding of useful work. A withdrawal wins over a stale mirror. The service, translator and settlement operator have distinct histories. The demo creates no entitlement or posting.

Supply complete, independently admitted histories. Use the same scope and observer across input and query, and include tenant, authority, domain, cohort, permitted use, policy version and a fixed evidence window in scope. One `Subject` includes the portable `sha256:` basis of the offer semantics and selected rail. Evidence cannot be replayed across changed terms or actions. Bind current operator control separately.

Retain original observations and append `row.correct(...)` for a permitted successor. Subject roles are `service`, `adapter` or `settlement`. Funding is `independent_knc`, `sponsored`, `related`, `free` or `other`. Evidence identifiers use the printable ASCII identifier form without spaces. `correct()` refuses to change `observer`, `scope`, `series`, `authority`, `root`, `unit` or `subject`. An imported row whose `prior` names a row of the same observer and scope with a different identity puts both histories on hold as `unknown` without affecting other observers or scopes. Retain negative and incomplete outcomes. Use `censored` for a result that could not be observed in full. It counts as unknown. An expired conflict whose rows have all expired counts once as `expired` per subject.

Use the same `(series, authority, root, unit)` for every mirror of one economic unit. `funding="independent_knc"` is a statement of the caller after its own independent checks of source, control, delivery, rights, assignment, net retained fee and fee floor. If common control of funders cannot be excluded, do not enter them as `independent_knc`. A payment that is not yet final or not yet mature withholds only paid support while the useful result of the work still counts. `payment_disputed` suspends paid support; `disputed` suspends the underlying evidence. Loop-check payment edges come from the reconciled current state of each history: a fully refunded or expired edge no longer blocks other support, while a disputed, held or unfinalized edge still counts. VOUCH remains the only payment owner. Reconcile aggregate accounting with [observatory rules](ECONOMIC-OBSERVATORY.md) before any statistical use.

## 5. Changes from the earlier CORE-104 review build

If you integrated against the earlier review commit (`bf867c8`), note these changes:

- **Evidentiary basis bindings changed.** `Subject.binding` now uses `basis(offer, rail)` (`sha256:` over `WWAP-SERVICE/0.1/basis\0` and `[offer without sequence and expires, rail_or_null]`). Bindings computed by the earlier review build (`WWAP-SERVICE/0.1/subject`) differ and do not match new subjects; recompute stored subject bindings from the retained offers before replaying old `Use` rows.
- **Two callbacks on `Directory`.** Split local policy checks out of `verify` into the optional `eligible(body)` callback so authentic higher sequences always suppress older offers even when local policy rejects them.
- **Multiple witnesses and non-canonical input.** `ingest` accepts any valid JSON serialization under the profile rules and retains up to `MAX_WITNESSES` distinct valid signatures per body in `snapshot()`.
- **Per-entry refresh and completeness.** `refresh` handles each origin and entry separately and returns a `Refresh` tuple with `.errors`, `.sources` and `.complete`. `Search` adds `complete`, `reasons`, `status` and `sources`, plus hard query filters `terms`, `release`, `rail_id`, `exponent`, `proof_policy`, `finality` and `accept`.
- **Separate `EXPIRED` state.** Active offers whose evidence has expired appear with `state="EXPIRED"` even when `trials=False`.
- **Evidence rules.** `Use.correct()` refuses identity changes; cross-identity imported `prior` links hold both histories; immature payments withhold only paid support (useful work counts immediately once observed); fully refunded and expired edges no longer block loop checks; all-expired conflicts count as `expired`.
- **Safe free default starter.** `service_starter init` now writes a single free observing service (`rails: []`). Use `--paid-example` (or `paid_example=True`) for the synthetic three-role paid example. `inspect_folder` adds `offer_sponsored`, `routes`, `implementation_verified: false`, `terms_resolved: false` and `independently_verified: false`.

## 6. Test a developer's or coding agent's mapping

```sh
python -m wwaa_core.verticals demo
python -m wwaa_core.verticals examine standing < independently-collected-facts.json
python -m pytest -q tests/test_service*.py tests/test_verticals.py
```

The last command needs a checkout of this repository. The installed package has no tests. Supply a single JSON object using the checklist field names. Missing or null means unknown. The CLI returns 0 for MATCH, 1 for malformed data, 2 for CONTRADICTION and 3 for INCONCLUSIVE. A single decisive contradiction can coexist with missing facts. `examine` compares against the built-in example only. Editing the exported example does not silently change the comparison. Never treat a match as evidence of actual execution. Use a real reader outside the adapter to collect observations.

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
