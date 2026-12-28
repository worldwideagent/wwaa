# What ships in the WWAA SDK

Run `wwaa-client scope` to see the whole map or `wwaa-client scope --chapter 40` to inspect one boundary. Both commands return JSON offline. A missing test reference means this map makes no direct test claim.

The SDK version is independent of the [v5.6 protocol baseline](https://github.com/worldwideagent/wwaa-spec/tree/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6). The packaged reading guide remains pinned to that edition. The framed transport retains WWAP/5.3 frames while WebSocket negotiation prefers `wwap.v5.6.2` with `wwap.v5.3` fallback. Worker handoff retains its v5.3 profile and commerce retains WWAP-COMMERCE-CLOSE/1.0. The proposed CORE-101, CLS-T17 and CORE-102 work adds local checks. It grants no new wire authority or qualification to an earlier installation.

## Read the map

The 40 chapters include 14 with a mapped **local** component, 5 with a **client** call requiring a compatible peer, and 21 **outside** this SDK's implementation scope. Each chapter has one primary category. A chapter can include several obligations, including ones owned by entirely different actors. These counts do not measure conformance. None of the five deployment bundles has a production qualification in this package.

| Bundle | What a developer can try | What blocks a broader claim |
| --- | --- | --- |
| P0 Solo | Local State decisions, graph checks and the offline reading guide | A complete personal service, policy enforcement and authoritative restoration |
| P1 Core | Local rights, postings, holds and commerce fixtures | Independent authority, external-effect fencing and continuing cover |
| P2 Mesh | Selected origin, wire codec and evidence lookup | Federated routing, end-to-end discovery policy and branch conservation |
| P3 Cooperative services | Scoped consultation client and worker on a suitable node | Qualify each ingress, lease, meter, funding path and final provider together |
| P4 Commons stewardship | Local allocation examples | Independent program, funding, appeal and custody authorities |

`spec-ask --offline` consults the bundled guide. `spec-ask --local` sends a question to the selected node. A funded request is a separate operation. A proposal, receipt, status lookup or observed ranking grants no authority to repeat a purchase. Keep the same operation identity during recovery.

## Chapter boundaries

| Chapter | Kind | Available here | Still required or excluded |
| --- | --- | --- | --- |
| 1. Architecture | local | [Single-principal decisions and local state roles](wwaa_core/broker.py) · [test](tests/test_protocol_invariants.py) | Deployment-wide P0 integration or bundle negotiation |
| 2. Memory and provenance | local | [One adjudicator file, exact dependencies, withdrawal, replay and a checked projection](wwaa_core/spine_journal.py) · [test](tests/test_spine_composition.py) | Cross-owner revocation, policy epoch service and branch merge |
| 3. Origin and attribution | local | [Traverse a bounded dependency graph supplied by the caller](wwaa_core/mandate.py) · [test](tests/test_protocol_invariants.py) | Validate the issuer, attribution fractions or earned claims |
| 4. Exchange and assurance | client | [Frame encoding and a selected peer connection](wwaa_core/wwap_wire.py) · [test](tests/test_wwap_wire.py) | General service negotiation, third-party effect verification and delivery guarantees |
| 5. Publisher rights | local | [Conjunctive rights over caller-supplied fresh grants](wwaa_core/mandate.py) · [test](tests/test_protocol_invariants.py) | An entitlement issuer, every later disclosure or propagation of revocation |
| 6. Scarcity | outside | No scarce-use authority | Last-seat admission, embargo enforcement and spendable supply |
| 7. Value and royalties | local | [Integer share allocation and tariff postings in a supplied transaction](wwaa_core/vouch.py) · [test](tests/test_vouch_d183.py) | Proving real use, rights lineage or independent beneficiary payment |
| 8. Multilateral clearing | local | [Reserve, dispute, abort or post one mature share claim in one local book](wwaa_core/vouch.py) · [test](tests/test_economic_composition.py) | Independent consent, multilateral netting, cross-book finality and external recovery |
| 9. Monetary economics | local | [Offline observations on a fixed-supply KNC cut](wwaa_core/liquidity.py) · [test](tests/test_liquidity_observer.py) | Live evidence collection, market calibration and monetary authority |
| 10. Human continuity | outside | No endowment administrator | Eligibility, disbursement and continuity on appeal |
| 11. Utilization | outside | No general utilization meter | Authoritative usage evidence, late corrections and ongoing royalty accrual |
| 12. Enterprise enclaves | outside | No enclave boundary | Private graph enforcement and transfer of surviving liabilities |
| 13. Border duties | outside | No border settlement service | Reconcile public obligations across policy, insolvency or export changes |
| 14. Portable evidence | client | [Verify receipt contents and inclusion against supplied node material](wwaa_core/ledger.py) · [test](tests/test_protocol_invariants.py) | An independent archive, live grant, authority continuity or proof of non-use |
| 15. Economic models | outside | No economic simulator | Calibrate models against operating markets |
| 16. Pricing and abuse controls | outside | The broker consumes a supplied all-in amount | Price formation, adaptive limits or pricing policy enforcement across providers |
| 17. Trust and outcomes | local | [Filter linked evidence before scoring an observer snapshot](register_0_client/eigenvouch_local.py) · [test](tests/test_economic_composition.py) | Verify identity, provenance and collateral externally. Scores grant no adjudication or spend |
| 18. Finance evaluation | outside | No finance evaluation service | Collateral supervision and external repayment verification |
| 19. Multiple ledgers | outside | Each tested balance uses a single accounting domain | Cross-ledger conservation, compartment controls and atomic asset exchange |
| 20. Routing and discovery | client | [Select and contact an explicit origin with limited transport fallback](wwaa_client/remote.py) · [test](tests/test_wwap_wire.py) | Federated discovery, routing authority, AgentFacts, NANDA, MCP or A2A gateways |
| 21. Cooperative compute | client | [Scoped consultation, worker calls and recovery at a compatible node](wwaa_client/worker.py) · [test](tests/test_compute_scope.py) | Worker marketplace, arbitrary jobs, pay-per-stream cancellation or independent metering |
| 22. Merchant evidence | local | [Bind one immutable purchase plan to named owners and one slice](wwaa_core/commerce.py) · [test](tests/test_commerce.py) | Independent inventory, a production merchant or an external processor |
| 23. Labor and physical work | outside | No physical verification authority | PoPE, installation replacement, warranty or demonstration licence |
| 24. Care delivery | outside | No care dispatcher | Provider substitution, private case handling and duplicate-safe real payout |
| 25. Enduring eligibility | outside | No eligibility authority | Continuity, appeals and a funded escalation service |
| 26. Logistics | outside | No carrier or custody implementation | Offline handoff, damage, title, returns and adjudication |
| 27. Stewardship | outside | No material registry | Lot lineage, mass conservation, liens and recovery bonds |
| 28. Edge application | client | [Selected CLI workflows, signer delegation and consulting a node](wwaa_client/cli.py) · [test](tests/test_salon_guidance.py) | A complete personal agent, arbitrary tool mediation or offline rights fencing |
| 29. Adoption and transition | outside | Individual stores have specific upgrade rules | Fleet cutover, downgrade and inter-version compatibility of all liabilities |
| 30. Technical execution | local | [Local record and proof primitives](wwaa_core/ledger.py) · [test](tests/test_protocol_invariants.py) | Production deployment, replicated coordination and operational supervision |
| 31. Lean Core and hyperscale | outside | No scale-out service | Replica consistency, failover and multi-domain throughput |
| 32. Mesh and STREETS | outside | No general workflow engine | Continuous routing, context boundaries and enforcement at final tool admission |
| 33. Scoped attestations | outside | Signature and receipt primitives alone supply no credential service | Revocation, renewal, warranty tails and privacy across domains |
| 34. Fork conservation | outside | No inter-branch execution | Disjoint branch rights, returning executability and duplicate redemption |
| 35. Bounded workflow to mesh | local | [Signed worker handoff inside one local authority](wwaa_core/active_state.py) · [test](tests/test_protocol_invariants.py) | Independent writers, restored copies, offline grants and full mesh failover |
| 36. Signing and continuity | local | [Local signer interface and supported functional signing fixtures](wwaa_core/signer_client.py) · [test](tests/test_crypto_signer.py) | Fleet-wide policy rotation, historical revalidation or independent certification |
| 37. Models and verification | outside | Composition models live in the specification repository | Proof of the complete protocol or an unbounded correctness guarantee |
| 38. Migration and continuity | outside | No deployment migration service | Enforced historical policy transition and complete fleet migration |
| 39. Indexed decay and protected commitments | local | [Local D183 index, integer transfers, holds and tariff conservation](wwaa_core/vouch.py) · [test](tests/test_vouch_d183.py) | Independent seller funding, extension, appeal funding and automatic repair |
| 40. Commerce closure | local | [File-backed native owners, signed observations, exclusive successor and durable dispatch intent](wwaa_core/commerce.py) · [test](tests/test_commerce_t17.py) | Live card, bank, ACH, chain or KNC adapters, a remote execution fence or cross-region writer service |

## Optional CORE-104 review

Chapters 7, 11, 17, 20, 35 and 40 also have a [local service discovery exercise](SERVICES.md). The [directory](wwaa_core/services.py) joins verified offers with separate authentication and local-policy callbacks and explicit incompleteness reporting, and the [evidence projection](wwaa_core/service_evidence.py) separates independent work from funded use. [Synthetic profiles](wwaa_core/verticals.py) compare caller-supplied observations. No live discovery transit, source independence check, business execution or settlement is provided by those modules. Existing client and release support levels remain unchanged.

## Before enabling a composition

Trace the last system able to act. Bind its issuer, operation, scope, time window and replay protection to the decision. If it can still act independently, retain exposure and offer status or supervised reconciliation. Keep unrelated safe work available within its own budget. A matching code path or a link to a test file only identifies where to start the review.

See [commerce deployment assumptions](COMMERCE.md), [the experimental evidence helper](RELIANCE.md), [SPINE projection recovery](SPINE.md) and the [historical v5.6.1 conformance draft](https://github.com/worldwideagent/wwaa-spec/pull/1). The protocol also contains appendices, shared contracts and reconciliation decisions. This chapter map is an SDK index. The specification repository owns the clause and interaction inventories.

## Checkpoint a worker after a lost reply

Use the original operation ID and call `Broker.reconcile` with a trusted provider
verifier. Feed `Broker.snapshot()` to `WorkerLease.record` from the trusted
local writer. The lease stores a checkpoint. It has no provider keys and cannot
authenticate a caller's status string. Never expose it as a peer endpoint.

A reservation can become unknown. Either pending state can become captured or
released once. If the provider later signs the opposite answer, the broker
reports `review`. The lease records it from any state, keeps it for good and
counts the full amount again. It records this even over budget and then admits
no new work and no handover until the exposure fits. If it never fits, settle the
case with the parties and start a new lease on the agreed terms. Keep every other field identical. For a hold that collateralizes
one operation, use that operation ID as its key from the start. Reduce it in
the **same checkpoint** as the verified decision, by at most the original
amount. Omit a fully discharged hold or set it to zero. Carry, differently
named holds and any residual survive. Never match a legacy hold by amount.
Capture still consumes the principal's budget. A single provider's release
does not prove another owner closed a booking.

Count all holds and captures, then add any part of each pending amount that
its own hold does not cover. In a 10-unit budget, a capture of 7 and an
independent carry of 3 leave nothing for a new reservation. A pending 7 and
a differently named hold of 7 require 14 units, even in an old snapshot.

Keep an underfunded legacy snapshot and its evidence for review. Do not
rename a hold, increase the budget or drop history to force an import.
An existing writer can still record verified outcomes for the original IDs
that do not increase exposure. New work and migration must wait until a
checkpoint fits the original budget. If the shortfall persists, use the
contract's recovery process.

Serialize reconciliation and cutover at the local writer. Stop transfer on
conflicting decisions (`review`) and retain both originals for reconciliation.
An exported snapshot cannot establish current authority at a remote service.

### Resume a local worker

`WorkerLease` keeps the checkpoint in memory. For restart or multiple local
processes, use `StoredLease` from the same module. Create each job once in
a private local directory. Give all writers the same SQLite file.

```python
from wwaa_core.active_state import StoredLease

path = "workers.sqlite"
lease = StoredLease.create(path, "delivery", "worker-a", {"version": 1},
                           budget=10, grants=["deliver"], recovery_ref="local-record")
work = {"parcel-1": {"provider": "carrier", "intent_cid": "intent-1",
                     "status": "unknown", "amount": 7}}
lease.record("worker-a", 0, work, {"parcel-1": 7}, ["sent"])

# After restarting, continue with the same operation ID.
resumed = StoredLease.open(path, "delivery")
checkpoint = resumed.snapshot()
assert checkpoint["operations"] == work
assert checkpoint["holds"] == {"parcel-1": 7}
```

Each call reads the current lease under a SQLite transaction. After a signed
handoff, calls from the previous owner or fence fail. A worker must use the
owner and fence it was assigned. Reading a snapshot does not grant authority.
Keep the original database. Two copies can each accept changes, and restoring
an earlier copy can restore an obsolete fence. This example covers a restart
on one machine. It offers no cross-host consensus or remote execution.

## Compatibility at the compute boundary

The receiver of a scoped request must supply both a verified genesis and an independently established receiving origin to `verify_request`. The previous four-argument form for scoped verification now refuses the request. Recheck the actual scheme and port. A proxy that cannot carry trusted external listener metadata must withhold funded and worker actions. Public lookup and original-job recovery remain separate. A bare Host or forwarding header cannot establish the destination. The legacy unscoped fixture is restricted to the path without a supplied genesis or origin. It provides no scoped admission.

Persist the lookup handle before transmission. The SDK syncs the file and its directory entries on supported local filesystems. A sync failure stops the send. Use a durable state directory and retain lookup handles until outstanding jobs have been reconciled. See [recovery tests](tests/test_receipt_durability.py) and [origin checks](tests/test_compute_scope.py).


## Cross-authority checks

[Local histories](tests/test_cross_authority.py) exercise a changed endpoint, reassignment,
a public evidence export, refund evidence, offline reconciliation, device rotation and checkpoint migration.
The worker binds the consultation receipt to the selected network and operation.
The public exporter withholds private openings even if their historical inclusion verifies.

[Local economic checks](ECONOMIC-COMPOSITION.md) cover prepared debt, indexed funding
and observer scoring. One book can serialize a claim while other participants remain unknown.
These tests do not establish remote delivery, remote fencing or independent settlement.

## What an exported receipt proves

Use `wwaa-client receipts export CID --out receipt.json` for a local verification
summary and the original signed public view. `scope=signed_block_inclusion`
means that the receipt was verified against one signed block. A redacted
commitment keeps `payload_disclosed` false. Supply `--expect-block HASH` with
the containing block hash obtained independently to require an exact match
before writing. The check covers that block only. Neither a matching hash nor
a signed observation establishes a complete history, current permission,
unseen activity, or the finality of an external effect.

A funded response and a later lookup use the same job, funding commitment,
decision and integer charge checks. Without an authenticated outcome,
retain the handle and use `wwaa-client consultation-status JOB_ID`.
An unsigned refund status leaves the result unconfirmed. Do not issue a new
funded request to discover what happened to the original.
