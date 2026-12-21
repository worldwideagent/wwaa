# Community compute

Adapted and regrouped from [WWAA Master Specification v5.6, Engineering Draft 0.1](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/README.md), © 2026 ryade76, publishing as The Higher Intelligence Agency. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The original PDF page numbers are retained. The PDF is authoritative. Code boxes and captions are also available under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).

Compute uses a 95/3/2 tariff. This deployment commits eight evaluations before revealing citations and requires five equivalent valid results. A composite consultation reserves 8 compute and 2 knowledge units.

### [PDF page 244](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/17-trust-and-outcome-evidence.md#page-244)

## Evaluator incentives / blinded work with finite budgets

<sub>[PDF page 244](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=244) · section key `consensus_audits`</sub>

Make inspection worthwhile while keeping synthetic failures outside the authority to take live actions.

**TRU-011 / Shadow flags.** Mix curated synthetic and ordinary evaluation tasks only in an isolated, evaluation-only queue. Disable production writes, operational tool credentials and user-facing answer publication. Bind flag labels and curator versions under restricted access. A poisoned flag must never become a live recommendation, paid knowledge claim or deployed procedure.

| Requirement | Proposed reference behavior |
| --- | --- |
| TRU-012 / Commit and reveal | Bind tenant, epoch, assignment/task, evaluator identity, rubric, verdict digest and fresh secret salt in a canonical domain-separated commitment. Accept one commitment per scoped assignment; pin deadlines and reveal validation. |
| TRU-013 / Mechanism profile | Specify signal space, pairing/randomness, prior assumptions, scoring/abstention, effort costs, collusion model and reward caps. A no-reveal event is not proof of a false verdict. Admit mechanisms only after calibration and adversarial simulation. |
| TRU-014 / Domain norms | Version the acceptance rubric, qualified reviewers, conflict rules, evidence standard and appeal. Separate empirical criteria from professional judgment or preferences; retain disagreement across domains. |

Stochastically Dominant Peer Prediction studies truthful equilibrium under a truth-telling peer and specified signal/task assumptions. Its enforced-agreement result includes a binary, self-predicting-signal setting; it does not make arbitrary open-ended reports strictly honest against all coalitions. Commit-reveal hides a verdict until opening but does not create those assumptions. \[[184](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-184)\]

The verifier's dilemma and It Takes Two motivate paying for costly inspection and analyzing verification games. Their results depend on the modeled costs, information and adversaries. WWAA must establish its own incentive margins and failure handling. Ambiguous or compromised flags are voided with an auditable reason. \[[185](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-185), [186](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-186)\]

Reserve a named audit budget before assignment. Qualified evaluation, appeals and bounty payments consume separate reservations within it. The consultation and compute tariff percentages already have recipients; there is no universal uncommitted 2% pool. WWAP-DISPUTE adds scoped evidence, panel/reveal and appeal records; an overturn alone is not misconduct.

### [PDF page 277](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/21-cooperative-compute.md#page-277)

## Identify the job, then reserve real capacity

<sub>[PDF page 277](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=277) · section key `compute_contract`</sub>

A routing advertisement describes a candidate. A live lease and accepted contract authorize a particular bounded execution.

Pin a model manifest covering weight shards and configuration, tokenizer, chat template, adapters, quantization and compute/cache precision. Bind runtime/build constraints, sampling parameters, stopping rules, proof profile and permitted hardware class. A model name, advertised parameter count or weight hash alone does not identify the service.

<a id="figure-21"></a>

**[View figure in the PDF](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=277)** · Figure 21. Lease, spending authority, delivered output and settlement have separate states. Unknown effects retain their original operation identity.

| Boundary | Reference behavior |
| --- | --- |
| Discovery | EFIB entries carry issuer, manifest/profile, reachable endpoint and expiring observations. Historical token/s or SRTT is not a reservation or a promised completion time. |
| Admission and quote | The worker confirms current memory/context capacity, concurrency slot, lease interval and preemption class. Bind exact meter rates, asset, maximum charge, deadlines and failure terms. |
| Accept and dispatch | Claim the request key before cache lookup; bind its digest. Reserve buyer exposure and record the provider's lease/fencing token before dispatch through the outbox. |

Local atomic accounting does not make a remote worker reservation atomic. Reconcile acceptance after a timeout using its stable provider key. Price in the actual settlement asset, or accept an explicit conversion quote; a USD quote cannot silently consume differently denominated co-op credits.

### [PDF page 278](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/21-cooperative-compute.md#page-278)

## Streaming, metering and interrupted work

<sub>[PDF page 278](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=278) · section key `compute_metering`</sub>

Charge the agreed unit of useful delivery and keep unfinished work visible until its outcome is known.

| Event or meter | Proposed contract |
| --- | --- |
| Token accounting | Pin tokenizer/template and distinguish prefill, cache-read, generated output, delivered/accepted output and rejected drafts. Specify rates, rounding, delivery/acknowledgement evidence and dispute timing. |
| Stream commit | Each chunk binds job/attempt, lease epoch, branch, sequence, token range, prior-prefix digest and cumulative meter. Reject replays, overlaps, gaps and stale workers. |
| Partial work / cancellation | The worker acknowledges the final committed sequence and cessation boundary. Bill only accepted contract-defined work; reconcile outstanding effects before releasing the hold. |
| Failover | A new attempt inherits the remaining aggregate budget and authorized prefix. Re-prefill or duplicated work needs an explicit charging rule; preserve old uncertain exposure. |
| Cache / coalescing | Use model, tokenizer, sampling, request equivalence, audience, rights, release and proof policy in the cache key. PCT follows existing v0 free-public rules; paid pooled work requires its own agreement. |

A token-priced tariff is a service price, not a proof of FLOPs or electricity consumed. Provider counters are claims until checked under the selected metering policy. Report measured GPU time and energy separately, including instrumentation accuracy; TOPLOC does not certify a power meter. Speculative draft rejection is not automatically a payable output token.

**BUDGET INVARIANTS / EACH SUM USES ONE CANONICAL ASSET**

```
captured + pending_exposure + reserved_remaining <= max_total
billable_event_id = (job_id, branch_id, logical_meter_interval)
# Unique billable events and monotone counters prevent replay charges.
# UNKNOWN capture/payout: reconcile the original economic operation.
# Cancellation or a new route never erases outstanding exposure.
```

The budget terms are disjoint: a charge entering pending exposure consumes uncommitted reservation. A prefix may arrive before final verification; retain its evidence state and local action guards. A stopped job can still owe an accepted partial charge.

A cancelled compute request can leave committed metering intervals and queued work. Use separate execution and charge dispositions before replacing a job. Preserve the original usage evidence.

### [PDF page 279](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/21-cooperative-compute.md#page-279)

## Verification establishes a specific predicate

<sub>[PDF page 279](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=279) · section key `compute_verification`</sub>

Separate artifact authenticity, execution evidence, confidentiality and answer quality; no one mechanism proves all four.

| Profile | What must actually be checked |
| --- | --- |
| Signed result / commitment | Verify issuer, request/output digests, sequence and signature. A Merkle opening proves consistency with a root; it does not prove a tensor was correctly computed. |
| TOPLOC research adapter | Recompute reference activations with calibrated tolerances. The paper cannot detect cheap-model decoding followed by large-model prefill; FP8 and KV-cache distinctions need additional validation. \[[136](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-136)\] |
| VeriLLM research adapter | Run segment verification, unpredictable challenges and the specified adjudication protocol. v4 mixes honest-majority and one-honest-verifier escalation assumptions; resolve these before claiming a concrete security bound. \[[137](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-137)\] |
| RATS / confidential execution | Appraise fresh evidence against policy, bind the protected session to the measured workload/model loader, and cover CPU, GPU, fabric and all shards. RATS is an architecture, not a universal GPU proof. \[[28](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-28)\] \[[138](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-138)\] |

VeriLLM's v4 latency table gives 1278 ms inference plus 94 ms of other components: about 7.36% added latency in that setup, despite its approximate-1% verification headline. Separate measurement boundaries. Its on-chain checks and disputes cannot be imported by attaching a Merkle root to an HTTPS reply. \[[137](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-137)\]

Draft/target divergence is expected in speculative decoding. A remote server's claimed probabilities cannot independently certify that server. An audit needs an independent reference or attested execution, a sampling plan, error thresholds and evidence review; it is not free model-substitution detection. \[[140](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-140)\]

GPU attestation does not certify arbitrary guest code, protect every interconnect or guarantee availability. Only supported configurations qualify; consumer GPU or Apple Silicon participation does not imply this TEE capability. Audit recipients require their own disclosure authorization. \[[139](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-139)\]

### [PDF page 283](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/21-cooperative-compute.md#page-283)

## Two services / account for every dollar

<sub>[PDF page 283](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=283) · section key `coop_splits`</sub>

Compute delivery and knowledge consultation have different beneficiaries; their linked receipts must preserve both contracts.

### Standalone $10 compute job: proposed 95 / 3 / 2 tariff

| Recipient | USD | Allocation meaning |
| --- | --- | --- |
| Compute workers | $9.50 | Whole worker or agreed shard schedule; payment is gross service revenue. |
| Model / adapter pool | $0.30 | Accepted licensing or support allocation to verified beneficiaries. |
| Verification budget | $0.20 | Finite audit budget; expensive reviews require separately identified funding. |

The 3% is a contractual allocation, not an automatic authorship royalty. Pin base-model and LoRA licenses, versions and beneficiary shares. Publicly available weights do not establish payout rights, and a support contribution does not replace license compliance. Apache-2.0 and the Llama 4 license illustrate different underlying terms. \[[147](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-147), [148](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-148)\]

### $100 knowledge consultation funds a $10 compute input

| Final allocation from the original $100 | USD |
| --- | --- |
| Knowledge publisher: $70 allocation less $10 compute expense | $60.00 |
| Eligible knowledge contributors: original 28% pool | $28.00 |
| Compute workers | $9.50 |
| Model / adapter beneficiaries | $0.30 |
| Compute verification budget | $0.20 |
| Commons reserve: half of the consultation's 2% | $1.00 |
| Commons buyback budget: other half of that 2% | $1.00 |
| Total allocated | $100.00 |

The publisher funds the $10 child job from its $70 entitlement; unsettled earnings require separate eligible funding. The buyer still pays $100. Bind both receipts and tariffs, including refund and failure terms. Taxes and other costs are excluded.

> **NO SECOND USE OF THE SAME FEE**
>
> Compute's 2% funds verification; it cannot also fund Commons reserve/buyback. Any change needs a new accepted tariff and audit budget. The two receipts total $110 of settlement activity but represent $100 of external customer demand.

### [PDF page 535](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-k-compute-contracts.md#page-535)

## Appendix K.1 / job, quote and result bindings

<sub>[PDF page 535](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=535) · section key `compute_wire`</sub>

These are proposed field groups and message sketches, not a shipped wire schema or runtime API.

| Object | Required binding |
| --- | --- |
| Job request | Tenant/mesh/principal, stable request key and digest, manifest, permitted payload reference/digest, release policy, sampling, context/output/deadline limits and accepted proof profiles. |
| Quote / acceptance | Job digest, provider and capacity lease, tariff/meter definitions, canonical asset, total exposure cap, expiry, preemption/cancel/retry terms, audience and allocation policy. |
| Chunk / completion | Job/attempt/fence, branch and sequence, token range and prefix digest, cumulative meters, final/partial reason, verification evidence and linked economic operation. |

**ILLUSTRATIVE FIELD GROUPS / PLACEHOLDERS REQUIRE REAL EVIDENCE**

```
job = {
  "profile": "WWAP-COMPUTE/1.0", "job_id": "example-job",
  "request_digest": "<canonical-request-digest>",
  "model_manifest_digest": "<verified-manifest-digest>",
  "release_policy_id": "example:approved-derived-data:v1",
  "max_total": {"asset_id":"fiat:USD", "exponent":6,
                "amount":"1500000"},
  "max_output_tokens": 4096, "deadline": "<UTC deadline>"
}
quote_binding = (request_digest, manifest_digest, provider_id,
                 lease_id, fence, tariff_digest, expires_at)
chunk_binding = (job_id, attempt_id, fence, branch_id, seq,
                 token_start, token_end, prior_prefix_digest,
                 prefix_digest, cumulative_meter_digest)
ack_binding = (job_id, branch_id, seq, prefix_digest)
completion_binding = (quote_digest, chunk_tip_digest,
                      terminal_reason, evidence_digest,
                      billable_event_set_digest, operation_id)
```

Canonicalization and signatures follow the existing envelope conventions. Keep payload references access-controlled; a public digest can itself reveal equality or enable guessing. Transport attempt metadata remains outside the immutable semantic request digest, while changed price, model, input, audience or sampling requires a new authorized contract.

Result verification and settlement are distinct statuses. Tokens marked delivered, paid, attested, audited or adopted express different predicates. Do not collapse them into one verified boolean. The $1.50 cap is an illustrative caller limit, not a quoted market rate.

### [PDF page 536](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-k-compute-contracts.md#page-536)

## Appendix K.2 / additional operational records

<sub>[PDF page 536](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=536) · section key `compute_records`</sub>

Keep the existing asset ledger and SPINE classes; add explicit compute state with scoped keys and bounded retention.

| Record | Key and invariant |
| --- | --- |
| Manifest / release | Immutable digest plus issuer/policy revision; selected model artifacts and allowed recipients. No fabricated capability hash. |
| Job / request journal | Tenant, mesh, principal and request key uniquely bind one digest; job-wide deadline and total exposure span all attempts. |
| Lease / attempt | Provider/resource, job/attempt ID, fencing epoch, capacity and expiry. A worker rejects stale epochs; a timeout does not prove work stopped. |
| Chunk / branch | Job, branch and sequence are unique; token ranges and prefix digests form one authorized contiguous stream. Do not concatenate divergent attempts. |
| Meter / allocation event | Unique logical billable interval with tariff/asset and cumulative quantity; links to the authoritative hold, capture and beneficiary allocation. |
| Verification / terminal event | Exact evidence, sampled positions, verifier/policy revision, thresholds and decision; signed stop/final boundary and reconciliation status. |

**TRANSACTION SKETCH / NOT COMPLETE DDL OR EXECUTABLE IMPLEMENTATION**

```
BEGIN
  claim_scoped_key_and_check_digest_before_cache()
  lock_job_budget_and_affected_local_rows_in_order()
  require_current_attempt_fence_and_contiguous_meter()
  reject_duplicate_or_overlapping_billable_interval()
  require_total_exposure_within_accepted_cap()
  append_balanced_postings_and_immutable_meter_event()
  update_fenced_projection_and_append_outbox_event()
COMMIT
# Remote leases, execution and rail calls use stable operation keys.
# Reconcile provider state; no cross-machine SQL atomicity is implied.
```

Scope foreign keys through tenant/job/asset and the existing account registry. Store large tensors and encrypted payloads in bounded artifact storage with authenticated references, not unbounded waiter arrays. Capacity reservations, cash holds and evidence retention each need their own expiry and recovery rules.

The minimum schema change is operational, not a sixth SPINE class or a second monetary truth. Admission still appends Episodes; privileged promotion and origin claims use the established authorities. A meter event may not allocate more than the one accepted charge.

### [PDF page 547](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-n-outcome-trust-contracts.md#page-547)

## Appendix N.1 / records, authorities and transitions

<sub>[PDF page 547](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=547) · section key `consensus_records`</sub>

These logical records extend existing event, policy and value contracts; they do not create a second ledger or global truth authority.

| Record / scope | Mandatory field groups and invariant |
| --- | --- |
| TrustProfile / TRU-001-003,015-017 | Tenant/observer/domain, immutable profile digest, predicate, seed/cohort snapshot, calibration, stage caps, decay, missingness, diversity and threshold rules; activation authority and effective interval. |
| Observation / TRU-001,004-010 | Scoped event ID; subject/task/model revisions; issuer; predicate; evidence and outcome digests; source receipts; correlation group; measured exposure; label status/deadline; censoring; uncertainty; ACL and supersedes link. |
| Assignment / TRU-011-014 | Task/rubric digests, eligible evaluator/control clusters, evaluation-only capabilities, selection/randomness record, flag-curator evidence ACL, commit/reveal deadlines, reward policy and funded budget reservation. |
| Verdict / TRU-012-014 | Scoped assignment and stable evaluator identity; commitment, reveal, salt, canonical verdict/evidence digest, SUPPORTS / CONTRADICTS / INCONCLUSIVE judgment and review status. Key rotation does not create a second assignment. |
| Decision / TRU-021-023 | Case, allegations/duties, exact evidence checkpoint, findings/uncertainty, responsible authority, conflict recusals, reason, effective time, remedy scope, appeal and superseding decision. |
| Effect / TRU-018-023 | Decision/effect ID, plane, allowed target revision, policy, asset/reservation where relevant, idempotency key, execution state and external operation reference. Replaying an effect cannot debit twice. |

**FIELD CONTRACT SKETCH / JCS CONFORMANCE REQUIRED**

```
money = {"asset_id": "<registry-id>", "exponent": <registry-int>,
         "amount": "<nonnegative-decimal-integer>"}
commitment = SHA256(JCS({
  "domain": "WWAA/EVAL-COMMIT/2.0", "tenant": tenant_id,
  "epoch": epoch, "assignment_id": assignment_id,
  "task_digest": task_digest, "evaluator_id": stable_issuer_id,
  "rubric_digest": rubric_digest, "verdict_digest": verdict_digest,
  "salt": base64url(random_32_bytes)
}))
# verdict_digest binds the canonical verdict and evidence manifest.
# Store the salt securely; never log the preimage before reveal.
```

Use scoped uniqueness and foreign keys across tenant, assignment, subject revision and asset. Observation intake: RECORDED -&gt; VALIDATED -&gt; REVIEW_READY -&gt; DECIDED. A pending or censored label remains explicit. Audit: ASSIGNED -&gt; COMMITTED -&gt; REVEALED or EXPIRED -&gt; SCORED or VOID -&gt; funded reward effect. Case and money transitions remain separate. \[[188](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-188)\]

> Crypto scope: legacy remains legacy; Chapters 36/38 govern selected assurance and migration.
