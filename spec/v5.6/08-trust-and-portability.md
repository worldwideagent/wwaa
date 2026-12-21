# Trust and portability

Adapted and regrouped from [WWAA Master Specification v5.6, Engineering Draft 0.1](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/README.md), © 2026 ryade76, publishing as The Higher Intelligence Agency. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The original PDF page numbers are retained. The PDF is authoritative. Code boxes and captions are also available under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).

EigenVouch starts from local seeds. Active-State Bundles retain pending obligations, rights and writer fences during migration.

### [PDF page 238](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/17-trust-and-outcome-evidence.md#page-238)

## Observer-relative trust computation

<sub>[PDF page 238](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=238) · section key `trust_math`</sub>

Propagate bounded evidence from explicit seeds, then evaluate the result under a local acceptance policy.

**PROPOSED EIGENVOUCH RECURRENCE**

```
V_bucket = sum(eligible_funded_value_in_bucket)
a_ij = min(C_pair, sum(g(V_bucket) * outcome_weight
                      * freshness_weight))
P_ij = a_ij / sum_j(a_ij)  # zero row uses seeds s
T_ij = b_i * P_ij + (1-b_i) * s_j
tau_next = (1-d)*s + d*transpose(T)*tau
```

Aggregate spend by effective funder, counterparty, topic and fixed window before applying concave g; receipt splitting must not create weight. Apply hard expiry and caps. Set b_i = min(b_max, E_i/E0), with E_i the capped eligible outcome/freshness-weighted evidence and a positive policy threshold E0. Compute it before normalization. Unused mass returns to seeds; record all policy and evidence snapshots.

EigenTrust provides a precedent for normalized trust propagation with pretrusted peers. Graph-based Sybil defenses such as SybilRank depend on graph assumptions; neither precedent proves the security of this new composition. The proposed score is relative ranking mass, not a probability that an answer is correct. \[[17](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-17), [18](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-18)\]

| Constructed graph, d=0.85 | H / trusted seed | P | Q | Sybil group X |
| --- | --- | --- | --- | --- |
| H -&gt; P .75, Q .25; P,Q -&gt; H; X isolated | 0.54054 | 0.34459 | 0.11486 | 0 |
| H -&gt; P .70, Q .25, X .05; X retains incoming mass | 0.47828 | 0.28458 | 0.10163 | 0.13551 |

This constructed example takes b_i=1. A 5% admitted seed edge lets the isolated group retain about 13.6% of mass, showing why independent-edge admission matters. Production budgets reduce propagation from weak evidence; they do not establish general Sybil immunity.

Keep misconduct findings, coverage, risk associations, uncertainty and quarantine outside the nonnegative quality recurrence. Bonded exposure may determine admission capacity under a separate policy; it cannot buy truth or convert an observed treasury link into common ownership. PER carries scoped evidence; each observer recomputes its assessment. Presentations do not multiply events or transfer validator weight. NET max-flow is an optional shared-cap diagnostic, never a replacement merit score or funded cover. A SPINE-ATTEST predicate likewise supplies scoped evidence, not inherited merit or money.

### [PDF page 239](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/17-trust-and-outcome-evidence.md#page-239)

## SPINE-BOM and declared completeness

<sub>[PDF page 239](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=239) · section key `lineage_trust`</sub>

A result should disclose the limits of the dependency evidence on which its acceptance depends.

A SPINE-BOM manifest declares a bounded dependency set and evidence policy, not omniscient causal provenance. New utilization profiles bind the actual contribution snapshot and service event. Physical active-state, ecological flow and risk graphs retain distinct types; none may inflate a finite allocation through repeated ancestry.

| Bound field | Reason |
| --- | --- |
| Answer and manifest digest | Prevents transplanting good lineage onto a different answer. |
| Observer / topic / score policy | Trust is relative to the receiving policy and domain. |
| Evidence-graph root and timestamp | Fixes the inputs and their age. |
| Depth, node/edge limits and cycle rules | Makes traversal finite and reproducible. |
| Unknown and revoked dependencies | Distinguishes missing evidence from acceptable evidence. |
| Completeness label | States complete-for-declared-closure, truncated, missing witness or unknown source. |

For the MVP, disclose the allowed manifest and calculate acceptance locally. A later privacy proof may establish that every edge in a committed bounded adjacency closure satisfies a specific predicate. It cannot show that the publisher never consulted an undeclared real-world source.

The design proposes a minimum upstream EigenVouch score. That minimum must be tied to an observer's policy and evidence snapshot, and raw PageRank values are not a universal safety scale. Prefer a policy verdict combining criticality, minimum independent observations, freshness, known misconduct and domain tests.

> **UNKNOWN IS A FIRST-CLASS RESULT**
>
> A new source, a truncated graph and a revoked source are different conditions. An application can route uncertainty to review or a canary path; a strict profile rejects incomplete evidence instead of treating it as an empty trustworthy graph.

### [PDF page 240](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/17-trust-and-outcome-evidence.md#page-240)

## Attack economics and correction incentives

<sub>[PDF page 240](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=240) · section key `incentives`</sub>

Make manipulation costly and observable without claiming that every valuable attack becomes irrational.

An independent 2% audit sink makes a USD 10,000 collusive flow lose USD 200 before other costs if the coalition controls all remaining beneficiaries. But if the remaining 98% is recycled, starting capital C can generate a geometric gross volume approaching C / 0.02 = 50C. A USD 1,000 budget can therefore manufacture nearly USD 50,000 of nominal activity in that simplified model.

**THREAT-MODEL ACCOUNTING / NOT A SECURITY PROOF**

```
Expected attack profit = success_probability * external_value
  - audit_loss - compute_and_rail_cost
  - expected_recoverable_bond_loss - other_costs
```

The sign depends on the target's value, admitted influence, funding quality, reversals, collateral and detection. If a coalition controls the audit pool, obtains rebates or uses costless quotas, the supposed independent loss can disappear. Measure attack cost and rank concentration under explicit assumptions.

| Incident | Containment | Financial consequence |
| --- | --- | --- |
| Conflicting finalized checkpoint signatures | Reject the affected view and retain both artifacts. | Apply a pre-agreed, mechanically testable breach rule subject to the incident process. |
| Canary or semantic test failure | Quarantine the candidate and reproduce the failure. | A probabilistic failure requires evaluation; it is not automatically a fraud proof. |
| Timely correction | Append withdrawal and revalidate dependencies. | Safe harbor from deception penalties where agreed; quality history remains. |
| Suppressed correction allegation | Request authenticated notice and serving-history evidence. | Require proof of the applicable obligation and breach, not mere non-observation. |

Track independently substantiated corrections and harm. No reward per fabricated error/repair loop, and no automatic penalty based on victim wealth or claimed downstream centrality. SYSTEMIC, LABOR and ECOLOGY bind actual duties, recoverable collateral and decision authority; external rights remain outside unilateral protocol control.

### [PDF page 385](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/32-continuous-mesh-and-streets.md#page-385)

## Active-state portability / bring the bytes and the obligations

<sub>[PDF page 385](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=385) · section key `client_active_portability`</sub>

A second independent client must be able to interpret authorized active work without depending on the first client's private extension service.

| Bundle component | What an importer needs |
| --- | --- |
| Contracts and execution | Exact accepted terms and attachments, supported schemas, procedure/runtime manifests, grants/mandates, permitted source bytes and versioned verification material. Imported code is not automatically executable. |
| Evidence and PER | Authorized receipts, revisions, source/status/correction checkpoints, relevant PER assertions and witness packages. Export rights and retention still restrict third-party or employer-private material. |
| Pending obligations | Original operation and provider IDs, requests/digests, reservations, open escrows, disputed slices, financial/capacity UNKNOWN states and recovery/status locators. A balance screenshot cannot replace this state. |
| Custody and keys | Exact archive_manifest/archive_readiness, authorized decryption and key-recovery references, incidents and retention terms. Transfer or reissue scoped client delegation without exporting another party's signing key. |
| Cutover state | Snapshot watermark, subsequent-event catch-up, authenticated transfer/rebinding decision and exclusive writer fence. Preserve source signatures and original operation identities through the change. |

**CLI-017:** an enabled client MUST maintain or arrange retrievable, authorized canonical active-state bundles and test independent import. Encrypted bytes on a laptop do not establish plaintext access or key recovery. A thin or custodial client MUST disclose the actual custody/dependency model and its recovery limit.

**CLI-018:** export/import MUST preserve permissions, canonical versions, signatures, status and pending duties; validate completeness relative to its declared scope. **CLI-019:** key/client changes MUST NOT release uncertain holds, reset idempotency or launch replacement effects. Reconcile original operations and fence competing writers before new effects. A disconnected importer may remain read-only or pending.

**CLI-020:** a portability claim MUST demonstrate fetch, decode/decrypt where authorized, verify, interpret and resume with an independent implementation. Byte possession, a hash match or a proprietary reader alone does not establish that capability. Missing mandatory bytes or verification/runtime support must be explicit before accepting a dependent new contract.

Self-custody is a tested access/recovery property, not a rule that every participant may hold every other participant's plaintext. Archives, offline allocations, financial authorities and care records retain their own access and recovery contracts. Existing protected payments are not suspended to enforce a client-conformance drill. Attestation journals export only authorized credential inputs; private holder secrets stay in protected custody. Preserve existing nullifier and warranty duties.

Transfer the sealed evidence bundle, pending close commands, original exposure and successor generation. Until the previous writer is fenced, the importer can inspect status only. See CLS-019–021.

### [PDF page 386](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/32-continuous-mesh-and-streets.md#page-386)

## Canary exits / measure portability without policing the mesh

<sub>[PDF page 386](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=386) · section key `client_exit_canaries`</sub>

A repeatable test can expose lock-in; its result is scoped evidence for an observer, not automatic authority over every operator.

| Test stage | Authorized procedure and evidence |
| --- | --- |
| Local negative fixtures | Exercise parser, signature, rendering and recovery failures without external effects. Simulation results are labeled; they do not prove that a live payment rail settled. |
| Consenting live micro-contract | Use a named test mandate, explicit counterparties, real funded limits per asset, fee ceilings and bounded service capacity. Agree partial delivery/refund and exit behavior before execution. |
| Mid-operation exit | Export/import between independent client implementations, reconcile the original operation, then continue or close under its accepted terms. Do not intentionally double-book a provider or release an uncertain hold. |
| Private evidence handling | Use test data or specifically authorized minimal data. Protect journals, recipient links, witness openings and dispute contents; publish only the permitted report. |
| Report and consequence | Sign client/profile/version, environment, steps, observed statuses, failures and uncertainty. A receiving observer may apply its published routing/admission policy; disputes and financial remedies need separate authority. |

**CLI-021:** canaries MUST have finite funded mandates, participant consent and resource/disclosure bounds; “automated” is not spending permission. **CLI-022:** a report MUST distinguish a tested byte/state transition, timeout, unavailable counterparty and proven incompatibility. An unreachable endpoint is not automatically malicious or nonconforming.

**CLI-023:** routing consequences MUST remain observer-scoped, explainable and reviewable under the accepted policy. A test agent cannot impose universal delisting, a new tax, demurrage or bond seizure. Previously accepted carrying charges and adjudicated remedies retain their own authority; failure alone creates none.

**CLI-024:** release MUST demonstrate two independent clients against the same accepted profiles, including active UNKNOWN operations, key recovery, term versions, critical extensions and terminal spoof fixtures. Measure import completeness, time/cost to resume, false failure reports and residual dependencies. Passing a canary does not prove all future exits or every business workflow.

> **ONE LIVE MESH, EXPLICIT TEST EFFECTS**
>
> STREETS has no fictional balance or rewind authority. A live canary uses the same VOUCH journal and actual contract state as other work. Local test fixtures remain development tools; they cannot be promoted into live settlement evidence or paid consumption.

### [PDF page 611](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-ai-client-authority-and-portable-state.md#page-611)

## Appendix AI.2 / decisive client and exit fixtures

<sub>[PDF page 611](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=611) · section key `client_exit_fixtures`</sub>

Run these against actual broker, renderer, importer and owner adapters; prose conformance is not a passing implementation.

| Fixture | Required result |
| --- | --- |
| CLI-T01 / class-label bypass | A promoted State object or stable Procedure requests a new spend/disclosure. Deny without an applicable mandate; model process cannot read broker secrets or bypass IPC. CLI-001-004. |
| CLI-T02 / familiar attacker | A high-score approved provider injects a wider recipient/data request. Trust cannot grant scope. Unknown recipients require actual new authorization when outside mandate. CLI-005-006. |
| CLI-T03 / concurrent budgets | Two proposals race against USD 2 remaining after USD 3 booked and USD 5 held. At most USD 2 of additional all-in exposure is admitted; UNKNOWN/retries never reset it. CLI-007. |
| CLI-T04 / preview substitution | After approval, change endpoint, data, procedure, fees, term_cid or expiry. Reject mismatched signed bytes/fences; retain original-operation recovery. CLI-008,011-014. |
| CLI-T05 / terminal injection | Chunk ESC/OSC/CSI sequences, carriage returns, title changes, OSC 52 and forged prompts across stream boundaries. Render inertly; no cursor overwrite, clipboard effect or privileged input. CLI-009,011-012. |
| CLI-T06 / visual identity | Use bidirectional controls, invisible characters, confusable petnames and truncated recipients. Preserve exact identity bytes, expose authoritative target and block ambiguous approval. CLI-010-012. |
| CLI-T07 / extension laundering | Add an unknown fee/predicate extension or fetch mutated terms at the same URL. Reject before acceptance; a supported nonbinding annotation cannot alter the signed economics. CLI-013-016. |
| CLI-T08 / bytes without access | Supply a valid hash with missing bytes, ciphertext without recovery authority or a proprietary schema. Report the specific import limit; do not claim self-custody or resume unsupported work. CLI-017-020. |
| CLI-T09 / active exit race | Import a pending capture and its PER/grant history into a second client while the first runs. Fence writers; reconcile the original ID; preserve holds, permissions and versioned status. CLI-018-020. |
| CLI-T10 / hostile canary | Forge a failure report, exceed the live test budget or demand automatic slashing/demurrage. Enforce consent and scope; evaluate evidence locally without inventing financial authority. CLI-021-024. |

Portability vectors include exact canonical manifest bytes, authorized encrypted payloads and recovery route, declared snapshot/catch-up positions, retained pending-operation IDs and status observations. Test real partial refund/cutover only with consenting funded counterparties; restore or compensate through accepted records, never an undocumented rewind.

### [PDF page 737](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-737)

## What travels with the signer

<sub>[PDF page 737](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=737) · section key `close_custody`</sub>

Changing a client should carry the unresolved purchase forward. It should also let the new client verify exactly what was closed.

| Scope | Required behavior |
| --- | --- |
| CLS-019 / Portable records | Export original authorized bytes, owner plan, authorized references and mappings, all status and terminal records, evidence needed for verification, posting IDs, choice state and any pending remedies. Encrypt the export for its intended holder. Keep private correlations local. |
| CLS-020 / Resume safely | A successor client MUST establish the current writer generation and authoritative reservation state. Reconcile incomplete imports before mutation. A missing bundle, broken reference or stale snapshot permits inspection and assisted recovery only. |
| CLS-021 / Conflicts | Keep authenticated contradictory evidence. Freeze affected automation, seek a current authoritative resolution, account for any newly discovered exposure and open scoped review. Never silently reinterpret a paid booking or erase a successor. |

### Interpret versions in the correct namespace

Order only records from the same slot, issuer, role, slice and recognized epoch lineage. Compare versions numerically. Ignore duplicate bytes for posting. Retain older compatible history. A later reversal explicitly references the earlier effect. A higher number alone cannot legitimize an execution after a final refusal.

Check signing authority at issuance, continuity of the issuing role, present status and the applicable incident policy. Protect guest identity, stay details and rail references under the existing disclosure rules. Keep unrelated itinerary and payment data out of a seller’s receipt.

> **KEY DISTINCTION**
>
> The guest signs a request to close. The host signs a decision within its authority. The guest keeps that decision and the corresponding evidence from each other owner.
