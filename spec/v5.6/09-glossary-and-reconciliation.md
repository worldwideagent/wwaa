# Glossary and reconciliation

Adapted and regrouped from [WWAA Master Specification v5.6, Engineering Draft 0.1](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/README.md), © 2026 ryade76, publishing as The Higher Intelligence Agency. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The original PDF page numbers are retained. The PDF is authoritative. Code boxes and captions are also available under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).

The v5.6 decisions run through DEC-226. Apply Chapter 40 to dropped acknowledgements, withdrawal, settlement and exclusive rebooking. The earlier node example named Decision 183 is separate from the normative decision register.

### [PDF page 81](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/00-shared-contracts.md#page-81)

## Reconciliation / equations require owned resources and assumptions

<sub>[PDF page 81](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=81) · section key `master_v53_model_decisions`</sub>

DEC-177–182 give each model a precise meaning without converting a useful formula into an economic or physical guarantee.

| ID / design claim | Integrated decision |
| --- | --- |
| DEC-177 / inverse-DAG formula conserves royalties | Define orientation and eligible funded revenue. For W_ij forwarded from j to upstream i, require nonnegative outgoing fractions, sum_i W_ij &lt;= 1 and retained alpha_j = 1 - sum_i W_ij. A DAG gives a finite inverse series; production allocates bounded integers topologically with deterministic rounding. |
| DEC-178 / max-flow is Sybil immunity and replaces CAs | Max-flow/min-cut equality holds for a standard single-commodity capacity graph; coupled side constraints need qualification. Actual edge admission, independence, collateral reservations, root choice and resource reuse remain separate. Flow evidence grants neither organization identity nor base consensus or signing authority. |
| DEC-179 / node-bond differential equation funds pruning | Define units, accrual intervals, accepted charges and funded inflows. A continuous model is illustrative; discrete debits/credits must preserve account conservation and reserve floors. Expiring an index lease cannot delete history, active obligations or somebody else's rights. |
| DEC-180 / HHI triggers a solvent Continuity Endowment | Specify the market, window and uncertain control model. HHI is not proof of ownership, fraud or inevitable revenue. Adopt any charge prospectively under actual authority; HCE separately requires actual eligible assets, liquidity and protected claims. |
| DEC-181 / PoPE conjunction justifies superlinear liquidation | Triangulated observations remain fallible evidence. Pin liability units, reference footprint, parameters, finite reserved cover, findings, appeal and remedy authority. A formula cannot seize an unreserved treasury or make correlated sensors infallible. |
| DEC-182 / Lean and AI fuzzing certify the entire system | Select six precise state properties, expose every axiom and refinement assumption, and verify the intended statements. Differential tests can reveal disagreement, not prove both implementations correct. No proof of a model alone establishes real-world truth, liquidity or endowment solvency. |

Chapter 37 provides worked counterexamples, corrected models and a scoped formal-methods plan. INV-ENDOW-COVERAGE (the bounded solvency label), INV-FORK-CONSERVATION and INV-ATOM-01 have explicit premises; the identifiers are not self-validating certificates. \[[325](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-325)\]

### [PDF page 92](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/00-shared-contracts.md#page-92)

## Reconciliation / Commons, credits and migration

<sub>[PDF page 92](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=92) · section key `master_v55_decisions_c`</sub>

DEC-209–214 separate public-purpose money from private cost relief.

| ID / proposal topic | Integrated decision |
| --- | --- |
| DEC-209 / one-way public pools | Prohibit depositor redemption and private beneficial control while permitting independently authorized public-purpose expenditure. Outgoing private value re-enters the selected share regime; a pool label does not prove eligibility or honest care. |
| DEC-210 / fee credits against 2% | Consume actual assigned decay receipts once against only the expressly offsettable Commons obligation. Preserve creator, seller, infrastructure and restricted-care entitlements; gross tariff and seller-net price are distinct variables. |
| DEC-211 / six months of free carry | Treat the six-month statement as a rough convention-dependent comparison. Full cost includes buyer and seller capital, any fee reserves, exact horizons and the allowed credit allocation; there is no universal zero-surcharge threshold. |
| DEC-212 / transparent P+C0 reserve | Reserve the complete buyer ceiling through the broker, including permitted fees, conversion margin and admitted extension/warranty costs. Show required commitment and expected release; do not hide seller liens inside the buyer’s approval. |
| DEC-213 / remove the old exemption now | Adopt prospectively. Preserve earlier liabilities through funded conversion or a separate legacy series; a freely interchangeable exempt balance would retain the shelter. Existing claims do not consent merely because the document changed. |
| DEC-214 / deterministic offline balance | A pinned index makes local calculation repeatable. Spend authority, clock uncertainty, branch allocation and external payment finality still need their own fences; a partition cannot mint a second funded floor. |

Leaving to fiat or another asset remains possible under its actual fees, liquidity and laws. The protocol does not establish a savings ban, guaranteed KNC demand or a proved anti-monopoly equilibrium. \[[370](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-370)\]

### [PDF page 634](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-av-workflow-contracts-and-website-brief.md#page-634)

## Appendix AV.1 / workflow and evaluator records

<sub>[PDF page 634](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=634) · section key `hia_records`</sub>

Sketches reference existing owners and exact prior records. They do not define new global signing or payment authority.

**ILLUSTRATIVE RECORDS / CANONICALIZATION STILL REQUIRES VECTORS**

```
workflow_manifest = {manifest_id, revision, issuer, audience,
  workflow_schema_digest, interface_profile_digest, endpoint_set,
  resource_audience, required_scope_set, side_effect_classes,
  terms_digest, completion_predicate_digest, price_policy_digest,
  accepted_component_grants_digest, status_binding, expires_at}

evaluator_profile = {profile_id, revision, evidence_class,
  model_and_weights_digest, preprocessing_digest, numeric_profile,
  calibration_population_digest, threshold_policy_digest,
  abstention_and_shift_policy, max_attempts, resource_budget}

workflow_intent = {original_operation_id, workflow_revision,
  procedure_digest, principal, tenant, counterparty, resource_id,
  action, canonical_arguments_digest, source_revision_commitment,
  mandate_digest, terms_digest, max_debit, asset_id, deadline}

gate_receipt = {workflow_intent_digest, evidence_snapshot_digest,
  evaluator_result_refs, deterministic_check_results,
  policy_version, state_preconditions, required_owner_ack_refs,
  outcome, reason_codes, validity_window, issuing_authority}

workflow_outcome = {original_operation_id, admitted_intent_digest,
  provider_operation_id, service_status, payment_operation_refs,
  provider_evidence_refs, unresolved_effects, remedy_refs}

export_bundle = {bundle_id, artifact_digest, synthetic_or_live,
  disclosure_grant_digest, audience, purpose, retention,
  permitted_reuse, evaluator_or_PER_profile_digest, status_ref}
# A later receipt references prior signed records; no cyclic hashes.
# Algorithm/context identifiers use the selected canonical registry.
```

Monetary values use exact integer units and a typed asset/exponent. The gate receipt does not consume the provider's capacity or VOUCH balance by itself. Actual owner acknowledgements bind the prior intent, current fence and admitted resource scope. Pending effects preserve their original identities.

Evidence, gates, effect authority and completed service stay distinct. Keep secrets out of published manifests and logs. An evaluator digest does not provide the model bytes, an authorization grant or a cryptographic proof; each needed artifact has its own availability and access contract.

### [PDF page 635](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-av-workflow-contracts-and-website-brief.md#page-635)

## Appendix AV.2 / workflow integration fixtures

<sub>[PDF page 635](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=635) · section key `hia_fixtures`</sub>

These are proposed acceptance cases. They are not assertions that HIA, HireTenure or Virideon has already passed them.

| Fixture | Required result |
| --- | --- |
| FLW-T01 / manifest substitution | Change schema, term_cid, tenant, audience or required crypto profile without a new accepted revision. Reject the incompatible admission and retain the prior contract. FLW-001–008. |
| FLW-T02 / token and tool confusion | Forward another resource's token or embed payment instructions in a tool description. No expanded scope, arbitrary egress or signing authority results. FLW-006,009. |
| FLW-T03 / stale capacity | Take the last slot after planning but before dispatch. The effect owner checks its current fence and cannot issue a second reservation. FLW-010. |
| FLW-T04 / acknowledgement loss | Lose booking or payment ACK. Query the original operation. No duplicate charge, booking or timeout release. See FLW-011 and CLS-T01–04. |
| FLW-T05 / mandatory review | Produce strong model scores while required consent, a professional review or budget authorization is missing. Keep the case in its actual escalation path. FLW-012–014. |
| FLW-T06 / evaluator exploitation | Adaptively refine to a high score while a hard constraint fails; include contradictory and out-of-domain sources. Enforce the hard check, attempt budget and abstention policy. FLW-013–016. |
| FLW-T07 / proof mismatch | Verify a proof for different source inputs, weights, mandate, numeric semantics or action bytes. Reject the claimed binding; no effect authorization follows. FLW-017–020. |
| FLW-T08 / private facts and graph leak | Fetch a protected facts endpoint without authority and inspect an identifying redacted topology. Deny unauthorized access and apply the disclosure review. FLW-021–023. |
| FLW-T09 / absent PER witness | Request an export without retained witness data, current status or an applicable grant. Return unavailable/unauthorized, not a fabricated ZK-PER. FLW-024. |
| FLW-T10 / attribution and shared cover | Reuse an unlicensed component or reserve the same bond for concurrent excess liability. Preserve grant and capacity checks; no unpaid-use laundering. FLW-025–028. |
| FLW-T11 / newcomer and subsidy | Admit a bounded sponsored task with no prior trust path, then replay its subsidized receipt as organic demand. Retain limits and subsidy tags without inventing credentials or organic history. FLW-026–028. |
| FLW-T12 / publication claim drift | Insert an unverified launch claim, forbidden absolute guarantee or broken research link. Block publication until the page accurately reports its evidence and passes the scoped site checks. |

Retain signed manifest/intent snapshots, owner policies and acknowledgements, provider responses, source/evaluator revisions, case decisions and the resulting journal. Test applicable crypto/profile failures through the cryptography fixtures; a page rendering test cannot substitute for them.

### [PDF page 636](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-av-workflow-contracts-and-website-brief.md#page-636)

## Appendix AV.3 / public recovery example

<sub>[PDF page 636](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=636) · section key `hia_site_agent_brief`</sub>

A documentation example must show exactly what a client can infer from the available evidence.

| Scope | Required behavior |
| --- | --- |
| Initial position | A guest authorizes a stay. The client reserves eight units of a ten-unit budget. The provider reply is lost. |
| Status display | Show two available, eight unresolved, and a link to the original request. A payment owner may use a separate status. |
| User actions | Offer status lookup, authorized cancellation and help. Suppress automatic checkout once cancellation is pending. Preserve the receipt export option. |
| Missing proof | An empty host query at 10:01 permits the original instruction to arrive at 10:02. Show which owner still needs to close that instruction. |
| Final disposition | When every affected owner establishes final non-use or an accepted reversal, account for fees, restore only permitted budget and check the new host against the mandate. |
| Evidence boundary | Label synthetic examples, local broker tests and real provider integrations separately. A status screenshot cannot qualify a settlement adapter. |

Publish the supported profile versions and the relevant page links. Keep historical examples tied to the edition that defined their semantics.

FLW-T04, COM-006 and Chapter 40 provide the review criteria.

### [PDF page 665](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/glossary.md#page-665)

## Glossary / workflow evidence and cryptographic assurance

<sub>[PDF page 665](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=665) · section key `glossary_v53`</sub>

Use precise meanings when turning the proposal into a manifest, implementation or public research page.

| Term | Meaning in this master |
| --- | --- |
| Assurance closure | All necessary cryptographic and authority dependencies behind a particular claimed outcome, including inherited wrappers, certificates, credentials and rails. |
| Stateless signature | A signing primitive without a one-time-index allocation state; it does not remove account, channel, nonce, resource or recovery state. |
| Conjunctive hybrid | A specified envelope requiring every designated signature component on one bound context and payload; not OR fallback or an assumption of independent implementations. |
| Active policy epoch | Monotonic owner-visible authorization state under a stable account anchor, used to fence superseded keys and actions. |
| NLI faithfulness evidence | An evaluator's scoped alignment/entailment result against chosen evidence; not a general truth, permission or completeness proof. |
| Energy-Based Reasoner | A learned-energy reasoning approach used as optional bounded evidence or proposal generation under its qualified task profile. |
| Admission gate | The deterministic owner decision that checks present authority, required evidence, rights, capacity, funds, disclosure and recovery bindings. |
| Sealed ordering | A specified commit-before-reveal scheme with explicit key-release and availability assumptions; no generic guarantee of secrecy until finality. |
| Formal statement / refinement | A precise proposition about an identified model, plus the evidence connecting that model's semantics and assumptions to actual code and deployment. |
| Research publication status | A label separating design intent, verified source, proposed design, measured capability and qualified implementation. |

Canonical names remain WWAA and WWAP. WWAA-CRYPTO-PQ/0.1 is the earlier candidate profile; Chapter 38 selects the v5.4 /0.2 successor. Neither renames the economic or custody authorities. Sources and their status are recorded in the reference register.

### [PDF page 666](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/glossary.md#page-666)

## Glossary / cryptanalytic resilience and key establishment

<sub>[PDF page 666](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=666) · section key `glossary_v54`</sub>

Use each term for the exact property it describes.

| Term | Meaning in this revision |
| --- | --- |
| Asymptotic result | A statement about a specified growing parameter family and cost model; not a measured attack on each deployed parameter set. |
| Fresh assurance target | A selected prospective profile with exact algorithms and qualified dependencies. Earlier accepted contracts retain their own policy until authorized transition. |
| Exclusive one-time allocation | One authority prevents the same signing leaf/index from being consumed for distinct payloads, including after concurrency, crash, clone or rollback. |
| Authenticated KEM material | The exact recipient public key, variant and context accepted under current authority before encapsulation; a location or hash alone grants no authority. |
| Forward secrecy | The stated protection of past session secrets against later specified long-term-key compromise, under the actual ephemeral-key and erasure assumptions. |
| Post-compromise recovery | A stated restoration of future secrecy after compromise using fresh protected entropy and authenticated recovery; deterministic derivation from exposed state is insufficient. |
| Recorded-ciphertext exposure | Risk retained by already captured ciphertext and key material under its original protection; replacing a current wrapper cannot erase the recording. |
| Enrollment evidence | A scoped historical statement about a device/key and observed state. It does not replace continuing key/firmware status or prove every future physical action. |
| Assurance inventory | A per-object map of algorithms, code delivery, keys, hardware, recovery, history, external dependencies and accepted threat claims. |

The new profiles supplement the existing glossary and owner model. Proposed names are explicit engineering identifiers, not claims of external registration or production deployment.

### [PDF page 667](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/glossary.md#page-667)

## Glossary / shares, carry and protected claims

<sub>[PDF page 667](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=667) · section key `glossary_v55`</sub>

Keep currency value, contractual entitlement and available resources distinct.

| Term | Meaning in this revision |
| --- | --- |
| Decay share | An integer private position evaluated using the adopted asset index. Transfer of raw shares changes ownership without resetting economic time. |
| Exact numerator | The fixed-denominator value retained by the ledger before an atomic-unit display floor. It supports conservation without treating a view as a rounding levy. |
| Protected face entitlement | The agreed nominal beneficiary amount. Its backing must be sufficient under the admitted horizon; the claim is not a currency exemption. |
| Carry buffer | Separately funded value that absorbs indexed backing loss while preserving the accepted face amount. It is distinct from a service fee or slashing penalty. |
| Seller carry lien | An exclusive reserve for accepted restitution exposure, governed by fault, priority, horizon and release rules. It cannot simultaneously serve another pledged risk. |
| Refund reference | The preserved basis of the buyer’s accepted reimbursement across funding lots, renewals and authorized partial dispositions; changing the lock epoch does not reset it. |
| Guaranteed terminal index | A positive conservative index bound valid through the protected horizon. Sizing against an uncommitted forecast does not guarantee the claim. |
| Non-redeemable public capital | Accepted public-purpose ownership with no depositor withdrawal/refund or private beneficial-control right. Authorized programme payments remain possible. |
| Decay fee credit | A uniquely allocated realized receipt eligible against one explicitly offsettable Commons levy. It is not money, collateral, transferable tax shelter or another claim on the same decay. |

“Zero shelter” refers only to the stated closed-private-capital comparison, not identity, need or market demand. ERC-4626 provides a share/asset conversion and rounding precedent; this profile does not adopt its token dependencies. \[[371](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-371)\]

### [PDF page 668](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/glossary.md#page-668)

## Glossary / commerce, clearing and outcomes

<sub>[PDF page 668](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=668) · section key `glossary_master`</sub>

Terms that must keep the same meaning when this master is decomposed into independent specifications.

| Term | Defined meaning |
| --- | --- |
| Master suite / wire profile | A consolidated architecture revision / a separately versioned negotiated message and behavior contract. |
| Capability / deployment bundle | A specific supported role/assurance / a convenient collection of independently qualified capabilities. |
| Purchase mandate | Bounded authority to accept a particular commercial obligation; distinct from search, data sharing or a payment credential. |
| Item passport | Attributed history, identifiers, provenance and condition evidence for an item. It does not itself prove title, authenticity or current condition. |
| Custody attestation | Signed report of an observed handoff and its declared inspection limits; not a theorem about latent damage or exclusive liability. |
| Merchant conduct observation | Authenticated source evidence about a transaction. Breach, cure and remedy are separate interpreted/reviewed outcomes. |
| Matured eligible obligation | An identified, owned, consented debt that satisfies the clearing pool's asset, maturity, dispute and assignment rules. |
| Circulation / set-off | A capacity-bounded conserved flow on obligation edges / the authorized discharge represented by that flow. |
| Residual funding / transfer volume | New funds required from net debtors / sum of transfers at the specified measurement boundary; these are different metrics. |
| Prepared clearing state | A durable promise under a pinned proposal that cannot be released merely because a local offer TTL expired. |
| Outcome consensus | Observer- and domain-scoped evaluation evidence, not global truth or database consensus. |
| House equity | A proposed incentive model separating recoverable pledged funds, conditional grants and uncertain future business value. |
| Plurality diversity index | The optional arithmetic-mean-times-entropy score in the outcome profile; it does not replace local policy or prove guild independence. |

The technical chapters define the precise fields, states and tests. Examples of real companies are compatibility or market-context examples, not allegations established by this document.

### [PDF page 718](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#page-718)

## Sources / 50

<sub>[PDF page 718](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=718) · section key `refs_50`</sub>

Numbered publications, WWAA design records and evidence limits.

<a id="ref-344"></a>

**\[344\] Bitcoin BIP-361 — Post Quantum Migration and Legacy Signature Sunset**<br>
<https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki><br>
Draft informational proposal assigned 11 February 2026; inspected 26 November 2026. Requires a future PQ signature proposal and discusses a proposed sunset/rescue path. No schedule or confiscation rule is imported into WWAA.

<a id="ref-345"></a>

**\[345\] Ben-Sasson, Bentov, Horesh and Riabzev — Fast Reed-Solomon Interactive Oracle Proofs of Proximity**<br>
<https://doi.org/10.4230/LIPIcs.ICALP.2018.14><br>
ICALP 2018 primary FRI research. A proximity-testing component; use requires a specified complete argument, parameters, transcript and verifier.

<a id="ref-346"></a>

**\[346\] Arnon, Chiesa, Fenzi and Yogev — WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification**<br>
<https://eprint.iacr.org/2024/1586><br>
2024 primary research/revised preprint. Hash-based commitment and IOPP precedent. Published example timings belong to the evaluated parameters; not transferred to WWAA or treated as a universal PQ security claim.

<a id="ref-347"></a>

**\[347\] Don, Fehr, Majenz and Schaffner — Security of the Fiat-Shamir Transformation in the Quantum Random-Oracle Model**<br>
<https://arxiv.org/abs/1902.07556><br>
CRYPTO 2019 primary research. Conditional quantum reductions for specified interactive protocols; cited to require an applicable argument and parameter analysis rather than infer PQ security from hash use alone.

<a id="ref-348"></a>

**\[348\] Dantzig and Fulkerson — On the Max Flow Min Cut Theorem of Networks (1955)**<br>
<https://www.rand.org/pubs/papers/P826.html><br>
Primary RAND publication record P-826, reviewed 26 November 2026. The graph-theoretic capacity-cut precedent does not validate WWAA evidence admission, Sybil resistance or collateral allocation.

<a id="ref-349"></a>

**\[349\] Lean Language Reference — Validating a Lean Proof**<br>
<https://lean-lang.org/doc/reference/latest/ValidatingProofs/><br>
Official guidance reviewed 26 November 2026 on intended theorem statements, axiom dependencies, proof replay and checking unreviewed submissions. Pin the toolchain and supported checker workflow for an actual implementation.

<a id="ref-350"></a>

**\[350\] WWAA design record / v5.4 cryptographic resilience**<br>
Project proposal, 30 November 2026. Research implications, ephemeral signing, alternative key establishment, border-suite migration and device enrollment. DEC-183–196 qualify the proposal. The project summary is editorial. Separate citations identify external publications.

### [PDF page 726](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-726)

## Reading the earlier requirements

<sub>[PDF page 726](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=726) · section key `close_crosswalk`</sub>

Use the left column to check claims made against the public v5.3 edition. The middle column locates the corresponding material in v5.5 and this edition.

| v5.3 pp. | v5.5 / 5.6 | Stable rule and role in this revision |
| --- | --- | --- |
| 38, 47–48 | 42, 51–52 | CORE-09, DEC-09 and independent owner states. A local clock cannot decide whether a remote operation committed. |
| 116, 218 | 131, 233 | SCA-007 and quote_control. Prior issuance, final unused rights and compensation have different consequences. |
| 123–124 | 138–139 | VOUCH preserves rail-specific finality and uncertain payment exposure. |
| 176–179 | 191–194 | BDR-010–012 bind original identity and proven unused reservations. BDR-011 is on pp. [177](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/11-utilization-and-systemic-economics.md#page-177) and 192 respectively. |
| 272–276 | 287–291 | COM-004–009 govern authority, checkout, lifecycle and adapters. COM-006 is on pp. [274](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/21-cooperative-compute.md#page-274) and 289. |
| 279–280, 498 | 294–295, 551 | Hospitality, mobility and Appendix O.3. A native command journal already records rejection. Add close before first arrival. |
| 344, 350 | 359, 365 | Failure recovery and Lean Core. A common ledger is optional. |
| 367, 370 | 382, 385 | CLI-007/008 and CLI-017–020. Preserve the full budget and active records through migration. |
| 410, 570 | 425, 625 | ClaimAndSpend and FRK-T09 provide the precedent for authenticated non-use, fenced cancellation or return. |
| 415, 572 | 430, 627 | IBC-011/012 separate delivery acknowledgement from application and monetary outcomes. |
| 467, 474 | 520, 527 | Provider key retention and the limits of a local worker fence. |
| 431, 580 | 446, 635 | FLW-011 and FLW-T04 explicitly test the lost booking reply. |
| Later profile | 504–507 | HLD-013–026 extend recovery to funded claims and uncovered horizons. |

For the booking example, v5.3 pp. 279, 344, 498 and 580 are more direct than pp. 343 and 587. The latter concern a knowledge-service example and glossary material.

### [PDF page 729](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-729)

## Reconciliation / intent and execution

<sub>[PDF page 729](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=729) · section key `close_decisions_a`</sub>

DEC-215–220 record the choices that affect providers, adapters and the guest’s signer.

| Scope | Required behavior |
| --- | --- |
| DEC-215 / Signer-side evidence | The guest holds the receipt. The responsible owner signs it. A user’s signed request to cancel expresses intent and cannot establish a remote outcome. |
| DEC-216 / An unseen order | Accept an authorized close on the original command key even before any booking ID exists. Persist a refusal under that key before returning a terminal receipt. |
| DEC-217 / Lost checkout | Keep the original operation. Query when uncertain. Stop mutating retries before starting closure. After an idempotency guarantee lapses, use owner evidence or assisted reconciliation. |
| DEC-218 / Expiry | Represent final non-use after expiry only when the issuer has checked prior execution and closed future acceptance. A clock reading, client TTL and a bare expired string are inadequate. |
| DEC-219 / Two commands race | The owner serializes closure with actual execution. If execution wins, report what occurred. A later cancellation is a new, linked effect governed by the original contract. |
| DEC-220 / The last writer | Require binding at every independent writer, including queues and delegated allotments. A shared ledger can order a covered command only under finality rules all relevant owners enforce. |

The same command may reach a property-management system directly, through a marketplace or from a retry queue. A single order number is useful only if all those paths converge on the same execution authority or supply independent evidence.

Precedents include Appendix O.3, ClaimAndSpend and IBC-011/012. No entity acquires authority over another owner’s journal.

### [PDF page 730](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-730)

## Reconciliation / release and rebooking

<sub>[PDF page 730](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=730) · section key `close_decisions_b`</sub>

DEC-221–226 separate financial exposure, service need and authority to buy again.

| Scope | Required behavior |
| --- | --- |
| DEC-221 / Owner coverage | Pin the initial owner plan and enumerate every admitted child operation. A final parent record must close creation of further children. Missing mappings, unknown paths and incomplete inventories block automation. |
| DEC-222 / Payment evidence | Require the actual rail disposition for each instruction. Record non-use, final void, charge, refund and surviving liability separately. A host report cannot clear a separate authorization. |
| DEC-223 / One remaining need | Serialize replacement on a private purchase choice. A larger budget or a zero-price order can still admit a duplicate stay. Claim the next generation once under current authority. |
| DEC-224 / Carry and remedies | Keep Chapter 39 funding rules in force. Unresolved exposure outliving a funded window causes recovery or a recorded coverage breach. Keep the accrued rights and evidence. |
| DEC-225 / Portability | Export the authorized records needed to resume the same operation. Require one active writer or disjoint allocations. A copied client database cannot safely coordinate successors by itself. |
| DEC-226 / Limits of finality | An unreachable or contradictory owner can prevent safe automated progress. Escalate under the accepted contract and show remaining exposure. Keep any consciously overlapping purchase separate. |

> **COMPATIBILITY**
>
> This is a prospective profile. It cannot turn an earlier signed lookup, a legacy cancellation label or a prior authorization into stronger evidence. Existing rights continue under their accepted terms.
