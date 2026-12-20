# VOUCH clearing

Adapted and regrouped from [WWAA Master Specification v5.3, Engineering Draft 0.1](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/README.md), © 2026 ryade76, publishing as The Higher Intelligence Agency. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Original PDF page numbers are retained.

The published draft defines clearing and systemic accrual. This node adds Decision 183 as a separate profile. Its Q64.64 index decays liquid balances and locked shares at a continuous annual rate of 3%. The Human Continuity Endowment receives the loss in aggregate value. Optional buyer carry funds the initial tranche. The seller absorbs subsequent delivery delay. Cancellation returns remaining shares. KNC-GENESIS (Non-redeemable WWAA v5.3 Epoch-0 protocol clearing & demurrage accounting unit; no fiat value, sale, or redemption)

### [PDF page 158](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/11-utilization-and-systemic-economics.md#page-158)

## Four charges / four different accounting bases

<sub>PDF page 158 · section key `systemic_balances`</sub>

Use one economic discipline without treating currency, storage, land custody and service risk as the same resource.

| Charge or reserve | Liable base and owner |
|---|---|
| Currency demurrage | Only the adopted instrument's eligible spendable balances, under its accepted account policy. VOUCH applies the issuer's exact debit/transfer or retirement semantics. |
| Publication/maintenance fee | An accepted registry, storage or validation service with measured units and a service budget. Local memory is not automatically liable. |
| Custodial/location charge | A consented lease or stewardship agreement for a defined resource/interval. The relevant rights holder and institution supply its authority; a ledger cannot declare worldwide title. |
| Risk collateral / warranty | Encumbered funds or eligible coverage securing a named obligation. The bond is a liability-backed reserve, not earned revenue or an idle hoard. |

SYS-009: exclude beneficiary payables, customer escrow, disputed funds, warranty/circularity reserves and restricted grant capital from a spendable-balance demurrage base. An instrument that needs to fund costs on such holdings must separately price and pre-fund that service without eroding the promised beneficiary amount. Moving funds into a fictitious hold is not a valid exemption: an encumbrance requires an accepted liability, scope and release rules. HCE purpose-restricted capital, committed care funds and care payables are not a general spendable base for carrying charges.

SYS-010: choose and disclose the ledger effect. A transfer between external claim holders leaves external committed KNC claims N unchanged. Collection into an issuer's unallocated treasury may instead retire an external claim if the accepted instrument defines that effect and extinguishes the associated entitlement. A Commons label alone determines neither result. Neither treatment creates external reserve assets R. The issuer's own token is not independent backing for itself.

| Illustrative one-epoch transfer | KNC units |
|---|---|
| Holder eligible spendable balance / excluded escrow | 1,000 / 500 |
| Demurrage at 0.1% of the eligible balance | 1 |
| Closing spendable / unchanged escrow / collector credit | 999 / 500 / 1 |

The collector in this example retains an external claim: N stays 1,500 = 999 + 500 + 1. No new cash arrives. Charges can fund accepted operations after obligations and restrictions; the same collected unit cannot also be counted as reserve appreciation, a royalty and a rebate.

### [PDF page 159](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/11-utilization-and-systemic-economics.md#page-159)

## Accrue exactly / keep transfers and policy fenced

<sub>PDF page 159 · section key `systemic_accrual`</sub>

A rate schedule is executable only after its balance base, clock, rounding and mutation boundaries are fixed.

**SYS-011 / REFERENCE SIMPLE-ACCRUAL SEGMENT**

```text
# One bounded interval; B is eligible integer smallest-unit balance.
den = rate_denominator * period_seconds
numerator = B * rate_numerator * elapsed_seconds + carry
fee_units, carry_next = divmod(numerator, den)
# Pin 0 <= rate <= rate_cap, 0 <= elapsed <= max_interval.
# Use exact integers; reject overflow, negative time and stale fences.
# Accrue before balance mutation, then post fee and cursor atomically.
```

Define whether the instrument compounds at scheduled posting boundaries or accrues simple fees between balance events. The reference segment above uses piecewise-constant eligible B; every transfer, reserve/release, correction and scheduled posting closes the preceding segment before changing the base. Process missed boundaries in order. A long offline interval must not silently become one differently compounded charge.

SYS-012: bind account, asset, policy revision, interval start/end, balance version and unique accrual key. Lock the account/cursor and check the expected policy fence. Post the holder debit and named collector credit once, then advance the cursor in the same authority transaction. Crash/retry recovers that operation; a new request ID must not recharge an already processed interval.

| Exact fixture / exponent 6 | Expected result |
|---|---|
| B = 1,000,000,000; rate = 1/1,000 per 86,400 s | After 86,400 s: fee 1,000,000 units = 1 KNC; B becomes 999 KNC. |
| Same B; accrue at 43,200 s then transfer 100 KNC | First fee 0.5 KNC; next segment base 899.5 KNC. Second half fee 0.44975 KNC; close 899.05025 KNC. |
| No transfer, scheduled single daily boundary | Splitting internal calculations without posting/base change gives the same fee and retained fractional carry. |

Carry belongs to the declared policy/account, not to a worker. An account closure or policy-denominator change must settle the remainder under its accepted rule. A reference closure rounds an unpaid fraction up by at most one smallest unit and keeps that unit reserved while needed. Splitting or migrating accounts cannot discard an accrued fraction; migration requires the original issuer's authorized handoff.

Use integer arithmetic or validated exact decimal types; reject NaN, infinity and out-of-range values. PostgreSQL distinguishes exact numeric from inexact floating types. Its serializable profile still needs whole-transaction retry handling. These properties do not make separate issuers atomic. \[[268](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-268), [269](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-269)\]

### [PDF page 242](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/19-multiple-ledgers-and-compartments.md#page-242)

## Colored OmniRoots and authorized views

<sub>PDF page 242 · section key `omniroot`</sub>

Commit to multiple visibility compartments while giving each verifier only the opening it is allowed to inspect.

*Figure 16. A Colored OmniRoot is a compartment commitment. Multiple anchors attest to the same finalized checkpoint; disconnected branches use separately authorized identities.*

Define a versioned Merkle-of-Merkles encoding. Each compartment leaf commits to an opaque label, schema, revision root and independent random blinding material. The top-level digest binds the layout and authorized branch. A public verifier receives the public opening; a restricted verifier receives its permitted opening. Policy keys certify which views and branches are legitimate.

For the reference profile, specify one reviewed hash suite and exact domain-separated serialization. Keep a circuit-friendly alternative such as the source's Poseidon2 in a separately named future proof profile. Do not silently mix hash constructions or treat an informal concatenation formula as a complete standard.

Blinding can hide low-entropy contents, but path structure, compartment counts and timing can leak metadata. A publisher can also commit clean and poisoned views under one OmniRoot. Cross-view semantic consistency requires a permitted transformation or invariant and a validator; membership alone cannot establish it. Preserve salts and historical openings securely.

A commitment does not enforce access control by itself. Gateway authorization and key distribution still decide who can retrieve the private compartment. The Invariants layer defines those rules; a dedicated commitment builder creates and signs checkpoints. Export predicates and historical execution proofs require their own permissions and qualification.

Crypto examples: legacy suites remain legacy; v5.3 PQ assurance follows Chapter 36.

### [PDF page 464](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/appendices-a-g-concrete-contracts.md#page-464)

## Appendix D / checkpoint and branch contract

<sub>PDF page 464 · section key `checkpoint_schema`</sub>

Use one signed logical checkpoint with detached anchor observations and separately authorized branches.

**CHECKPOINT / ISSUER FINALITY IS NOT BLOCKCHAIN FINALITY**

```text
{
  "type": "spine.checkpoint", "schema_version": "0.1",
  "issuer": "https://publisher.example/identity",
  "log_namespace": "knowledge-service-main",
  "branch_id": "main", "branch_certificate_ref": "branch-cert-1",
  "epoch": "2026-11-19", "sequence": "482",
  "previous_checkpoint_digest": "sha256:<previous>",
  "hash_suite": "sha256-spine-profile-v1",
  "omniroot": "sha256:<compartment-root>",
  "history_root": "sha256:<append-only-history>",
  "history_size": "19042",
  "compartment_manifest_digest": "sha256:<opaque-manifest>",
  "covered_stream_position": "1042",
  "status": "ISSUED_FINAL",
  "issued_at": "2026-11-19T16:00:00Z",
  "signature": "<authorized-publisher-JWS>"
}
```

| Associated record | Required fields |
|---|---|
| Branch certificate | Authority; branch ID; parent checkpoint; allowed writers, scope and budgets; validity; merge rules; revocation. |
| Anchor observation | Checkpoint digest; rail/network; transaction or log reference; inclusion evidence; observed depth/finality; verifier policy. |
| Conflict evidence | Both complete signed statements; logical comparison coordinate; authorized key history; branch policy; verification result. |
| Merge decision | Parent checkpoint set; retained/changed revisions; budget reconciliation; approver; new branch head and outbox events. |

Compare issuer, logical log namespace, authorized branch and continuous sequence. Epoch/schema/hash settings are governed payload, not identity escape hatches. Key rotations are verification history. An authorized migration retains ancestry and cannot silently reset the logical sequence.

The example issuer-final status means the publisher has made a unique final statement at that coordinate. Every external rail still reports its own inclusion and finality state. An unavailable history proof is UNKNOWN, not automatically a mathematical proof of equivocation.

Crypto examples: legacy suites remain legacy; v5.3 PQ assurance follows Chapter 36.

### [PDF page 526](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/appendix-v-utilization-and-systemic-risk-contracts.md#page-526)

## Appendix V.3 / economic and authority fixtures

<sub>PDF page 526 · section key `systemic_fixtures`</sub>

These tests qualify the proposed profile; passing arithmetic alone does not validate the incentive model or a physical claim.

| Fixture / requirements | Required outcome |
|---|---|
| SYS-T01 / 001-004 | Exchange human/robot, employer and manufacturer labels while keeping task evidence and authority unchanged: no merit/reward change. An unauthorized actor remains unauthorized. |
| SYS-T02 / 005-008 | Replay one use through 1,000 wrappers: one admitted event/pool; random bytes create no royalty. Keep permitted local archival data outside public-listing fees. |
| SYS-T03 / 009-012 | 1,000 KNC eligible plus 500 escrow at 0.1%: fee 1, closing eligible 999, escrow 500, collector 1, claims unchanged. No reserve R increase. |
| SYS-T04 / 011-012 | Half-day accrual then 100 KNC transfer yields 0.5 + 0.44975 fees and 899.05025 closing balance; replay unchanged; changed-body key conflicts. Preserve fractional carry and closure reserve. |
| SYS-T05 / 013-015, 024 | Shared exchange/insurer, isolated true owner, hidden fiat flows and common firmware produce differentiated evidence/uncertainty. No cluster score causes an automatic debit or disclosure. |
| SYS-T06 / 016-017 | A 500-unit loop earns no external-demand rebate. A valid 100-unit external service can consume at most its accepted 2-unit award and the remaining sponsor budget. |
| SYS-T07 / 018-019 | E = 1,000,000, c = 0.60 gives 112,000 under the example. Ten relabeled wallets stay grouped; ten demonstrably independent scenarios give 40,720 only under the stated assumptions. |
| SYS-T08 / 020-022 | 15,000 award against 10,000 available bond recovers at most 10,000; 5,000 stays outstanding unless separately funded. Concurrent claims cannot double-spend collateral. |
| SYS-T09 / 023-026 | Run scarce telemetry, coalition wash traffic, capital flight, provider exit and insurer failure. Publish observed cost/access/concentration/error effects, including results contrary to the hypothesis. |

Fault injection must include crash after fee posting, stale policy activation, restore behind a cursor, account splitting at a rounding boundary, a lost coverage response, an expired but claimed bond, and incompatible risk snapshots. Assertions cover money and recoverability independently from the service's operational state.

The reference arithmetic fixtures are exact. Production qualification still needs concurrent SQL tests, protected signer/policy boundaries, external-rail reconciliation and measured adversarial pilots. No example here licenses a real debit, external asset seizure or new ownership claim.
