# VOUCH clearing

Adapted and regrouped from [WWAA Master Specification v5.6, Engineering Draft 0.1](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/README.md), © 2026 ryade76, publishing as The Higher Intelligence Agency. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The original PDF page numbers are retained. The PDF is authoritative. Code boxes and captions are also available under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).

Chapter 39 specifies how to protect a claim through a bounded horizon using indexed shares and seller carry. The SDK’s earlier local Decision 183 example is a separate accounting model. Chapter 40 adds independent evidence for each payment path. KNC-GENESIS (Non-redeemable WWAA v5.3 Epoch-0 protocol clearing & demurrage accounting unit; no fiat value, sale, or redemption)

### [PDF page 138](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/07-value-and-royalty-clearing.md#page-138)

## VOUCH: one interface, explicit finality

<sub>[PDF page 138](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=138) · section key `clearing`</sub>

Normalize the accounting contract while preserving the trust and reversal properties of each rail.

| Rail profile | Acceptance basis | Residual obligation |
| --- | --- | --- |
| SQL quota / mutual credit | Committed balanced posting and available spendable budget. | Trust the issuer, durability policy and administrator controls. Credits are not automatically cash. |
| Enterprise invoice / PO | Approved entitlement and a contractual credit limit. | A receivable is not a paid-consumption receipt; collection and default remain visible. |
| Fiat prepaid / processor | Funded balance or a specified provider state. | Refunds, disputes, payout delays and reserves remain relevant. |
| Stablecoin / chain asset | Exact network, asset, recipient, amount and chosen finality condition. | Distinguish inclusion, sequencer acceptance and finality; reconcile chain events. |
| Lightning / L402 | Verified invoice-payment evidence under an entitlement profile. | Routing failure, custody and application consumption accounting are separate concerns. |

Ethereum finality is distinct from ordinary inclusion. Validium adds an off-chain data-availability assumption; it should not be presented as interchangeable with every rollup. A driver advertises exactly which milestone it can verify. \[[24](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-24), [25](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-25)\]

The proposed millisecond and sub-cent figures are deployment aspirations, not universal rail guarantees. Measure local authorization, inference, payment acceptance, ledger commit and final payout separately. An answer can take seconds even when the local budget check takes milliseconds.

> **NO TOKEN REQUIREMENT**
>
> The first mesh can use a shared PostgreSQL ledger and finite organizational quotas. A zero-price consultation can also be valid; its receipt is labeled free or subsidized and is not silently counted as paid consumption.

### [PDF page 139](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/07-value-and-royalty-clearing.md#page-139)

## Payment lifecycle and recovery

<sub>[PDF page 139](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=139) · section key `payment_lifecycle`</sub>

Preserve uncertainty when an external side effect may have happened but its response was lost.

<a id="figure-11"></a>

**[View figure in the PDF](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=139)** · Figure 11. Simplified economic transitions. Receipt history is append-only; reversals do not overwrite earlier states.

Separate offer, earned service/use, funding reservation, allocation, capture, settlement, payout and adjustment. Labor task fees, ongoing state-bound shares, environmental service claims and refundable bonds have distinct earning/release conditions. A driver supports only its declared operations and finality. Care adds a finite program authorization and admitted service unit; recipient eligibility is separate from provider payment. Border funding and liability cover are also separate reservations.

After an uncertain provider call, set PAYMENT_UNKNOWN and reconcile the original operation; expiry does not release its backing. Chapter 39 binds funded horizons and an explicit shortfall response. Knowledge capture still requires durable RESULT_READY; compute requires its agreed meter/evidence and promised prefix. Bind dependencies before allocation; delivery and payment stay separate.

Callbacks enter a deduplicating inbox. State transitions must tolerate repeats and stale observations without regressing a reversed or newer state. Stripe documents duplicate and unordered webhook deliveries, illustrating why provider events need this treatment. \[[21](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-21)\]

> **REPUTATION CONSEQUENCE**
>
> Information seats and physical capacity retain separate holds. A reversal may change receipt eligibility, but neither epistemic withdrawal nor a missed forecast automatically reverses a flat fee. Any outcome-dependent charge, refund or grant termination needs its accepted contract and authority.

Apply CLS-013–015 to the original financial operation. A current zero balance or empty inquiry cannot exclude a delayed instruction. Record the rail’s actual finality and any fees.

### [PDF page 173](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/11-utilization-and-systemic-economics.md#page-173)

## Four charges / four different accounting bases

<sub>[PDF page 173](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=173) · section key `systemic_balances`</sub>

Use one economic discipline without treating currency, storage, land custody and service risk as the same resource.

| Charge or reserve | Liable base and owner |
| --- | --- |
| Currency demurrage | Under Chapter 39, every redeemable private position in the adopted asset/issuer/domain uses the same index, including holds and bonds. Other assets retain their explicitly accepted policy. |
| Publication/maintenance fee | An accepted registry, storage or validation service with measured units and a service budget. Local memory is not automatically liable. |
| Custodial/location charge | A consented lease or stewardship agreement for a defined resource/interval. The relevant rights holder and institution supply its authority; a ledger cannot declare worldwide title. |
| Risk collateral / warranty | An exclusive reserve for a named obligation, not earned revenue or free treasury. Indexed backing needs funded carry to preserve the accepted face amount; it cannot also secure another promise. |

SYS-009: protected beneficiary amounts, refunds, earned prices and warranty/circularity claims MUST NOT be shaved for carrying costs. For new VOUCH-COMMONS-DECAY/1.0 adoption, their redeemable private backing nevertheless follows the common index; VOUCH-HOLD/1.1 separately funds carry and restitution through the admitted horizon. Public-purpose exemption requires CMS ownership restrictions. Legacy exemptions need funded conversion or a separate series without a free par round-trip into the indexed asset.

SYS-010: choose and disclose the ledger effect. A transfer between external claim holders leaves external committed KNC claims N unchanged. Collection into an issuer's unallocated treasury may instead retire an external claim if the accepted instrument defines that effect and extinguishes the associated entitlement. A Commons label alone determines neither result. Neither treatment creates external reserve assets R. The issuer's own token is not independent backing for itself.

| Index accounting only / not a full hold quote | KNC units |
| --- | --- |
| Opening private unlocked backing / private held backing | 1,000 / 500 |
| One-epoch index ratio 0.999; total Commons accrual | 1.5 |
| Closing unlocked / held backing / collector | 999 / 499.5 / 1.5 |

Total value remains 1,500; no external reserve R arrives. A fixed 500-unit beneficiary promise would need additional reserved carry; the 500-unit starting backing alone cannot secure it. Chapter 39 defines exact fractional ownership, share sizing and claim funding.

### [PDF page 174](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/11-utilization-and-systemic-economics.md#page-174)

## Accrue exactly / keep transfers and policy fenced

<sub>[PDF page 174](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=174) · section key `systemic_accrual`</sub>

The earlier simple-accrual segment remains a legacy/service-fee reference; Chapter 39 defines the distinct indexed-asset recurrence.

**SYS-011 / LEGACY SIMPLE-ACCRUAL SEGMENT**

```
# One bounded interval; B is eligible integer smallest-unit balance.
den = rate_denominator * period_seconds
numerator = B * rate_numerator * elapsed_seconds + carry
fee_units, carry_next = divmod(numerator, den)
# Pin 0 <= rate <= rate_cap, 0 <= elapsed <= max_interval.
# Use exact integers; reject overflow, negative time and stale fences.
# Accrue before balance mutation, then post fee and cursor atomically.
```

SYS-011 retains this explicitly selected legacy/service profile. Its piecewise-constant eligible B changes only after closing the preceding segment, with missed posting boundaries processed in order. It is not the Chapter 39 algorithm: indexed private transfers move raw shares at one asset index and never restart account age or exempt a hold. A legacy currency with exempt holds must be a separate series unless its outstanding liabilities undergo funded conversion.

SYS-012: bind authority, asset, policy/generation, expected state and unique operation. Post the declared value movement and cursor/index change once in the same authority transaction. Crash/retry recovers that operation; a new request ID cannot charge an already processed interval. Chapter 39 uses aggregate exact-numerator accrual rather than this legacy account-debit cursor.

| Legacy exact fixture / exponent 6 | Expected result |
| --- | --- |
| B = 1,000,000,000; rate = 1/1,000 per 86,400 s | After 86,400 s: fee 1,000,000 units = 1 KNC; B becomes 999 KNC. |
| Same B; accrue at 43,200 s then transfer 100 KNC | First fee 0.5 KNC; next segment base 899.5 KNC. Second half fee 0.44975 KNC; close 899.05025 KNC. |
| No transfer, scheduled single daily boundary | Splitting internal calculations without posting/base change gives the same fee and retained fractional carry. |

Legacy fractional carry belongs to its accepted policy/account, including the declared closure reserve. Chapter 39 instead preserves exact share and Commons numerators; a display floor is never a collection event. Neither migration nor account splitting may discard owed fractions or revive an old writer.

Use integer arithmetic or validated exact decimal types; reject NaN, infinity and out-of-range values. PostgreSQL distinguishes exact numeric from inexact floating types. Its serializable profile still needs whole-transaction retry handling. These properties do not make separate issuers atomic. \[[268](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-268), [269](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-269)\]

### [PDF page 257](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/19-multiple-ledgers-and-compartments.md#page-257)

## Colored OmniRoots and authorized views

<sub>[PDF page 257](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=257) · section key `omniroot`</sub>

Commit to multiple visibility compartments while giving each verifier only the opening it is allowed to inspect.

<a id="figure-16"></a>

**[View figure in the PDF](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=257)** · Figure 16. A Colored OmniRoot is a compartment commitment. Multiple anchors attest to the same finalized checkpoint; disconnected branches use separately authorized identities.

Define a versioned Merkle-of-Merkles encoding. Each compartment leaf commits to an opaque label, schema, revision root and independent random blinding material. The top-level digest binds the layout and authorized branch. A public verifier receives the public opening; a restricted verifier receives its permitted opening. Policy keys certify which views and branches are legitimate.

For the reference profile, specify one reviewed hash suite and exact domain-separated serialization. Keep a circuit-friendly alternative such as Poseidon2 in a separately named future proof profile. Do not silently mix hash constructions or treat an informal concatenation formula as a complete standard.

Blinding can hide low-entropy contents, but path structure, compartment counts and timing can leak metadata. A publisher can also commit clean and poisoned views under one OmniRoot. Cross-view semantic consistency requires a permitted transformation or invariant and a validator; membership alone cannot establish it. Preserve salts and historical openings securely.

A commitment does not enforce access control by itself. Gateway authorization and key distribution still decide who can retrieve the private compartment. The Invariants layer defines those rules; a dedicated commitment builder creates and signs checkpoints. Export predicates and historical execution proofs require their own permissions and qualification.

> Crypto scope: legacy remains legacy; Chapters 36/38 govern selected assurance and migration.

### [PDF page 493](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-493)

## Protected commerce / one conserved funding path

<sub>[PDF page 493](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=493) · section key `v55_protected_path`</sub>

Preserve the claim in face units; carry its backing through the same private-share index.

<a id="figure-37"></a>

**[View figure in the PDF](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=493)** · Figure 37. Buyer, seller and public programme authorities reserve distinct resources. Index loss reaches Commons once; settlement and fault decisions only allocate the remaining private value.

**Text in the figure**

- Buyer / permitted carry sponsor
- B shares: protected price + carry Accepted all-in mandate ceiling
- Seller / exclusive cover owner
- S shares: bounded restitution lien No overlapping Border/SLA pledge
- VOUCH / one adopted private-share index
- Exact private value = shares x I(e) / Q Fixed beneficiary claims retain separately funded backing and horizons
- Remaining private value
- Accepted delivery / cancel / fault rule Price, refund, surplus and lien release Preserved funding lots and claims
- Commons accrual / exact once
- Index loss conserved to public value Eligible receipt may offset one fee No private redemption of accrued loss
- Public-purpose capital keeps its own authority before any private payout; a fee credit is not a cash return.

| Object | Meaning that must survive every transition |
| --- | --- |
| P / protected face entitlement | The specified beneficiary amount, separate from any gross basket allocation or permitted Commons fee. Fixed units are not the number of shares. |
| B / backing share pool | Exclusive shares supporting P and carry through the terminal index bound. The scalar example is buyer-owned; mixed funding preserves each lot’s claim beneficiary and restricted return destination. |
| S / seller carry lien | Separately acknowledged shares for the accepted restitution exposure, with priority and no overlapping cover. |
| Public capital / fee credit | Exempt capital has public-purpose restrictions. A credit is an unspent receipt allocation against one fee; neither object is a private free balance. |

Adopted profile: VOUCH-COMMONS-DECAY/1.0 with VOUCH-HOLD/1.1. Reference epochs are 60 seconds; rate, origin, asset identity and complete funding assumptions remain pinned in the accepted policy.

### [PDF page 494](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-494)

## Conservation / remove the private state exemption

<sub>[PDF page 494](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=494) · section key `v55_index_scope`</sub>

A hold changes who may spend the backing; it does not suspend the adopted asset index.

VOUCH-COMMONS-DECAY/1.0 is an optional asset profile under WWAA-ECONOMICS/1.1. A fixed seller price, refund or warranty ceiling remains a protected liability. Its private backing shares still decay; explicit carry funding preserves the accepted face amount.

**CONDITIONAL NO-SHELTER LEMMA / ORIGINAL DERIVATION**

```
For one asset/domain and a closed private coalition:
  Q = 2^64;  V(e) = S * I(e) / Q
  V(e0) - V(e1) = S * (I(e0) - I(e1)) / Q
Private transfers and lock/release labels preserve total shares S.
The same S left idle has exactly the same indexed loss.
```

| Condition | Why it belongs in the claim |
| --- | --- |
| Same economic exposure | Compare the same funded shares over the same interval. Count an existing seller bond once; a lien does not create additional capital. |
| Closed admitted book | Exclude new external funding, subsidy returns, off-ledger assets and unsupported par claims. With dated flows, apply the identity on each constant-share interval. |
| Uniform private treatment | Wallet, escrow, dispute, warranty, border and pending-refund balances use the same asset index. No freely reachable private exemption or free legacy round-trip remains. |

**IDX-001:** adoption MUST name the asset, issuer/authoritative ledger domain and policy version; it creates no charge on other assets. **IDX-002:** every private redeemable balance in that selected domain MUST retain indexed backing through all lifecycle states.

**IDX-003:** a no-shelter claim MUST state its funding, interval and flow assumptions. **IDX-004:** any exempt-program payout or legacy conversion MUST retain its own funding and authorization; a Commons label cannot make a reversible private claim exempt.

A lower-cost path is exploitable by a coalition only if it can actually enter that path. This arithmetic lemma does not establish universal Sybil resistance, care-program integrity, external reserve solvency or a market equilibrium. \[[373](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-373)\]

### [PDF page 497](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-497)

## Fund the promise / keep an exact refund reference

<sub>[PDF page 497](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=497) · section key `v55_index_funding`</sub>

The principal is a contractual floor. Decaying backing and separately reserved carry must fund it through the accepted financial horizon.

**EXACT SHARE MODEL / CEILING DIVISION WITH CHECKED BOUNDS**

```
P = face amount in atomic units; Q = 2^64
I0 = lock index; J > 0 = guaranteed terminal index lower bound
B = ceildiv(P*Q, J)                 # buyer backing shares
R_ref = B*I0                        # exact original value
C0_num = R_ref - P*Q
S_user = ceildiv(C0_num, J)          # sufficient carry lien
S_min = ceildiv(max(R_ref-B*J,0), J) # exact minimum loss cover
fault_shares(I) = ceildiv(max(R_ref-B*I,0), I)
```

For I &gt;= J, buyer backing retains at least P and the reserved lien can restore the buyer's accepted reference value when seller fault is established. Transfer only the required restitution shares and release the unused lien under its actual conditions. Upward rounding transfers less than one extra live share; it does not create value.

| Mutation | Preserved requirement |
| --- | --- |
| Add funds or renew | Retain earlier funding lots and their reference value. Add delta_shares\*I_at_addition; do not reset R_ref to current live value. Recheck the remaining principal and lien against the new J. |
| Partial delivery or release | Apply the authorized disposition to the named principal, backing and reference lots. Remaining obligations keep separately sufficient funding. |
| Use an existing border bond | Reserve only unencumbered eligible shares. The lien consumes exclusive capacity even if the underlying bond was already decaying. |

**IDX-013:** funded floors MUST use the actual guaranteed J, including financial tails. **IDX-014:** restitution MUST preserve exact reference numerators across funding, renewal and authorized partial dispositions.

**IDX-015:** settlement/restoration share rounding MUST preserve the promised minimum and be charged to actual funding. **IDX-016:** every lien MUST reserve exclusive available backing; an existing bond or a nominal ceiling is not an unlimited funding source.

HOLD contracts govern fault, permissions, deadlines and unwind. The equations do not adjudicate a breach or fund an unbounded dispute automatically. \[[373](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-373)\]

### [PDF page 501](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-501)

## A protected claim, funded by decaying shares

<sub>[PDF page 501](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=501) · section key `v55_hold_scope`</sub>

VOUCH-HOLD/1.1 closes private hold exemptions within an opted-in decay asset while retaining explicit payment and refund rights.

A face-value claim is an obligation against reserved backing. It is not a second, exempt private balance. A buyer hold, seller lien, dispute reserve, border bond and warranty pledge use the same adopted asset index as unlocked private shares. The separate VOUCH-COMMONS-DECAY/1.0 rules govern index accounting, public pools and fee credit. This section governs who must fund a promise and how that promise closes.

**HLD-001 — Selected profile.** Admission MUST bind the asset identity, issuer or settlement domain, exponent, decay-profile version, index-policy digest and selected VOUCH-HOLD version. These rules apply only to that adopted asset. An existing non-decaying instrument or contract MUST NOT be relabelled or repriced without its authorized migration path.

**HLD-002 — Claim/backing separation.** Every protected claim MUST identify its payee, amount, terminal predicate, priority and reserved backing. The nominal claim MUST NOT be spendable independently of that backing. Reserved private shares continue decaying; a separately funded junior allowance absorbs the promised carry. The coverage record MUST distinguish the principal floor from additional fault restitution.

**HLD-003 — Price semantics.** P MUST denote the protected beneficiary entitlement, or the sum of compatible protected allocations explicitly identified by payee. The quote MUST declare gross basket G and each fee separately. Concurrent seller, upstream, infrastructure and care entitlements MUST be funded once each. A 70/28/2 gross pool cannot also promise its full amount to the seller. Mutually exclusive terminal payees may share backing; simultaneous claims may not.

**HLD-004 — Authority and limits.** Buyer, seller, sponsor and collateral owner MUST separately authorize their own maximum exposure and release rules. A coverage cap limits available secured funds; it does not erase an underlying debt. Index decay MUST NOT be silently charged against another claimant, a customer principal floor, or restricted public care capital.

> **THE PROTECTION PROMISE**
>
> During the admitted financial horizon and under its explicit index, funding and settlement assumptions, reserved backing supports the promised amount. This is a conditional solvency construction, not a guarantee of asset purchasing power, truthful delivery, infinite availability or recovery from unlimited delay.

### [PDF page 502](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-502)

## Size backing against the financial horizon

<sub>[PDF page 502](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=502) · section key `v55_hold_sizing`</sub>

Compute the required shares before admission; retain exact funding references rather than display-rounded balances.

For the scalar example, the buyer owns the entire funding lot. Let Q = 2^64, P be protected integer asset atoms, I0 the lock index and J &gt; 0 the guaranteed minimum index through the financial horizon E. A share has exact live-value numerator I(e), with denominator Q. The decay chapter defines the canonical recurrence and rounding ledger. Mixed or sponsored funding additionally requires lot-specific beneficiary and return allocations.

**EXACT NUMERATORS / B AND S ARE INTEGER SHARES**

```
B       = ceil_div(P * Q, J)
R_ref   = B * I0
C0_num  = R_ref - P * Q
S_user  = ceil_div(C0_num, J)
S_min   = ceil_div(max(R_ref - B * J, 0), J)
R_fault = ceil_div(max(R_ref - B * I(e), 0), I(e))
```

**HLD-005 — Principal backing.** Buyer shares B MUST satisfy B × J &gt;= P × Q. The quote MUST bind a positive J, the schedule or permitted worst-case bound that establishes it, and the final financial epoch E. An unbounded horizon or a zero index bound MUST be rejected before acceptance.

**HLD-006 — Seller restitution reserve.** Reserved seller shares MUST cover the chosen immutable refund reference at E. S_min is the minimum for this simple, unchanged lot. S_user preserves the original conservative carry-lien construction. Extra fees, partial claims, mixed ownership or changing lots require their own coverage calculation; they MUST NOT be assumed to fit this scalar formula.

**HLD-007 — Exact reference and rounding.** R_ref MUST preserve the exact initial funding numerator B × I0. It MUST NOT be replaced by its floor-displayed atom amount. The selected conversion rule MUST name the owner and maximum charge of each upward share rounding allowance; an amount smaller than one live share is not permission to mint or confiscate value.

**HLD-008 — Coverage check.** Before every admitted change, the owner MUST recheck outstanding protected claims, the minimum future index, reserved shares and refund reference. A lower future index requires funded repair or a valid consented replacement before the new risk is accepted. A signature on an insufficient reserve does not make it solvent.

### [PDF page 503](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-503)

## Close every outcome in the same share space

<sub>[PDF page 503](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=503) · section key `v55_hold_lifecycle`</sub>

Terminal transfers change ownership; they never restore a previous index or refund Commons decay.

| Outcome | Disposition at authoritative index I |
| --- | --- |
| SETTLED / SETTLED_EARLY | Deliver the pinned principal allocation; return unused backing to accepted lot destinations and release only the seller lien no longer securing a claim. |
| CANCELLED_BUYER / mutual | Return live backing to accepted lot destinations, subject to pinned cancellation allocations; release the free lien. There is no automatic seller-fault carry restitution. |
| REFUNDED_BREACH | Return covered backing plus actual fault restitution to each accepted beneficiary. Release only the remainder free of valid obligations. |
| DISPUTED / WARRANTY_HOLD | Keep all relevant backing encumbered under an admitted funded horizon; no private decay exemption is created. |
| PAYMENT_UNKNOWN | Retain the original operation and backing until authoritative reconciliation; a timeout is not a failed payment. |

**HLD-009 — One conserved disposition.** A terminal transition MUST allocate existing shares exactly once and retain a replay-safe disposition record. Success protects the agreed P allocation at its contractual payment point. Cancellation protects the applicable principal floor but does not restore all elapsed buyer carry unless a separately funded term promises that result.

**HLD-010 — Fault restitution.** On established seller breach, the buyer-owned scalar example returns its backing plus R_fault to reach R_ref, with only the declared rounding excess. Mixed funding MUST allocate covered loss and restitution per lot to its accepted beneficiary or restricted return destination. Sponsor funds MUST NOT become an automatic buyer windfall. Early breach MUST NOT award a whole maturity lien when actual covered loss is smaller.

**HLD-011 — Allocation precedence.** Pinned cancellation charges, fees and other simultaneous protected allocations MUST have compatible funding. No outcome may preserve one floor by shaving another. Releasing a lien is an unlocking operation, not new income, a royalty payment or proof that other border coverage became available.

**HLD-012 — Partial completion.** Each line, milestone or refund slice MUST consume a disjoint allocation of shares and refund-reference numerator. The journal MUST preserve each lot’s remaining reference, beneficiary and return restrictions. A later refund or renewal MUST NOT reimburse an already disposed slice, reuse its backing or transfer a sponsor’s claim to the buyer.

For the simple buyer/seller construction without added funds or external fees, every terminal allocation sums to (B + S) × I(e). Seller fault transfers remain inside that sum. Colluding keys cannot undo the cohort's elapsed decay by choosing a different outcome.

### [PDF page 504](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-504)

## Reserve the full exposure before effects

<sub>[PDF page 504](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=504) · section key `v55_hold_admission`</sub>

The Broker can present one clean spending ceiling while the ledger preserves separate owners, restrictions and liabilities.

The buyer-facing quote should show maximum authorized debit, service price, expected carry, maximum rounding allowance, fees and any approved continuation budget. An early close returns the applicable unused backing under the pinned rule. A buyer can approve this all-in ceiling once; the Broker must not hide additional authority in a carry calculation.

**HLD-013 — All-in Mandate admission.** The Broker MUST reserve P plus required buyer carry, separately owed fees or protected allocations, conversion rounding, and any accepted extension funding within the Mandate's asset and epoch limits. In-flight and UNKNOWN exposure counts once across child agents and gateways. Refund-based budget restoration follows the predeclared mandate rule; it is not inferred from a pending refund.

**HLD-014 — Exclusive seller lien.** A seller carry lien MUST encumber specific eligible shares in the authoritative collateral book or an exclusive delegated allowance. The owner ACK MUST name amount, purpose, priority, fence and release predicate. Existing liens, accepted warranties and SLA claims retain their protection. Two contracts MUST NOT both treat the same shares as free coverage.

**HLD-015 — Real capacity and consent.** Moving an existing border bond into a lien does not create capital or eliminate opportunity cost. The seller MUST separately authorize the reservation and keep aggregate coverage within available capacity. Insufficiency requires additional eligible funding, reduced prospective scope, an accepted funded guarantor, or rejection before service acceptance.

**HLD-016 — Admission across owners.** Local state changes MUST be atomic in each owner's authority. Cross-owner admission MUST follow the existing border intent/ACK/admission saga, with unique operation and reservation identifiers, fences and recovery. No effect may rely on an unsigned quote, a future ACK, an indexer's stale free balance or assumed global atomicity.

| Budget or reserve | Allowed use |
| --- | --- |
| Buyer envelope | Only the accepted price/carry/fee/extension allocations, within the principal's signed maximum. |
| Seller carry lien | Only covered breach restitution and explicit successor reservations; not an unbounded cross-contract insurance pool. |
| Other protected allocations | Their named liabilities; never silently borrowed to keep this hold solvent. |
| Publicly sponsored carry | Only an expressly authorized program allowance; preserve source restrictions and return path. |

This extends CLI-007 and BDR-008/009/015. Auto-reservation is an implementation convenience inside existing authority, not a new permission to spend.

The broker reserves the complete all-in amount before exposing a usable authorization. A replacement cannot reuse unresolved funds or relieve any original seller lien. See CLS-013–018.

### [PDF page 507](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-507)

## Keep recovery within the admitted guarantee

<sub>[PDF page 507](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=507) · section key `v55_hold_recovery`</sub>

Exact arithmetic is necessary; it does not supply remote authority, finality or an infinite reserve.

**HLD-025 — Partition scope.** Offline authority MUST bind exclusive shares or allowances, asset/index policy, known encumbrances, horizon, owners and fences. The selected profile uses sixty-second asset epochs, not a consensus-finality clock. If the authoritative epoch is unavailable, use only an admitted conservative index bound or defer the effect. Local arithmetic cannot reuse remote collateral, create funds or establish exclusive physical capacity.

**HLD-026 — External payout and UNKNOWN.** VOUCH MUST pin asset, conversion, fees, settlement point and finality when a protected KNC claim is paid on another rail. A local credit satisfies the promise only if the contract accepted that credit as final payment. Uncertain capture, refund or payout retains its original operation, reserve and reconciliation path. Recovery carry MUST be funded within its admitted horizon; no timeout authorizes a duplicate payment or premature release.

**HLD-027 — Index-policy change.** Existing guarantees MUST retain their pinned schedule or admitted lower bound. A proposed rate or policy change that makes J invalid requires funded top-up or an authorized replacement before it affects accepted exposure. Freeze new admissions when safe coverage cannot be established; do not silently reduce old claims or declare their funding solvent.

**HLD-028 — Legacy migration.** Adoption MUST identify eligible new contracts and the treatment of existing liabilities. Existing obligations need funded conversion or a separate legacy asset series until authorized migration; a freely fungible exempt balance MUST NOT remain a return path within the same new indexed asset. New carry, liens and fees require existing authority checks. Essential-care continuity and accrued claims survive migration. Disclose excluded legacy instruments rather than claiming the whole economy is shelter-free.

> **PROOF BOUNDARY**
>
> Within the homogeneous opted-in private-share cohort, unchanged aggregate shares have the same elapsed decay regardless of hold labels or buyer/seller ownership. Public grants, exempt-budget misuse, subsidized fees, collateral fraud, off-ledger exits and external-asset returns require their own controls. This construction neither closes capital accounts nor creates universal Sybil detection.

The initial implementation should expose rejected admission, insufficient lien capacity, funded extension, disputed close and coverage-breach states explicitly. Operational dashboards must distinguish a funded entitlement, a pending authoritative payment, an unsecured debt and a released reserve. Combining these into one green “protected” status would conceal the very boundary this revision makes testable.

If closure outlasts funded recovery, record COVERAGE_BREACH and retain the outstanding claim. An unavailable owner cannot turn uncertainty into a cancellation, a loss allocation or a funded extension.

### [PDF page 510](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/39-conserved-decay-and-protected-commitments.md#page-510)

## Quote incidence / protect the price and fund every fee

<sub>[PDF page 510](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=510) · section key `v55_fee_contract`</sub>

The net amount promised to a beneficiary and the gross amount allocated by a tariff cannot share an unstated meaning of P.

| Quote component | Contract meaning |
| --- | --- |
| Protected entitlement vector | Record seller, upstream creator and any other fixed beneficiary amounts separately. A scalar P may sum compatible same-asset obligations; it does not erase their owners or priorities. |
| Gross split example | In a 1,000-unit 70/28/2 tariff, the allocations are 700, 280 and 20. This is not a promise that the seller alone receives 1,000. The offsettable portion of the final 20 must be declared. |
| Protected and offsettable fees | F_protected is the non-offsettable Commons-directed fee; F_offset is the explicitly eligible Commons charge. Other protected beneficiaries remain separately funded and are excluded from the Commons-outflow formula. |
| Carry and maximum debit | Reserve protected amounts, their required carry, separately due fees and fee-carry, rounding allowances, and any authorized extension budget without overlapping holds. Count the seller’s lien against its own capacity. |

**CMS-009:** a quote MUST pin each fee base, beneficiary, payer/sponsor, asset, condition, refund rule and credit policy to accepted terms. A 2% fee on gross G is not a 2% fee on net P; CLR-013’s existing distinction remains intact.

**CMS-010:** Broker admission MAY calculate and reserve carry automatically within an already approved all-in ceiling. The approval and receipt MUST expose the price, maximum locked amount, nonrefundable charges, release conditions and renewal limit. Changed horizon, rate policy or unavailable funding requires valid renewed authority.

**CMS-011:** a fee due later MUST be funded for its own payment horizon, included in an appropriate protected allocation or explicitly earned and collected upfront. Expected future credits cannot fund an unconditional obligation. Commit the maximum presently required reserve; apply only qualified credits and release only known unused capacity.

**CMS-012:** a credit MUST reduce only the accepted offsettable Commons component. It MUST NOT shave seller or refund principal, divert upstream royalties, reduce earned infrastructure/audit fees, or reuse committed care funds. In a fixed-gross quote, the tariff must say whether the released fee allocation refunds the payer or follows another accepted allocation.

This retains one all-in approval while preserving a readable cost breakdown. An automatic calculation does not expand a mandate, change a tax/fee base or make a hypothetical rebate available money.

### [PDF page 517](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendices-a-g-concrete-contracts.md#page-517)

## Appendix D / checkpoint and branch contract

<sub>[PDF page 517](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=517) · section key `checkpoint_schema`</sub>

Use one signed logical checkpoint with detached anchor observations and separately authorized branches.

**CHECKPOINT / ISSUER FINALITY IS NOT BLOCKCHAIN FINALITY**

```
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
| --- | --- |
| Branch certificate | Authority; branch ID; parent checkpoint; allowed writers, scope and budgets; validity; merge rules; revocation. |
| Anchor observation | Checkpoint digest; rail/network; transaction or log reference; inclusion evidence; observed depth/finality; verifier policy. |
| Conflict evidence | Both complete signed statements; logical comparison coordinate; authorized key history; branch policy; verification result. |
| Merge decision | Parent checkpoint set; retained/changed revisions; budget reconciliation; approver; new branch head and outbox events. |

Compare issuer, logical log namespace, authorized branch and continuous sequence. Epoch/schema/hash settings are governed payload, not identity escape hatches. Key rotations are verification history. An authorized migration retains ancestry and cannot silently reset the logical sequence.

The example issuer-final status means the publisher has made a unique final statement at that coordinate. Every external rail still reports its own inclusion and finality state. An unavailable history proof is UNKNOWN, not automatically a mathematical proof of equivocation.

> Crypto scope: legacy remains legacy; Chapters 36/38 govern selected assurance and migration.

### [PDF page 581](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-v-utilization-and-systemic-risk-contracts.md#page-581)

## Appendix V.3 / economic and authority fixtures

<sub>[PDF page 581](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=581) · section key `systemic_fixtures`</sub>

These tests qualify the proposed profile; passing arithmetic alone does not validate the incentive model or a physical claim.

| Fixture / requirements | Required outcome |
| --- | --- |
| SYS-T01 / 001–004 | Exchange human/robot, employer and manufacturer labels while keeping task evidence and authority unchanged: no merit/reward change. An unauthorized actor remains unauthorized. |
| SYS-T02 / 005–008 | Replay one use through 1,000 wrappers: one admitted event/pool; random bytes create no royalty. Keep permitted local archival data outside public-listing fees. |
| SYS-T03 / 009–012 | Legacy separate-series fixture only: 1,000 eligible plus 500 exempt escrow at 0.1% gives fee 1, balance 999, escrow 500, collector 1. No free par round-trip to the new indexed asset; use IDX/HLD fixtures there. |
| SYS-T04 / 011–012 | Legacy simple segment: half-day accrual then 100 transfer gives 0.5 + 0.44975 fees, closing 899.05025. Replay is unchanged; changed body conflicts. Chapter 39 retains exact indexed fractions instead. |
| SYS-T05 / 013–015, 024 | Shared exchange/insurer, isolated true owner, hidden fiat flows and common firmware produce differentiated evidence/uncertainty. No cluster score causes an automatic debit or disclosure. |
| SYS-T06 / 016–017 | A 500-unit loop earns no external-demand rebate. A valid 100-unit external service can consume at most its accepted 2-unit award and the remaining sponsor budget. |
| SYS-T07 / 018–019 | E = 1,000,000, c = 0.60 gives 112,000 under the example. Ten relabeled wallets stay grouped; ten demonstrably independent scenarios give 40,720 only under the stated assumptions. |
| SYS-T08 / 020–022 | 15,000 award against 10,000 available bond recovers at most 10,000; 5,000 stays outstanding unless separately funded. Concurrent claims cannot double-spend collateral. |
| SYS-T09 / 023–026 | Run scarce telemetry, coalition wash traffic, capital flight, provider exit and insurer failure. Publish observed cost/access/concentration/error effects, including results contrary to the hypothesis. |

Fault injection must include crash after fee posting, stale policy activation, restore behind a cursor, account splitting at a rounding boundary, a lost coverage response, an expired but claimed bond, and incompatible risk snapshots. Assertions cover money and recoverability independently from the service's operational state.

The reference arithmetic fixtures are exact. Production qualification still needs concurrent SQL tests, protected signer/policy boundaries, external-rail reconciliation and measured adversarial pilots. No example here licenses a real debit, external asset seizure or new ownership claim.

### [PDF page 735](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-735)

## Close the payment path separately

<sub>[PDF page 735](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=735) · section key `close_payment`</sub>

The mandate tracks authorized exposure. A payment operator tracks money. The host tracks performance. A status from any one of these has a limited meaning.

| Scope | Required behavior |
| --- | --- |
| CLS-013 / Original instructions | Reconcile every authorization, hold, capture, adjustment and refund under its original provider ID and asset. Require authoritative evidence of final non-use, final reversal or known consumption with all residuals recorded. |
| CLS-014 / Financial exposure | A balance snapshot, a pending void or a refund request MUST NOT free unresolved funds. Preserve independently funded chargebacks and continuing duties. A final fee consumes budget according to the mandate. |
| CLS-015 / Funding | Apply Chapter 39 where adopted. Preserve private share decay, protected claims, seller liens and single-use fee credits. A close request grants no extension. Use pre-authorized cover or record COVERAGE_BREACH and retain the claim. |

| Observation | Evidence needed for the affected slice |
| --- | --- |
| No hold ID yet | Bind the preassigned payment instruction key. Require durable non-use at the relevant owner or complete evidence that invocation was impossible and can never start. |
| Authorization visible | Obtain a final void or definitive rail expiry that excludes earlier or later capture. Check pending downstream submissions. |
| Payment captured | Keep the charge. Link a final refund or an agreed charge. Only known, booked, independently covered and nonconflicting residuals can remain. Cover alone cannot resolve an uncertain capture. |
| No payment path | Require the original contract and owner plan to establish a free transaction with no charge capability. Missing evidence is insufficient. |

Apply this check to each asset independently. Never add nominal values of unrelated assets to decide whether resources are available.
