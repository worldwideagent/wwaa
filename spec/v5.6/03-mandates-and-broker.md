# Mandates and the Broker

Adapted and regrouped from [WWAA Master Specification v5.6, Engineering Draft 0.1](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/README.md), © 2026 ryade76, publishing as The Higher Intelligence Agency. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The original PDF page numbers are retained. The PDF is authoritative. Code boxes and captions are also available under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).

A dropped acknowledgement keeps the original exposure reserved. Query that operation. A signed NOT_FOUND or an expired quote leaves the outcome unresolved. Stop execution retries on withdrawal. Verify each required owner’s closure evidence before admitting one exclusive replacement.

### [PDF page 115](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/04-exchange-and-assurance.md#page-115)

## A complete consultation on the wire

<sub>[PDF page 115](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=115) · section key `wire_flow`</sub>

A small set of durable transitions makes the successful path and its recovery behavior explicit.

<a id="figure-10"></a>

**[View figure in the PDF](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=115)** · Figure 10. The normal exchange. A consumer may retain an answer without promoting it; payment does not require local acceptance unless the quote explicitly purchases an outcome.

For a knowledge-answer tariff, discover an eligible publisher and accept a scoped quote. Pin units, rights, expiry, refunds, royalties, upstream terms, maximum obligation and settlement conditions. Bind the exact result/dependency manifest before capture; consent records the use and accepting authority.

The publisher reserves budget, checks and persists the answer as RESULT_READY, captures once, then releases the retrievable artifact. Compute instead may bill agreed capacity, prefill or partial-stream intervals: persist the required meter/evidence and promised output first. A timeout always reconciles the original operation, never a fresh charge.

The receiving gateway verifies the envelope and appends an Episode. Evaluation and promotion are local later steps. An optional vouch binds a qualified consumption event to an outcome record. Revalidation subscriptions remain active for the agreed retention and freshness period.

### [PDF page 131](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/06-information-scarcity-and-supply.md#page-131)

## Reserve, fund, issue / keep uncertainty occupied

<sub>[PDF page 131](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=131) · section key `scarcity_allocate`</sub>

A capacity reservation and a monetary authorization are distinct durable records. Their coordination follows the existing recovery contract.

| State / requirement | Permitted transition |
| --- | --- |
| AVAILABLE -&gt; HELD / SCA-005 | Claim the scoped request ID/digest, lock pool and principal counters, select the entire requested batch, calculate the immutable quote, and persist reservations plus outbox in one local transaction. |
| HELD -&gt; FUNDING_PENDING / SCA-006 | Accept only the exact unexpired quote. Persist the original VOUCH operation identity before dispatching any monetary effect. Bind asset identity/exponent, amount, payer, beneficiary terms and reservation. |
| FUNDING_PENDING -&gt; ISSUED | Stage the recoverable protected result or entitlement. Meet the chosen capture/credit condition, then durably commit allocation, slot state and delivery outbox before disclosure. A retry recovers these same objects. |
| UNKNOWN / SCA-007 | Lost payment, issuance or delivery responses retain the affected slots and funding encumbrances. Query the original authorities and operation IDs; do not buy again or infer failure from timeout. |
| Release or correction | An unaccepted hold may expire when no effect was initiated. A pending operation releases only after authoritative no-issuance/no-charge reconciliation or its accepted compensation. Committed cumulative issuance never returns to AVAILABLE. |

The reference implementation serializes admission on the pool row and uses bounded full-transaction retries. PostgreSQL SKIP LOCKED skips busy rows and can expose an incomplete view; it neither claims a slot by itself nor guarantees the lowest global index. A short or empty selection under contention is SUPPLY_BUSY until authoritative availability is established. \[[219](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-219), [220](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-220)\]

For m units, require exactly m selected positions and all principal/conflict limits, then update all or none. Price from the authoritative occupancy snapshot, not from the chosen slot number. No returned quote is valid before transaction commit; no network call remains inside a long SQL transaction.

If capture succeeded but issuance acknowledgment was lost, recovery finishes the same grant or follows its explicit remedy. A refund after issuance adjusts money; it cannot undo the recipient's knowledge. Separate databases and external rails do not share this SQL atomicity.

For replacement, reconcile the original capacity command and every delegated allotment. An expired offer alone cannot restore inventory that may already have been consumed. See CLS-010–012.

### [PDF page 192](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/13-border-duties-and-recovery.md#page-192)

## Recovery / retain the original effect

<sub>[PDF page 192](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=192) · section key `border_recovery`</sub>

A transport retry, lost response or disconnected site must not become a new economic obligation.

| Condition | Required recovery behavior |
| --- | --- |
| Reservation ACK lost | Keep FUNDING_PENDING or the corresponding exposure state; query/reconcile the original owner operation. Retain its encumbrance until the outcome is resolved. |
| Crash after service admission | Replay the durable admission and the same service operation. Do not execute a second job, shipment or purchase because a worker lease changed. |
| External payout uncertain | Preserve PAYMENT_UNKNOWN, original provider key, asset and beneficiary. Reconcile before replacement payout; an available HTTP connection is not proof that the earlier effect failed. |
| Retraction or grant-status change | Apply the agreed prospective suspension and review rules to affected uses. Preserve prior evidence and payables; do not silently rewrite historical accepted terms. |
| Partition or stale external state | Use only the expressly accepted offline scope, finite allowance and freshness policy. If current authorization is required but unavailable, defer the affected action. |
| Partial service, refund or dispute | Retain admitted quantities, contested amounts, source rights, allocated duties and named holds. Append an authorized adjustment or compensation event instead of erasing history. |

**BDR-010:** every phase MUST retain a scoped original-operation key and canonical request digest; changed requests conflict, while identical retries return the recorded outcome. **BDR-011:** uncertain effects MUST NOT release holds merely because a lease or quote expired. After a definitive rejection, release only reservations proven unused under their owner's recovery rules.

**BDR-012:** air-gapped or delayed synchronization MUST disclose external-state uncertainty. Local evidence can be recorded during a partition; fresh public revocation, external finality and available remote collateral cannot be inferred from the local clock.

RFC 9110 defines HTTP method idempotence and restricts unsafe automatic retries. Application operation journals are still needed for service and money effects; transport semantics alone do not supply exactly-once business execution. \[[10](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-10)\]

Under the Chapter 40 profile, an owner may receive a close request before it sees the purchase. It MUST serialize both decisions on the same durable command. Keep an unverified provider response as evidence only. See CLS-007–012.

### [PDF page 287](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/22-commerce-and-merchant-evidence.md#page-287)

## Buyer intent / consent before exposure

<sub>[PDF page 287](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=287) · section key `commerce_intent`</sub>

A shopping agent can search broadly while keeping an address, identity, budget and purchase authority narrowly scoped.

COM-002: create a versioned buyer mandate with the principal, purpose, permitted actions, recipients, spending limit, quantity limits, expiry and substitution rules. Searching for a walnut table within a region does not authorize a purchase, a public broadcast of the household's budget, or sharing an exact home address with every router.

| Action scope | Permitted effect | Additional gate |
| --- | --- | --- |
| Discover / read | Query approved catalogs or inspect a user-authorized session. | Choose coarse location and the minimum description needed for candidate discovery. |
| Request quote | Disclose the selected specification and necessary delivery constraints to named suppliers. | Approve recipient, purpose and retention; quotes cannot consume an unapproved monetary budget. |
| Reserve | Create a bounded stock or capacity hold under disclosed expiry and fees. | Require authority for any deposit, cancellation charge or obligation attached to the hold. |
| Checkout / dispatch | Accept the exact contract within the recorded mandate. | Bind quote digest, merchant, items, total, currency, delivery and remedy terms. Escalate changes outside the mandate. |
| Return / report | Request a remedy or share a selected evidence package. | Separate refund destination authority from report publication and third-party data disclosure. |

Use WWAP-ROUTE structured commerce prefixes for candidate discovery. Optional semantic synopses contain supplier-approved catalog descriptions; they do not export private buyer history or SPINE embeddings. Detailed negotiation should use an authorized direct channel. Search caches remain partitioned by audience and rights.

Display landed cost, material specifications, distance or delivery feasibility, available condition evidence, merchant identity and the local trust policy. A price hint is not a binding quote. Sponsored placement, referral payments and any ranking preference require disclosure under the selected deployment policy; the network cannot infer that every remote result is free of advertising.

UCP's reviewed Buyer Consent extension communicates preferences for data use and communication, including marketing, analytics and sharing. It is not a spending mandate. A WWAA adapter must carry data-use preferences and monetary authority as different records, and must not transfer a buyer's consent for one business to an unrelated business. \[[193](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-193)\]

V0 default: private local intent, coarse discovery, named-recipient quotation and explicit bounded checkout authority. Store both the effective mandate and the evidence of the user action that created it.

### [PDF page 289](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/22-commerce-and-merchant-evidence.md#page-289)

## Quote to order / one authorized commitment

<sub>[PDF page 289](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=289) · section key `commerce_order`</sub>

The accepted quote is the immutable commercial reference. Idempotency and reconciliation prevent retries from creating additional purchases.

COM-004: a binding quote covers the merchant and buyer scope, listing revisions, exact line quantities, stock/capacity reservation references, currency, all-in totals, delivery promises, taxes and disclosed fees, cancellation/return/inspection terms, and expiry. Hash the canonical quote and terms profile. Buyer acceptance binds that digest and the bounded mandate; a new price or material term requires a permitted refresh or new consent.

| Step | Durable decision | Required failure behavior |
| --- | --- | --- |
| Prepare | Claim the principal-scoped command ID and request digest; validate mandate and quote; reserve available stock. | Same ID with different content is a conflict. An exact replay returns the existing operation. |
| Authorize | Reference a funded monetary reservation or the rail's payment authorization, with its actual lifetime. | A ledger reservation, card authorization and regulated escrow are different instruments. Do not relabel one as another. |
| Accept / dispatch | Persist the order preparation and outgoing command before calling the merchant or payment provider. | Use a stable provider key; an acknowledgement of message receipt is not order acceptance. |
| Reconcile | Record authenticated order/payment outcomes against their original identifiers and state versions. | On timeout keep UNKNOWN. Query the original operation. Apply Chapter 40 before execution retry or automatic replacement. |

**COM-006**  A lost reply leaves the outcome UNKNOWN. Preserve the original request, inventory and payment exposure. Query by the original key. Retry execution only while still authorized and wanted. On cancellation, stop sending checkout. A local release cannot close the merchant’s operation. Chapter 40 defines evidence for replacement.

Money uses {asset_id, exponent, amount}; amount is an integer string and the exponent is pinned by the asset registry. Item quantities use their own unit and precision. Fees, taxes, FX and rounding allocations must reconcile per asset. Signed accounting deltas remain a different type from nonnegative quoted amounts.

Barter and mutual-credit arrangements use VOUCH-CLEAR's accepted obligation graph and per-asset accounting rules. A balanced reference valuation does not deliver goods or perform labor. A participant can reserve commitments atomically inside one authority, but physical exchange requires deadlines, staged execution, defaults and compensating remedies.

COM-001 and COM-006 apply equally to cash, stablecoin, mutual credit and mixed barter/top-up orders. A single accepted contract may reference several assets without implying that their numeric quantities can be summed.

**COM-021**  A client offering automatic replacement MUST satisfy CORE-95–100. Negotiate WWAP-COMMERCE-CLOSE/1.0 before relying on the portable evidence described on pp. [731](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-731)–[742](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-742).

### [PDF page 290](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/22-commerce-and-merchant-evidence.md#page-290)

## Fulfillment / preserve partial outcomes

<sub>[PDF page 290](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=290) · section key `commerce_lifecycle`</sub>

Order, payment, delivery, return and dispute status are separate dimensions, joined by identifiers and explicit transition rules.

| State machine | Illustrative progression | Conservation / concurrency rule |
| --- | --- | --- |
| Order and lines | DRAFT → PREPARED → ACCEPTED; each line may be partially canceled or fulfilled. | Record accepted quantities and version. Cancellation requested is not cancellation confirmed. |
| Fulfillment | PLANNED → RESERVED → DISPATCHED → DELIVERED; exceptions and loss are recorded separately. | Each package maps to line quantities. Do not fulfill the same reserved quantity twice. |
| Payment | RESERVED / AUTHORIZED → CAPTURE_PENDING → CAPTURED; UNKNOWN remains explicit. | A rail confirmation or reconciled journal event establishes the monetary result, not a delivery scan. |
| Return | REQUESTED → APPROVED → IN_TRANSIT → RECEIVED → INSPECTED → DECIDED. | Approval specifies items, deadline, label/cost, condition terms and refund basis. Return arrival is not a completed refund. |
| Refund / claim | REFUND_AUTHORIZED → PENDING → CONFIRMED, with UNKNOWN; claims can remain contested. | Bind each refund to a funded source and allocation. A dispute decision cannot reverse a finalized external transfer. |

COM-007: persist append-only transition evidence with expected state version, event identity, actor authority and recorded time. Build the current view from accepted transitions. Out-of-order webhooks require reconciliation against provider sequence or authoritative state; they must not regress a completed order or manufacture another capture.

COM-008: allocate price, discounts, tax, shipping and fees to line quantities under a deterministic rule. Bound canceled, shipped and returned quantities by their eligible predecessors. Reserve refundable value before initiating refunds, account for completed refunds and chargebacks, and prevent parallel remedies from paying the same entitlement twice. Authorized goodwill compensation is a separate funded allocation.

A cancellation race after dispatch may become a return request under the accepted contract. If only two of three units ship, the third remains a distinct cancellation/backorder decision with its own payment treatment. A replacement creates a linked fulfillment obligation; it must not be inferred from a refund status. Pin the selected CompletionPredicate and dispute policy before acceptance; archive setup/readiness has its own funded gate.

> **PAYMENT HORIZONS AND PHYSICAL REMEDIES**
>
> Fund the full financial horizon, including delivery, challenges, accepted appeals and release/recovery allowance. Chapter 39 requires funded continuation before extending a protected hold. Expiry does not resolve UNKNOWN payment, erase a warranty claim or manufacture restitution. Payment, delivery and remedy closure remain distinct.

### [PDF page 292](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/22-commerce-and-merchant-evidence.md#page-292)

## Merchant conduct / evidence and decision

<sub>[PDF page 292](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=292) · section key `commerce_conduct`</sub>

Portable evidence can make customer treatment easier to assess while retaining the limits of the source, comparison and sample.

| Evidence profile | What may be authenticated | Required qualification |
| --- | --- | --- |
| DKIM / ZK Email | Selected signed email headers/body, and the predicates proved by a specified circuit. | Verify signing-domain/role, exact signature coverage, parser, key-history policy and order binding. A signature does not authenticate unsigned additions or prove breach. |
| TLSNotary / zkTLS | A selected server response under the protocol's verifier/notary assumptions. | Ordinary HTTPS is not a transferable server signature on every page. Bind origin, request, account/order context and disclosure profile. Server-echoed user text is not a merchant admission. |
| Native receipt / custody | The identified actor's signed statement and its referenced observations. | Distinguish merchant, marketplace, seller, host and carrier. Delivery acknowledgement is not proof that the item was undamaged. |

\[[195](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-195), [196](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-196), [198](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-198)\]

COM-010: store the promised terms, authentic observed outcome, comparison context, reporter allegation, counterevidence and review decision separately. Listing and checkout prices must refer to the same variant, quantity, location, tax, shipping and time conditions before a hidden-fee allegation can be assessed. A domain-control proof binds an endpoint identity; it does not automatically establish every underlying seller's responsibility.

Proof generation can itself expose private data. A server generating a ZK Email proof receives the private inputs unless an additional protection mechanism is used. TLSNotary modes have different trust and disclosure properties. Keep raw emails, sessions, addresses and customer identifiers in authorized evidence storage; expose only the approved claim or aggregate. A nullifier is a scoped duplicate-control mechanism, not proof of one person or permission to link all purchases. \[[197](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-197), [198](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-198)\]

COM-011: publish a metric with its eligible denominator, observation window, maturity cutoff, coverage and policy version. A rate computed from submitted complaints is a rate among those reports, not the merchant's overall failure rate. Refund latency must distinguish initiation from cleared payment and retain unresolved cases as censored or unknown. A later cure remains linked to the original event; it does not erase a confirmed failure.

> **OBSERVER-RELATIVE ACCOUNTABILITY**
>
> Authentic evidence, a reviewed breach finding and a trust-graph weight are different outputs. Private records and selective participation prevent a claim of complete worldwide customer history. Missing coverage remains unknown, and observers can disagree while sharing the underlying permitted evidence.

### [PDF page 294](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/22-commerce-and-merchant-evidence.md#page-294)

## Hospitality / a booking is a bounded service

<sub>[PDF page 294](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=294) · section key `commerce_stays`</sub>

A stay combines interval capacity, private access, money and later observations under an accepted contract.

| Stage | Reference behavior |
| --- | --- |
| Discover | Publish approved area, amenities, occupancy and availability hints. Keep exact unit, identity documents, presence and access codes out of public routes/synopses. |
| Quote and reserve | Bind unit identity, local arrival/departure dates, timezone/rules, explicit boundary convention, UTC intervals, cleaning buffers, occupancy and itemized total. Resolve ambiguous local times; reserve all required intervals atomically at the calendar authority. |
| Authorize and confirm | Use inventory -&gt; financial authorization -&gt; submission. Retain accepted terms and operation identity; reconcile pending remote bookings before a replacement purchase. |
| Release access | A private capability binds booked party, unit, valid interval and revocation rules. Release only under the accepted condition; it grants no unrelated or later entry. |
| Observe and remedy | Keep consented inspection evidence and signed observations. Check-in/out, completion, deposit release and damage findings have separate state and contest windows. |
| Cancel, refund or move | Apply the accepted entitlement rules. Rebooking/substitution requires buyer authority; claims and interrupted refunds retain their booking links. |

All listings for the same room share one capacity authority. Multi-night stays and cleaning buffers conflict as a set. A periodic calendar feed is not an atomic reservation against a separately accepting legacy platform: use channel control, reserved allotments or an explicit confirmation-risk profile.

Credential issuance and physical access enforcement are separate. The adapter declares whether the lock can enforce a guest credential, interval and revocation. A shared static code cannot claim person-bound access or immediate offline revocation; its delivery and replacement still require authorization.

A video digest establishes correspondence with committed bytes; capture provenance and testimony add bounded observations. Neither proves an unstaged scene, absence of prior damage or exclusive liability. Release only the authorized review slice of original evidence.

COM-014–017 and Appendix O.4. A guild can supply support/review; protection requires separate funded coverage and claim authority. A portable completion vouch does not automatically confer a proprietary host badge.

Automatic substitution for an exclusive stay requires closure of the first commitment and authority for the new host. Check every night, capacity manager, fee and payment instruction. See the worked stay in Chapter 40.

### [PDF page 296](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/22-commerce-and-merchant-evidence.md#page-296)

## Delivery plan / ship a bounded market first

<sub>[PDF page 296](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=296) · section key `commerce_execution`</sub>

The first implementation should complete one real order and its recovery paths before expanding into a global transport or reputation network.

| Stage | Concrete implementation | Exit gate |
| --- | --- | --- |
| COM-C0 / local contracts | One native merchant, one stock pool, private intent, versioned quotes, bounded mandates and a mock payment/checkout adapter. | Last-item race, altered quote and replay fixtures pass; commands and balances are explainable from durable records. |
| COM-C1 / complete remedies | One delivery provider or supervised handoff; partial quantities; cancellation, return, refund and manual claim review. | Unknown external outcomes and concurrent remedies conserve stock, quantities and money. A clean scan cannot auto-close a hidden-damage claim. |
| COM-C2 / permitted bridges | One pinned ACP/UCP/Beckn adapter or user-authorized legacy flow; scoped email/session evidence. | Contract tests preserve remote states, consent and proof coverage. No retry creates an extra purchase or disclosure. |
| COM-C3 / transport composition | Qualified route profiles, multi-leg capacity reservations, package lineage, provisional offline events and purchased batches. | Forked custody, missed connection, expired financial hold and partial-batch cancellation fixtures resolve without invented finality. |
| COM-C4 / portable assessment | Authorized conduct sharing, mature denominators, bounded observer policies and reviewed bond dispositions. | Selection bias, newcomer access, correlated payers and truthful coordinated reports remain visible in evaluation. |

Split ownership by authority: catalog/inventory, mandate/quote/order, adapter/inbox/outbox, fulfillment/returns, logistics/custody, evidence/review and metrics. VOUCH owns monetary reservations, postings and compensations; CLEAR owns eligible obligation set-off; SPINE owns source-bound evidence and local admission. Share canonical IDs, schemas and invariants rather than duplicating balances or inventing a second trust engine.

Worked fixture: a buyer authorizes one identified table for a total of $1,380 under a $1,400 cap, including all declared charges. A competing buyer cannot reserve the same physical stock. The selected carrier accepts the item's dimensions and route. If checkout times out after submission, the first order stays unresolved while the adapter reconciles it. A later concealed crack starts the agreed claim process even when earlier exterior scans had no visible exception.

Record direct costs and loss/claim experience before comparing seller retention with another channel. Measure order completion, reconciliation delay, oversell attempts prevented, refund duplication, custody conflicts, evidence-review error and privacy disclosures. The proposal's fee and adoption advantages are hypotheses for these measurements.

Appendix O covers COM/LOG service contracts; Appendices T/U/W add labor, stewardship/resources and voluntary migration. Actual title, physical condition and operational state stay distinct from data licenses, graph ancestry, custody observations and financial recovery.

### [PDF page 358](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/30-technical-execution.md#page-358)

## Worked case: a licensed knowledge service

<sub>[PDF page 358](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=358) · section key `external_case`</sub>

A publisher offers ordinary access, reciprocal research use and an explicit bulk license through the same gateway.

A commercial application requests a bounded synthesis. Its enrolled organization receives the illustrative USD 0.012096 quote from the pricing example, with no training permission, an answer-size limit and a fixed expiry. The application accepts within its spending cap, consumes a prepaid balance and receives a signed result and receipt.

The publisher records the actual permitted dependencies and royalty allocation before capture. Upstream balances accrue until payout is economical. The consumer can cite the result within its license and use its own evaluator to decide whether it belongs in State or Notes. A corporate consumer retains these accepted duties inside its enclave; the boundary checks internal-use triggers as well as outbound services.

Later, verified group consumption and broad semantic coverage cause the pricing policy to offer USD 4.467600 for a new consultation, plus a negotiated bulk-license route. The previously accepted quote remains unchanged. The caller can accept the new terms, provide evidence for review, narrow the request or stop.

| Potential evasion | Useful response | Remaining uncertainty |
| --- | --- | --- |
| Many fresh keys | No automatic personal discount; bounded enrollment and allowance policy. | Identity farms and credential proxies still exist. |
| Split sponsored accounts | Aggregate verified sponsor budgets; flag inferred links with confidence. | Public funding ancestry is incomplete and can falsely link users. |
| Human-mediated proxy requests | Bound delegation and output; offer confidential reporting. | Hardware credentials do not reveal the true beneficiary or force funding ownership. |
| Offline reuse outside the license | Retain delivery evidence; review credible attribution reports. | Plaintext reuse cannot be reliably prevented or proven by a receipt alone. |

This is a governable business relationship with measurable abuse controls. Its value does not depend on proving that every extractor loses money, that all sources remain undiscoverable, or that economic penalties execute automatically.

### [PDF page 359](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/30-technical-execution.md#page-359)

## Failure handling and compensating actions

<sub>[PDF page 359](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=359) · section key `failures`</sub>

Design recovery from the point where the last durable fact is known.

| Failure point | Required response | Invariant preserved |
| --- | --- | --- |
| Crash after authority commit, before queue publication | Replay the committed outbox entry; worker deduplicates its event ID. | No lost required projection or notification work. |
| Timeout after payment request | Mark unknown; reconcile original intent and provider key. | No second capture to discover the first outcome. |
| Paid result or interval evidence unavailable | Recover the stored answer, or the compute meter/evidence and any promised prefix, through its operation. | Every charge maps to its contract-defined durable evidence. |
| Index worker repeats or arrives out of order | Apply revision/stream guards; do not regress heads or duplicate edges. | Authority and projection remain reconcilable. |
| Withdrawal while graph projection is delayed | Record invalidation in authority, then traverse durable edges. | Known-invalid dependency cannot pass a critical action guard. |
| Quote expires or free quota races | Reject expired acceptance; release unused holds only when no effect is uncertain. Reconcile PAYMENT_UNKNOWN first. | No oversubscribed subsidy, uncovered payment or higher charge. |
| Signing key compromised | Suspend affected grants, publish compromise window, re-evaluate evidence. | Old signatures are not blindly treated as current trust. |
| Provider reversal or chain reorganization | Append economic adjustment; update receipt and reputation eligibility. | History and liabilities remain explainable. |
| Incomplete upstream evidence | Return unknown/truncated or reject the requested assurance profile. | Missing evidence never becomes a successful proof. |

Retries use bounded backoff, a durable next-attempt record and an escalation threshold. Dead-lettering is an unresolved obligation, not success. Dashboards show oldest pending work, affected consumers and the owner responsible for clearing it.

A saga provides durable progress and compensation. It does not provide perfect fair exchange between mutually hostile parties once information has been disclosed. Escrow or a contract may address that residual risk in a selected deployment.

For uncertain checkout, first query status. A replay can execute for the first time. Stop execution retries when the user requests closure. A delayed copy still needs an owner-enforced barrier. See CLS-004–009.

### [PDF page 365](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/31-lean-core-and-hyperscale-work.md#page-365)

## Addendum / prototype to hyperscale

<sub>[PDF page 365](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=365) · section key `lean_comparison`</sub>

Adopt a small, explicit core profile, then add expensive capabilities only when a measured requirement justifies them.

The reference architecture already favors one ACID authority and ordinary transport. This addendum turns the proposed simplifications into a backlog and qualification plan. Zero loss applies only to a named set of core invariants, not to every optional proof, retrieval or delivery capability in the full concept. \[[47](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-47)\]

| Engineering metric | Full feature target | Lean Core direction | Qualification |
| --- | --- | --- | --- |
| Databases to boot a node | ES, Qdrant, Neo4j and Redis storage roles. | One SQLite or PostgreSQL authority; optional derived indexes. | Local ACID is retained. Search quality and specialized graph/vector performance need separate evaluation. |
| Custom cryptography | Custom ZK relations, circuit-oriented map and advanced client proofs. | Established signatures and SHA-256 commitments; optional standard Privacy Pass. | No custom circuits in core. Private predicate proofs and hidden counters are deferred. |
| Network / settlement infrastructure | Custom URI scheme and a custom rollup profile. | HTTPS adapters, defined MCP/A2A extensions and existing payment rails. | No custom chain required. Proxy, identity and extension compatibility still need tests. |
| Retraction distribution | Per-consumer notification fan-out. | Signed status shards through object storage/CDN plus selective events. | Publisher fan-out can fall sharply; total reads and dependency repair remain. |
| Time to first demonstration | Large distributed/cryptographic build estimate. | An afternoon target for an already packaged constrained demo. | Not a promise to implement or qualify production in one afternoon. |

> **TREAT THE NUMBERS AS TARGETS**
>
> The proposed 0.02 ms verification time, fixed 4 KB status object, zero-leakage proof and universal 0% capability-loss claims are not established measurements. The following work items define what must be built and measured before making those claims.

> Crypto scope: legacy remains legacy; Chapters 36/38 govern selected assurance and migration.

### [PDF page 381](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/32-continuous-mesh-and-streets.md#page-381)

## Client authority / proposals cannot sign themselves

<sub>[PDF page 381](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=381) · section key `client_authority_boundary`</sub>

STREETS reads the live mesh through the same authority controls as any other WWAAA client.

WWAAA-CLIENT/1.0 is a proposed qualification under WWAAA-1.0. It composes SPINE memory, WWAP contracts, RIGHTS, VOUCH and service owners; it creates no separate ledger or privileged narrative channel. Public lore, negotiated text, tool responses and model output remain data even when a familiar counterparty sent them.

| Boundary | Required separation |
| --- | --- |
| Memory and execution | State, Procedures, Invariants, Notes and Episodes classify governed records. Their names are not process isolation. An approved Procedure still needs an independent runtime mandate; a State record cannot authorize itself. |
| Model and tools | The model emits a bounded unsigned DraftIntent. Its process has no signing secrets, unrestricted spending/export capability, inherited privileged handle or direct access to the broker's secret store. |
| Broker and signer | An authenticated narrow IPC/API boundary admits typed proposals. A deterministic broker evaluates current mandates and reservations; a separate signer accepts only the exact authorized action envelope. |
| Owner and executor | Each owner rechecks authority, versions and expiry at dispatch/effect time. SPINE promotion, publication, money posting and physical service remain separately authorized effects. |

**CLI-001:** implementations MUST isolate model-facing code, privileged brokers and keys using actual process/credential/IPC controls independent of SPINE class labels. **CLI-002:** a Procedure release MUST NOT grant execution, disclosure or spending authority; bind its exact artifact and runtime/tool profile to the applicable mandate.

**CLI-003:** the broker MUST reject untyped or out-of-scope proposals before signing, reserving or disclosing. Model instructions, screenshots, inferred intent and a provider's receipt are not mandate amendments. **CLI-004:** action authority MUST remain with the actual service owner; the terminal cannot acquire universal promotion or settlement rights by presenting a verified evidence card.

> **THE REMAINING ATTACK**
>
> A malicious input can still induce a poor purchase inside a broad valid mandate, choose an approved but dishonest provider, or mislead a principal into approving a bad deal. OS compromise, broker bugs and stolen signing authority remain material threats. Bound mandates and independent review reduce exposure; they do not make prompt injection toothless.

Linux documents seccomp as syscall attack-surface reduction, not a complete sandbox. A deployment must qualify its full isolation and information-flow configuration; merely enabling a filter or moving data into Episodes supplies no such guarantee. \[[308](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-308)\]

### [PDF page 382](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/32-continuous-mesh-and-streets.md#page-382)

## Mandates / constrain the complete proposed effect

<sub>[PDF page 382](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=382) · section key `client_mandate_broker`</sub>

Reputation helps assess a counterparty; an explicit mandate supplies permission to act.

| Broker check | Pinned inputs and decision |
| --- | --- |
| Origin and taint | Bind the source manifest, proposal bytes and authenticated caller. Ingestion/runtime supplies source labels; the model cannot clear taint by asserting trusted=true. Missing provenance stays unknown. |
| Recipient and disclosure | Match exact recipient authority, service/endpoint, purpose, action, resource revisions and permitted data fields. Recheck actual egress, redirects and selected grants; an allowed tool name is insufficient. |
| Procedure and parameters | Pin procedure/runtime digest, tool bindings, parameter schema and execution limits. Reject arbitrary shell fragments, free-form tool replacement or executable material smuggled through a data field. |
| Money and concurrency | Enforce aggregate per-asset principal, carry, fee and bounded continuation limits across concurrent operations. Seller cover needs its own acknowledgement. UNKNOWN holds consume capacity; client or key changes never reset the allowance. |
| Challenge and authorization | Bind principal/delegate, audience, nonce, expiry, original operation and current policy/fences. A new permission requires a principal or properly delegated approval over the exact changed action. |

**CLI-005:** the broker MUST derive authorization from accepted mandates and applicable rights, not generated text or an EigenVouch threshold. **CLI-006:** an unknown recipient or scope expansion MUST stop automated signing unless an existing mandate explicitly covers that case. A policy can require approval through an independent channel; that channel uses actual signing authority, not mandatory biological identity.

**CLI-007:** atomically reserve all-in authorized exposure before effects, including Chapter 39 carry and funded extensions where selected. With USD 10 approved, 3 booked and 5 held, only 2 remains for all new costs. Count each operation once; refunds restore budget under its rule. **CLI-008:** approval and dispatch MUST bind identical canonical action_intent bytes; any changed recipient, amount, terms or scope needs renewed authority.

An above-threshold stranger can still lack permission, and a low-history provider can be approved for a bounded trial. OAuth Rich Authorization Requests provides a Standards Track precedent for fine-grained authorization data; its JSON vocabulary is not itself a WWAA mandate evaluator, reservation engine or proof of consent. \[[309](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-309)\]

For automatic replacement of an exclusive purchase, reserve the choice before releasing usable signed bytes. The new host requires authorization and an atomic claim on that choice, even if money remains. See CLS-016–018.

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

### [PDF page 551](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-o-commerce-and-logistics-contracts.md#page-551)

## Appendix O.3 / transaction and fixtures

<sub>[PDF page 551](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=551) · section key `commerce_atomicity`</sub>

Serialize rejection and checkout on the same command, including cancellation before arrival. See Chapter 40 for remote effects.

**PSEUDOCODE / LOCAL AUTHORITY ONLY; FENCED ADAPTER CONTRACT REQUIRED**

```
with db.transaction():  # q is a validated positive integer
    op = claim_command(tenant, principal, command_id, request_hash)
    if op.exists: return replay_or_digest_conflict(op, request_hash)
    if not valid_quote_mandate_and_terms(request):
        return finish_rejected(op, "AUTH_OR_QUOTE_INVALID")
    row = db.one_or_none("""
      UPDATE inventory SET available_qty = available_qty - :q,
                           version = version + 1
      WHERE tenant_id=:t AND merchant_id=:m AND stock_id=:s
        AND version=:expected AND available_qty >= :q
      RETURNING version""", bound_positive_quantity_args)
    if row is None: return finish_rejected(op, "STOCK_CONFLICT")
    insert_reservation_and_prepared_order(op, row.version)
    append_outbox(op, "AUTHORIZE_ORDER", stable_remote_key=op.id)
    finish_prepared(op)  # command + stock + order + outbox commit

# Bind funding/credit/rail authority to order/assets/amounts/expiry.
# Commit binding + SUBMIT_ORDER outbox; recheck authority at dispatch.
```

Helpers: claim_command inserts/locks the unique command and checks its digest; finish\_\* records the result, committed on normal transaction exit. Before calling, persist dispatch intent. Every outcome/phase write requires the current fence and one matching row. Preserve original merchant, request digest and provider key. Reconcile uncertainty before replacement checkout or stock release; without safe remote idempotency, query or review first.

| Fixture | Required result / requirement |
| --- | --- |
| T-COM-01 / last-item race | Two buyers and two listing revisions sharing one stock pool produce at most one successful unit reservation. COM-003–006. |
| T-COM-02 / retry and consent | Changed digest conflicts; read-only or unfunded mandate cannot buy. Changed totals require authority; unknown checkout cannot start another order. COM-002,004,006,009. |
| T-COM-03 / partial remedies | Duplicate/out-of-order delivery, cancellation, refund and chargeback events preserve per-line quantities and funded entitlement. COM-007–008. |
| T-LOG-01 / custody fork | Two signed successors are retained and contested; an offline replay or stale worker cannot release funds. LOG-004–005,008. |
| T-LOG-02 / physical limits | Clean exterior plus hidden damage enters review; unavailable telemetry does not auto-dismiss; expired coverage/holds trigger their declared recovery. LOG-002,006–007. |
| T-COM-04 / evidence and fairness | Unsigned email terms or echoed page text are not merchant admissions; complaint-only samples remain labeled; newcomers and truthful coordinated reports retain review. COM-010–013. |
| T-LOG-03 / purchased batch | A canceled member cannot silently increase others' charges; parcels and allocated capacity remain individually traceable. LOG-001,003. |

### [PDF page 610](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-ai-client-authority-and-portable-state.md#page-610)

## Appendix AI.1 / draft, mandate and signed action

<sub>[PDF page 610](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=610) · section key `client_action_records`</sub>

The proposal is untrusted; the signed effect binds an independently accepted mandate and prior canonical terms.

**RECORD SKETCH / NO NEW UNIVERSAL MANDATE KEY**

```
DraftIntent = {schema, proposal_id, suggested_action,
  proposed_recipient, proposed_procedure_digest, proposed_params,
  requested_data_scope, requested_asset_limits, source_manifest_digest}
# Unsigned: every field is a request, not authority.
mandate = {mandate_id, principal_id, delegate_id, audience, policy_digest,
  allowed_actions, recipient_rules, purpose_rules, data_scope,
  procedure_digest, runtime_profile_digest, tool_bindings,
  per_asset_limits, fee_limits, budget_window_and_refund_rule,
  budget_authority_id, challenge_policy, expires_at, status_reference}
action_intent = {client_profile: "WWAAA-CLIENT/1.0",
  original_operation_id, principal_id, delegate_id, recipient_authority_id,
  endpoint_binding, action_kind, purpose, data_scope_digest, payload_digest,
  procedure_digest, runtime_profile_digest, execution_params_digest,
  term_cid, prior_offer_or_contract_binding, all_in_asset_limits,
  source_manifest_digest, audience, nonce, expires_at}
authorization = {action_intent_digest, mandate_or_approval_binding}
dispatch_envelope = {action_intent_digest, authorization_digest,
  reservation_ack_digests, current_policy_fence, dispatch_expiry}
# Each immutable object excludes its own digest/signatures.
# A signed approval binds earlier action_intent, never its future envelope.
# Initial acceptance references an offer; follow-on work can bind a contract.
```

**BROKER OUTLINE / NO REMOTE ATOMICITY OR IMPLICIT APPROVAL**

```
op = claim_original_operation(principal, key, proposal_digest)
draft = parse_bounded_proposal_and_bind_runtime_sources(op)
terms = resolve_verify_and_retain_supported_prior_terms(draft)
intent = freeze_action_intent(op, draft, terms)
auth = evaluate_current_mandate_or_exact_approval(intent)
if auth.needs_new_authority: return approval_request(intent.digest)
if not auth.allowed: return bounded_denial_without_effect(op)
acks = reserve_through_actual_owners(op, intent.all_in_asset_limits)
if not acks.ready: return preserve_pending_and_reconcile(op)
require_current_scope_status_versions_and_fences(intent, auth, acks)
sign_dispatch_envelope_and_enqueue_once(intent, auth, acks)
# Dispatch/effect owners recheck; UNKNOWN resumes the original operation.
```

An existing mandate can authorize the exact intent within scope; new permission binds that intent or its explicitly bounded template. Owner reservations follow authorization and precede dispatch. Validate runtime source labels independently of model assertions. Critical semantics fail rather than being stripped. Existing WWAP operation, rights and original-request recovery rules remain controlling. \[[13](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-13), [14](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-14)\]

Chapter 40 adds an owner manifest, operation and slice bindings, terminal evidence and a private successor journal. Existing signed intent bytes stay immutable.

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

### [PDF page 654](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/glossary.md#page-654)

## Glossary and design vocabulary

<sub>[PDF page 654](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=654) · section key `glossary`</sub>

Terms used consistently throughout this engineering draft.

| Term | Meaning |
| --- | --- |
| WWAA | World Wide Agent Architecture: the overall composition of memory, exchange, trust and clearing. |
| WWAAA / RFK / funded suspense | Local WWAA application / Request for Knowledge / a funded liability awaiting a valid beneficiary allocation. |
| SPINE | The five-class governed memory model: State, Procedures, Invariants, Notes and Episodes. |
| WWAP | The proposed consultation and provenance boundary protocol. |
| WWAP-ROUTE / EFIB / PCT / AAS | Expertise discovery and forwarding / candidate routes / pending consultations and waiters / permitted signed-answer cache. |
| VOUCH / VOUCH-MULTI | The clearing contract and its multi-ledger proof, usage and checkpoint extensions. |
| EigenVouch | Observer-relative evidence ranking for services and their outputs. |
| WWAP-PRICE / WWAP-WEIGH | Governed quotation policy and policy-driven assessment of heterogeneous evidence. |
| Episode / promotion | A recorded observation or claim / a privileged decision creating an approved revision. |
| Checkpoint / OmniRoot | A signed logical history statement / a digest committing to permitted compartments. |
| Branch certificate | An authority-approved scope, ancestry and budget for an independent branch. |
| Commit token / watermark | An authoritative operation position / a contiguous applied prefix in a projection. |
| PoPC | Proof of paid consumption under a declared funding/finality policy, distinct from usefulness. |
| SPINE-BOM | An answer's declared, versioned bill of materials and its completeness limits. |
| Nullifier | A scoped anti-reuse identifier checked against authoritative spent state. |
| Outbox / inbox | Durable pending publication / deduplicated receipt of external events. |
| Saga / compensation | Coordinated local steps with explicit recovery / a new action that offsets an earlier effect. |
| Finality | A profile-specific acceptance condition; publisher checkpoint finality and rail settlement finality are different. |

Normative words express proposed reference-profile requirements, not certification against an established WWAA standard. Sources \[[1](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-1), [30](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-30), [36](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-36), [47](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-47), [50](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-50), [67](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-67)\] provide the concept; technical refinements are the engineering synthesis.

### [PDF page 656](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/glossary.md#page-656)

## Glossary / compute and origin evidence

<sub>[PDF page 656](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=656) · section key `glossary_compute_origin`</sub>

Terms that distinguish an execution service from an evidence or payment decision.

| Term | Meaning |
| --- | --- |
| WWAA/P ecosystem | The combined WWAA architecture and WWAP service/protocol families used throughout this document. |
| WWAP-COMPUTE | Proposed compute-service profile carried through WWAP, routing, pricing, evidence and VOUCH clearing. |
| Compute job / attempt | Accepted logical work / a specific execution attempt with its own lease and observation state. Retry is not automatically a new payable job. |
| Model manifest | Exact weights, adapters, tokenizer, runtime, precision, decoding and relevant execution configuration, with declared identity and verifier scope. |
| Release manifest | Authorized description of what data may cross a processor boundary, for which recipient, purpose, retention and proof profile. |
| Mutual-credit asset | Issuer/pool-specific claims and debts under finite member limits; distinct from money, KNC and a capacity reservation. |
| SPINE-ORIGIN | Proposed profile for extracted source features, commitments, permitted comparison and origin-related review. |
| Origin sidecar | Immutable, source/profile-bound extraction evidence attached to a revision; not another memory class or an authorship verdict. |
| Exact evidence / retrieval feature | Full committed source/typed value / a possibly lossy code or bucket used to find candidates. |
| Pedigree | Corroborating history of drafts, experiments, receipts and anchored revisions, with the issuer and limits of each item retained. |
| Sentinel / origin case | An authorized evidence-search/reporting role / a scoped allegation and review record with no direct promotion or posting authority. |
| Compute vs knowledge tariff | Separately accepted allocation templates: the examples use 95/3/2 for compute and 70/28/2 for consultation. No default entitlement follows from a citation or model hash. |

Appendices K and L provide proposed records and sketches. Research mechanisms, reference normalization rules and deployment adapters require their own conformance evidence before interoperability or performance claims.

### [PDF page 662](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/glossary.md#page-662)

## Glossary / continuous-mesh hardening

<sub>[PDF page 662](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=662) · section key `glossary_streets`</sub>

These labels describe scoped contracts and observations, not new sources of universal authority.

| Term | Meaning in this master |
| --- | --- |
| STREETS | A proposed replaceable WWAAA client for the live WWAA mesh. Narrative content is ordinary evidence; there is no special game ledger or creator permission. |
| Capacity-cut diagnostic | An observer-local max-flow/min-cut view of bounded support under pinned inputs and shared limits. It is neither empirical quality nor spendable credit. |
| DraftIntent / action_intent | An unprivileged proposal / canonical proposed effect bound by an actual authorization. Approval and dispatch refer to the same bytes and purpose. |
| term_cid | A content-addressed binding to exact canonical governing terms and their supported semantic dependencies. A URL alone or a current replacement document is insufficient. |
| Active-state bundle | Authorized portable bytes, signatures, metadata, key-recovery references and ongoing operation/hold/case state needed to verify and resume a declared scope. |
| Custody / retrieval / reconstruction | Separate claims of holding shards, responding to a specified challenge and restoring usable authorized content. Distinct keys need not be independent stores. |
| Partition certificate | A scoped delegation to bounded disjoint resources under a declared exclusive authority/fencing model. Copyable signatures alone do not prevent double use. |
| CompletionPredicate | The accepted evidence and decision rule for a service, including proof, optimistic or adjudicable modes, timeout meaning and unknown/failure behavior. |
| Sealed dispute pipeline | Scoped allegation, restricted evidence, committed then revealed ballots and an accepted appeal process. It mitigates some visibility attacks without proving secrecy or cartel absence. |
| Canary exit | A consented, finite test of migration and recovery through specific clients/profiles. Its report is evidence for local reliance, not universal enforcement authority. |

See Chapter 32 and Appendices AH–AL. did:wwaa remains a proposed method name; existing supported identity and rail profiles remain available.

### [PDF page 724](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-724)

## An empty lookup can be accurate

<sub>[PDF page 724](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=724) · section key `close_trace`</sub>

Suppose the quote remains acceptable until 10:05. All clocks below agree. No party has to misrepresent a fact for two stays to be created.

| Time | Events under an unsafe replacement rule |
| --- | --- |
| 10:00 | The guest reserves eight units and signs purchase A. A network queue delays the request. The client loses the reply channel. |
| 10:01 | The host signs a lookup reporting no matching order. The payment service sees no hold. Neither owner has changed its future acceptance rule. |
| 10:02 | If the guest treats these observations as cancellation, a second host can accept purchase B. The error is possible even when the guest can afford both. |
| 10:03 | The original A reaches the first host. The request still carries valid authority. The first host can now accept A and submit its payment request. |
| 10:05 | The acceptance window closes. Both orders were accepted in time. Expiration cannot determine which replies the guest received. |

### A second failure needs no delayed request

A host can commit at 10:04:59 and lose the response. At 10:05:01 strict quote expiry blocks first acceptance, yet the booking still exists. Ask the authoritative journal about earlier decisions. A short acceptance window reduces delay risk without settling that question.

> **WHAT CHANGES THE OUTCOME**
>
> At 10:01 the host could instead authorize and commit a refusal for A under its original key. Every later worker must obey that decision. Obtain matching evidence for the inventory and payment paths before treating the purchase as closed.

### [PDF page 728](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-728)

## The closure contract

<sub>[PDF page 728](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=728) · section key `close_core`</sub>

These shared requirements govern automatic substitution of an uncertain external effect. They extend CORE-09 and COM-006. The optional wire profile begins on p. [731](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-731).

| Scope | Required behavior |
| --- | --- |
| CORE-95 / Original authority | The broker MUST journal one authorized operation and reserve the full exposure before usable signed instructions leave its control. A change in provider, terms or scope requires an independently authorized action. |
| CORE-96 / Observation | An observation, timeout, quote expiry, lost response or client change MUST NOT release an uncertain effect. The client MUST distinguish read-only status from a request that could execute. |
| CORE-97 / Owner closure | An issuer asserting unused closure MUST establish prior non-execution and prevent future execution for that scope. If an effect occurred, preserve its history and any separate remedy. |
| CORE-98 / Completeness | The broker MUST account for every required service, capacity, delegation and payment authority. One issuer can cover multiple effects only within powers it actually holds. |
| CORE-99 / Accounting | Each owner MUST apply its own release, compensation or charge once. A global replacement decision MUST retain every unresolved amount, fee, funding duty and dispute. |
| CORE-100 / One successor | For an exclusive purchase, a broker MUST admit at most one successor per generation and slice. Replacement requires closed prior exposure, remaining need, valid authority and adequate funds. |

> **ADOPTION**
>
> All implementations claiming automatic safe replacement must satisfy these six rules. WWAP-COMMERCE-CLOSE/1.0 defines the interoperable evidence profile. A legacy integration may offer lookup and assisted recovery without claiming automatic replacement.

In this chapter a fence is a durable owner decision that prevents a later execution of the same authorization. It applies at the point where the effect can still be stopped.

### [PDF page 732](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-732)

## Before signing and after a lost reply

<sub>[PDF page 732](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=732) · section key `close_intent`</sub>

A quote may be an offer, a request for confirmation or a binding commitment on acceptance. Pin the actual contract rule before letting signed bytes leave the client.

| Scope | Required behavior |
| --- | --- |
| CLS-004 / Pre-dispatch | The broker MUST reserve local exposure and a private choice for every exclusive slice in one local transaction. Obtain required remote reservation acknowledgements under BDR-009 before dispatch. Persist the original identities, bytes or recoverable canonical inputs, intent digest, mandate version, owner plan and dispatch state before external use. |
| CLS-005 / Unknown outcome | If any authorized instruction could have escaped, retain UNKNOWN until reconciled. For an existing signed action found outside the journal, record the exposure, block overlapping automation and obtain the original owner mappings before resuming. |
| CLS-006 / Execution retry | Retry only the same canonical action, principal scope, provider, key and digest, under current authority and a still-effective remote guarantee. On withdrawal, durably suppress new execution dispatches and mark already leased or sent work outstanding. |

### Three distinct commands

| Scope | Required behavior |
| --- | --- |
| STATUS | Read the authoritative result. An empty reply or an unavailable replica changes no permission to execute and frees no reservation. |
| EXECUTE | May act for the first time. A stable idempotency key prevents a second effect only for the namespace, operation and retention period the provider actually enforces. |
| CLOSE | Use a distinct request ID and digest. Bind the original command and the intended slice. Permit only authorized non-use closure or the separately authorized remedy under pinned terms. |

A broker that can prove no usable instruction ever left its exclusive custody may abort an unsent draft locally. A signed request whose delivery is uncertain does not meet that condition.

### [PDF page 733](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-733)

## Close before the first arrival

<sub>[PDF page 733](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=733) · section key `close_owner`</sub>

The seller needs an index it can consult even when there is no booking number. Use the same key for the original execution and the decision that bars it.

| Scope | Required behavior |
| --- | --- |
| CLS-007 / One command slot | Define the owner slot by immutable issuer namespace, tenant and principal scope, operation family and original owner operation ID. Check the request digest as a bound value. A changed digest MUST conflict in the same slot. Resolve aliases to it. |
| CLS-008 / Durable refusal | A valid close request MAY arrive first. Verify the caller’s power and original binding. Serialize with execution on the owner slot. If unused, atomically commit a refusal, its version, covered slices, closed child list and receipt outbox before signing a terminal answer. |
| CLS-009 / Commit wins | If execution already won, return the recorded effect and its actual state. For a live remote handoff, keep PENDING. Any cancellation, refund or fee is a distinct authorized operation. Preserve its link to the earlier effect. |

**OWNER-LOCAL DECISION   /   NON-EXECUTABLE SKETCH**

```
owner transaction on scoped original slot:
    authenticate caller and bind target, terms, slice, request digest
    lock or insert original slot under the unique owner key
    verify original execution digest, reject any mismatch
    deduplicate CLOSE independently by close request ID and digest
    freeze new local execution and further delegation for this scope
    if external outcome is uncertain: retain pending evidence
    elif an effect exists: return its recorded history and open duties
    else: persist refusal, fence version and closed delegation set
    journal outcome and queue any receipt in the same transaction
after commit: sign the committed record, deliver or allow retrieval
```

Keep the original EXECUTE digest in the slot even when CLOSE arrives first. Deduplicate each command separately. If a worker crashes after commit, a duplicate close retrieves the same decision. A pending acknowledgement points to a current status query. No receipt can imply success from an uncommitted write.

| Race outcome | Permitted transition |
| --- | --- |
| Close wins | ABSENT or unexecuted preparation becomes FENCED_UNUSED only with no earlier effect and a durable refusal. An identical late EXECUTE returns that refusal. |
| Execution wins | A committed effect retains its identity. An uncertain handoff remains PENDING. Only verified completion of its remedy can justify EFFECT_REVERSED. |

In Appendix O.3, extend claim_command and finish_rejected with this transition. Reject unauthenticated attempts to preempt another principal’s command.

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

### [PDF page 736](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-736)

## Only one replacement may proceed

<sub>[PDF page 736](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=736) · section key `close_successor`</sub>

Suppose two clients see proof that A is closed. One tries host B and the other host C. Both can be affordable and both can be valid in isolation.

| Scope | Required behavior |
| --- | --- |
| CLS-016 / Private choice | The principal’s coordinating authority MUST bind a private choice_id, slice and generation to the exclusive need before initial dispatch. All delegates spending that right share one writer or provably disjoint rights. Never infer exclusivity solely from dates or personal data. |
| CLS-017 / Release once | Reconcile each reservation once in its owner’s journal. Apply terminal amounts and prior adjustments in one local update keyed by reservation, slice and posting kind with unique effect references. A second receipt for the same event cannot create another credit. |
| CLS-018 / Successor | Before dispatch, atomically compare the expected choice generation and predecessor, verify closure and remaining need, evaluate current authority and cost, reserve the new amount, advance the generation and record one successor and its outbox. A losing contender reads the winner. |

**AUTOMATIC REPLACEMENT   /   APPLY PER INDEPENDENT SLICE**

```
eligible(slice) =
    owner_plan_sealed AND all_required_results_verified
    AND no_live_or_uncertain_old_service_or_capacity
    AND no_unresolved_old_financial_exposure
    AND remedies_final_and_accounted AND no_material_conflict
    AND remaining_need AND current_mandate_allows_new_terms
    AND available_budget_covers_new_all_in_cost
dispatch only after one committed successor claim
```

A successful original stay satisfies the need. A buyer who wants a different stay after cancellation needs a separate operation ID. An existing mandate can authorize it if the new recipient, price, terms, disclosure and timing all fall within scope.

Without a shared choice authority, two disconnected clients must defer this automatic action. There is no global inference about independently created purchases.
