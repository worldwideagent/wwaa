# Mandates and the Broker

Adapted and regrouped from [WWAA Master Specification v5.3, Engineering Draft 0.1](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/README.md), © 2026 ryade76, publishing as The Higher Intelligence Agency. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Original PDF page numbers are retained.

An uncertain acknowledgement retains its spending exposure. Reconcile the original operation with its original provider identity before authorizing another obligation.

### [PDF page 100](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/04-exchange-and-assurance.md#page-100)

## A complete consultation on the wire

<sub>PDF page 100 · section key `wire_flow`</sub>

A small set of durable transitions makes the successful path and its recovery behavior explicit.

*Figure 10. The normal exchange. A consumer may retain an answer without promoting it; payment does not require local acceptance unless the quote explicitly purchases an outcome.*

For a knowledge-answer tariff, discover an eligible publisher and accept a scoped quote. Pin units, rights, expiry, refunds, royalties, upstream terms, maximum obligation and settlement conditions. Bind the exact result/dependency manifest before capture; consent records the use and accepting authority.

The publisher reserves budget, checks and persists the answer as RESULT\_READY, captures once, then releases the retrievable artifact. Compute instead may bill agreed capacity, prefill or partial-stream intervals: persist the required meter/evidence and promised output first. A timeout always reconciles the original operation, never a fresh charge.

The receiving gateway verifies the envelope and appends an Episode. Evaluation and promotion are local later steps. An optional vouch binds a qualified consumption event to an outcome record. Revalidation subscriptions remain active for the agreed retention and freshness period.

### [PDF page 116](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/06-information-scarcity-and-supply.md#page-116)

## Reserve, fund, issue / keep uncertainty occupied

<sub>PDF page 116 · section key `scarcity_allocate`</sub>

A capacity reservation and a monetary authorization are distinct durable records. Their coordination follows the existing recovery contract.

| State / requirement | Permitted transition |
|---|---|
| AVAILABLE -> HELD / SCA-005 | Claim the scoped request ID/digest, lock pool and principal counters, select the entire requested batch, calculate the immutable quote, and persist reservations plus outbox in one local transaction. |
| HELD -> FUNDING\_PENDING / SCA-006 | Accept only the exact unexpired quote. Persist the original VOUCH operation identity before dispatching any monetary effect. Bind asset identity/exponent, amount, payer, beneficiary terms and reservation. |
| FUNDING\_PENDING -> ISSUED | Stage the recoverable protected result or entitlement. Meet the chosen capture/credit condition, then durably commit allocation, slot state and delivery outbox before disclosure. A retry recovers these same objects. |
| UNKNOWN / SCA-007 | Lost payment, issuance or delivery responses retain the affected slots and funding encumbrances. Query the original authorities and operation IDs; do not buy again or infer failure from timeout. |
| Release or correction | An unaccepted hold may expire when no effect was initiated. A pending operation releases only after authoritative no-issuance/no-charge reconciliation or its accepted compensation. Committed cumulative issuance never returns to AVAILABLE. |

The reference implementation serializes admission on the pool row and uses bounded full-transaction retries. PostgreSQL SKIP LOCKED skips busy rows and can expose an incomplete view; it neither claims a slot by itself nor guarantees the lowest global index. A short or empty selection under contention is SUPPLY\_BUSY until authoritative availability is established. \[[219](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-219), [220](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-220)\]

For m units, require exactly m selected positions and all principal/conflict limits, then update all or none. Price from the authoritative occupancy snapshot, not from the chosen slot number. No returned quote is valid before transaction commit; no network call remains inside a long SQL transaction.

If capture succeeded but issuance acknowledgment was lost, recovery finishes the same grant or follows its explicit remedy. A refund after issuance adjusts money; it cannot undo the recipient's knowledge. Separate databases and external rails do not share this SQL atomicity.

### [PDF page 272](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/22-commerce-and-merchant-evidence.md#page-272)

## Buyer intent / consent before exposure

<sub>PDF page 272 · section key `commerce_intent`</sub>

A shopping agent can search broadly while keeping an address, identity, budget and purchase authority narrowly scoped.

COM-002: create a versioned buyer mandate with the principal, purpose, permitted actions, recipients, spending limit, quantity limits, expiry and substitution rules. Searching for a walnut table within a region does not authorize a purchase, a public broadcast of the household's budget, or sharing an exact home address with every router.

| Action scope | Permitted effect | Additional gate |
|---|---|---|
| Discover / read | Query approved catalogs or inspect a user-authorized session. | Choose coarse location and the minimum description needed for candidate discovery. |
| Request quote | Disclose the selected specification and necessary delivery constraints to named suppliers. | Approve recipient, purpose and retention; quotes cannot consume an unapproved monetary budget. |
| Reserve | Create a bounded stock or capacity hold under disclosed expiry and fees. | Require authority for any deposit, cancellation charge or obligation attached to the hold. |
| Checkout / dispatch | Accept the exact contract within the recorded mandate. | Bind quote digest, merchant, items, total, currency, delivery and remedy terms. Escalate changes outside the mandate. |
| Return / report | Request a remedy or share a selected evidence package. | Separate refund destination authority from report publication and third-party data disclosure. |

Use WWAP-ROUTE structured commerce prefixes for candidate discovery. Optional semantic synopses contain supplier-approved catalog descriptions; they do not export private buyer history or SPINE embeddings. Detailed negotiation should use an authorized direct channel. Search caches remain partitioned by audience and rights.

Display landed cost, material specifications, distance or delivery feasibility, available condition evidence, merchant identity and the local trust policy. A price hint is not a binding quote. Sponsored placement, referral payments and any ranking preference require disclosure under the selected deployment policy; the network cannot infer that every remote result is free of advertising.

UCP's reviewed Buyer Consent extension communicates preferences for data use and communication, including marketing, analytics and sharing. It is not a spending mandate. A WWAA adapter must carry data-use preferences and monetary authority as different records, and must not transfer a buyer's consent for one business to an unrelated business. \[[193](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-193)\]

V0 default: private local intent, coarse discovery, named-recipient quotation and explicit bounded checkout authority. Store both the effective mandate and the evidence of the user action that created it.

### [PDF page 274](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/22-commerce-and-merchant-evidence.md#page-274)

## Quote to order / one authorized commitment

<sub>PDF page 274 · section key `commerce_order`</sub>

The accepted quote is the immutable commercial reference. Idempotency and reconciliation prevent retries from creating additional purchases.

COM-004: a binding quote covers the merchant and buyer scope, listing revisions, exact line quantities, stock/capacity reservation references, currency, all-in totals, delivery promises, taxes and disclosed fees, cancellation/return/inspection terms, and expiry. Hash the canonical quote and terms profile. Buyer acceptance binds that digest and the bounded mandate; a new price or material term requires a permitted refresh or new consent.

| Step | Durable decision | Required failure behavior |
|---|---|---|
| Prepare | Claim the principal-scoped command ID and request digest; validate mandate and quote; reserve available stock. | Same ID with different content is a conflict. An exact replay returns the existing operation. |
| Authorize | Reference a funded monetary reservation or the rail's payment authorization, with its actual lifetime. | A ledger reservation, card authorization and regulated escrow are different instruments. Do not relabel one as another. |
| Accept / dispatch | Persist the order preparation and outgoing command before calling the merchant or payment provider. | Use a stable provider key; an acknowledgement of message receipt is not order acceptance. |
| Reconcile | Record authenticated order/payment outcomes against their original identifiers and state versions. | Timeout after dispatch becomes UNKNOWN. Query the original operation before retrying or initiating another purchase. |

COM-006: neither a worker lease expiry nor an HTTP timeout proves that checkout failed. Keep the uncertain order, reservation and monetary exposure visible. A recovery worker uses a fenced journal claim and the original merchant request key; it does not invent a new order ID. Releasing a local reservation must not imply that a potentially accepted external order has disappeared.

Money uses {asset\_id, exponent, amount}; amount is an integer string and the exponent is pinned by the asset registry. Item quantities use their own unit and precision. Fees, taxes, FX and rounding allocations must reconcile per asset. Signed accounting deltas remain a different type from nonnegative quoted amounts.

Barter and mutual-credit arrangements use VOUCH-CLEAR's accepted obligation graph and per-asset accounting rules. A balanced reference valuation does not deliver goods or perform labor. A participant can reserve commitments atomically inside one authority, but physical exchange requires deadlines, staged execution, defaults and compensating remedies.

COM-001 and COM-006 apply equally to cash, stablecoin, mutual credit and mixed barter/top-up orders. A single accepted contract may reference several assets without implying that their numeric quantities can be summed.

### [PDF page 275](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/22-commerce-and-merchant-evidence.md#page-275)

## Fulfillment / preserve partial outcomes

<sub>PDF page 275 · section key `commerce_lifecycle`</sub>

Order, payment, delivery, return and dispute status are separate dimensions, joined by identifiers and explicit transition rules.

| State machine | Illustrative progression | Conservation / concurrency rule |
|---|---|---|
| Order and lines | DRAFT → PREPARED → ACCEPTED; each line may be partially canceled or fulfilled. | Record accepted quantities and version. Cancellation requested is not cancellation confirmed. |
| Fulfillment | PLANNED → RESERVED → DISPATCHED → DELIVERED; exceptions and loss are recorded separately. | Each package maps to line quantities. Do not fulfill the same reserved quantity twice. |
| Payment | RESERVED / AUTHORIZED → CAPTURE\_PENDING → CAPTURED; UNKNOWN remains explicit. | A rail confirmation or reconciled journal event establishes the monetary result, not a delivery scan. |
| Return | REQUESTED → APPROVED → IN\_TRANSIT → RECEIVED → INSPECTED → DECIDED. | Approval specifies items, deadline, label/cost, condition terms and refund basis. Return arrival is not a completed refund. |
| Refund / claim | REFUND\_AUTHORIZED → PENDING → CONFIRMED, with UNKNOWN; claims can remain contested. | Bind each refund to a funded source and allocation. A dispute decision cannot reverse a finalized external transfer. |

COM-007: persist append-only transition evidence with expected state version, event identity, actor authority and recorded time. Build the current view from accepted transitions. Out-of-order webhooks require reconciliation against provider sequence or authoritative state; they must not regress a completed order or manufacture another capture.

COM-008: allocate price, discounts, tax, shipping and fees to line quantities under a deterministic rule. Bound canceled, shipped and returned quantities by their eligible predecessors. Reserve refundable value before initiating refunds, account for completed refunds and chargebacks, and prevent parallel remedies from paying the same entitlement twice. Authorized goodwill compensation is a separate funded allocation.

A cancellation race after dispatch may become a return request under the accepted contract. If only two of three units ship, the third remains a distinct cancellation/backorder decision with its own payment treatment. A replacement creates a linked fulfillment obligation; it must not be inferred from a refund status. Pin the selected CompletionPredicate and dispute policy before acceptance; archive setup/readiness has its own funded gate.

> **PAYMENT HORIZONS AND PHYSICAL REMEDIES**
>
> A provider authorization can expire before delivery or a damage claim closes. Specify capture timing, renewal consent, funded holdback and release conditions in advance. Payment completion, inspection acceptance, claim closure and legal remedies are not one terminal state.

### [PDF page 277](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/22-commerce-and-merchant-evidence.md#page-277)

## Merchant conduct / evidence and decision

<sub>PDF page 277 · section key `commerce_conduct`</sub>

Portable evidence can make customer treatment easier to assess while retaining the limits of the source, comparison and sample.

| Evidence profile | What may be authenticated | Required qualification |
|---|---|---|
| DKIM / ZK Email | Selected signed email headers/body, and the predicates proved by a specified circuit. | Verify signing-domain/role, exact signature coverage, parser, key-history policy and order binding. A signature does not authenticate unsigned additions or prove breach. |
| TLSNotary / zkTLS | A selected server response under the protocol's verifier/notary assumptions. | Ordinary HTTPS is not a transferable server signature on every page. Bind origin, request, account/order context and disclosure profile. Server-echoed user text is not a merchant admission. |
| Native receipt / custody | The identified actor's signed statement and its referenced observations. | Distinguish merchant, marketplace, seller, host and carrier. Delivery acknowledgement is not proof that the item was undamaged. |

\[[195](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-195), [196](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-196), [198](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-198)\]

COM-010: store the promised terms, authentic observed outcome, comparison context, reporter allegation, counterevidence and review decision separately. Listing and checkout prices must refer to the same variant, quantity, location, tax, shipping and time conditions before a hidden-fee allegation can be assessed. A domain-control proof binds an endpoint identity; it does not automatically establish every underlying seller's responsibility.

Proof generation can itself expose private data. A server generating a ZK Email proof receives the private inputs unless an additional protection mechanism is used. TLSNotary modes have different trust and disclosure properties. Keep raw emails, sessions, addresses and customer identifiers in authorized evidence storage; expose only the approved claim or aggregate. A nullifier is a scoped duplicate-control mechanism, not proof of one person or permission to link all purchases. \[[197](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-197), [198](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-198)\]

COM-011: publish a metric with its eligible denominator, observation window, maturity cutoff, coverage and policy version. A rate computed from submitted complaints is a rate among those reports, not the merchant's overall failure rate. Refund latency must distinguish initiation from cleared payment and retain unresolved cases as censored or unknown. A later cure remains linked to the original event; it does not erase a confirmed failure.

> **OBSERVER-RELATIVE ACCOUNTABILITY**
>
> Authentic evidence, a reviewed breach finding and a trust-graph weight are different outputs. Private records and selective participation prevent a claim of complete worldwide customer history. Missing coverage remains unknown, and observers can disagree while sharing the underlying permitted evidence.

### [PDF page 281](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/22-commerce-and-merchant-evidence.md#page-281)

## Delivery plan / ship a bounded market first

<sub>PDF page 281 · section key `commerce_execution`</sub>

The first implementation should complete one real order and its recovery paths before expanding into a global transport or reputation network.

| Stage | Concrete implementation | Exit gate |
|---|---|---|
| COM-C0 / local contracts | One native merchant, one stock pool, private intent, versioned quotes, bounded mandates and a mock payment/checkout adapter. | Last-item race, altered quote and replay fixtures pass; commands and balances are explainable from durable records. |
| COM-C1 / complete remedies | One delivery provider or supervised handoff; partial quantities; cancellation, return, refund and manual claim review. | Unknown external outcomes and concurrent remedies conserve stock, quantities and money. A clean scan cannot auto-close a hidden-damage claim. |
| COM-C2 / permitted bridges | One pinned ACP/UCP/Beckn adapter or user-authorized legacy flow; scoped email/session evidence. | Contract tests preserve remote states, consent and proof coverage. No retry creates an extra purchase or disclosure. |
| COM-C3 / transport composition | Qualified route profiles, multi-leg capacity reservations, package lineage, provisional offline events and purchased batches. | Forked custody, missed connection, expired financial hold and partial-batch cancellation fixtures resolve without invented finality. |
| COM-C4 / portable assessment | Authorized conduct sharing, mature denominators, bounded observer policies and reviewed bond dispositions. | Selection bias, newcomer access, correlated payers and truthful coordinated reports remain visible in evaluation. |

Split ownership by authority: catalog/inventory, mandate/quote/order, adapter/inbox/outbox, fulfillment/returns, logistics/custody, evidence/review and metrics. VOUCH owns monetary reservations, postings and compensations; CLEAR owns eligible obligation set-off; SPINE owns source-bound evidence and local admission. Share canonical IDs, schemas and invariants rather than duplicating balances or inventing a second trust engine.

Worked fixture: a buyer authorizes one identified table for a total of \$1,380 under a \$1,400 cap, including all declared charges. A competing buyer cannot reserve the same physical stock. The selected carrier accepts the item's dimensions and route. If checkout times out after submission, the first order stays unresolved while the adapter reconciles it. A later concealed crack starts the agreed claim process even when earlier exterior scans had no visible exception.

Record direct costs and loss/claim experience before comparing seller retention with another channel. Measure order completion, reconciliation delay, oversell attempts prevented, refund duplication, custody conflicts, evidence-review error and privacy disclosures. The proposal's fee and adoption advantages are hypotheses for these measurements.

Appendix O covers COM/LOG service contracts; Appendices T/U/W add labor, stewardship/resources and voluntary migration. Actual title, physical condition and operational state stay distinct from data licenses, graph ancestry, custody observations and financial recovery.

### [PDF page 343](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/30-technical-execution.md#page-343)

## Worked case: a licensed knowledge service

<sub>PDF page 343 · section key `external_case`</sub>

A publisher offers ordinary access, reciprocal research use and an explicit bulk license through the same gateway.

A commercial application requests a bounded synthesis. Its enrolled organization receives the illustrative USD 0.012096 quote from the pricing example, with no training permission, an answer-size limit and a fixed expiry. The application accepts within its spending cap, consumes a prepaid balance and receives a signed result and receipt.

The publisher records the actual permitted dependencies and royalty allocation before capture. Upstream balances accrue until payout is economical. The consumer can cite the result within its license and use its own evaluator to decide whether it belongs in State or Notes. A corporate consumer retains these accepted duties inside its enclave; the boundary checks internal-use triggers as well as outbound services.

Later, verified group consumption and broad semantic coverage cause the pricing policy to offer USD 4.467600 for a new consultation, plus a negotiated bulk-license route. The previously accepted quote remains unchanged. The caller can accept the new terms, provide evidence for review, narrow the request or stop.

| Potential evasion | Useful response | Remaining uncertainty |
|---|---|---|
| Many fresh keys | No automatic personal discount; bounded enrollment and allowance policy. | Identity farms and credential proxies still exist. |
| Split sponsored accounts | Aggregate verified sponsor budgets; flag inferred links with confidence. | Public funding ancestry is incomplete and can falsely link users. |
| Human-mediated proxy requests | Bound delegation and output; offer confidential reporting. | Hardware credentials do not reveal the true beneficiary or force funding ownership. |
| Offline reuse outside the license | Retain delivery evidence; review credible attribution reports. | Plaintext reuse cannot be reliably prevented or proven by a receipt alone. |

This is a governable business relationship with measurable abuse controls. Its value does not depend on proving that every extractor loses money, that all sources remain undiscoverable, or that economic penalties execute automatically.

### [PDF page 350](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/31-lean-core-and-hyperscale-work.md#page-350)

## Addendum / prototype to hyperscale

<sub>PDF page 350 · section key `lean_comparison`</sub>

Adopt a small, explicit core profile, then add expensive capabilities only when a measured requirement justifies them.

The requested Lean Core comparison is a useful optimization agenda. The reference architecture already favors one ACID authority and ordinary transport. This addendum turns the proposed simplifications into a backlog and qualification plan. Zero loss applies only to a named set of core invariants, not to every optional proof, retrieval or delivery capability in the full concept. \[[47](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-47)\]

| Engineering metric | Full feature target | Lean Core direction | Qualification |
|---|---|---|---|
| Databases to boot a node | ES, Qdrant, Neo4j and Redis storage roles. | One SQLite or PostgreSQL authority; optional derived indexes. | Local ACID is retained. Search quality and specialized graph/vector performance need separate evaluation. |
| Custom cryptography | Custom ZK relations, circuit-oriented map and advanced client proofs. | Established signatures and SHA-256 commitments; optional standard Privacy Pass. | No custom circuits in core. Private predicate proofs and hidden counters are deferred. |
| Network / settlement infrastructure | Custom URI scheme and a custom rollup profile. | HTTPS adapters, defined MCP/A2A extensions and existing payment rails. | No custom chain required. Proxy, identity and extension compatibility still need tests. |
| Retraction distribution | Per-consumer notification fan-out. | Signed status shards through object storage/CDN plus selective events. | Publisher fan-out can fall sharply; total reads and dependency repair remain. |
| Time to first demonstration | Large distributed/crypto graphic build estimate. | An afternoon target for an already packaged constrained demo. | Not a promise to implement or qualify production in one afternoon. |

> **TREAT THE NUMBERS AS TARGETS**
>
> The supplied 0.02 ms verification time, fixed 4 KB status object, zero-leakage proof and universal 0% capability-loss claims are not established measurements. The following work items define what must be built and measured before making those claims.

Crypto examples: legacy suites remain legacy; v5.3 PQ assurance follows Chapter 36.

### [PDF page 366](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/32-continuous-mesh-and-streets.md#page-366)

## Client authority / proposals cannot sign themselves

<sub>PDF page 366 · section key `client_authority_boundary`</sub>

STREETS reads the live mesh through the same authority controls as any other WWAAA client.

WWAAA-CLIENT/1.0 is a proposed qualification under WWAAA-1.0. It composes SPINE memory, WWAP contracts, RIGHTS, VOUCH and service owners; it creates no separate ledger or privileged narrative channel. Public lore, negotiated text, tool responses and model output remain data even when a familiar counterparty supplied them.

| Boundary | Required separation |
|---|---|
| Memory and execution | State, Procedures, Invariants, Notes and Episodes classify governed records. Their names are not process isolation. An approved Procedure still needs an independent runtime mandate; a State record cannot authorize itself. |
| Model and tools | The model emits a bounded unsigned DraftIntent. Its process has no signing secrets, unrestricted spending/export capability, inherited privileged handle or direct access to the broker's secret store. |
| Broker and signer | An authenticated narrow IPC/API boundary admits typed proposals. A deterministic broker evaluates current mandates and reservations; a separate signer accepts only the exact authorized action envelope. |
| Owner and executor | Each owner rechecks authority, versions and expiry at dispatch/effect time. SPINE promotion, publication, money posting and physical service remain separately authorized effects. |

CLI-001: implementations MUST isolate model-facing code, privileged brokers and keys using actual process/credential/IPC controls independent of SPINE class labels. CLI-002: a Procedure release MUST NOT grant execution, disclosure or spending authority; bind its exact artifact and runtime/tool profile to the applicable mandate.

CLI-003: the broker MUST reject untyped or out-of-scope proposals before signing, reserving or disclosing. Model instructions, screenshots, inferred intent and a provider's receipt are not mandate amendments. CLI-004: action authority MUST remain with the actual service owner; the terminal cannot acquire universal promotion or settlement rights by presenting a verified evidence card.

> **THE REMAINING ATTACK**
>
> A malicious input can still induce a poor purchase inside a broad valid mandate, choose an approved but dishonest provider, or mislead a principal into approving a bad deal. OS compromise, broker bugs and stolen signing authority remain material threats. Bound mandates and independent review reduce exposure; they do not make prompt injection toothless.

Linux documents seccomp as syscall attack-surface reduction, not a complete sandbox. A deployment must qualify its full isolation and information-flow configuration; merely enabling a filter or moving data into Episodes supplies no such guarantee. \[[308](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-308)\]

### [PDF page 585](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/glossary.md#page-585)

## Glossary and design vocabulary

<sub>PDF page 585 · section key `glossary`</sub>

Terms used consistently throughout this engineering draft.

| Term | Meaning |
|---|---|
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

Normative words express proposed reference-profile requirements, not certification against an established WWAA standard. Sources \[[1](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-1), [30](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-30), [36](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-36), [47](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-47), [50](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-50), [67](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/references.md#ref-67)\] provide the concept; technical refinements are the engineering synthesis.

### [PDF page 587](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/glossary.md#page-587)

## Glossary / compute and origin evidence

<sub>PDF page 587 · section key `glossary_compute_origin`</sub>

Terms that distinguish an execution service from an evidence or payment decision.

| Term | Meaning |
|---|---|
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

### [PDF page 593](https://github.com/worldwideagent/wwaa-spec/blob/64e9c98118e37217e1bfe743b66c006caf41ffce/docs/v5.3/glossary.md#page-593)

## Glossary / continuous-mesh hardening

<sub>PDF page 593 · section key `glossary_streets`</sub>

These labels describe scoped contracts and observations, not new sources of universal authority.

| Term | Meaning in this master |
|---|---|
| STREETS | A proposed replaceable WWAAA client for the live WWAA mesh. Narrative content is ordinary evidence; there is no special game ledger or creator permission. |
| Capacity-cut diagnostic | An observer-local max-flow/min-cut view of bounded support under pinned inputs and shared limits. It is neither empirical quality nor spendable credit. |
| DraftIntent / action\_intent | An unprivileged proposal / canonical proposed effect bound by an actual authorization. Approval and dispatch refer to the same bytes and purpose. |
| term\_cid | A content-addressed binding to exact canonical governing terms and their supported semantic dependencies. A URL alone or a current replacement document is insufficient. |
| Active-state bundle | Authorized portable bytes, signatures, metadata, key-recovery references and ongoing operation/hold/case state needed to verify and resume a declared scope. |
| Custody / retrieval / reconstruction | Separate claims of holding shards, responding to a specified challenge and restoring usable authorized content. Distinct keys need not be independent stores. |
| Partition certificate | A scoped delegation to bounded disjoint resources under a declared exclusive authority/fencing model. Copyable signatures alone do not prevent double use. |
| CompletionPredicate | The accepted evidence and decision rule for a service, including proof, optimistic or adjudicable modes, timeout meaning and unknown/failure behavior. |
| Sealed dispute pipeline | Scoped allegation, restricted evidence, committed then revealed ballots and an accepted appeal process. It mitigates some visibility attacks without proving secrecy or cartel absence. |
| Canary exit | A consented, finite test of migration and recovery through specific clients/profiles. Its report is evidence for local reliance, not universal enforcement authority. |

See Chapter 32 and Appendices AH-AL. did:wwaa remains a proposed method name; existing supported identity and rail profiles remain available.
