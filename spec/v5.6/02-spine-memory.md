# SPINE and governed memory

Adapted and regrouped from [WWAA Master Specification v5.6, Engineering Draft 0.1](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/README.md), © 2026 ryade76, publishing as The Higher Intelligence Agency. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The original PDF page numbers are retained. The PDF is authoritative. Code boxes and captions are also available under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).

Record incoming material as an Episode. Promotion into State or Procedures requires a separate authorized decision.

### [PDF page 100](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/02-memory-and-provenance.md#page-100)

## SPINE: five classes of memory

<sub>[PDF page 100](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=100) · section key `memory`</sub>

The memory type determines who may write, how revisions change and what a reader may infer.

| Class | Contents and lifecycle | Authority rule |
| --- | --- | --- |
| State | Typed operational facts and approved decisions; immutable revisions with a current head. | Only a privileged promotion can advance a head; scope and expiry remain binding. |
| Procedures | Versioned recipes or executable artifact references; candidate -&gt; canary -&gt; stable. | Release gates and runtime execution permissions are separate. Rollback is recorded. |
| Invariants | Versioned policies that constrain promotion and action. | Restricted policy-owner workflow; evaluate in the authoritative write path. |
| Notes | Curated explanation, hypothesis and synthesis on named branches. | Explicit merge proposal and accepted merge; no ingestion-driven merge to main. |
| Episodes | Observations, received answers, tool results, decisions, withdrawals and evaluations. | Append only during normal operation. Storage does not imply acceptance. |

### Separate service principals

Use at least an ingress principal, an adjudicator, a policy administrator, projection workers and a clearing poster. The ingress principal has no write permission to State heads, Procedures releases or Invariants. Projection workers can update indexes but cannot create authoritative history. A model can propose a promotion; only the adjudicator commits it.

### Retrieval eligibility

An ordinary operational query should search approved and currently eligible memory by default. A research query may include quarantined Episodes, but returns their source and trust status as data. Keep tool authority outside retrieved text and validate actions against current policy after generation.

> **WHAT THE FIREWALL DOES**
>
> Episodes-only ingress prevents a remote write from becoming an authorized memory mutation. It does not, by itself, stop a model from following malicious text that is later placed in its context. Retrieval and action controls complete the boundary.

### [PDF page 101](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/02-memory-and-provenance.md#page-101)

## Identity, time and lineage

<sub>[PDF page 101](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=101) · section key `temporal`</sub>

A citation must identify a revision and its meaning at a particular time, not just a mutable document URL.

Assign an opaque object ID and an immutable revision ID, scoped to the issuing tenant. Store a canonical payload digest, schema version, authoring principal, classification, purpose, license, policy revision and supersession links. A content hash supports integrity; it does not establish authorship or license rights.

| Temporal axis | Definition in this proposal | Example |
| --- | --- | --- |
| Valid time | The interval in the world to which the assertion applies. | A switch configuration was in effect from 10:00 to 10:30. |
| Observation time | When the source claims it observed the event. | Telemetry collected at 10:02. |
| Record time | When this authority durably recorded the revision. | Received after an outage and committed at 10:07. |

These three axes are the proposed SPINE convention. A correction recorded at 11:00 can change the interpretation of the 10:00 interval without changing the historical record that existed at 10:07. Source timestamps are claims; cross-organization clocks do not provide a global order. Use local logical stream positions for ordered events.

### A typed provenance graph

Store immutable revision-to-revision edges such as DERIVED_FROM, SUPPORTS, CONTRADICTS, SUPERSEDES and INVALIDATES. Mark an edge's materiality: essential, corroborating, background or execution-only. Map interoperable lineage to established entity, activity, agent and derivation concepts in W3C PROV. \[[4](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-4)\]

Maintain the dependency edge set in the authority, even if Neo4j is used for exploration. Each result carries a manifest digest over its declared dependencies. Keep the commercial allocation graph separate: evidentiary dependence is not automatically a royalty entitlement.

> **PRIVATE IDENTIFIERS**
>
> Use recipient-scoped opaque references and blinded commitments where predictable identifiers expose sensitive facts. SPINE-ORIGIN adds exact source/profile-bound feature records and reviewed temporal evidence; its matches neither establish authorship nor change the commercial allocation graph by themselves.

### [PDF page 102](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/02-memory-and-provenance.md#page-102)

## Promotion is an explicit transaction

<sub>[PDF page 102](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=102) · section key `promotion`</sub>

An Episode is evidence for a new approved object; it is never silently converted into State.

<a id="figure-5"></a>

**[View figure in the PDF](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=102)** · Figure 5. Local admission and promotion. Rejection preserves the received claim and its evaluation history.

Before requesting promotion, the evaluator checks schema validity, signature bindings, purpose, classification, temporal validity, conflicting evidence and required tests. It prepares a decision referencing the exact source Episode, target object, expected head revision and invariant versions.

Inside a short authority transaction, the adjudicator claims the idempotency key, locks the target head and required dependency-status fences, rechecks policy and commits the revision, decision, head and outbox together. Withdrawals update the same fences so promotion cannot race past a committed invalidation. A conflict is explicit; model and remote work run outside the transaction.

Notes use the same principle: a branch revision may be proposed, compared and explicitly merged. Procedures add canary execution with a bounded scope and a release decision. Neither a paid receipt nor a high reputation score waives these controls.

> **CONCURRENCY CONTRACT**
>
> Same idempotency key and same request digest returns the same logical result. The same key with a different body is rejected. Two promotions based on one head cannot both silently overwrite it.

### [PDF page 103](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/02-memory-and-provenance.md#page-103)

## Commitment and visibility

<sub>[PDF page 103](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=103) · section key `consistency`</sub>

Durable storage, searchable content and a current lineage graph are different observable states.

<a id="figure-6"></a>

**[View figure in the PDF](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=103)** · Figure 6. A read barrier uses a committed stream position. An out-of-date projection cannot satisfy that barrier merely because its time lag is small.

Expose three read modes: authoritative exact-ID reads; at_least(commit_token) reads against a required projection barrier; and eventual discovery with explicit visibility metadata. A strict read waits to its deadline, uses an appropriate authority fallback, or returns a retryable not-ready result. Never silently downgrade the requested guarantee.

Elasticsearch refresh controls its own search visibility; it does not synchronize another index. Qdrant has its own ordering and consistency settings. These engine-specific controls are useful, but the cross-engine contract belongs to the WWAA service. \[[7](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-7), [27](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-27)\]

Allocate a per-tenant stream position under a transactional counter lock, or use per-operation completion tokens. A watermark means every committed event in a contiguous prefix has been applied. MAX(sequence_id) is not sufficient: allocation gaps and out-of-order commits can make it lie about completeness.

Return durability, revision ID, commit token, per-projection readiness, watermark and lag_ms. A current approximate vector index can still miss a relevant neighbor; freshness and retrieval recall are separate properties.

### [PDF page 104](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/02-memory-and-provenance.md#page-104)

## Reference storage and authority

<sub>[PDF page 104](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=104) · section key `authority`</sub>

Keep SPINE's logical memory model while choosing one explicit authority for durable mutations.

> **ADR-01 / REFERENCE IMPLEMENTATION**
>
> Use PostgreSQL for immutable object revisions, heads, decisions, lineage edges, events and a transactional outbox. Treat Elasticsearch, Qdrant and Neo4j as rebuildable projections. This deliberately changes the original choice of Elasticsearch as the authority. \[[1](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-1)\]

The reason is a concrete failure boundary: a promotion needs the new object, policy decision, dependency edges and downstream publication intent to commit together. A relational transaction makes that unit reviewable. Serializable execution still needs whole-transaction retries on serialization failures; remote services remain outside its atomicity. \[[5](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-5)\]

| Component | Role in the reference profile | Recovery rule |
| --- | --- | --- |
| PostgreSQL | Authority for memory metadata, mutations, lineage, clearing and ordered work. | Restore a verified backup plus durable journal/WAL; reconcile external side effects. |
| Encrypted object vault | Large immutable payloads and evidence artifacts. | Write and verify blob before publishing its reference; collect unreferenced orphans later. |
| Elasticsearch | Text retrieval, filters and search aggregations. | Rebuild from authorized revisions and events. |
| Qdrant / Neo4j | Optional semantic and graph projections. | Rebuild using pinned model/schema versions and deterministic event handling. |
| Worker queue | Delivery and scheduling; never the only record of work. | Replay a durable outbox; deduplicate every applied event. |

An Elasticsearch-authoritative profile remains possible for an existing deployment, but requires explicit single-object compare-and-set and recovery for separately written audit, lineage and publication records. Bulk indexing is not a multi-document all-or-nothing transaction. Do not describe an Elasticsearch write plus Redis publish as one commit. \[[6](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-6)\]

Celery/Redis may transport work, but correctness comes from the durable outbox and idempotent consumers. Celery documents redelivery and the need for idempotent task behavior. \[[8](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-8)\]

### [PDF page 105](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/02-memory-and-provenance.md#page-105)

## Withdrawal and downstream repair

<sub>[PDF page 105](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=105) · section key `withdrawal`</sub>

A correction changes the eligibility of recorded knowledge while preserving why earlier decisions were made.

<a id="figure-7"></a>

**[View figure in the PDF](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=105)** · Figure 7. A signed withdrawal propagates through declared lineage. Each recipient decides whether to revise, suspend or reaffirm its own result.

A Withdrawal names the issuer, exact revision, reason, effective time, replacement and notification sequence. Verify and record invalidation before traversal. Critical action/promotion guards synchronously validate the declared dependency closure against authoritative invalidations, or deny while its invalidation barrier is unresolved. A direct tombstone alone does not block every descendant.

Track direct and transitive impact using the durable edge index. Consumers acknowledge receipt and may report revalidation outcomes under their privacy policy. A cursor-based pull feed repairs missed pushes; expiry and freshness limits bound offline use. Record affected, notified, acknowledged and unresolved counts separately.

A descendant becomes stale because its justification changed. It is not automatically false: another source may still support it. Revalidation can retain the conclusion with a new evidence record. Completed physical actions, copied information and unknown downstream users cannot be recalled by a tombstone.

> **CORRECTION AND MONEY**
>
> Scientific withdrawal, attribution correction and payment recovery are distinct events. SPINE-ORIGIN can revise provenance without declaring the science false. Actual factual invalidation triggers dependency repair; refunds and recovered royalties follow accepted terms through new compensating postings. No signed history is erased.
