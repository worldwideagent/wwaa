# WWAP exchange

Adapted and regrouped from [WWAA Master Specification v5.6, Engineering Draft 0.1](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/README.md), © 2026 ryade76, publishing as The Higher Intelligence Agency. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The original PDF page numbers are retained. The PDF is authoritative. Code boxes and captions are also available under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).

Bind intent, audience, delegated authority and operation identity. A retry needs fresh proof while keeping the original operation identity.

### [PDF page 116](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/04-exchange-and-assurance.md#page-116)

## Discovery, rights and API shape

<sub>[PDF page 116](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=116) · section key `discovery`</sub>

Negotiate the service contract before accepting either content or economic liability.

Use HTTPS in the first interoperable profile. WWAP-ROUTE discovers a publisher when its host is unknown. Keep /.well-known/wwap.json as a proposed manifest alias; spine.json may be a documented compatibility alias. Public registration and namespace work remain necessary. A well-known location does not establish trusted identity. \[[26](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-26), [50](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-50)\]

| Operation | Proposed endpoint | Meaning |
| --- | --- | --- |
| ROUTE | POST /wwap/v1/route/interest | Bounded prefix/topic discovery; signed referral/quote or permitted reusable result. |
| DISCOVER | GET /wwap/manifest | Profiles, issuer keys, purpose limits, rails and correction feed; optional well-known alias. |
| QUOTE | POST /wwap/v1/quotes | Request-bound price and rights offer under WWAP-PRICE policy. |
| CONSULT | POST /wwap/v1/consultations | Accept a quote or funded entitlement and begin bounded work. |
| STATUS | GET /wwap/v1/operations/{id} | Recover progress, result, receipts and readiness without repeating side effects. |
| APPEND / PROMOTE | POST /spine/v1/episodes or /promotions | Separate ingress-only and privileged local operations. |
| REVALIDATE | GET /wwap/v1/notifications | Signed correction feed with durable resume cursor. |
| VOUCH / REPORT | POST /wwap/v1/vouches or /reports | Qualified outcome evidence or a confidential abuse report. |

The signed rights_discovery catalog is a versioned offer hint, not a grant. A request declares typed usage_intent; the accepted quote binds exact license_digest and royalty_policy_digest. A separate issued grant identifies subject, resource, actions, audience and duties. Training, evaluation and redistribution are independent permissions. Plaintext recipients can still copy what they receive. See RIGHTS and Appendix Q.

Use ordinary HTTP statuses with a typed application code. A completed result uses 200; a created durable Episode can use 201 with pending index metadata; an unfinished operation uses 202 and a status resource. Keep the proposed 490/495/496 labels as application concepts, not portable HTTP status codes. \[[9](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-9), [10](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-10), [11](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-11)\]

### [PDF page 117](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/04-exchange-and-assurance.md#page-117)

## Identity and authorization

<sub>[PDF page 117](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=117) · section key `authorization`</sub>

Prove possession of a credential, then independently decide what the principal may do.

A deployment may map institutional identities to mTLS workload certificates or use an OAuth issuer for external clients. DIDs are optional identity identifiers, not a guarantee of organization ownership or independent personhood. Resolve trust through an explicit issuer registry, enrollment policy and key lifecycle.

### Capability and consent fields

An accepted grant binds issuer, subject, audience, resource, usage actions, purpose, retention, expiry and delegation limits. Keep usage_intent in the signed request. Spending/action mandates remain separate. Validate the authenticated tenant and actual egress; a data license grants no State write, purchase or trading authority.

DPoP sender-constrains an OAuth token to a proof key. Validate the token and its confirmation binding along with method, URI, token hash, freshness, nonce policy and replay identifier. DPoP is not a complete authorization model and does not sign arbitrary request bodies by default. Bind the canonical application payload separately when end-to-end request integrity is required. \[[12](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-12)\] Chapter 36 adds explicit PQ authentication, session and recovery qualification; learned scores grant no authority.

| Control | Required behavior |
| --- | --- |
| Key trust | Allowlist algorithms and issuers; resolve keys from trusted metadata; retain historical verification keys. |
| Replay | One proof ID per freshness window; a retry uses a new proof and the original operation idempotency key. |
| Delegation | Attenuate each grant branch; accepted child terms distinguish issuance-authority expiry from existing-grant survival. |
| Action authority | Check current policy immediately before effects, independently of retrieved text. WWAAA-CLIENT binds intent, budget and owner acknowledgements; memory, trust and attestation predicates grant no action authority. |
| Revocation | Distinguish key compromise, grant revocation, corpus withdrawal and payment reversal. |

> **NO FACTORY OR BIOLOGICAL PRIVILEGE**
>
> Hardware or biometric evidence may support a narrowly selected predicate under its profile. It creates no automatic price tier, empirical-quality weight or compulsory vendor identity. Open/repaired devices and other evidence paths remain eligible when they satisfy the actual assurance. Authentication and operating permission stay separate.

### [PDF page 118](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/04-exchange-and-assurance.md#page-118)

## What an attestation establishes

<sub>[PDF page 118](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=118) · section key `proof_profiles`</sub>

Use named proof profiles so the recipient can see exactly which proposition was checked.

| Profile | Evidence and verifier action | What remains unproven |
| --- | --- | --- |
| Signed assertion / MVP | Verify the publisher's signature over request, answer, snapshot, policy and license digests. | Truth, actual execution path, full source disclosure and absence of leakage. |
| Committed provenance / MVP+ | Verify inclusion in a committed map and continuity of the declared event history. | Correctness of the committed content or undisclosed dependencies. |
| Execution attestation / optional | Appraise evidence about measured code, runtime and inputs against a relying-party policy. | That the inputs are true or the application decision is suitable. |
| Zero-knowledge policy proof / research | Verify a defined relation over committed private inputs, with a pinned circuit and verifier. | Any property outside that relation, including real-world truth or complete causal lineage. |

The result binds proof_profile, proof_version, verifier_policy_hash and expiry. The receiver records its own verification. Compute profiles additionally pin model/runtime, metering and evidence scope. Activation commitments, sampled replay and TEE evidence establish different predicates; none is a general zero-fraud or answer-truth guarantee.

Use deterministic canonical JSON for digestable structures, then an established signature format such as JWS with a deployment-approved asymmetric suite. JCS defines canonical serialization; JWS carries protected signature metadata. These primitives support a stable wire contract, but application validation remains necessary. \[[13](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-13), [14](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-14), [29](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-29)\]

Define reasoning here as a bounded answer, structured claims, declared evidence, policy result and optional concise explanation. The protocol need not expose a model's private chain of thought. RATS provides a vocabulary for attester, verifier and relying party when execution evidence is useful. \[[28](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-28)\] Chapter 36 qualifies the full PQ proof path; Chapter 35 binds evaluator evidence to workflow admission. Chapter 38 adds the current hash/proof and cryptanalytic-assumption review.

> **PROOF DESIGN RULE**
>
> A Merkle proof is not automatically zero knowledge. A zero-knowledge proof must state its public inputs, witness, relation, privacy claim, soundness assumptions and verification limits. \[[16](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-16)\]

> Crypto scope: legacy remains legacy; Chapters 36/38 govern selected assurance and migration.

### [PDF page 119](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/04-exchange-and-assurance.md#page-119)

## Commitments, privacy and history

<sub>[PDF page 119](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=119) · section key `commitments`</sub>

A current-state commitment and a history commitment answer different questions.

### SPINE-SMT as a specified commitment profile

Pin each structure separately: the authoritative map, ordered event history and SPINE-ORIGIN feature tree have different encodings and proof rules. Bind object/revision, payload, profile, cardinality and dependency/evidence manifests as required. Publish reference vectors before calling implementations compatible.

Maintain a separate ordered history of mutations and finalized checkpoints. A changing map can legitimately have a new root; an append-only history demonstrates how committed events accumulated. Certificate Transparency supplies an established pattern for signed checkpoints, inclusion and consistency auditing, not a ready-made SPINE map specification. \[[15](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-15)\]

### A precise equivocation predicate

**PROPOSED CONFLICT RULE**

```
checkpoint_key = (issuer, log_namespace, branch_id, sequence)
conflict = authorized_final_statement(A)
           and authorized_final_statement(B)
           and A.checkpoint_key == B.checkpoint_key
           and A.root != B.root
```

Registered views/log namespaces and authorized branches are distinct histories. Their epoch schedule, schema and hash profile are governed; arbitrary relabeling is rejected. Key rotation does not reset logical identity. Witnesses or checkpoint exchange expose split histories; compromised-key claims follow the incident process.

### Privacy and disclosure

Blind low-entropy private commitments with random secret material; an unsalted hash of a predictable fact can be guessed. Avoid stable cross-tenant handles in public logs. Query patterns, timing, answer length and dependency counts can still leak information. A public economic ledger should expose only what the chosen audit model requires.

A useful first privacy profile supplies signed, access-controlled evidence and opaque dependency handles. A later proof might show that an authorized adjudicator signed an allowed outcome without disclosing its private evidence. It still cannot prove that a colluding adjudicator honestly measured usefulness.

### [PDF page 454](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/36-post-quantum-security-and-cryptographic-continuity.md#page-454)

## Post-quantum scope / qualify the complete trust path

<sub>[PDF page 454](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=454) · section key `pq_crypto_scope`</sub>

WWAA-CRYPTO-PQ/0.2 is the proposed v5.4 target; Chapter 38 changes fresh selections while preserving the earlier /0.1 admission and migration history.

This chapter defines general crypto, authorization and migration boundaries. The earlier EF PQAI rationale remains source context. Chapter 38 adds the November 2026 lattice-research assessment and the selected v5.4 response; neither source certifies deployed WWAA protection or immunity to future cryptanalysis. \[[331](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-331)\] \[[332](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-332)\]

| Assurance surface | What the selected profile must include |
| --- | --- |
| Actions and identity | Mandates, account policies, operational keys, recovery, software-update authority and status issuers. A PQ transaction signed through a classical bypass does not close this path. |
| Transport and privacy | Key establishment, endpoint authentication, certificates, private archives, credential presentations and disclosure channels. Inventory BBS, Privacy Pass and other inherited dependencies explicitly. |
| Consensus and proofs | Votes, checkpoints, polynomial commitments, Fiat-Shamir transcripts, recursive verifiers, bridge finality and all outer wrappers or trusted attestations. |
| Resources and external rails | Custody, funds, physical authority and third-party settlement retain their actual assurance. A classical external rail cannot become PQ by adding a local receipt. |

**CRY-001:** a PQ assurance claim MUST name its protected objects, adversary model, accepted suites and complete relied-upon dependency path. **CRY-002:** a selected no-ECC profile MUST reject elliptic-curve-dependent authorization, recovery, finality, confidentiality or proof shortcuts within that scope; unsupported capabilities remain unsupported.

**CRY-003:** peers MUST negotiate the exact suite and required capabilities under authenticated policy, fail closed on unsupported critical components, and disclose legacy or mixed-assurance crossings. A new profile does not retrospectively upgrade v5.2 evidence or require every P1 node to run a blockchain or STARK prover.

> **ONE SCOPE, NO HIDDEN EXCEPTION**
>
> A hash-based inner proof with a BN254 wrapper is not a no-ECC path. A hash signature also does not remove a transport KEM assumption. Inspect what protects each effect or secret, including runtime delivery, historical ciphertext and bootstrap authority.

### [PDF page 455](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/36-post-quantum-security-and-cryptographic-continuity.md#page-455)

## Post-quantum assurance / inspect the complete trusted path

<sub>[PDF page 455](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=455) · section key `v53_crypto_figure`</sub>

One post-quantum signature cannot upgrade a path whose other necessary decisions still depend on excluded cryptography.

<a id="figure-36"></a>

**[View figure in the PDF](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=455)** · Figure 36. The selected assurance closes over account policy, authenticated session, application receipt, optional proof verification and actual settlement/finality. Independent precommitted recovery remains scoped to its owner; it is not a global intervention key.

**Text in the figure**

- Account policy / active epoch + independent recovery
- Stable anchor; exact suite and payload; every required signature Owner-visible recovery policy and replay fence
- Authenticated session
- KEM or qualified PSK KDF + authenticated encryption Certificates + nonce state
- Optional proof path
- Pinned relation and inputs Transcript + commitment Recursion + full verifier
- Relied-on peer state
- Credential/status evidence Validator and bridge trust Freshness + finality model
- Authorized effect / preserved rights and actual resources
- Admitted operation; durable holds; real settlement or explicit UNKNOWN Assurance follows every dependency that the chosen path relies on

| Advertised capability | Evidence required |
| --- | --- |
| PQ account authorization | Exact SLH/ML profile, canonical payload, active policy epoch, full component verification, replay handling and independent recovery. |
| Confidential authenticated transport | Qualified key establishment, peer authentication, KDF, key confirmation, authenticated encryption, nonce/restart rules and certificate/delegation chains. |
| PQ proof or bridge | Pinned relation, parameters, transcript and full verifier/wrapper/trust path, plus original-operation and finality assumptions. |
| End-to-end economic effect | Actual admitted rights, owner acknowledgements, funds/capacity and settlement resources. Cryptographic strength supplies no missing authority or liquidity. |

A limited-assurance external rail can still be described accurately under its own profile. It cannot be silently included inside a stronger end-to-end claim. None of these requirements forces P1 to deploy a custom ledger or proof aggregator.

### [PDF page 459](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/36-post-quantum-security-and-cryptographic-continuity.md#page-459)

## Private sessions / signatures do not create a shared secret

<sub>[PDF page 459](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=459) · section key `pq_crypto_sessions`</sub>

Session authentication, confidential key establishment and encrypted record protection are separate dependencies.

| Stage | Proposed complete contract |
| --- | --- |
| Authenticate endpoints | Bind both identities, authorized keys, roles, negotiated suite/capabilities and transcript. Scope the handshake to the intended tenant, branch and channel. |
| Establish secret material | For the selected /0.2 target, use a qualified Chapter 38 KEM profile or independently provisioned high-entropy PSK. The earlier /0.1 ML-KEM option remains explicit history; a signature supplies no shared secret. |
| Derive and confirm keys | Use a specified KDF over secret material and the authenticated transcript; derive directional encryption/MAC, confirmation and export keys with different labels. Reject failed decapsulation/confirmation. |
| Protect records | Pin a reviewed AEAD or a fully specified duplex channel construction, counters, associated context, limits, rekey and replay rules. HTTPS transport and application encryption require separate inventories. |

The /0.1 table allowed qualified ML-KEM, which adds its module-lattice assumption to confidentiality. The /0.2 selection changes that admission explicitly. Qualify the entire authenticated session, including recipient-key and code delivery; do not retrofit a ban into earlier history. \[[333](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-333)\]

**CRY-015:** a confidential session MUST have authenticated key establishment, KDF, confirmation and record protection with pinned parameters. **CRY-016:** no-ECC assurance MUST inventory TLS/QUIC, endpoint certificate chains, identity providers, proxies, HSM paths and recovery channels; a classical required dependency invalidates an end-to-end no-ECC claim.

**CRY-017:** implementations MUST prevent downgrade, cross-tenant transcript substitution and unknown-key-share acceptance, and declare forward-secrecy and compromise-recovery properties actually provided. Static KEM keys plus later compromise need explicit treatment; a ratchet name is not a proof.

**CRY-018:** a Keccak-duplex channel remains unqualified until its exact authenticated-encryption construction, nonce/state discipline, test vectors and analysis are given. An existing reviewed AEAD may be selected explicitly; the profile MUST NOT advertise a pure-Keccak transport it has not implemented.

### [PDF page 481](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/38-cryptanalytic-resilience-and-v5-4-migration.md#page-481)

## Signing policy / prefer a stateless agent authority

<sub>[PDF page 481](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=481) · section key `v54_signing_scope`</sub>

WWAA-CRYPTO-PQ/0.2 removes mandatory module-lattice signing from fresh agent admissions while retaining explicit compatibility and migration rules.

| Proposed path | Accepted meaning |
| --- | --- |
| Root and independent recovery | Retain the exact SLH-DSA profile, scoped recovery policy and protected key custody. No new global recovery issuer is introduced. |
| Fresh cloneable agent authority | Candidate default WWAA-SIG-SLH-256s/0.1: SLH-DSA-SHAKE-256s with the canonical WWAA action/transcript binding. Amortize authentication through qualified bounded sessions; do not substitute one-time signing keys in a VM image. |
| Fresh border admission | A prospectively accepted pure-SLH suite may replace the earlier AND suite for new operations. Existing required components remain binding until an authorized policy transition. |
| Optional stateful acceleration | WWAA-SIG-STATEFUL/0.1 is a separately qualified signer service with exclusive key/state ownership. Agents request signatures; they do not hold clonable one-time private material. |
| Alternative signature families | MAYO or CROSS may be evaluated as research profiles. A family name, benchmark or current submission status is not an interoperability or deployment approval. |

**SIG-001:** fresh admissions selecting the v5.4 signature target MUST declare the actual SLH-DSA parameter set, canonical payload, context, authority, account epoch and replay rules. **SIG-002:** cloneable agent runtimes MUST NOT own stateful one-time signing material under this target; a separately admitted service MUST expose its actual isolation and state guarantees.

**SIG-003:** session or batch amortization MUST retain per-action mandate, original-operation and resource checks. A valid channel cannot authorize arbitrary later actions. **SIG-004:** compatibility with ML-DSA or a former composite MUST be explicitly scoped; a parser MUST NOT infer that a changed document version has removed an accepted signature requirement.

This is a forward engineering choice, not a statement that an online ML-DSA deployment has been practically forged. The cryptanalytic evidence assessment remains separate from the owner's adopted suite policy. CRY authority, recovery and confidentiality requirements continue to apply.

### [PDF page 487](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/38-cryptanalytic-resilience-and-v5-4-migration.md#page-487)

## Confidential channels / establish the actual secret

<sub>[PDF page 487](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=487) · section key `v54_channel_scope`</sub>

Separate authentication, secret establishment, payload protection and transport. Each has a distinct dependency and failure time.

The proposed WWAA-CONFIDENTIAL-OBJECT/0.1 profile under WWAA-CRYPTO-PQ/0.2 makes the chosen KEM or provisioned secret explicit. Sensitive objects may receive an application envelope before crossing a browser, proxy, relay or settlement gateway. This does not establish that current TLS traffic is practically decryptable or that every browser negotiates the same group.

| Boundary | Required interpretation |
| --- | --- |
| Identity and authorization | An approved signature authenticates a key and transcript. Current policy still determines what its holder may disclose, request or settle. |
| Secret establishment | A KEM or independently provisioned high-entropy PSK supplies secret material. A public hash, signature, Merkle proof or MAC label does not establish private entropy between strangers. |
| Object protection | A qualified KDF and authenticated-encryption construction bind keys to the exact session/object context. KMAC alone is not an encryption scheme. |
| Transport and endpoints | TLS, proxies, client code, key discovery and updates retain their own trust requirements. Application encryption does not protect plaintext from its authorized endpoint or a compromised runtime. |

**CHN-001:** every confidential-channel claim MUST name the actual key-establishment suite, parameter set, key lifetime, authentication path, KDF and record protection. **CHN-002:** a profile requiring independence from cyclotomic module lattices MUST reject a solely ML-KEM-derived application secret; transport negotiation alone cannot satisfy that requirement.

**CHN-003:** retain TLS and validate its real negotiated group and certificate path; declare its scope separately from application protection. **CHN-004:** classify payload confidentiality lifetime, recording exposure and access to past ciphertexts before choosing migration urgency. Historical encryption risk and future signature-forgery risk are different questions.

RFC 10024 is a Proposed Standard published August 2026. Its X25519MLKEM768 group combines both shared secrets inside the TLS transcript/key schedule; its analysis cannot be transferred to an arbitrary WWAA combiner. The group is not a SHAKE-only or ECC-free construction. \[[364](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/references.md#ref-364)\]

### [PDF page 492](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/38-cryptanalytic-resilience-and-v5-4-migration.md#page-492)

## Migration / activate a qualified successor under its owner

<sub>[PDF page 492](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=492) · section key `v54_migration`</sub>

Treat a research advisory, a policy decision and a production cutover as different events.

| Stage | Required evidence and state |
| --- | --- |
| Observe | Archive the source, reviewed claim and exact applicability. Identify signatures, secrets, history, hardware or transport actually relying on it. Do not convert a warning into a global emergency key. |
| Prepare | Select the successor suites and independent recovery. Inventory device credentials, delivered clients, archives, external partners, pending operations and protected funds; define unsupported paths explicitly. |
| Qualify | Run the selected record, signing, channel and migration fixtures. Measure complete bytes, latency, key distribution, peak memory, invalid-input cost and recovery behavior on target systems. |
| Authorize | The actual account/service owner accepts a signed transition naming old/new policy roots, epoch, scope, activation condition, compatibility behavior and preserved obligations. Current valid authority or independent recovery supplies the authorization. |
| Activate | Fence superseded new-action authority; establish authenticated successor sessions; keep historical verifiers and exact old bytes. Apply the chosen policy to delayed packets and pending operations without duplicate effects. |
| Reconcile and retain | Resolve UNKNOWN outcomes under original operations. Keep warranties, earned claims, consent, care cover and incident evidence. Rollback changes the permitted future deployment only through accepted policy; it does not restore a compromised key. |

> **NO UNIVERSAL CONSTANTS-COLLAPSE TRIGGER**
>
> A decision uses the actual affected construction, attacker capabilities, data lifetime, implementation evidence and accepted risk policy. An asymptotic improvement alone supplies no agreed numeric emergency threshold or synchronized network-wide switch.

Deploy a bounded HIA workflow and one qualified peer path first. Plaintext confidentiality must be checked at client execution, enrollment, storage, relay and recipient boundaries; maintain real service access and recovery through failures.

### [PDF page 631](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-au-cryptographic-profiles-and-fixtures.md#page-631)

## Appendix AU.1 / cryptographic contract records

<sub>[PDF page 631](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=631) · section key `pq_crypto_records`</sub>

These sketches bind existing owners and canonical fields; they are not executable cryptographic code or an adopted DID method.

**ILLUSTRATIVE RECORDS / VERSIONED CANONICAL ENCODING REQUIRED**

```
crypto_suite = {suite_id, version, threat_scope, assurance_class,
  hash_profiles, signature_profiles, kem_kdf_aead_profiles,
  proof_profile_digest, no_ecc_dependency_inventory_digest,
  canonical_encoding_digest, status_policy_digest, resource_limits}
auth_context = {protocol_id, profile_version, suite_id,
  execution_domain_digest, account_id, policy_epoch, authority_id,
  purpose, audience, original_operation_id, nonce,
  validity_and_fence, keyset_commitment, typed_payload_digest}
account_policy_state = {stable_account_anchor, policy_epoch,
  active_policy_root, predecessor_update_digest, recovery_policy_digest,
  accepted_suite_status_policy, unresolved_effects_digest}
session_state = {session_id, incarnation_id, tenant_id, peer_ids,
  role_and_direction, suite_id, authenticated_transcript_digest,
  key_epoch, send_receive_counters, limits, original_mandate_digest}
proof_profile = {profile_id, statement_schema_digest, relation_digest,
  verifier_code_digest, public_input_encoding, transcript_profile,
  field_and_iop_parameters, recursion_dependency_digest,
  classical_quantum_soundness_basis, zero_knowledge_basis, limits}
suite_status_event = {issuer_id, scope, sequence, suite_id, purpose,
  evidence_digest, effective_condition, issued_at, expires_at,
  predecessor_event_digest, authorized_signature_profile}
recovery_intent = {original_operation_id, stable_account_anchor,
  expected_policy_epoch, successor_policy_root, accepted_status_digest,
  recovery_predicate_commitment, preserved_obligations_digest}
# Later owner ACKs bind prior intents; do not create cyclic digests.
# Recovery/rotation does not allocate funds or settle UNKNOWN payments.
```

Define every identifier's namespace, bounded integer or byte representation, null/absent semantics and verification purpose. Reuse the existing FORK-GUARD execution-domain object and VOUCH original-operation identities; do not create a parallel money or authority ledger.

Status statements are evidence from an authorized issuer; each affected owner applies its accepted policy. A valid signature, MAC or proof cannot confer a permission missing from that policy. Never place live secrets, private signing material or reusable seed preimages in these public records.

### [PDF page 632](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-au-cryptographic-profiles-and-fixtures.md#page-632)

## Appendix AU.2 / suite and channel fixtures

<sub>[PDF page 632](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=632) · section key `pq_crypto_fixtures_a`</sub>

Each fixture needs reproducible inputs, a pinned implementation and an observed result before it can qualify a deployment.

| Fixture | Required outcome |
| --- | --- |
| CRY-T01 / hidden curve path | Advertise a no-ECC proof but add a KZG commitment, BN254 wrapper, BLS checkpoint, curve credential or classical-only certificate dependency. Reject the stronger assurance claim or mark the explicitly accepted mixed path. CRY-001–003,022,038. |
| CRY-T02 / hash confusion | Swap Keccak-256/SHA3-256, SHAKE output lengths, tree roles or variable-length encodings. Reject mismatched typed digests; old term identifiers remain unchanged. CRY-004–007. |
| CRY-T03 / signature bounds | Exercise the selected SLH/ML parameter sets, pure/prehash modes and malformed lengths. Enforce key/signature sizes before expensive verification and return bounded typed failures. CRY-009–011. |
| CRY-T04 / AND downgrade | Omit or swap one component, reuse a signature with a different keyset, branch, payload, operation or policy epoch. Every variant fails; no availability fallback changes AND to OR. CRY-012–014. |
| CRY-T05 / snapshot signer | Clone an agent carrying a stateful signing key. Profile admission refuses that authority; a stateless replacement does not duplicate mandate or money budgets. CRY-008,019. |
| CRY-T06 / false key exchange | Attempt to derive confidentiality from a public signed transcript with no secret-establishment step. Reject session establishment; require qualified KEM/PSK, KDF and key confirmation. CRY-015–018. |
| CRY-T07 / rollback channel | Restore old counters/keys, fork two workers, or cross tenant and direction contexts. Reject replay/nonce-state reuse or require fresh incarnation; do not reset business operation IDs. CRY-017–019,021. |
| CRY-T08 / MAC authorship | Either channel participant generates a valid MAC and a proof that it verifies. Do not export this as unique third-party authorship; require the specified independent authentication relation. CRY-020. |

Retain minimal failing vectors without sensitive user payloads. Measure invalid-input resource costs and repeated-attempt behavior, not only correctness for honest signatures. Signature and protocol conformance are distinct from side-channel and supply-chain review.

### [PDF page 633](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/appendix-au-cryptographic-profiles-and-fixtures.md#page-633)

## Appendix AU.3 / proof, ordering and migration fixtures

<sub>[PDF page 633](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/wwaa-master-specification-v5.6.pdf#page=633) · section key `pq_crypto_fixtures_b`</sub>

Cross-owner recovery and preserved obligations are part of cryptographic acceptance, not cleanup after successful verification.

| Fixture | Required outcome |
| --- | --- |
| CRY-T09 / proof omission | Remove a public input, model digest, source authority, transcript domain, recursion check or quantum-soundness premise. Reject the affected guarantee; proof validity cannot establish omitted facts. CRY-022–025. |
| CRY-T10 / policy rollback | Present a valid leaf under an old policy, rotate root without expected epoch, or turn a new root into a second account balance. Reject stale authority and preserve stable identity/history. CRY-026–028. |
| CRY-T11 / sealed-order failure | Release early, withhold keys, alter a ciphertext/order after commitment, or lose the scheduling ACK. Apply explicit finality, liveness and fee rules without duplicate execution. CRY-029–031. |
| CRY-T12 / forged sunset | An unrelated ORIGIN issuer or compromised operational key attempts a global ROTATE_AUTH disablement or replacement. Reject missing precommitted status/recovery authority. CRY-032–035. |
| CRY-T13 / partitioned recovery | Delay status propagation or lose an owner ACK after rotation. Preserve current epoch/fences and pending effects; do not claim instantaneous universal deprecation or retry as a fresh operation. CRY-033–034. |
| CRY-T14 / seed disclosure | Offer a low-entropy seed, reused public preimage, unavailable ZK verifier or seed-derived factors claimed independent. Refuse the unsupported recovery path without exposing the secret or dropping a required factor. CRY-035. |
| CRY-T15 / legacy provenance | Rehash an old receipt after its signature scheme is compromised, or migrate an escrow with pending claims. Preserve the original assurance/time basis and obligations; do not manufacture past authenticity or release cover. CRY-036–038. |
| CRY-T16 / false certification | Supply Lean stubs, AI-generated tests, a laboratory compression ratio or an incomplete dependency inventory as production evidence. Report exact proof/test gaps and measured resource limits. CRY-039–040. |

Run these alongside existing authority, partition, IBC, CARE, PER and SPINE-ATTEST fixtures. Every accepted state change still needs its actual owner; a test of byte-level verification is not a test of money conservation, physical control or care availability.
