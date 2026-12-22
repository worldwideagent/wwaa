# Composing payment finality and replacement

## Baseline before repairs

Public SDK commit `eb05b1b` on the v5.6.1 hardening branch ships the
`WWAP-COMMERCE-CLOSE/1.0` receipt profile. This review uses Chapter 40,
CORE-95–100, DEC-215–226 and CLS-001–030. The initial macOS Python 3.12
run found no configured native library (89 passed, three failures, eight
setup errors). Pointing `OQS_INSTALL_PATH` at the existing native install
and `WWAA_LIBOQS_PATH` at its liboqs 0.16.0 dylib made the unmodified
`python -B -m pytest -p no:cacheprovider` suite pass all 100 tests in
12.65 seconds, including 30 commerce cases. No dependency check was skipped.

| Required property | Baseline path and evidence | Composition check to add |
| --- | --- | --- |
| Original authority and observation, CLS-001–006 | `ClosureBroker.reserve` writes a purchase and outbox. `execute` marks possible delivery before signing. `status` and `OwnerJournal.status` only read. T01–05 isolate these paths. | Recheck need, budget, rights, writer and funding at the final handoff. Exercise loss of a grant across the two transactions. |
| Owner finality, CLS-007–012 | `OwnerJournal.process` serializes one issuer, principal, role and original owner key. The effect callback runs inside the same transaction. Registration and the stored barrier use that key. T03, T05–09 test separate races. | Compete a delayed capture with closure during successor admission. Use independent file-backed owners, aliases converging on the same identity and a stale writer. |
| Payment and remedies, CLS-013–015 | `statement`, `validate`, `receive`, `_latest`, `_closed` and `adjustments` handle signed owner facts, gross/net ceilings, final releases and refunds. T09–10 exercise both rail orders and partial reversals. | Check actual postings, receipt permutations, signed contradictions, late reversals, continuing exposure, unpaid and zero-price alternatives. |
| Exclusive replacement, CLS-016–018 | `BEGIN IMMEDIATE` and a unique choice/generation serialize B and C in T11, after closure has already arrived. `Mandate.is_subset_of`, `Broker.decide` and `_check_budget` constrain admission. | Force the last payment receipt to overlap both rival claims, record actual commit order, start a second generation and recheck authority immediately before dispatch. |
| Transfer and review, CLS-019–024 | `export` and `resume` compare encrypted snapshots to one live journal. The writer callback supplies an independent lease. T13–16 preserve disputed claims and expose missing owners. | Check outstanding offline authority, late conflicts across generations, expiry on receipt, and crash/reopen at each durable boundary. |
| Evidence, CLS-025–030 | `Purchase.bindings`, `validate` and pinned issuer callbacks bind the original action and plan. T12 checks mutated bindings. The receipt proof identifies one asset and a sealed child inventory. | Reject reliance on unauthenticated or unissued commands, incomplete sealed roles, unresolved remedies or incompatible evidence order. |

The older in-memory `Broker.reconcile` accepts a provider's exact outcome for
its own operation, intent and provider under the caller's verifier. It has
no remit to clear another owner's exposure. The commerce path uses only its
mandate admission decision. The CLI's offline specification guide is
informational. It does not issue checkout commands. `vouch.live_value`
computes integer funding floors. Local test units never move a VOUCH account.
The adapter depends on trusted time, issuer assignments, transactional local
effects, independently enforceable writer leases and the caller's funding
and offline-rights checks. It cannot coordinate arbitrary external rails.

## Defect traces before implementation

Running `python -B -m pytest -p no:cacheprovider -q --tb=short tests/test_commerce_composition.py`
against the original implementation produced seven failures in 2.34 seconds.
The test file is the executable reproducer. Each trace uses a fresh directory,
an eight-unit purchase and disposable Ed25519 identities.

| Sequence | Observed before repairs | Required result |
| --- | --- | --- |
| Execute all roles, request six back | ORDER, INVENTORY and PAYMENT callbacks each received six | Only PAYMENT handles money |
| Revoke owner lease in transactional payment hook | Owner published a final decision | Roll back both the effect and its record |
| Revoke writer during the successor need check | B claimed the generation | C can claim after authority returns |
| Close A, admit B, restart without a current need check | Client obtained executable B | Withhold dependent dispatch |
| Withdraw funding between the execution outbox and signing | Original command was signed | Keep exposure and withhold the command |
| Signer offline, three owners refer to the unsigned close outbox entry | RELEASED | Keep the claim under review |
| After release, payment owner signs a reversal citing an unknown remedy | Receipt rejected before retention | Keep both accounts of the event and hold the disputed ceiling |

## Verification after repair

The original seven [witnesses](tests/test_commerce_composition.py) were
committed in `4e7b931`, before the SDK repair in `0df1fc4`. They all pass
with that repair. The existing 30 Chapter 40 cases also pass. Neither the
signed schema nor an accepted purchase changes. A successor caller must now
supply fresh need confirmation at execution. A lost owner or broker lease
rolls the transaction back. The broker verifies command issuance and
revalidates the closure evidence and credited amount of each consumed
generation before another commitment and its dispatch.

The additional 89 collected CLS-T17 cases passed in three local runs.
Forty-eight forced combinations and one stress test passed in 65.61 s.
The other A–G cases passed in 10.92 s and the recovery, authority and
negative controls passed in 9.75 s. These are separate pytest measurements.

The [stress record](evidence/commerce-t17.json) covers 100 fresh file-backed
histories in 40.977 s, seed 561017. Capture won 52 times, void 48. B won
47 and C won 53. In 35 histories both initial claims were refused before
R and a second race admitted one successor. All six broker orders occurred.
The [replay instructions](COMMERCE.md#reproducing-a-concurrent-result)
explain the event labels, failure traces and longer CI job.

The oracle reads raw business postings, evidence, purchase states, spending,
generation, adjustment, outbox and signature records independently of the
broker's eligibility decision. Fixture-only negative controls remove required
evidence, duplicate credits, change spending, reuse generations, add another
winner, issue an unauthorized command or remove an outbox entry on a copy.
Each invalid projection fails the oracle. Commit interruptions use exceptions
around real database transactions, aborting SQLite triggers and reopened
connections. These checks do not simulate media loss, a power failure, a
malicious database administrator or a network partition between authorities.
The longer 10,000-schedule workflow is configurable. This local record
covers only the 100-schedule sample.
