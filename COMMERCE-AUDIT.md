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
