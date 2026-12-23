# A replacement booking after a lost acknowledgement

The WWAA 5.6.2 SDK includes a local reference implementation of published v5.6 [WWAP-COMMERCE-CLOSE/1.0](spec/v5.6/10-commerce-closure.md), plus experimental opt-in receiver checks for proposed CORE-102. It covers a **single exclusive purchase slice**, priced in one asset, using separate durable SQLite journals for the broker and participating owners. It runs locally. Enabling this module changes no existing payment rail.

A guest with 10 units reserves 8 at host A. The connection drops. The order, inventory and payment owners report no matching entry. The guest still has **2 available**, even after the quote deadline. The original request may be travelling or an effect may have committed just before expiry.

| Later evidence for A | Remaining budget | May the guest choose host B? |
| --- | --- | --- |
| The order owner refuses future execution. The payment owner is silent. | 2 | No. Ask for payment status and keep the hold. |
| Every required owner seals its child list and durably fences the unused instruction. | 10 | Yes, after fresh admission. Reserving 7 leaves 3. |
| A confirmed the stay. All owners report final effects. | 2 | No. Any cancellation requires an actual remedy. |
| A charged 8. Its authorized reversal refunds 6 and retains 2. All other effects close. | 8 under a net limit, 2 under a gross limit | A 7-unit replacement fits only the net policy. |
| A later produces credible evidence inconsistent with its fence. | The disputed ceiling is reserved again. | Suspend automation for that choice and review both records. No new charge is posted. |

## Wire up the local authority

Use [the module](wwaa_core/commerce.py) with [these executable examples](tests/test_commerce.py). Keep every client of a given budget on one authoritative journal. Retain the old `Broker` for its original single-provider accounting. Do not give both brokers the same spendable allocation.

1. Build a `Purchase` with the principal, exact `Intent`, quote digest, acceptance and retry deadlines, asset, slice and an immutable tuple of `Owner` records. The amount is the all-in mandate ceiling in integer units. Include every execution alias and child that can create an effect. Use one payment owner and at least one order and inventory owner. Additional predeclared dependencies use `OTHER`. Reuse a stable owner key across alternate routes to the same effect.
2. Create `ClosureBroker(path, root, signer, verify, writer)`. The signer receives domain-separated canonical bytes and returns a signature string. The verifier receives the expected issuer, bytes and signature. It must enforce the pinned issuer's authority and allowed suite. Hold the writer lease through each transaction. Select a private choice ID identifying the underlying need across hosts. Scope slices only when the terms permit independent replacement.
3. Call `reserve(plan, choice, mandate, now, review_at=...)` before dispatch. Only a fresh reservation enables a first send. `execute(op, mandate, now)` persists possible delivery and the signed instruction before handing it to transport. A lost reply leaves `UNKNOWN`. A deliberate execution retry uses `retry=True` under continuing authorization and the original operation. Querying status never calls execute.
4. Each `OwnerJournal` verifies the command and serializes it against its slot. Put local room or ledger updates in the optional `apply(db, purchase, kind, refund)` hook on the **same SQLite connection**. The hook must check local eligibility and remedy terms and never contact a remote provider inside the transaction. Return `False` or raise to veto and roll back. The hook cannot begin, commit or roll back the transaction itself. `executescript` commits first and is refused too. If SQLite rolls back by itself, for example on `INSERT OR ROLLBACK`, the attempt is refused as well. Savepoints are allowed. A `None` return remains successful for legacy write-only hooks. For verified local changes, enroll the owner in [strict effect checks](#strict-local-effect-checks). Without a hook the journal models only the owner's decision. Protect status reads at the transport boundary. No caller may submit receipts as commands.
5. On withdrawal call `close(op, close_id, authorize)`. The callback checks independent authority for this action. Deliver the signed command to all owners. A prior booking remains an effect. A separately authorized `close(op, remedy_id, authorize, refund=6)` requests reversal of an existing effect. A payment refund must match that command. Lost responses are recoverable through owner status and replay of the same command ID. Replaying EXECUTE returns its original historical receipt even after REVERSE; query owner status for the current reversed disposition.
6. Pass each complete package to `receive(op, package)`. Each package carries a signed receipt and the evidence committed by it. The broker independently checks identities, scope, action, owner manifest, epochs, child bindings, evidence and version history. It records at most one budget adjustment. Check `status(op, now)` for per-owner observations, missing evidence, next poll, exposure, review route and coverage. Route overdue cases to the named reviewer. Timers grant no release.
7. To reserve B, reuse the same choice and slice and pass `predecessor=A.op`, its exact `generation`, and `remaining_need=confirm_still_needed`. The callback receives both plans. Check continued capability of every adapter in that decision. The transaction rechecks all prior closures and accounting, B's mandate and budget, advances the generation and creates B's outbox entry. Two clients cannot both commit the same generation, even for a free stay.
8. For **every successor handoff**, including retries, call `execute(B.op, mandate, now, remaining_need=confirm_still_needed)`. This is required on SDK 5.6.1 and later even for a successor already reserved by a v5.6 client. The callback can run several times inside a writer transaction. Keep it local, repeatable and free of side effects. Return true only while the need, authority and capability checks are current. Hold external permissions through commit. Missing confirmation withholds the instruction. A failed handoff may already have marked possible delivery. Query status and recover the same operation.

The adapter retains the original profile and accepted plan. For an older operation keep its original terms, slot identities, barriers, issuer verification and evidence. If current authority or the old profile cannot be established, continue recovery and withhold dependent execution. A contradictory authenticated receipt can suspend several generations of one choice. The broker retains every scoped observation, restores the disputed exposure and counts any outstanding successor separately. Review any instruction already delivered to a provider. A local freeze cannot retract it.

### Strict local effect checks

The experimental opt-in `OwnerJournal(..., apply=write, read_effect=read)` adapter checks an
observable business transition in the owner's SQLite transaction. This is one
local implementation of receiver-side evidence for proposed CORE-102 and is not
part of published v5.6. It adds no fields to commands or
receipts and grants no authority to dispatch downstream.

1. Implement `read(db, purchase, owner)` independently of the writer. Query
   authoritative business rows on the supplied connection by the relevant
   scoped key. Return the SDK's `LOCAL_ABSENT` sentinel only for established
   absence. Check outstanding executable jobs and obligations before claiming
   non-use. Otherwise project a `LocalEffect(action_cid, owner_key, kind,
   asset, amount, refund)` from the actual records. Require the correct
   cardinality and raise on ambiguous, unreadable or inconsistent state.
   A missing return cannot prove absence. The adapter requires an authorized
   business column read on each observation. Only the application can establish
   that it queried every relevant record and interpreted them correctly.
   Application tests may call `probe_reader(reader, db, purchase, owner, mutate)`
   on a connection the application opened. The helper changes business rows
   inside a savepoint, requires the reader to notice, and then restores the
   rows. It does not prove that every relevant record was queried or
   interpreted correctly.
2. Implement `write(db, purchase, kind, refund)` with the eligibility and
   remedy checks above. Return exactly `True` after the local changes succeed.
   An exception or any other return, including `None`, aborts the transition.
3. The journal compares the reader's answer with the expected projection,
   requires some change on this connection for a new execution or reversal and
   compares the answer again after staging its slot and command. It does not
   read the business rows itself. A new unused fence requires affirmative absence before
   and after staging, without calling the business writer. Failure rolls back
   application and journal together before a signed result can be issued.

| Operation | Before | After |
| --- | --- | --- |
| EXECUTE in time | LOCAL_ABSENT | EXECUTE, zero refund |
| CLOSE or expired EXECUTE on an empty slot | LOCAL_ABSENT | LOCAL_ABSENT |
| REVERSE | Matching EXECUTE, zero refund | REVERSE, exact owner refund |

Effect projections bind the purchase digest `purchase.cid` (including principal,
operation, terms and owner set), owner key, asset and original purchase amount
in integer units. Only PAYMENT uses the authorized refund. Every other owner
observes zero. A reversal needs a durable remedy record. Deleting all evidence
cannot establish that a remedy succeeded.

Use trusted, synchronous application code. Create business tables in the
main database before use. The reader may select business rows and the writer
may perform local DML. The SQL hooks exclude transaction control, schema
changes and tables with the `commerce_` or `sqlite_` prefix. They cannot
isolate hostile Python, validate a dishonest reader, detect every unrelated side
effect or prove what a remote service did. An executable queue entry may itself
require authority. Enqueue success never proves downstream execution.

Enrollment persists per issuer, role and owner key in this database, including
through epoch changes. Updated writers lacking either callback cannot create
new effects or new unused fences for that enrollment. Status and historical
results remain available under their original authority. Replaying an old receipt adds
no evidence about legacy writes. During migration, fence old binaries and
alternate writers, reconcile legacy results, and re-establish enrollment after
restore before resuming. A legacy binary or earlier snapshot cannot enforce
the enrollment. See the [strict adapter tests](tests/test_commerce_effects.py).

### Standing check by the journal

This experimental opt-in check implements local standing enforcement for proposed
CORE-102 and is not part of published v5.6. Strict effect checks compare rows.
They do not ask whether the effect was allowed. A writer that ignores a closed room, books it and returns `True`
still receives a valid signed `EFFECT_FINAL`. Pass `read_standing` as well and
the journal asks before the writer runs.

```python
def read_standing(db, purchase, kind):       # kind is "EXECUTE" or "REVERSE"
    row = db.execute("SELECT state FROM room WHERE id=?", (room_id,)).fetchone()
    if row is None:
        return "UNRESOLVED"
    return "PRESERVED" if row["state"] == "OPEN" else "DEFEATED"
```

The three answers are those of the proposed Temporal Standing rule. Only
`PRESERVED` lets the writer run. Any other answer refuses, writes nothing and
signs nothing, so the same command can be tried again later. The check runs
inside the open write transaction, before the writer changes the rows it
depends on. It must read at least one business row. A fence and a lookup of an
earlier result need no standing check. Enrollment persists in the same way as
for strict effects. A condition that another owner controls needs evidence that
stays valid through the commit. Answer `UNRESOLVED` without it. See the
[standing adapter tests](tests/test_commerce_standing.py).

### What a verified receipt shows

| Question | Answered by | Still open |
| --- | --- | --- |
| Who made the statement? | Signature and pinned issuer | Whether the statement is true |
| Is it about this purchase and owner? | Bound digest, role, key and epoch | Whether the owner has other paths to the same effect |
| Was the effect allowed when it happened? | `read_standing`, on this owner's rows | Whether the application asks the right question of the right rows |
| Did the local rows change as stated? | `read_effect`, before and after | A reader that shares the writer's mistake. Rows it does not look at |
| Did the outside world change? | Nothing in this adapter | Observe the final receiver itself |

A receipt does not say which of these checks its issuer had installed. A buyer
who depends on one of them must agree on other evidence, such as an
independent observation of the final receiver.

### Delegated limits

A `Mandate` names the principal and one delegate. It has no link to a delegate
in between. The broker enforces the limit of its root mandate and of the
delegate who asks. If a manager with a limit of 6 passes authority on to two
workers with 4 each, this broker sees two valid delegates and admits 8. Give
the manager a budget journal of their own with their mandate as its root, or
hand out parts that add up to no more than 6. Withdraw the workers' mandates
when the manager's authority ends.

### Operational boundaries

- **Signing.** For this native evidence format use UTF-8 canonical JSON without the signature. Prefix receipts with the ASCII profile name and one zero byte. For commands append `/COMMAND` before the zero byte. Use the SDK signer or another accepted signer through callbacks. Test keys are disposable. The [public schema](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/conformance/receipts/receipt.schema.json) checks shape. A different adapter's evidence requires its own verifier.
- **Durability.** Use real filesystem paths and protect the databases, sidecars and backups. The implementation retains barriers indefinitely. A lease service independent of restorable storage must reject old writers and reconcile every outstanding delegation before a replica resumes. Dynamic, unplanned children force review. Support for distributed lease issuance, external queues, issuer transitions and real rail finality must come from the deployment.
- **Funding.** Default examples use fixed test units. For indexed balances supply both a trusted `verify_funding(purchase, coverage)` and a monotone `funding_clock()` returning a timestamp and Q64.64 index. Use the same seconds scale for recovery deadlines. Lock real lots externally before admission. The broker checks the declared principal and lien floors, tracks lot exclusivity within its journal and preserves the unused credit supplied by the adapter. Schedule `check_horizon` even during outages. Late evidence also triggers a check. A breach blocks release pending supervised repair. No account mints credits, extends a guarantee or moves external funds here.
- **Portability.** Keep encrypted `export` bundles and keys separate. A new client uses `resume` with the current authority. Invalid or stale snapshots leave that importer read-only, and so does a different review channel or polling interval. A bundle from an earlier SDK does not name them: export again. This checks a handoff against a current journal. Restoring a lost authority, rotating credentials and moving funds to another jurisdiction require their own procedures.
- **Downgrade.** If an owner cannot enforce durable refusal or verify its role, retain original operations and continue status checks. Disable automated substitution for that path. A signed absence, a timeout and a bare provider rejection do not collectively supply a closure certificate.

## Acceptance coverage

Run `python -B -m pytest -p no:cacheprovider -v tests/test_commerce*.py` after installing the SDK test dependencies. The first sixteen cases match [Chapter 40, pages 744–745](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-744). [CLS-T17](tests/test_commerce_t17.py) exercises their composition. The [audit](COMMERCE-AUDIT.md) documents the baseline and defect reproducers.

| ID | What the local test exercises |
| --- | --- |
| CLS-T01 | Delay a first delivery past a signed pending report and an enforced close. |
| CLS-T02 | Recover an effect committed before expiry despite a late reply. |
| CLS-T03 | Exercise both serialization orders and failures on both sides of commit. |
| CLS-T04 | Separate lookup, authorized retry and already-issued work after withdrawal. |
| CLS-T05 | Refuse a changed listing on a scoped key and deny late execution retry. |
| CLS-T06 | Withhold inventory, a child and a payment alias. Detect unexpected delegation. |
| CLS-T07 | Deny a stale writer, restore the current barrier and process an offline request. |
| CLS-T08 | Restart after lost closure replies and apply one release. |
| CLS-T09 | Race capture and void in both orders against one payment identity. |
| CLS-T10 | Reorder and duplicate the 8/6/2 remedy under gross and net limits. |
| CLS-T11 | Compete across two broker clients, including zero price, loss of writer and lost need. |
| CLS-T12 | Change scoped bindings and reject unsupported issuers and signatures. |
| CLS-T13 | Fail closed on damaged and stale transfers before a current handoff. |
| CLS-T14 | Retain conflicting signed evidence and suspend the affected choice. |
| CLS-T15 | Preserve indexed claims, exclusive lien and unused credit with and without a prior poll. |
| CLS-T16 | Keep a silent owner's exposure visible, route to review and schedule another check. |
| CLS-T17-A | Void A at its original payment slot, withhold the evidence, race B and C after release, then deliver A's delayed capture. |
| CLS-T17-B | Capture first. Deny paid and free substitutes through a pending refund, then allow one claim. |
| CLS-T17-C | Overlap both claims with the first decisive evidence. Force all six journal orders and check a stale read against a competing generation. |
| CLS-T17-D | Replay aliases, the original charge and later reversal. Count actual payment postings. |
| CLS-T17-E | Retain an authenticated conflicting charge before admission, around dispatch and after another generation. Recheck unaffected choices. |
| CLS-T17-F | Retain exposure for a live order after a partial refund. Verify 8 charged, 6 refunded, 2 retained under net and gross limits. |
| CLS-T17-G | Require an offline child's fence. Refuse a stale snapshot and an old writer through transfer. |
| CLS-T17-H | Interrupt both sides of owner, evidence, generation, outbox and signing commits. Reopen the databases and retry after losing a delivery acknowledgement. |
| CLS-T17-I | Withhold payment evidence beyond every deadline, route review and resume only on a confirmed decision. |

These cases exercise the local state machine. Repeat them against each integrated owner, its durable store, actual dispatch paths, funding source and failover service before enabling automatic replacement for that deployment.

### Reproducing a concurrent result

[The fixture](tests/commerce_schedule.py) runs four workers. Capture X and void V compete on one payment database. Independent broker clients B and C enter reservation before the decisive receipt R can commit. R is the signed void or final reversal after a capture. B and C target the same generation. The broker starts with 100 units, A reserves 8 and each rival asks for 7 or 0. One operator or three operators sign the room, inventory and payment facts. Each role has its own file and a transactional business table. Barriers and waits run outside the database locks. The observed order comes from entering the SQLite write transaction and checking its contents. A refused transaction has no committed changes.

The [recorded 100 schedules](evidence/commerce-t17.json) include launch order, observed writer order, both first attempts, whether a retry was needed, final winner and duration. Each observation identifies the worker, A's status, the visible generation and the transaction outcome. The seed reproduces launches and parameters. Operating system scheduling can change actual outcomes. To replay an observed serialization, select its transaction order, first payment decision, price and operator configuration. For example, the following runs a capture with R before both paid claims under one operator.

```sh
python -B -m pytest -p no:cacheprovider -v \
  'tests/test_commerce_t17.py::test_CLS_T17_concurrent_payment_finality_and_successor_admission[RBC-capture-paid-single]'
```

Run a longer sample locally with the same test as the extended CI job.

```sh
WWAA_CLS_T17_RUNS=10000 WWAA_CLS_T17_SEED=561017 \
  WWAA_CLS_T17_REPORT=commerce-extended.json \
  python -B -m pytest -p no:cacheprovider -vs \
  tests/test_commerce_t17.py::test_CLS_T17_combined_stress
```

The [staged SDK workflow](ci/commerce.yml) is inactive pending workflow authorization. An authorized maintainer can activate it with `git mv ci/commerce.yml .github/workflows/commerce.yml` after creating the directory. Once active, it builds the pinned native library and runs the full suite, including all forced orders and 100 combined schedules, for pull requests, hardening and main branch pushes, version tags and published releases. The Sunday 03:17 UTC schedule and manual workflow also run at least 10,000 combined schedules. Choose the workflow in Actions and set the `runs` and `seed` inputs. Download the `commerce-routine` or `commerce-extended` artifact for JSON observations, including any failing index and partial trace. A green local run alone does not qualify a production rail.
## Upgrading a local journal

Quiesce writers and transports before cutover. Keep a consistent backup including any live SQLite journal. A nonempty pre-upgrade journal requires the current writer lease on first open. Provide verifiers for its original accepted terms. The broker checks released amounts against signed commands, all owner histories and the original adjustment. A failed check puts the choice in review and restores the disputed ceiling to exposure. This can produce a negative balance. Previously signed instructions, observations, credits and successors remain in the journal. An export made before the review no longer matches. Reconcile at the authority and export again. Every later opening also looks for released choices whose final reason nobody agreed on, because earlier SDK versions accepted them. The current writer puts them in review. A client without the lease does it with its first write.

The current writer records `review_channel` and `poll_seconds` when it first opens the journal. Pass the values that the parties agreed on. A later opening with other values is refused (CLS-022). Make exports from an earlier SDK version again.

The local schema adds a format marker and guarded writes. Existing binaries lacking the registered SQLite writer function cannot write through the upgraded broker tables. Use a trusted application-owned SQLite database. A raw database writer, a detached old copy or an already dispatched instruction remains outside this fence. Drain legacy processes, exclude old leases at every effect owner and reconcile outstanding commands. Never roll back by replaying an old copy against a live owner. Preserve the current writer in recovery mode if a peer is downgraded.

For a fixed-unit deployment pass a trusted `decision_clock` callback returning monotone integer seconds on the same scale as mandate expiry. Indexed deployments also sample the existing funding clock. A live decision clock is bound to the journal policy. Keep it configured on reopen. Historical fixed-time fixtures retain the supplied `now` and assume its validity through the entire transaction. The broker resamples before reservation and dispatch, including after signing. It cannot fence the time between commit and final remote effect. The owner still enforces the accepted operation window. An issued command can remain executable after a funding incident. Preserve exposure and reconcile that command.

A failed funding check during scheduled horizon review or attempted dispatch latches a stop in the journal. A later good sample cannot clear it. Status lookup is observational. Continue running the scheduled check and use supervised reconciliation. A final receipt whose reason is neither the native one nor listed in `agreed_reasons` is kept, and the choice goes to review (CLS-028). Name there only reasons that all parties agreed on. An unfamiliar reason on a pending receipt changes nothing. Reason text never decides alone. The typed proof, owner scope and command binding control release. An authenticated observation arriving while old evidence cannot be verified remains recorded and stops the affected choice for review.

The in-memory single-provider broker keeps the first authenticated result for each final outcome until process exit. Opposing results return `review` and restore exposure. Use `observations(operation_id)` to retrieve the original canonical statements and signatures. No restart continuity is implied for this helper.
