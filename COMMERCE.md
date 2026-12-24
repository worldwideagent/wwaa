# A replacement booking after a lost acknowledgement

The WWAA 5.6 SDK includes a reference implementation of [WWAP-COMMERCE-CLOSE/1.0](spec/v5.6/10-commerce-closure.md). It covers a **single exclusive purchase slice**, priced in one asset, using separate durable SQLite journals for the broker and participating owners. It runs locally. Enabling this module changes no existing payment rail.

**This module decides and records. Without a hook it moves no money, and it never delivers an answer or a room key.** `SETTLED` means that every owner signed a final statement about its own part. To move credits, give the payment owner an `apply` hook that posts to a ledger in the same SQLite file and transaction as its journal. Deliver the result yourself, and store it before the receipt is signed.

A guest with 10 units reserves 8 at host A. The connection drops. The order, inventory and payment owners report no matching entry. The guest still has **2 available**, even after the quote deadline. The original request may be travelling or an effect may have committed just before expiry.

| Later evidence for A | Remaining budget | May the guest choose host B? |
| --- | --- | --- |
| The order owner refuses future execution. The payment owner is silent. | 2 | No. Ask for payment status and keep the hold. |
| Every required owner seals its child list and durably fences the unused instruction. | 10 | Yes, after fresh admission. Reserving 7 leaves 3. |
| A confirmed the stay. All owners report final effects. | 2 | No. Any cancellation requires an actual remedy. |
| A charged 8. Its authorized reversal refunds 6 and retains 2. All other effects close. | 8 under a net limit, 2 under a gross limit | A 7-unit replacement fits only the net policy. |
| A later produces credible evidence inconsistent with its fence. | The disputed ceiling is reserved again. | Suspend automation for that choice and review both records. No new charge is posted. |

## A first purchase

This runs as it is. It uses disposable keys and test units.

```python
import tempfile
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wwaa_core.broker import Intent
from wwaa_core.canonical import b64, unb64
from wwaa_core.commerce import PROFILE, ClosureBroker, Owner, OwnerJournal, Purchase
from wwaa_core.mandate import Mandate

ROLES = ("ORDER", "INVENTORY", "PAYMENT")
folder = Path(tempfile.mkdtemp())
keys = {name: Ed25519PrivateKey.generate() for name in ("guest", *ROLES)}


def clock():
    return int(time.time())


def signer(name):
    return lambda message: b64(keys[name].sign(message))


def verify(name, message, signature):
    try:
        keys[name].public_key().verify(unb64(signature, 64), message)
    except (KeyError, ValueError, InvalidSignature):
        return False
    return True


def authorities(provider, owner, asset):
    """Your list of issuers that may decide for this seller. None means unknown."""
    if provider == "hotel" and owner.issuer == owner.role and asset == "TEST":
        return {"profile": PROFILE, "role": owner.role}
    return None


def plan(price):
    intent = Intent.new("book", "hotel", price, "terms", "one night")
    owners = tuple(Owner(r, r, f"{intent.operation_id}-{r}") for r in ROLES)
    now = clock()
    return Purchase("guest", intent, "quote-1", owners, now + 600, now + 500)


def seller(owner):
    path = folder / f"{owner.role}.db"
    return OwnerJournal(
        path, owner, signer(owner.issuer), verify, lambda _: True, clock=clock
    )


root = Mandate("guest", "desk", {"book"}, {"hotel"}, set(), 10, clock() + 3600)
broker = ClosureBroker(
    folder / "broker.db",
    root,
    signer("guest"),
    verify,
    lambda: True,
    decision_clock=clock,
    authorities=authorities,
)

stay = plan(8)
broker.reserve(stay, "night-in-may", root, clock(), review_at=clock() + 700)
order = broker.execute(stay.op, root, clock())
for owner in stay.owners:
    receipt = seller(owner).process(stay, order, clock())
    state = broker.receive(stay.op, receipt)
print(state, broker.remaining)  # SETTLED 2
```

`lambda: True` stands for the writer lease. It gives no protection after a restore: a journal copied back from a backup forgets later purchases and can buy the same stay again. A real deployment needs a lease service, see Durability below.

### When the seller accepted and then failed

The order owner confirmed, then the seller's system went down before inventory and payment. `CLOSE` stops the parts that did not run. It does not undo the confirmed order, so the money stays reserved. `status()["missing"]` then names the owners that still have an effect. Send a `REVERSE` to those only. The others refuse it, because they have nothing to reverse.

```python
second = plan(2)
broker.reserve(second, "dinner", root, clock(), review_at=clock() + 700)
order = broker.execute(second.op, root, clock())
by_slot = {owner.key: seller(owner) for owner in second.owners}
first = second.owners[0]
broker.receive(second.op, by_slot[first.key].process(second, order, clock()))


def yes(purchase, kind, refund):
    return True  # ask the principal here


stop = broker.close(second.op, "stop-dinner", yes)
for journal in by_slot.values():
    broker.receive(second.op, journal.process(second, stop, clock()))
missing = broker.status(second.op, clock())["missing"]
print(broker.remaining, missing == [first.key])  # 0 True

undo = broker.close(second.op, "undo-dinner", yes, refund=0)
for slot in missing:
    state = broker.receive(second.op, by_slot[slot].process(second, undo, clock()))
print(state, broker.remaining)  # RELEASED 2
```

If the payment owner is on the list, `refund` is the amount to pay back. If every owner had already finished, the state is `SETTLED`, and a cancellation is a `REVERSE` to all of them. Cancel any separate VOUCH hold yourself.

## Wire up the local authority

Use [the module](wwaa_core/commerce.py) with [these executable examples](tests/test_commerce.py). Keep every client of a given budget on one authoritative journal. Retain the old `Broker` for its original single-provider accounting. Do not give both brokers the same spendable allocation.

1. Build a `Purchase` with the principal, exact `Intent`, quote digest, acceptance and retry deadlines, asset, slice and an immutable tuple of `Owner` records. Create the intent with `Intent.new(...)`, which makes a random 128-bit operation ID. Never use counting numbers. The amount is the all-in mandate ceiling in integer units. The final price can be lower, never higher. Include every execution alias and child that can create an effect. Use one payment owner and at least one order and inventory owner. Additional predeclared dependencies use `OTHER`. Reuse a stable owner key across alternate routes to the same effect.
2. Create `ClosureBroker(path, root, signer, verify, writer, decision_clock=..., authorities=...)`. Without `decision_clock` the caller's `now` decides about expiry. Without `authorities` the broker signs orders for any payment issuer named in the plan. Both cases give a warning. `authorities(provider, owner, asset)` returns a dict with `profile`, `role` and any terms you want to pin, or None. The broker asks at reservation and again before signing, and refuses if the answer changed. It runs inside a writer transaction, so read a local list and do not call a remote service. The signer receives domain-separated canonical bytes and returns a signature string. The verifier receives the expected issuer, bytes and signature. It must enforce the pinned issuer's authority and allowed suite. Hold the writer lease through each transaction. Select a private choice ID identifying the underlying need across hosts. The broker cannot know that two different choice IDs mean the same stay. That mapping is yours. A choice is one slice called `whole` unless the terms permit separate replacement. Then name all parts at the first purchase with `reserve(..., slices=("night-1", "night-2"))`. Any other name is refused later.
3. Call `reserve(plan, choice, mandate, now, review_at=...)` before dispatch. Only a fresh reservation enables a first send. `execute(op, mandate, now)` persists possible delivery and the signed instruction before handing it to transport. A lost reply leaves `UNKNOWN`. A deliberate execution retry uses `retry=True` under continuing authorization and the original operation. Querying status never calls execute.
4. Each `OwnerJournal` verifies the command and serializes it against its slot. Put local room or ledger updates in the optional `apply(db, purchase, kind, refund)` hook on the **same SQLite connection**. The hook must confirm that this seller issued the quote at this price, check local eligibility and remedy terms, roll back by raising on failure, and never contact a remote provider inside the transaction. Without a hook the journal says yes to any price and any refund the buyer writes, so use that only in tests. Pass `clock` so that the deadline is checked after the wait for the database lock. A payment hook that charges less than the ceiling returns `Charged(amount)`. The broker then holds only that amount once every owner is final. Protect status reads at the transport boundary. No caller may submit receipts as commands.

   To say no, call `refuse(purchase, command, now, reason)`, for example after the hook raised because the room is sold. It stores a final refusal and returns a signed `FENCED_UNUSED` receipt. Do not call it if work was started or handed to another system. If all owners refuse, the buyer's money is free again.
5. On withdrawal call `close(op, close_id, authorize)`. The callback checks independent authority for this action. Deliver the signed command to all owners. A prior booking remains an effect. A separately authorized `close(op, remedy_id, authorize, refund=6)` requests reversal of an existing effect. A payment refund must match that command. If the owner offers less, ask the principal and send a new command with the smaller amount. Lost responses are recoverable through owner status and replay of the same command ID.
6. Pass each complete package to `receive(op, package)`. Each package carries a signed receipt and the evidence committed by it. The broker independently checks identities, scope, action, owner manifest, epochs, child bindings, evidence and version history. It records at most one budget adjustment. Check `status(op, now)` for per-owner observations, missing evidence, next poll, exposure, review route and coverage. Route overdue cases to the named reviewer. Timers grant no release.
7. To reserve B, reuse the same choice and slice and pass `predecessor=A.op`, its exact `generation`, and `remaining_need=confirm_still_needed`. The callback receives both plans. Check continued capability of every adapter in that decision. The transaction rechecks all prior closures and accounting, B's mandate and budget, advances the generation and creates B's outbox entry. Two clients cannot both commit the same generation, even for a free stay.
8. For **every successor handoff**, including retries, call `execute(B.op, mandate, now, remaining_need=confirm_still_needed)`. This is required on the v5.6.1 SDK even for a successor already reserved by a v5.6 client. The callback can run several times inside a writer transaction. Keep it local, repeatable and free of side effects. Return true only while the need, authority and capability checks are current. Hold external permissions through commit. Missing confirmation withholds the instruction. A failed handoff may already have marked possible delivery. Query status and recover the same operation.

The adapter retains the original profile and accepted plan. For an older operation keep its original terms, slot identities, barriers, issuer verification and evidence. If current authority or the old profile cannot be established, continue recovery and withhold dependent execution. A contradictory authenticated receipt can suspend several generations of one choice. The broker retains every scoped observation, restores the disputed exposure and counts any outstanding successor separately. Review any instruction already delivered to a provider. A local freeze cannot retract it.

### Refusals

`Refused` is a `ValueError` with a stable `code`, and `reasons` when several limits were broken. `Broker.explain(...)` gives the same codes without reserving anything. The codes describe the principal's own limits. Do not send them to the other party.

| Code | What to do |
| --- | --- |
| `OVER_BUDGET`, `OVER_OPERATION_LIMIT` | Ask the principal, or wait until an open purchase is closed. |
| `RECIPIENT_NOT_ALLOWED`, `ACTION_NOT_ALLOWED`, `DATA_SCOPE_NOT_ALLOWED`, `OUTSIDE_PARENT_MANDATE` | The mandate does not cover this. Do not retry. |
| `MANDATE_NOT_ISSUED`, `DIFFERENT_MANDATE` | Use the exact mandate that was granted. |
| `EXPIRED`, `NOT_YET_VALID` | The mandate is not valid now. Renew it. |
| `QUOTE_EXPIRED`, `RETRY_WINDOW_OVER` | Get a new quote. If the order was already sent, ask for its status first. |
| `RIGHTS_NOT_IN_MANDATE`, `RIGHTS_DENIED`, `RIGHTS_UNCERTAIN`, `RIGHTS_GRANT_MISSING`, `RIGHTS_NOT_DECLARED`, `SOURCE_MISSING` | The right to use the content is not established. |
| `AUTHORITY_NOT_APPROVED`, `AUTHORITY_CHANGED`, `AUTHORITY_UNCHECKED` | Check the issuer before anything is signed. |
| `RETRY_MISMATCH` | The order may already be on its way. Ask for its status, or repeat the same order with `retry=True`. |
| `ORDER_STOPPED` | The purchase was withdrawn, refused or replaced. Do not send the order again. |
| `OVER_REFUND` | Less was charged than the refund you asked for. Ask for at most the charge. |
| `DIFFERENT_POLICY` | Open the journal with its current mandate, asset and clock setting. |
| `CHOICE_TAKEN`, `SLICE_CONFLICT` | An earlier purchase for the same need is not closed, or the slice is wrong. |
| `UNDER_REVIEW`, `EVIDENCE_UNVERIFIABLE` | See the next section. |

A refusal from `reserve` changes nothing and sends nothing. A refusal from `execute` can come after the order was marked as possibly sent. Ask for `status` and recover the same operation.

### Disputes and outages

The broker separates two cases. `status()["evidence"]` tells which one it is.

- `UNVERIFIABLE`: the current receipt of an owner cannot be checked now, for example because a key directory is down. Nothing is released and no replacement is sent. Nothing is frozen either. Pass any receipt to `receive` again once the directory is back. The verifier should keep accepting keys that were valid when a receipt was signed. If an old key is gone for good, ask the owner for its status. It signs the same statement with its new key, and `receive` puts that signature in place of the old one. A later statement that contradicts an older one goes to review even if the older signature cannot be checked any more.
- `CONFLICT`: authenticated receipts contradict each other, or no issued command explains one. The choice goes to `REVIEW` and the full ceiling is reserved again.

An owner may refuse or cancel on its own, without a close command. If the payment owner cancels alone and pays back less than it charged, the purchase goes to `REVIEW` until the principal agrees.

During `REVIEW` no order is sent, but a purchase can still be closed. A refund can be requested for a purchase whose own receipts agree. `records(op)` lists all receipts with their record IDs. `resolve_review(op, authorize, evidence_ref, disregard=[...], accept=[...])` stores the principal's decision and decides again from the rest. It deletes no receipt. If a decision was wrong, name the record in `restore=[...]`, also after the review has ended. Money stays reserved while any contradiction in that choice remains, and a new one opens the review again. A receipt that lists work outside the plan cannot be accepted. Set it aside and ask the owner for a statement with a new version once that work is closed. `coverage_repaired=True` ends a funding breach after the funds are back or the purchase is closed.

### Delegates and renewal

`grant(mandate, parent, authorize=...)` issues a smaller mandate to a delegate. Its spending counts against every mandate above it, so many children cannot spend more than their parent. After the first grant the journal refuses edited copies and mandates it never issued. A journal without any grant still accepts them as direct children of the root, with a warning, in this release. This is no protection against code that can reach the broker object or its signer.

`renew(new_root, authorize, carry_spend=...)` continues the same journal under the next mandate. Use it when a mandate expires or the budget changes. Do not start a new journal for a need that has an unresolved purchase, because the new journal would allow the same stay again. The new root keeps `principal` and `budget_id` and adds one to `policy_epoch`. Open exposure always counts in full. `carry_spend=False` starts a new period, in which finished purchases no longer count. If it turns out later that such a purchase cost more than the old period counted, the difference counts in the new one. Orders of the old mandate cannot be sent again, and delegates need new grants. A long-lived root with short-lived delegate mandates needs fewer renewals.

### Rights to content

An action that uses content (`FINE_TUNE`, `AI_TRAINING`, `PUBLISH`, `EVALUATE`, `QUOTE` and the others in `CONTENT_USES`) needs a source and a grant of the same name, even if the proposal does not mention it. An action that is not on the list and names no source is checked against the mandate only, so do not allow a new content action in a mandate under a name of your own. A grant with `critical` terms, duties, or limits on audience, purpose, time or depth gives `INDETERMINATE`, because this SDK cannot evaluate them yet.

### Operational boundaries

- **Signing.** For this native evidence format use UTF-8 canonical JSON without the signature. Prefix receipts with the ASCII profile name and one zero byte. For commands append `/COMMAND` before the zero byte. Use the SDK signer or another accepted signer through callbacks. Test keys are disposable. The [public schema](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/conformance/receipts/receipt.schema.json) checks shape. A different adapter's evidence requires its own verifier.
- **Durability.** Use real filesystem paths and protect the databases, sidecars and backups. In-memory databases are refused. Every commit uses `synchronous=EXTRA`, so that a power cut cannot undo a decision that was already signed. Power failure itself was not tested. The implementation retains barriers indefinitely. Status polls that a later poll replaced move to an archive table and are not checked again. The broker cannot detect a restored backup by itself, and `writer=lambda: True` hides it. A lease service independent of restorable storage must reject old writers and reconcile every outstanding delegation before a replica resumes. Dynamic, unplanned children force review. Support for distributed lease issuance, external queues, issuer transitions and real rail finality must come from the deployment.
- **Funding.** Default examples use fixed test units. For indexed balances supply both a trusted `verify_funding(purchase, coverage)` and a monotone `funding_clock()` returning a timestamp and Q64.64 index. Use the same seconds scale for recovery deadlines. Lock real lots externally before admission. The broker checks the declared principal and lien floors, tracks lot exclusivity within its journal and preserves the unused credit supplied by the adapter. Schedule `check_horizon` even during outages. Late evidence also triggers a check. A breach blocks release pending supervised repair. No account mints credits, extends a guarantee or moves external funds here. Give `Coverage` an `entry_index`, or an exact `refund_reference_num` for renewed or mixed lots, to check that the seller lien also covers what the buyer paid in. Without it `status` reports `coverage_kind` as `PRINCIPAL_ONLY`.
- **Portability.** Keep encrypted `export` bundles and keys separate. A new client uses `resume` with the current authority. Invalid or stale snapshots leave that importer read-only. This checks a handoff against a current journal. `export` is not a backup and not a way to move to another computer: nothing can import the bundle into an empty journal. Restoring a lost authority, rotating credentials and moving funds to another jurisdiction require their own procedures.
- **Downgrade.** If an owner cannot enforce durable refusal or verify its role, retain original operations and continue status checks. Disable automated substitution for that path. A signed absence, a timeout and a bare provider rejection do not collectively supply a closure certificate.

## Acceptance coverage

Run `python -B -m pytest -p no:cacheprovider -v tests/test_commerce*.py` after installing the SDK test dependencies. The first sixteen cases match [Chapter 40, pages 744–745](https://github.com/worldwideagent/wwaa-spec/blob/af4baeabf8513842edb4bbfb9ea3acb21a863a7b/docs/v5.6/40-commerce-closure-and-replacement.md#page-744). [CLS-T17](tests/test_commerce_t17.py) exercises their composition. The `tests/test_fix_commerce_*.py` files cover refusals, disputes, delegation, renewal, metered charges, changed keys, crashes, old journals and the examples above. The [audit](COMMERCE-AUDIT.md) documents the baseline and defect reproducers.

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

Quiesce writers and transports before cutover. Keep a consistent backup including any live SQLite journal. A nonempty pre-upgrade journal requires the current writer lease on first open. Provide verifiers for its original accepted terms. For a journal without a format marker the broker checks released amounts against signed commands, all owner histories and the original adjustment. If a key cannot be looked up during that check, the open stops and changes nothing. A failed check puts the choice in review and restores the disputed ceiling to exposure. This can produce a negative balance. Previously signed instructions, observations, credits and successors remain in the journal. An export made before the review no longer matches. Reconcile at the authority and export again.

This version writes journal format 3. Opening a format 2 journal adds tables and keeps every row. An SDK that only knows format 2 then refuses the file, so there is no way back except a new copy from before the upgrade, which must not be used against live owners. A handoff bundle from the older SDK still matches until the first grant, renewal, review decision, replaced poll or replaced signature. A purchase that an older version froze after an honest refusal or an outage stays in `REVIEW`. Call `resolve_review` without `disregard` to decide it again.

The local schema adds a format marker and guarded writes. Existing binaries lacking the registered SQLite writer function cannot write through the upgraded broker tables. Use a trusted application-owned SQLite database. A raw database writer, a detached old copy or an already dispatched instruction remains outside this fence. Drain legacy processes, exclude old leases at every effect owner and reconcile outstanding commands. Never roll back by replaying an old copy against a live owner. Preserve the current writer in recovery mode if a peer is downgraded.

For a fixed-unit deployment pass a trusted `decision_clock` callback returning monotone integer seconds on the same scale as mandate expiry. Indexed deployments also sample the existing funding clock. A live decision clock is bound to the journal policy. Keep it configured on reopen. An existing journal can get one once, with `add_clock(clock, authorize)`. Historical fixed-time fixtures retain the supplied `now` and assume its validity through the entire transaction. The broker resamples before reservation and dispatch, including after signing. It cannot fence the time between commit and final remote effect. The owner still enforces the accepted operation window. An issued command can remain executable after a funding incident. Preserve exposure and reconcile that command.

A failed funding check during scheduled horizon review or attempted dispatch latches a stop in the journal. A later good sample cannot clear it. Status lookup is observational. Continue running the scheduled check and use supervised reconciliation. Receipt reason text can describe an effect only. The typed proof, owner scope and command binding control release. An authenticated observation arriving while old evidence cannot be verified remains recorded, and nothing is released until the current statement of every owner can be verified.

The in-memory single-provider broker keeps the first authenticated result for each final outcome until process exit. Opposing results return `review` and restore exposure. Use `observations(operation_id)` to retrieve the original canonical statements and signatures. No restart continuity is implied for this helper. Providers should sign `outcome_bytes(outcome_evidence(...))`, which names the principal and the budget. A result that names someone else is ignored. A result that names nobody is accepted with a warning in this release. Pass `allow_unscoped_evidence=False` to refuse it now.
