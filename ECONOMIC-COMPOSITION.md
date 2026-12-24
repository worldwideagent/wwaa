# Economic composition in the local SDK

Run the [economic cases](tests/test_economic_composition.py) in an SDK test environment.

```sh
python -B -m pytest -p no:cacheprovider -v tests/test_economic_composition.py
```

These cases use temporary SQLite books and disposable local keys. The test
oracle rebuilds balances from genesis and raw postings, checks every operation
for a zero sum, and separately accounts for held shares, integer rounding and
the Endowment. No external service or real payment is involved.

## Host · what a book needs

`Vouch(db)` and `Ledger(db)` take a host object. It owns the connection, the
transactions and the clock.

| Member | Meaning |
| --- | --- |
| `genesis` | A mapping with `t0`, the integer second at which the book starts. It never changes |
| `conn` | The SQLite connection, with `row_factory = sqlite3.Row` |
| `tx()` | A context manager for one write transaction. It yields `conn`, commits on success and rolls back on an exception |
| `now()` | The current time in whole seconds from a clock that the host trusts |
| `sign(payload, purpose)` | Needed by `Ledger.append` only. Returns the base64url signature over `canonical_bytes({**payload, "purpose": purpose})` |

[BookHost and LocalBook](wwaa_core/book.py) give the exact types and a complete
host for one machine. Test credits come from the commons pool of the local book.

```python
import time
from wwaa_core.book import LocalBook

with LocalBook("book.db") as book:
    book.faucet("buyer", 5_000_000)
    deadline = int(time.time()) + 600
    with book.tx() as conn:
        book.vouch.open_hold(conn, "order-1", "buyer", "seller", 1_000_000, deadline)
        receipt = book.vouch.settle(conn, "order-1", require_full=True)
    print(receipt["coverage"], book.vouch.balance("seller")["micro_knc"])
```

Run the example once per file. A second run on the same `book.db` is refused with
`operation ID reused with different terms`, because `order-1` exists with an
earlier deadline. A program that may repeat a call after a crash saves the
deadline with the order and passes the same value again.

### Operation IDs

All operations of a book share one set of IDs. A repeat with the same terms
returns the saved receipt, and different terms under the same ID are refused.
`transfer` refuses new IDs that start with `lock:`, `close:`, `close#2:`,
`clear:`, `clear#2:`, `solver-bounty:`, `xfer:` or `clock:`, because the book
uses them. When a client chooses the key, pass the authenticated client as
`principal`. Each principal then has its own keys. Hold IDs cannot start with
`clear:`.

Earlier SDKs accepted such IDs. If a transfer took `close:<hold>`, the hold now
closes as `close#2:<hold>`. In the same way, a decision on a prepared batch runs
as `clear#2:<action>:<batch>`. Some older cases cannot be repaired. If a transfer
took `clear:PREPARE:<batch>`, or an old hold has the name `clear:<batch>`, choose
a new batch ID. A solver bounty whose ID was taken cannot be paid through
`bounty`.

### Time

A write moves the index to the host's current time, and nothing can undo that.
One write with a clock that is ten years ahead decays every balance and then
blocks the book until that date. Create `Vouch(db, max_step_seconds=86400)` and
`Ledger(db, max_step_seconds=86400)` in a node that runs all day. A larger step
is then refused before anything changes. The limit is off by default, because a
book may stand idle for months. After a planned pause, call
`Vouch.advance_clock(conn, to_stamp, op_id, authorize)`. It writes a journal
entry that moves no shares. For `Ledger`, append one block through an instance
without the limit.

### Rounding

A transfer and a hold round shares up, so the payee receives at least the stated
amount at that second. A payout is split in whole shares:

* The `compute` tariff gives 95 percent to the workers in equal parts and
  3 percent to the rights pool. The `rights` tariff gives 70 percent to the
  recipients, one part per mention, and 28 percent to the rights pool. Every part
  is rounded down. The audit pool receives the rest, which is 2 percent plus the
  rounding residue. With many recipients and a tiny payout the residue can be
  larger than their parts.
* `allocations` with the audit pool among the weights follow the same rule.
* `allocations` without it give the residue to the largest remainders, with
  account order as the tie breaker.

The close receipt names the rule in `allocation_policy`.

### Receipts from earlier SDKs

Saved receipts never change, and a repeat returns them as they are. Tools that
recompute receipts can tell the rules apart. A transfer with
`delivered_micro_knc` and a lock with the `floor_index_q64` member use the
rounding described here. Receipts without them rounded transfers and holds
without a horizon down, and used the projected index without a margin.

## CLEAR · one source slice on one book

[ShareClaim and Vouch.clear](wwaa_core/vouch.py) handle a whole obligation
denominated in `KNC-GENESIS:share`. A share continues to decay in value during
review. A promise of 103 shares still delivers 103 shares even when their
displayed value has fallen to 102 micro-KNC.

The host supplies an active SQLite transaction, authoritative time, canonical
source identity, immutable terms and a trusted read-only authorization check
over `(batch, claim, prior_phase, action)`. The host must verify maturity,
mandates, consent and the applicable dispute decision against its source book.
Use a single writer transaction, such as `BEGIN IMMEDIATE`, and publish a
receipt only after that transaction commits.

* `PREPARE` locks all claimed shares in a reserved account. A second batch
  cannot claim the same source while prepared, disputed or committed.
* `COMMIT` pays the creditor. `ABORT` returns the entire reservation. After
  abort, only identical source terms may be prepared in another batch.
* `DISPUTE` preserves the reservation until an explicitly authorized
  `RESOLVE_COMMIT` or `RESOLVE_ABORT`. Time alone never authorizes a release.
* `DISPUTE` moves no shares. It writes a journal entry with its time and index.
* A duplicate action returns its original event. Use `Vouch.clear_status` for
  the current phase, bound claim and record of a dispute.

Checks cover two competing connections, refusal, rollback before commit,
statement failure within a larger transaction, restart and event replay.
The source identity must be stable across aliases. Independent books and
payments through unrelated APIs cannot see this exclusion. There is no
multilateral solver, participant vote protocol, external decision registry,
partial netting, currency conversion or rail recovery.

## HOLD · indexed backing and local dispatch

The test supplies [ClosureBroker](wwaa_core/commerce.py) with a funding
observer over two real [D183 holds](wwaa_core/vouch.py). It exercises an
underfunded lien, lot reuse after restart, expiry and loss of the lien during
signing. A stopped dispatch retains the original budget exposure. Separate
checks exercise successful execution, principal settlement, unused lien
return and integer tariff residue after one hour of decay.

`expected_end` is the coverage promise. The hold locks enough shares to pay the
full principal at any close up to that second, whatever other writes happen in
between. This assumes integer timestamps, so at most one index step per second.
The lock receipt shows the lowest index it relies on in `floor_index_q64`. A hold
without `expected_end` carries no coverage promise. It can be short as soon as
the next second, and an observer then reports `COVERAGE_BREACH`. Pass the
deadline of the work plus a margin for settlement.

The seller absorbs decay after `expected_end`. `SETTLED` therefore does not mean
paid in full. The close receipt says `coverage` `FULL` or `SHORT` and states the
shortfall. Pass `require_full=True` to refuse a short payment and keep the hold
open. D183 does not implement HLD-020: it has no retained claim, no breach
state and no funded continuation. `settled_compute_holds` in `snapshot()` counts
settled holds whose ID starts with `compute:`, and `settled_compute_short` counts
the short ones among them. Neither verifies that a computation took place.

The book owner decides who is paid at settlement. The receipt names the `seller`,
and `redirected` is true when a payout without a tariff goes to anyone else. To
fix the payout in advance, pass `settlement` to `open_hold`. `settle` then
refuses a different split. Terms with deferred recipients need an `authorize`
callback at settlement.

The rights pool is unallocated suspense. The book does not record who earned
that share, and it cannot pay an upstream creator by entitlement. `use_event` and
`source_digest` in `settle` record which use a payment came from. Money leaves
the rights or audit pool only with a `pool_authority` reference, which the
receipt keeps. The reference is a record for reviewers. The book does not verify it.

This observer is a test adapter. The broker and share book have separate
commit boundaries. The test does not establish external issuer fencing,
seller fault adjudication, automatic repair, Chapter 39 epoch migration,
warranty funding or Commons fee-credit allocation. D183 retains its original
index rules.

## TRUST · observer-local research

[rank_outcomes](register_0_client/eigenvouch_local.py) consumes a complete
caller-verified snapshot for one observer and domain/model revision. The
caller must resolve aliases to stable operator, outcome, origin and collateral
IDs and supply the sponsorship history. Exact repeats collapse. Conflicting
reports and shared origins or lots are withheld together. Only earned,
unsponsored, independent edges reach local PageRank. The cycle check includes
sponsored return paths. The function returns excluded records for review.

One case uses a local commitment receipt and a real locked lot as references.
The observer supplies the label independently. Replay uses a fixture file
owned by the test. The SDK supplies no persistent evidence service, identity
resolver, model calibration, forecast oracle, adjudication, trading mandate,
bond release or payout. The salon's ordinary endorsement view remains a
separate, unfiltered graph.
