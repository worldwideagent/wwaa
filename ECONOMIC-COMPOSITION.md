# Economic composition in the local SDK

Run the [economic cases](tests/test_economic_composition.py) in an SDK test environment.

```sh
python -B -m pytest -p no:cacheprovider -v tests/test_economic_composition.py
```

These cases use temporary SQLite books and disposable local keys. The test
oracle rebuilds balances from genesis and raw postings, checks every operation
for a zero sum, and separately accounts for held shares, integer rounding and
the Endowment. No external service or real payment is involved.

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
