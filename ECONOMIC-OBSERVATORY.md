# Economic observatory • SDK 5.6.2

Use this offline reader to ask whether a cohort of service buyers lacks working capital, faces a shortage of providers, or needs better evidence. Its [VOUCH-LIQUIDITY/0.1 reference profile](https://github.com/worldwideagent/wwaa-spec/tree/a6e9373dbdadba383ea21aafdfb647f85a77ea82/docs/v5.6.2) is proposed for review. The reader cannot post, hold, release, mint, retire or reprice anything. It never contacts a node, loads a signer or advances the book clock.

Epoch-0 retains 10,000,000 KNC represented by 10,000,000,000,000 initial micro-shares. The SDK keeps its existing index, endowment routing, receipts, consultation tariff and v5.6 answer corpus. The 12 KNC reference in the test data is a research assumption.

## Read a private snapshot

Use the [editable checkout](README.md#install-on-macos-or-linux). Supply a coherent, owner-authorized SQLite snapshot, including any committed WAL state. Use SQLite backup when the source is active. The host must complete recovery of any interrupted writer first. Use a private output directory and a new file for every cut.

```sh
umask 077
wwaa-client observe /path/to/snapshot.sqlite > book-report.json
```

The reader opens an existing file with `mode=ro`, enables SQLite query-only mode and checks one transaction. It replays journal positions, deltas, account totals, the persisted index and outstanding holds. The result includes reason codes, the book digest and four share buckets. F is free operating stock, H is restricted operating stock, B is collateral and X is excluded or unresolved. A lot appearing in multiple views has one canonical ID. The held and bonded amounts enter operating stock once. Multiply shares by `index_q64 / 2^64` to obtain exact micro-KNC at the recorded stamp.

A book alone yields `UNKNOWN`. A failed structural check exits nonzero. A well-formed report with incomplete evidence exits successfully and lists its stop reasons. Consumers must inspect the report, including `state`, `stop_reasons` and `posting_authority`.

## Add owner-verified evidence

```sh
wwaa-client observe /path/to/snapshot.sqlite --scope scope.json \
  --manifest day.json --expected-digest "$VERIFIED_WINDOW_DIGEST" > day-01.json
wwaa-client observe /path/to/next.sqlite --scope scope.json \
  --manifest next.json --expected-digest "$VERIFIED_NEXT_DIGEST" \
  --previous day-01.json > day-02.json
```

1. **Classify the book.** The private scope accepts `genesis_stamp`, `operating`, `excluded`, `lots` and optionally `as_of_stamp`. The account lists must be disjoint. Each [lot](wwaa_core/liquidity_book.py) has a lot ID, account, integer shares and category H or B. Never include excluded, genesis or care accounts as operating collateral. Use the manifest end for horizon checks. The reader never extrapolates the index.
2. **Pin the cut.** The [Window model](wwaa_core/liquidity.py) defines the exact JSON fields. Use integer UTC seconds and one complete half-open UTC day. Bind the book digest, series, branch, observer, frozen basket and calibration, measured conditions and contiguous positions for ledger, settlement, rights, service, market and coverage. Use integer micro-KNC, parts per million for velocity and basis points for shares of a cohort. The host supplies measured costs, coverage, queue data and capacity.
3. **Verify the sources externally.** Owners must authenticate receipts and checkpoint roots, establish beneficial control and provenance, and verify the matched service before normalizing [sale events](wwaa_core/liquidity_sales.py). Obtain the expected digest from a trusted verifier of those inputs. The verifier can use `evidence_pin(manifest)` for canonicalization. Computing a digest from an untrusted file and trusting it immediately defeats that check. This local adapter cannot authenticate a remote authority or detect omitted transactions on its own.
4. **Preserve history.** Start at vintage zero with null predecessor and correction. Each next day binds the preceding report digest. A same-day restatement names that digest in both `previous` and `corrects`, increments the vintage and preserves pinned evidence. Append linked revisions for late refunds. Replay later cuts from the corrected checkpoint. Keep both histories for audit. Pause review if two observers disagree on identical inputs.

The [integration fixture](tests/test_liquidity_observer.py) constructs complete sample windows. [Synthetic sales](tests/test_liquidity_sales.py) show how to represent pending, reversed, mirrored and subsidized work. The local replay registry grows with unique units and cost lots since the supplied history began. Retain the entire private chain. A fresh history cannot identify reuse before its first checkpoint.

## Keep a private audit trail

Pass `--journal /path/to/private-directory` to retain canonical reports. Start at the first cut. Keep the directory private and separate from every account database. A replay leaves the original file unchanged. When supplying `--previous`, the matching report must already exist in this directory. Copy the entire directory for recovery and keep the latest trusted digest separately. This local archive cannot detect deletion of a whole history by its operator.

For the same normalized evidence and preceding inputs, disagreements between observers leave both reports on disk and stop the command. Repeating the command or citing that history cannot resolve a disagreement. Have the owners review both records. A digest is an integrity check and carries no posting permission. Archive raw sources separately under their access rules. The archive requires local atomic hard links. Without this option the original read-only command writes only to standard output.

## Interpret the result

| State | Reading |
| --- | --- |
| `UNKNOWN` | Evidence missing, stale, thin, inconsistent or outside coverage. Investigate the listed reasons. |
| `CAPACITY_REVIEW` | Worker refusals coincide with exhausted slots. |
| `MIXED` | Price, funding, controls, settlement or capacity signals disagree. |
| `IN_BAND` | Estimated need and matched prices lie within the reference bands. |
| `TIGHT_REVIEW` | High need, low price and payer rationing with spare capacity. |
| `LOOSE_REVIEW` | Low need, high price and independently reported idle spendable float. |

Three consecutive qualifying days in one direction flag a review. A seven-day pause follows. A correction cannot provide a second vote. A review grants no authority. Reports, source digests and replay fingerprints are private and may be linkable. Publish only separately authorized aggregates.

## Reproduce the acceptance checks

```sh
python -m pytest -q tests/test_liquidity*.py -k liq_t
python -m pytest -q tests/test_liquidity*.py
```

[LIQ-T01 through LIQ-T12](evidence/liquidity-v5.6.2.json) use local SQLite books, real competing writes and subprocess exits, plus synthetic external evidence. The tests exercise the offline profile. Independent payment rails, production market calibration and live changes to monetary policy remain outside this evidence.
