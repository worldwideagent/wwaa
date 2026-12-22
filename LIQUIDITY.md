# A private, offline liquidity experiment

SDK 5.6.2 includes an experimental reader for the [v5.6.2 economic review](https://github.com/worldwideagent/wwaa-spec/blob/a6e9373dbdadba383ea21aafdfb647f85a77ea82/docs/v5.6.2/WWAA-KNC-economics.md#page-37b). It exercises selected parts of proposed VOUCH-LIQUIDITY/0.1. It never connects to a node or signer, issues an instruction, alters a balance or approves new supply. Other SDK commands do not consult its results. Epoch-0 keeps 10 million KNC, the original clock, protected endowment and 10 KNC sponsored consultation. The 12 KNC illustration is a separate research scenario.

## Run the cold start

```sh
wwaa-client liquidity --example
work=$(mktemp -d)
wwaa-client liquidity --example --journal "$work"
wwaa-client liquidity --example --journal "$work"
```

The same record appears once. Its snapshot has 10 trillion micro-shares and no qualifying trades. Its state is UNKNOWN with a null price and THIN_GROUPS. All sponsor, treasury and built-in balances in this synthetic cut sit outside the independent market. The result contains no spendable claim.

## Replay a private cut

A cut describes one half-open UTC day. Start with [the matched service example](tests/test_liquidity.py) or the cold fixture below. Use an isolated journal directory accessible only to the reviewer. Keep the authorized source material and the independently trusted digest for the challenge window.

```sh
TRUSTED_DIGEST=$(python - <<'PY'
from pathlib import Path
from wwaa_client.liquidity import example
from wwaa_core.canonical import canonical_bytes, digest
cut = example()
Path("synthetic-cut.json").write_bytes(canonical_bytes(cut))
print(digest("WWAA-LIQ-CUT/1", cut))
PY
)
wwaa-client liquidity --cut synthetic-cut.json --expect-digest "$TRUSTED_DIGEST" --journal "$work"
```

For the synthetic demonstration the script uses its own digest. For other records obtain the pin from an authenticated, authorized source. Computing it from an untrusted input only checks reproducibility. The reader cannot verify the source's completeness, finality, key custody or authority. Input and output are private. Never publish small cells, raw identifiers, commercially sensitive figures or differencing data.

* Pin the ledger, branch, series, cohort, observer, policy, service basket and as-of time. Each owner entry contains its last contiguous position, final required position and verified checkpoint reference. The source is responsible for supplying every required owner and for setting stop reasons on missing evidence. Typed or structural errors refuse the input. Unknown data, a missing owner, a coverage breach or stale evidence stops classification.
* Supply one stable backing ID per disjoint slice. Mirror views of a slice must agree. F means free, H held, B bonded and X other. Shares are integers. The accepted index is a decimal string. Each reported stock numerator divided by 2^64 gives micro-KNC. C records the exact protected complement. No residual becomes free. The reader checks the aggregate identity and relies on the supplied backing history.
* Normalize each [sale or correction](wwaa_client/liquidity_sales.py) to the original authority, operation and delivered unit. Include complete funding ancestry and independent control groups. The service digest pins slot eligibility, quality, adjudication, timing and the fee floor. This example requires eight distinct eligible operator groups. Optional costs are reported separately. Only qualified market trades enter the capped weighted median.
* Provide frozen prior daily turnover bounds, mean free stock and target hold and bond bounds for the same cohort. Prices and amounts use integer micro-KNC. A one-day quantity is the unsmoothed observation in this experiment. Each ratio endpoint is a numerator and denominator string pair. A stop precedes capacity review, which precedes joint stock, price and corroboration checks. Ambiguous signals return MIXED. A single day cannot establish a sustained trend.
* A correction cites a prior journal digest, a correction reference and a later observation time. Copy the entire journal when restoring. A prior digest mismatch or conflicting reports for the same pinned inputs blocks reuse. The journal uses atomic file links on a trusted local filesystem. Keep an external checkpoint to detect rollback or omission of an entire history. The observer has no authority to reverse a decision.

## Evidence and limits

Run `python -m pytest -q tests/test_liquidity*.py tests/test_economic_composition.py`. These local exercises track the [12 proposed acceptance cases](https://github.com/worldwideagent/wwaa-spec/blob/a6e9373dbdadba383ea21aafdfb647f85a77ea82/docs/v5.6.2/WWAA-KNC-economics.md#page-745c).

| Cases | Exercised here |
| --- | --- |
| LIQ-T01, T05, T09, T10, T12 | Cold start, restricted mirrors, all 1,681 price and need pairs, synthetic shocks, conflicting readers, journal copy and correction |
| LIQ-T02–T04 | Reordered lineage, subsidies, builtin slots, fee floor, settlement maturity and partial reversal. Run the separate CLS-T17 suite for capture versus void. |
| LIQ-T06, T08 | Existing local coverage and SQLite share authority including interrupted writer and retry. No retirement facility exists. |
| LIQ-T07, T11 | [Arithmetic helpers](wwaa_client/liquidity_math.py) for authenticated checkpoints, example clocks, numerator conservation, separate cost lots, discounts and recapture |

LIQ-001–005, 009, 011–019 and 021–023 have local checks within those limits. LIQ-006–008 and 024 require separate scenario comparison, incidence data and empirical study. LIQ-010 and 020 grant no issuer or mutable retirement store here. LIQ-025 is limited to a separate offline reader and journal. Unknown historical dust, allocation and coverage require review before any conversion. No live observer, independent evidence seal, public disclosure mechanism, calibrated economic model, pilot or profile conformance is claimed. An unavailable observation leaves ordinary settlements and existing rights untouched.
