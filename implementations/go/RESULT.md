# Result

The corrected implementation passes all 437 examination cases. None is unsupported or open. Build, vet, ordinary tests, and race-enabled tests pass. The parser fuzz seeds run in the ordinary test command.

## Corrected behavior

- Strict RFC 8785 JSON rejects invalid UTF-8, duplicate names, trailing data, null record values, unsafe numbers, fractions, exponents, signs, and leading zeroes.
- Closed offer, withdrawal, and rail schemas enforce identifiers, roles, transports, effects, operations, list limits, exact HTTPS endpoints, and the 131072-byte record limit.
- Missing and malformed profiles are malformed. Well-formed unknown profiles and recognizable later versions are unsupported.
- Authenticated higher sequences fence predecessors even when the new body is unusable, expired, withdrawn, unwanted, or from a later version. Equal bodies accept multiple signatures. Different bodies conflict.
- Restart and portable state retain held records, conflicts, and accepted signatures. Portable import reports incompleteness without an authenticated retirement checkpoint.
- Discovery supports service, adapter, and settlement roles, issuer and settler filters, every declared field and rail requirement, free and paid candidates, and unknown-requirement refusal.
- Paid joins check all five rail identifiers, audience, allowed issuers, optional settlement restrictions, and required operations. Sponsorship comes from either joined offer and is retained on free offers.
- Completeness is query-scoped. Relevant conflicts and unusable newer records withhold completeness; expiry and withdrawal do not.
- Evidence follows textual correction chains, confines broken histories, preserves useful work through payment disputes and immaturity, withholds support for adverse work and multiple fees, and sums exact decimal totals above one safe integer.
- `wire.BasisReference` and `evidence.Bind` implement the specified basis hash domain and selected five-member rail or null. Both published vectors pass.
- The nine embedded cases reject extra observations, cross-type values, unsafe numbers, and empty text. Contradictions take precedence over missing facts.
- The examination adapter only translates the interface and owns hexadecimal Ed25519 authentication. Matching, completeness, evidence assessment, and comparison are library behavior.
- Command coverage uses `searched`, `unreachable`, `incomplete`, and `unsearched` as applicable. The default conformance command uses embedded vectors.

## What remains

The module does not execute quotes, commitments, settlement, remote payment recovery, MCP, A2A, Interest-Consult, delegated signing, or unapproved discovery. Live key status and authenticated retirement checkpoints come from outside authorities. Higher-level command selection supports one free adapter; direct library resolution supports paid adapter joins. Ambiguous multi-fee units receive no independent paid support.

`AMBIGUITIES.md` marks 38 entries settled. AMB-033 remains open because the text supplies no fee-floor value or observation field. Local history requires the caller's floor; examination rows provide an already eligible net fee.

No examination case is left failing as a suspected contradiction of the text.

## Rule-removal checks

Each edit was made one at a time in a temporary copy. Every command below exited 1 with the shown behavioral failure. The copy was restored after each check; these commands were not used to edit the original tree.

| Removed rule | Test command | Observed failure |
| --- | --- | --- |
| Safe integer ceiling | `go test -count=1 ./wire -run TestStrictJSON` | Accepted `9007199254740992`. |
| Record byte limit | `go test -count=1 ./wire -run TestRecordSizeLimit` | Accepted an oversized valid offer. |
| Same-sequence conflict | `go test -count=1 ./discovery -run TestJournal` | `TestJournal` reported `conflict`. |
| Independent signatures on one body | `go test -count=1 ./discovery -run TestMultipleAcceptedSignatures` | The second signature was discarded. |
| Query operations in a paid join | `go test -count=1 ./discovery -run TestResolvePaidJoin` | A candidate appeared despite a missing required operation. |
| Sponsorship from either joined offer | `go test -count=1 ./discovery -run TestResolvePaidJoin` | The joined candidate was unsponsored when the settlement offer was sponsored. |
| Broken revision-chain hold | `go test -count=1 ./evidence -run TestAssessCorrectionAndBrokenChain` | The broken unit had unknown zero and expired one instead of unknown one. |
| Payment maturity gate | `go test -count=1 ./evidence -run TestAssessMaturityDoesNotHideWork` | Immature payment added one funder and net 30 while utility stayed one. |
| Portable basis domain | `go test -count=1 ./wire -run TestBasisVectors` | Both vector hashes differed from the published references. |
| Extra observation refusal | `go test -count=1 ./conformance -run TestNumberKind` | An extra observation was ignored and the result was `MATCH`. |

## Final examination output

```text
Summary: cases=437 pass=437 fail=0 unsupported=0 open=0 (open_cases=0) skipped=0 disagreements=0 (open=0) handover_pass=0 handover_fail=0 handover_unsupported=0 exit=0

Untested (unsupported) by program:
  go: operations=none; query_options=none
Result written to exam-result.json
```
