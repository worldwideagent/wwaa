# Result 7

The seventh version uses only the Go standard library. Formatting, build, vet, unit tests, race-enabled tests, and all 584 examination cases pass. None is unsupported or open.

Each changed rule was temporarily reversed in a separate copy and verified to fail its named test.

## Changes and deciding sentences

### 1. Every signature that is not kept counts as dropped (AMB-053)

The deciding sentences in `PROFILE.md` (section 2, step 3) are: "A reader MAY limit how many it keeps, to no fewer than eight. An accepted signature then takes the place of one that is no longer accepted. Every signature that it does not keep counts as dropped, also one that lost its place. While it accepts none of those it kept, its answer is incomplete."

In `discovery/journal.go`, `retainSignature` now sets the head's dropped-signature mark (`h.droppedAt = epoch`) when an accepted ninth signature replaces one that is no longer accepted, in addition to when all eight kept signatures are accepted and the new signature is not kept. Retiring all kept keys after such a replacement leaves matching answers incomplete while unrelated keys stay complete. `Statement()` and `Export()` include that key and sequence in `dropped`, and the drop survives `Save`/`Restore` and `Export`/`ImportState` until a higher sequence arrives or all sources are read again. `TestAcceptedSignatureReplacesRefusedOne` in `discovery/review4_test.go` was updated from the old behavior, and `TestReplacedSignatureCountsAsDropped` in `discovery/review7_test.go` tests the rule.

### 2. Gaps arising during source reading stay (AMB-053)

The deciding sentences in `PROFILE.md` (section 2, "Handing over") are: "Reading the sources again means that every source was read completely after the gap arose. A record that was refused counts as read. A gap that arises during this reading stays, and when one source cannot be read, no gap ends by it."

In `discovery/journal.go`, `Journal.SourcesRead` now takes a callback `func() bool` and advances a monotonic read epoch (`j.epoch`) before calling it. Any gap that existed before `SourcesRead` carries an epoch at or below the pre-read mark; any gap that arises during the callback (a dropped or replaced signature, or a refused key when capacity runs out) carries the new epoch. Only when the callback returns `true` (every source was read completely; refused records count as read) do prior refused-key, dropped-signature, and row-3 unaccepted-hold gaps end. Gaps created or refreshed during the callback stay, and returning `false` ends no gap.

Callers checked:
- `discovery/resolve.go` (`play`) calls `j.SourcesRead` for the new `all_sources` step, ingesting every record (ignoring per-record refusals) and returning `true`.
- `cmd/wwap-go/main.go` (`discover`) takes ad-hoc `SOURCE...` command-line arguments and does not know whether they represent every approved source, so it does not call `SourcesRead`.
- Existing tests in `discovery/` were updated to pass a callback to `SourcesRead`, and `TestSourcesReadKeepsGapsArisingDuringReading` in `discovery/review7_test.go` covers every case.

### 3. Five-gap table and simplified internal state (AMB-053)

The deciding text is the five-gap table and its notes in `PROFILE.md` (section 2, "Handing over"), together with the four predecessor additions listed above the table and the sentence in section 2 ("Updates and withdrawal"): "The reader has accepted this record itself and sees that its keys are no longer accepted, so this alone makes no answer incomplete. That holds for a record of a later version too. After a restart or a handover the answer is incomplete, as the next section says."

Internal journal state in `discovery/journal.go` and `discovery/resolve.go` was simplified to match the five rows directly:
- **Row 1 (a refused key):** tracked by `j.refusedAt`, reaches all non-impossible answers, does not end when a single key arrives, and ends only on a complete `SourcesRead`.
- **Row 2 (a dropped signature):** tracked by `h.droppedAt` on the held head, reaches answers needing its key while no kept signature is accepted, does not end on a same-sequence arrival, and ends on a higher sequence or a complete `SourcesRead`.
- **Row 3 (no accepted signature at restart or handover):** tracked by `h.unacceptedAt` on the held head, reaches answers needing its key while no kept signature is accepted, stays open when a key is accepted again while nothing arrives (making the record usable while accepted, and incomplete again if retired again), and ends when an authentic record of the key at that sequence or higher arrives, on a complete `SourcesRead`, or at a restart or handover where a kept signature is accepted ("A restart or a handover at which a kept signature is accepted ends it too" in `PROFILE.md`, "Handing over"). Before a restart or handover, retiring all keys of a held record (including a record of a later version) leaves answers complete. `TestRow3EndedByRestartOrHandoverWhenAccepted` in `discovery/review7_test.go` verifies that restoring or handing over while a key is not accepted, accepting the key again, taking a second restart or handover, and retiring the key is complete, while retiring the key without that second restart or handover is incomplete.
- **Row 4 (the record of a floor):** tracked by `j.floors[k]` (disjoint from `j.heads`), reaches answers needing its key, rejects lower sequences as stale, never ends on `SourcesRead`, and ends only when an authentic record at that sequence or higher arrives. `Journal.SetMaxKeys` and `Journal.Import` enforce that a handed-over record for whose key the successor has no space becomes a floor (and does not set `refused_key`), while running out of space during normal `Add` refuses the new key and sets `refused_key`.
- **Row 5 (a handed-over record nobody can read):** tracked by `j.unreadable`, reaches all non-impossible answers, and never ends by arrival or `SourcesRead`; only a new clean handover ends it.

`discovery.Statement` now holds only the four predecessor additions with their kept JSON names (`refused_key`, `dropped`, `floors`, `unrecognized_record`). `discovery.PortableState`, `Export`, `ImportState`, `Save`, and `Restore` keep their signatures and JSON names. `Restore` accepts both the simplified format and older `local-discovery/2` saved states that contain removed fields (`dropped_signature`, `refused_keys`, `dropped_keys`, `missing_retired_floor`, and top-level `refused_keys`, `dropped`, `floors`).

### 4. Examination adapter: five-member export, `handover`, and `all_sources`

The deciding sentences in `suite/INTERFACE.md` are:
- "`directory.export` returns it, and the step `handover` takes it. It has exactly these members: `records`, `refused`, `dropped`, `floors`, `unreadable`."
- "`{"handover": {...}}` makes the reader the successor of this state. It can only be the first step."
- "`{"all_sources": ["<record text>", ...]}` says that every source was read again completely and that these records are all that they gave."
- "An entry below the sequence of the held record of its key says nothing, and an entry of `floors` with the same sequence neither. An entry of `dropped` above that sequence, or for a key without a held record, is a floor. A text in `records` that cannot be read does not refuse the step."

In `cmd/wwap-exam/main.go`:
- `directory.export` now returns the exact five-member object (`records`, `refused`, `dropped`, `floors`, `unreadable`), with flattened `{"issuer", "role", "capability", "audience", "sequence"}` objects in `dropped` and `floors` and non-null empty arrays.
- `refused` reflects only `Statement.RefusedKey` (a key had to be refused). A held record whose signatures are no longer accepted does not set `refused`; the successor sees by itself that no signature is accepted.
- Both `directory.run` and `directory.export` support `handover` (accepted only as step 0; later positions are `MALFORMED`) and `all_sources` (invoking `SourcesRead`).

### 5. Strict examination request checks

The deciding sentences in `suite/INTERFACE.md` are: "A program checks the name of the operation, and for `case.evaluate` the name of the case, before anything else in the request. After that, everything has exactly the form that this page gives, or it is `MALFORMED`: a request has the members `id`, `op` and `input`, an input, a step and an entry have the members named below with their types, and a name in them, such as `source` or the `issuer` of an entry of `trust`, is an identifier of the profile. `capabilities` needs no input and does not look at it. When the `id` is missing or is not text, the answer carries an empty one."

In `cmd/wwap-exam/main.go`:
- `handle` checks `op` (and `slug` for `case.evaluate`) first, then checks that `id` is present and text (otherwise `refused` with `MALFORMED` and `id: ""`), rejects unknown top-level members beyond `id`, `op`, and `input`, and returns `capabilities()` without looking at `input`.
- Every other operation validates exact required and optional member names, JSON types, and exact forms before running the operation: `canonical`, `offer.check`, and `offer.signing_input` require exact `{raw}`; `offer.sign` requires exact `{raw, secret_key}` with a 64-lowercase-hex seed; `offer.verify` requires exact `{record, trust}`; `directory.export` requires exact `{now, trust, steps}`; `directory.run` requires exact `{now, trust, steps, query}`; `evidence.assess` and `case.evaluate` enforce their closed schemas.
- Each step, `trust` entry, `handover` object, and key-sequence entry enforces the exact form given on the page: `{"restart": false}` is `MALFORMED` (only `{"restart": true}` is accepted); `source` in `ingest` steps and `issuer`, `audiences`, and `capabilities` in `trust` entries must be profile identifiers (1 to 256 ASCII bytes U+0021 to U+007E, so empty values and values with spaces are `MALFORMED`); each entry in `trust` `roles` must be `service`, `adapter`, or `settlement`; `public_key` in `trust` must be 64 lowercase hexadecimal characters.
- `TestStrictRequestValidationEveryOperation` and `TestDirectoryStepAndTrustFormValidation` in `cmd/wwap-exam/review7_test.go` test these rules, including `{"restart": false}`, empty `source`, `source` with a space, and `trust` entries with an empty `issuer`, an unknown role, or a non-key `public_key` in both `directory.run` and `directory.export`.

## Choices where the text does not decide

1. **`cmd/wwap-go discover` and `SourcesRead`.** The CLI receives ad-hoc source paths on each invocation and has no record of whether those paths are every approved source. Leaving `SourcesRead` uncalled there avoids clearing gaps after a partial read.
2. **Mapping legacy fields when restoring older saved states.** Older `local-discovery/2` files could contain `missing_retired_floor`, `dropped_signature` without keys, or `refused_keys` for keys with no saved event. On `Restore`, `missing_retired_floor` maps to `unreadable` (never cleared by reading), and unscoped legacy `dropped_signature` or unrecorded `refused_keys` map to `refused_key` (incomplete until all sources are read again), keeping the fail-closed behavior of older files.

## Rule-removal checks

Each changed rule was removed in a separate copy of `go/` and run against its detecting test:

| Removed or reversed rule | Detecting test and observed failure |
| --- | --- |
| Count replaced signature as dropped in `retainSignature` | `TestReplacedSignatureCountsAsDropped`: `replaced signature not recorded in Statement.Dropped`. |
| Keep drops arising during `SourcesRead` | `TestSourcesReadKeepsGapsArisingDuringReading`: `drop_arising_during_SourcesRead_stays_while_prior_gaps_end` failed. |
| Keep refused-key gaps arising during `SourcesRead` | `TestSourcesReadKeepsGapsArisingDuringReading`: `refused_key_arising_during_SourcesRead_stays` failed. |
| End no prior gap when `SourcesRead` callback returns `false` | `TestSourcesReadKeepsGapsArisingDuringReading`: `incomplete_source_read_ends_no_prior_gap` failed. |
| Row 1 refused key reaches all answers | `TestFiveGapTable/row1_refused_key_reaches_all_and_only_ends_by_sources_read`: `row1 did not reach q1: Complete:true`. |
| Row 3 does not end when key is accepted again without arrival | `TestFiveGapTable/row3_reaccepting_key_without_arrival_does_not_end_gap` failed. |
| Row 3 ends when an authentic record at same/higher seq arrives | `TestFiveGapTable/row3_reaccepting_key_without_arrival_does_not_end_gap` failed. |
| Row 4 key without space on handover becomes a floor | `TestFiveGapTable/row4_no_space_on_handover_becomes_floor` failed. |
| Row 5 unreadable handover record never ends by reading | `TestFiveGapTable/row5_unreadable_record_never_ends_by_reading` failed. |
| `Restore` reads older `local-discovery/2` saved state | `TestRestoreReadsOlderSavedState`: `Restore failed on older saved state: STATE_SCHEMA`. |
| Held unaccepted record does not set `refused` on export | `TestDirectoryExportFiveMembersAndRefusedRule`: `Refused:true ... want 1 record and refused=false`. |
| `directory.export` returns exact five-member state | `TestDirectoryExportJSONMatchesInterface/without_loss` failed. |
| `handover` step allowed only first | `TestDirectoryHandoverAndAllSourcesSteps/handover_must_be_first_step`: `directory.run handover at index 1: got Status:"ok", want refused MALFORMED`. |
| `dropped` entry above held seq becomes a floor on handover | `TestDirectoryHandoverAndAllSourcesSteps/handover_dropped/floors_normalization_and_unreadable_never_ends` failed. |
| `all_sources` step runs `SourcesRead` | `TestDirectoryHandoverAndAllSourcesSteps/all_sources_ends_prior_gaps_and_keeps_gaps_arising_during_reading` failed. |
| Non-text or missing `id` returns `MALFORMED` with empty `id` | `TestStrictRequestValidationEveryOperation`: `capabilities bool id: got Status:"ok", want refused MALFORMED id=""`. |
| `capabilities` ignores its input | `TestStrictRequestValidationEveryOperation`: `capabilities absent input: got Class:"MALFORMED", want ok`. |
| `offer.verify` requires `trust` and rejects extra members | `TestStrictRequestValidationEveryOperation`: `offer.verify without trust: got Class:"UNAUTHENTIC", want refused MALFORMED`. |
| `directory.export` requires `now`, `trust`, `steps` and rejects extra members | `TestStrictRequestValidationEveryOperation`: `directory.export now string: got Status:"ok", want refused MALFORMED`. |
| Row 3 ends on a restart or handover at which a kept signature is accepted | `TestRow3EndedByRestartOrHandoverWhenAccepted`: `after second restart while accepted, retiring key was incomplete: Complete:false`. |
| Row 3 stays open without a second restart or handover when key is accepted again | `TestRow3EndedByRestartOrHandoverWhenAccepted`: `without second restart/handover, retiring key became complete: Complete:true`. |
| `{"restart": false}` refused as `MALFORMED` in `directory.run` and `directory.export` | `TestDirectoryStepAndTrustFormValidation`: `directory.run/restart_false` and `directory.export/restart_false` returned `Status:"ok"`. |
| Empty `source` refused as `MALFORMED` in `directory.run` and `directory.export` | `TestDirectoryStepAndTrustFormValidation`: `directory.run/empty_source` and `directory.export/empty_source` returned `Status:"ok"`. |
| `source` with space refused as `MALFORMED` in `directory.run` and `directory.export` | `TestDirectoryStepAndTrustFormValidation`: `directory.run/source_with_space` and `directory.export/source_with_space` returned `Status:"ok"`. |
| `trust` entry with empty `issuer` refused as `MALFORMED` in `directory.run` and `directory.export` | `TestDirectoryStepAndTrustFormValidation`: `trust_empty_issuer_top-level` and `trust_empty_issuer_step` returned `Status:"ok"`. |
| `trust` entry with unknown role refused as `MALFORMED` in `directory.run` and `directory.export` | `TestDirectoryStepAndTrustFormValidation`: `trust_unknown_role_top-level` and `trust_unknown_role_step` returned `Status:"ok"`. |
| `trust` entry with non-key `public_key` refused as `MALFORMED` in `directory.run` and `directory.export` | `TestDirectoryStepAndTrustFormValidation`: `trust_non-key_public_key_*`, `trust_short_public_key_*`, and `trust_uppercase_public_key_*` returned `Status:"ok"`. |

## Commands and results

All Go commands were run from `go/` with `GOCACHE=$PWD/../.gocache GOTMPDIR=$PWD/../.gotmp GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local GOTELEMETRY=off`.

- `gofmt -l .`: exit 0, empty output.
- `go build ./...`: exit 0, empty output.
- `go vet ./...`: exit 0, empty output.
- `go test -count=1 ./...`: exit 0, all packages passed (`cmd/wwap-exam`, `cmd/wwap-go`, `conformance`, `discovery`, `evidence`, `wire`).
- `go test -race -count=1 ./...`: exit 0, all packages passed with `-race`.
- `./exam.sh`: exit 0, all 584 cases passed:

```text
Directions:
Signer/From    Consumer/To     Pass  Fail Unsup  Open HO-Ok HO-Fl HO-Un
-----------------------------------------------------------------------
(unsigned)     go               413     0     0     0     0     0     0
go             go               171     0     0     0     0     0     0

Summary: cases=584 pass=584 fail=0 unsupported=0 open=0 (open_cases=0) skipped=0 disagreements=0 (open=0) handover_pass=0 handover_fail=0 handover_unsupported=0 exit=0

Untested (unsupported) by program:
  go: operations=none; query_options=none
Result written to exam-result.json
```
