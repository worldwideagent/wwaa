# Result 8

The eighth version teaches the Go implementation what a signing key accepted later means (AMB-054). It uses only the Go standard library. Formatting, build, vet, unit tests, race-enabled tests, and all 879 examination cases pass. None is unsupported or open.

Each changed rule was temporarily reversed in a separate copy and verified to fail its named test.

## Changes and deciding sentences

### 1. Package `discovery` (`go/discovery`)

The deciding sentences in `PROFILE.md` (section 2, "Updates and withdrawal" and "Handing over to another implementation"; section 3, step 6) are:
- "When the authentication profile accepts a signature that it did not accept before, for example by a new key, by a key that is accepted again, or by a key with a wider scope, this is a gap like a refused key: it concerns all answers until the sources were read again. That holds also when the change happened while the reader was not running. Whoever changes the authentication profile MUST tell the reader. A change that only takes something away opens no gap. (AMB-054)"
- "The predecessor adds what the records do not show: that it had to refuse a key, or that a signing key was accepted later..."
- Table row 1: "A refused key, or what a signing key signed before it was accepted | All | Reading the sources again"
- "A signing key that is accepted again while nothing arrives makes the record usable. That does not end the gap of the third row, and it opens the gap of the first row, so the answers stay incomplete until the sources were read again. A restart or a handover at which a kept signature is accepted ends the gap of the third row, and not that of the first."
- "A known conflict, a failed source, a refused key, a signing key that was accepted after the last complete reading, or an authentic newer record that the reader cannot use makes an answer incomplete when it could hide a candidate."

Changes in `discovery/journal.go` and `discovery/resolve.go`:
- Added `Journal.NoteKeyAccepted()`, which sets `j.refusedAt = j.curEpoch()`. This opens the first-row gap across all non-impossible answers (leaving the closed list of impossible needs complete), reports `INCOMPLETE` in `Journal.View`, and ends only on a complete `SourcesRead` callback that began after the call. A `NoteKeyAccepted` call during `SourcesRead` stays open until a later complete `SourcesRead`.
- `Statement.RefusedKey` (`refused_key` in JSON) carries both a refused key and a signing key accepted later through `Save`, `Restore`, `Export`, and `ImportState`, so older `local-discovery/2` saved states still restore cleanly. A restart or handover at which a kept signature is accepted ends row 3 (`unacceptedAt = 0`) and preserves row 1 (`refusedAt > 0`).
- Replaced the raw `Step.Auth wire.Auth` field with `Step.Auth *AuthChange`, whose fields are unexported and must be constructed through `ReplaceAuth(a wire.Auth, keyAccepted bool) Step`. A caller replacing an authentication profile in a `Step` must explicitly state whether anything new is accepted, and the function comment documents the rule. Passing a nil `wire.Auth` or zero `AuthChange` returns `RUN_INPUT`.
- Updated the comment on `Restore` to tell callers that they must call `NoteKeyAccepted` when the authentication profile widened while the reader was not running.
- Added `TestNoteKeyAcceptedOpensRow1Gap`, `TestNoteKeyAcceptedSurvivesSaveRestoreExportImport`, and `TestReplaceAuthStep` in `discovery/review8_test.go`.

### 2. Program `wwap-exam` (`go/cmd/wwap-exam`)

The deciding sentences in `suite/INTERFACE.md` are:
- "`{"trust": [...]}` replaces the list of `trust` from this step on, for example since a key was retired. When the new list accepts a key for an issuer, a role, an audience or a capability for which the old list did not accept it, a signing key was accepted later in the words of the profile. The order of the list, a repeated entry and an entry that is split in two change nothing."
- "`complete` is false when a known conflict, an authentic newer record that the program cannot use, or a gap of section 2 of the profile could hide a candidate for this query."
- "`refused` | `true` when a key had to be refused, or a signing key was accepted later, and the sources were not read again since"

Changes in `cmd/wwap-exam/main.go`:
- Added `trustAllowed` and `trustAcceptsMore`. Each `trust` list is expanded into the allowed combinations of `(public_key, issuer, role, audience)` mapped to either all capabilities (when `capabilities` is absent) or an explicit set of capabilities. Entries with empty `roles`, empty `audiences`, or `capabilities: []` allow no combination and add nothing.
- `trustAcceptsMore(oldTrust, newTrust)` returns `true` if and only if `newTrust` allows any `(public_key, issuer, role, audience, capability)` that `oldTrust` did not allow: a new key, a key accepted again, a new issuer, role, audience, or capability, or an explicit capability list widened to all capabilities. Reordering entries or lists, repeating entries or list elements, splitting or merging entries across roles, audiences, or capabilities, and removing acceptance return `false`.
- `parseExamSteps` tracks the current `trust` list starting from the top-level `trust` of `directory.run` or `directory.export`, compares each `{"trust": [...]}` step against the immediately preceding `trust` list, and passes the result to `discovery.ReplaceAuth(tr, widened)`.
- Added `TestTrustStepAcceptsLaterInRunAndExport` and `TestTrustStepNoGapWhenNothingNewAccepted` in `cmd/wwap-exam/review8_test.go`.

### 3. Other commands in `go/cmd` and `go/examples`

Checked every other command and example in `go/`:
- `cmd/wwap-go`:
  - `capabilities`, `negotiate`, `conformance run`, `evidence examine`, `manifest publish`, and `manifest validate`: none of these keeps a saved discovery state across runs.
  - `discover [--init] REQUEST STATE SOURCE...`: keeps a saved discovery journal at `STATE` across runs and reads `pins` from `REQUEST` on every run. An operator can change `pins` between two runs while `wwap-go` is not running.
- `examples/generate` and `examples/*.json`: generates static synthetic example files only and never reads or mutates a saved discovery state across runs.

Changes in `cmd/wwap-go/main.go`:
- Under the existing exclusive store lock, `discover` now persists the active `pins` in a sibling `.pins` file next to the state file (written and synced atomically like the journal file).
- On any run without `--init`, `discover` loads the previous `.pins` file and compares it to the current `q.Pins` using `pinsAcceptMore`. That function partitions sequence intervals in `[1, wire.Max]` per key and checks whether `q.Pins.Verify` accepts any `(key, sequence, public key)` that `prevPins.Verify` did not accept (including new pins, widened sequence ranges, changed public keys, and unblocked overlapping ambiguous ranges; reordered, split, or narrowed ranges open no gap).
- If `pinsAcceptMore` returns `true`, or if an existing state file has no `.pins` sidecar yet, `discover` calls `j.NoteKeyAccepted()`. The saved state records `refused_key: true`, and `Cache.Issues` and `Selection.Issues` include `INCOMPLETE`.
- Write ordering avoids fail-open crash windows: when a gap was opened (or on `--init`), the state file is saved before `.pins`; when pins stayed the same or narrowed, `.pins` is saved before the state file.
- Added `TestDiscoverDetectsOfflinePinChanges` in `cmd/wwap-go/review8_test.go`.

### 4. What the text took back

The old sentence in `PROFILE.md` said that answers are complete for as long as a re-accepted key is accepted. That sentence was replaced by the AMB-054 rule that re-accepting a key opens row 1 and leaves answers incomplete until all sources are read again, and that a restart or handover at which a kept signature is accepted ends row 3 and not row 1.

Updated existing tests that relied on the old rule:
- `discovery/review5_test.go` (`TestAcceptedRecordPreventsInferredLoss`)
- `discovery/review6_test.go` (`TestHeldConflictStaysConflictWhenAllKeysRetired`, `TestAllKeptSignaturesSurviveRestartAndHandover`)
- `discovery/review7_test.go` (`TestFiveGapTable`, `TestRow3EndedByRestartOrHandoverWhenAccepted`)
- `cmd/wwap-exam/review6_test.go` (`TestDirectoryRestartAndExportKeepUnacceptedSignatures`)
- `cmd/wwap-exam/review7_test.go` (`TestDirectoryHandoverAndAllSourcesSteps`)

Updated documents that described the old behavior:
- `README.md`, `TRACE.md`, `AMBIGUITIES.md`, and `ASSUMPTIONS.md`.

## Choices where the text does not decide

1. **Missing `.pins` sidecar in `wwap-go discover`.** An older state file written before `.pins` tracking existed has no record of which keys the previous run accepted. On a non-`--init` run without a `.pins` sidecar, `discover` fails closed by calling `NoteKeyAccepted`.
2. **Fields compared by `pinsAcceptMore` in `wwap-go discover`.** `Journal.Add` calls `wire.Auth.Verify` and does not call `wire.Auth.Current`. Only `Verify` decides whether an incoming record was refused on arrival, so `pinsAcceptMore` compares what `Pins.Verify` accepts (`Key`, `First..Last`, canonical `Public`, and overlap ambiguity). Changes limited to `Current` fields (`active`, `start`, `end`, `skew`, `endpoint`, `control`) do not change arrival refusal and do not open the gap.
3. **Inert `trust` entries in `wwap-exam`.** A `trust` entry with empty `roles`, empty `audiences`, or `capabilities: []` authorizes zero combinations under `trust.Verify`. Adding or removing such an entry accepts no signature that was refused before, so it opens no gap.
4. **Signature of `discovery.Restore`.** `Restore(b []byte, a wire.Auth)` keeps its two-argument signature so existing callers keep compiling and older saved states remain directly readable, and documents in its comment that callers must call `NoteKeyAccepted` if the authentication profile widened while the reader was not running. In `discovery.Step`, replacing an authentication profile is enforced at compile time via `ReplaceAuth(a, keyAccepted)`.

## Rule-removal checks

Each changed rule was removed in a separate copy of `go/` and run against its detecting test:

| Removed or reversed rule | Detecting test and observed failure |
| --- | --- |
| `NoteKeyAccepted` sets `j.refusedAt` | `TestNoteKeyAcceptedOpensRow1Gap`: `NoteKeyAccepted did not set Statement.RefusedKey`. |
| `NoteKeyAccepted` uses `j.curEpoch()` so gaps during `SourcesRead` stay | `TestNoteKeyAcceptedOpensRow1Gap/NoteKeyAccepted_during_SourcesRead_stays_open_until_a_later_complete_SourcesRead`: `NoteKeyAccepted during SourcesRead was cleared`. |
| `play` calls `NoteKeyAccepted` on `ReplaceAuth(a, true)` | `TestReplaceAuthStep`: `ReplaceAuth(true) in Resolve` returned `Complete:true`. |
| `play` rejects nil `auth` in `AuthChange` | `TestReplaceAuthStep`: `ReplaceAuth(nil): got <nil>, want RUN_INPUT`. |
| `wwap-exam` `trust` step calls `trustAcceptsMore` (widening detected) | `TestTrustStepAcceptsLaterInRunAndExport/new_key_for_same_issuer`: `got complete=true, want false`. |
| `wwap-exam` `trust` step opens no gap when nothing new is accepted | `TestTrustStepNoGapWhenNothingNewAccepted/identical_single_entry`: `got complete=false, want true`. |
| `wwap-exam` tracks `curTrust` across sequential `trust` steps | `TestTrustStepAcceptsLaterInRunAndExport/retire_then_reaccept_compares_against_previous_trust_step_and_opens_row_1`: `Complete:true, want 1 candidate incomplete`. |
| `trustAcceptsMore` detects explicit capabilities widened to all capabilities | `TestTrustStepAcceptsLaterInRunAndExport/explicit_capabilities_widened_to_all_capabilities`: `got complete=true, want false`. |
| `trustAllowed` ignores entries with empty `capabilities: []` | `TestTrustStepNoGapWhenNothingNewAccepted/inert_entries_with_empty_roles_audiences_or_capabilities_add_nothing`: `got complete=false, want true`. |
| `wwap-go discover` detects offline widened `pins` | `TestDiscoverDetectsOfflinePinChanges/new_pin_added_while_not_running`: `expected INCOMPLETE issue`. |
| `wwap-go discover` fails closed when `.pins` sidecar is missing | `TestDiscoverDetectsOfflinePinChanges/older_saved_state_without_pins_sidecar_fails_closed`: `missing pins sidecar did not fail closed`. |
| `pinsAcceptMore` handles split ranges without opening a false gap | `TestDiscoverDetectsOfflinePinChanges/same_reordered_split_or_narrowed_pins_open_no_gap`: `split/narrow pins wrongly opened gap`. |

## Commands and results

All Go commands were run against `go/` with `GOCACHE=$PWD/.gocache GOTMPDIR=$PWD/.gotmp GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local GOTELEMETRY=off`.

- `gofmt -l go`: exit 0, empty output.
- `go -C go build ./...`: exit 0, empty output.
- `go -C go vet ./...`: exit 0, empty output.
- `go -C go test -count=1 ./...`: exit 0, all packages passed (`cmd/wwap-exam`, `cmd/wwap-go`, `conformance`, `discovery`, `evidence`, `wire`).
- `go -C go test -race -count=1 ./...`: exit 0, all packages passed with `-race`.
- `./exam.sh`: exit 0, all 879 cases passed:

```text
Directions:
Signer/From    Consumer/To     Pass  Fail Unsup  Open HO-Ok HO-Fl HO-Un
-----------------------------------------------------------------------
(unsigned)     go               569     0     0     0     0     0     0
go             go               310     0     0     0     0     0     0

Summary: cases=879 pass=879 fail=0 unsupported=0 open=0 (open_cases=0) skipped=0 disagreements=0 (open=0) handover_pass=0 handover_fail=0 handover_unsupported=0 exit=0

Untested (unsupported) by program:
  go: operations=none; query_options=none
Result written to exam-result.json
```

## One more step: ending the gap in `wwap-go discover` (`--all-sources`)

### 1. Option `--all-sources` and complete reading of sources

`wwap-go discover` now accepts `--all-sources` alongside `--init` (in either order before `REQUEST`, rejecting duplicate flags as `USAGE`):

```text
wwap-go discover [--init] [--all-sources] REQUEST STATE SOURCE...
```

- Calling `discover` with `--all-sources` and no `SOURCE` arguments is refused immediately with `USAGE` before touching the state.
- Without `--all-sources`, `discover` does not call `Journal.SourcesRead` and no gap ends, even when every named source is read completely.
- With `--all-sources`, `discover` runs ingestion inside `Journal.SourcesRead(ingest)`, whose callback returns `allRead`. Every named source must be fetched completely within budget without a read error (`item.ok`) and parsed as a valid manifest by `wire.Extract`.
  - A source that could not be reached (`unreachable`), was cut off by the byte budget or a stream read error (`incomplete`), was left unread because the byte budget reached zero (`unsearched`), or is not a valid manifest (`wire.Extract` error, marked `incomplete`) sets `allRead = false`, so no gap ends.
  - A valid manifest (including one without `service_catalog` or with an empty catalog) whose records are fed to `Journal.Add` keeps `allRead = true` even when individual records are refused (`NO_AUTHORITY`, `BAD_SIGNATURE`, malformed record, `STALE_SEQUENCE`, etc.), because `PROFILE.md` says: "A record that was refused counts as read."
  - When `allRead` is `true`, `Journal.SourcesRead` ends only the gaps that a complete reading ends (row 1 `refused_key` / later-accepted key, row 2 `dropped`, row 3 unaccepted-record hold from restart/handover) while preserving withdrawals, held conflicts, floors without records, unreadable handover records, and any gap that arises during the reading.

### 2. A key accepted later in the same run

**Decision:** When a key is accepted later in the same run (the operator updated `pins` in `REQUEST` before running `discover`, or an existing state had no `.pins` sidecar) and `--all-sources` is passed, a complete reading of every named source in this run **does** count as a reading after the change and ends the gap opened by that key change. Without `--all-sources`, or if any named source fails to be read completely, the gap stays open.

**Deciding sentence:** `PROFILE.md`, section 2 ("Handing over to another implementation"):
> "Reading the sources again means that every source was read completely after the gap arose. A record that was refused counts as read. A gap that arises during this reading stays, and when one source cannot be read, no gap ends by it."

Together with section 2 ("Updates and withdrawal") ("That holds also when the change happened while the reader was not running") and section 3, step 6 ("a signing key that was accepted after the last complete reading"): the authentication profile changed before this run began, so the gap arose prior to the reading (`j.NoteKeyAccepted()` runs before `j.SourcesRead(ingest)`), not during it, and every source in this run is fetched and checked under the new key list.

### 3. Crash-safe write order between state and `.pins`

Under the store lock, writes to the state file and the sibling `.pins` file are ordered so that stopping the program between writes always fails closed (documented in a two-sentence comment in `go/cmd/wwap-go/main.go`):
- On `--init` or widening (including missing `.pins`): write state before `.pins`. A stop between them leaves either `refused_key: true` in the state, or the narrower old `.pins` (or no `.pins`) next to the new state read completely under a superset of the old pins, so retrying with the new pins fails closed and reverting to the old pins never loses a withdrawal or falsely clears a gap.
- On same or narrowed pins (`!widened`): write `.pins` before state. A stop between them already persists the narrower `.pins` while leaving any prior gap intact in the old state, so retrying keeps the gap and re-accepting a retired key detects widening.
- When one run both widens and narrows while clearing the gap (`widened && narrowed && !j.Statement().RefusedKey`): remove `.pins` (via `removePins` with directory sync), write state, then write `.pins`. A stop at either boundary leaves no `.pins` file, so the next run fails closed whether it continues with the new key set or reverts to the old key set.

### 4. Rule-removal checks for `--all-sources` and write ordering

Each rule was temporarily removed or reversed in a separate copy of `go/` and verified to fail its detecting test in `cmd/wwap-go/review8_test.go`:

| Removed or reversed rule | Detecting test and observed failure |
| --- | --- |
| Refuse `--all-sources` with zero sources | `TestDiscoverAllSources/all-sources_with_no_source_at_all_is_refused`: `got <nil>, want USAGE`. |
| Without `--all-sources`, never call `SourcesRead` | `TestDiscoverAllSources/without_all-sources...`: `without --all-sources, gap wrongly ended`. |
| With `--all-sources`, call `SourcesRead` | `TestDiscoverAllSources/without_all-sources...`: `--all-sources did not end gap`. |
| Mark `allRead = false` on unreachable / cut-off / unsearched source (`!item.ok`) | `TestDiscoverAllSources/unreachable_source_prevents_gap_from_ending`: `unreachable source wrongly ended gap`. |
| Mark `allRead = false` on invalid manifest (`wire.Extract` error) | `TestDiscoverAllSources/invalid_manifest_prevents_gap_from_ending/broken_json`: `broken json: invalid manifest wrongly ended gap`. |
| Treat refused records inside a valid manifest as read (`allRead` separate from `partial`) | `TestDiscoverAllSources/refused_record_in_a_valid_manifest_counts_as_read_and_ends_gap/unauthentic_record` and `malformed_record`: `unauthentic record wrongly prevented gap from ending` / `malformed record wrongly prevented gap from ending`. |
| Call `NoteKeyAccepted` before `SourcesRead` (same-run reading counts after the change) | `TestDiscoverAllSources/key_accepted_later_in_the_same_run.../complete_reading_with_all-sources_ends_the_same-run_gap`: `same-run --all-sources did not end widened-key gap`. |
| Write state before `.pins` on widening | `TestDiscoverWriteOrderCrashSafety/widening_without_all-sources...`: `new pins: failed open after stop between state and pins`. |
| Write `.pins` before state on narrowing | `TestDiscoverWriteOrderCrashSafety/narrowing_with_all-sources...`: `narrow pins: failed open after interrupted narrowing+--all-sources`. |
| Remove `.pins` first on simultaneous widen + narrow clearing gap (tested against both state-first and `.pins`-first) | `TestDiscoverWriteOrderCrashSafety/simultaneous_widen_and_narrow...`: `stopStep 1 (old AC): failed open` (state-first) and `priorGap=false stopStep=1 (new BC): failed open` (`.pins`-first). |

### 5. Final verification commands

All Go commands were run against `go/` with `GOCACHE=$PWD/.gocache GOTMPDIR=$PWD/.gotmp GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local GOTELEMETRY=off`:
- `gofmt -l .`: exit 0, empty output.
- `go build ./...`: exit 0, empty output.
- `go vet ./...`: exit 0, empty output.
- `go test ./...`: exit 0, all packages passed.
- `go test -race ./...`: exit 0, all packages passed with `-race`.
- `./exam.sh`: exit 0, all 879 cases passed, 0 failed, 0 unsupported, 0 open.
