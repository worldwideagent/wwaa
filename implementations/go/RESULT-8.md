# Result 8

The eighth version implements the settled rule for a signing key accepted later (AMB-054), lets `wwap-go discover` end complete-reading gaps safely with `--all-sources`, stores the journal and accepted keys together in one file, holds the store lock before reading sources with `--all-sources` under bounded per-source read timeouts, and checks the 64-lowercase-hexadecimal `public_key` form in `wwap-exam`. It uses only the Go standard library. Formatting, build, vet, unit tests, race-enabled tests, and all 879 examination cases pass. None is unsupported or open.

Each changed rule was temporarily removed or reversed in a separate copy and verified to fail its named test.

## Changes and deciding sentences

### 1. Package `discovery` (`go/discovery`)

The deciding sentences in `PROFILE.md` (section 2, "Updates and withdrawal" and "Handing over to another implementation"; section 3, step 6) are:
- "When the authentication profile accepts a signature that it did not accept before, for example by a new key, by a key that is accepted again, or by a key with a wider scope, this is a gap like a refused key: it concerns all answers until the sources were read again. That holds also when the change happened while the reader was not running. Whoever changes the authentication profile MUST tell the reader. A change that only takes something away opens no gap. (AMB-054)"
- "The predecessor adds what the records do not show: that it had to refuse a key, or that a signing key was accepted later..."
- Table row 1: "A refused key, or what a signing key signed before it was accepted | All | Reading the sources again"
- "Reading the sources again means that every source was read completely after the gap arose. A record that was refused counts as read. A gap that arises during this reading stays, and when one source cannot be read, no gap ends by it."
- "A signing key that is accepted again while nothing arrives makes the record usable. That does not end the gap of the third row, and it opens the gap of the first row, so the answers stay incomplete until the sources were read again. A restart or a handover at which a kept signature is accepted ends the gap of the third row, and not that of the first."
- "A known conflict, a failed source, a refused key, a signing key that was accepted after the last complete reading, or an authentic newer record that the reader cannot use makes an answer incomplete when it could hide a candidate."

Implementation in `discovery/journal.go` and `discovery/resolve.go`:
- `Journal.NoteKeyAccepted()` sets `j.refusedAt = j.curEpoch()`. This opens the first-row gap across all non-impossible answers (leaving the closed list of impossible needs complete), reports `INCOMPLETE` in `Journal.View`, and ends only on a complete `SourcesRead` callback that began after the call. A `NoteKeyAccepted` call during `SourcesRead` stays open until a later complete `SourcesRead`.
- `Statement.RefusedKey` (`refused_key` in JSON) carries both a refused key and a signing key accepted later through `Save`, `Restore`, `Export`, and `ImportState`, so older `local-discovery/2` saved states still restore cleanly. A restart or handover at which a kept signature is accepted ends row 3 (`unacceptedAt = 0`) and preserves row 1 (`refusedAt > 0`).
- `Step.Auth` is `*AuthChange` with unexported fields, constructed through `ReplaceAuth(a wire.Auth, keyAccepted bool) Step`. A caller replacing an authentication profile in a `Step` must explicitly state whether anything new is accepted. Passing a nil `wire.Auth` or zero `AuthChange` returns `RUN_INPUT`.
- `Restore` documents in its comment that callers must call `NoteKeyAccepted` when the authentication profile widened while the reader was not running.
- Tests in `discovery/review8_test.go`: `TestNoteKeyAcceptedOpensRow1Gap`, `TestNoteKeyAcceptedSurvivesSaveRestoreExportImport`, and `TestReplaceAuthStep`.

### 2. Program `wwap-exam` (`go/cmd/wwap-exam`)

The deciding sentences in `suite/INTERFACE.md` are:
- "A public key has 64 lowercase hexadecimal digits. Anything else is `MALFORMED`."
- "`{"trust": [...]}` replaces the list of `trust` from this step on, for example since a key was retired. When the new list accepts a key for an issuer, a role, an audience or a capability for which the old list did not accept it, a signing key was accepted later in the words of the profile. The order of the list, a repeated entry and an entry that is split in two change nothing."
- "`complete` is false when a known conflict, an authentic newer record that the program cannot use, or a gap of section 2 of the profile could hide a candidate for this query."
- "`refused` | `true` when a key had to be refused, or a signing key was accepted later, and the sources were not read again since"

Implementation in `cmd/wwap-exam/main.go`:
- `parseTrust` requires every `trust` entry's `public_key` to be a string of exactly 64 lowercase hexadecimal digits (`isLowerHex(pubKey, ed25519.PublicKeySize*2)`) and refuses anything else as `MALFORMED` across `offer.verify`, `directory.run`, and `directory.export` (both top-level `trust` and `{"trust": [...]}` steps).
- `trustAllowed` and `trustAcceptsMore` expand each `trust` list into the allowed combinations of `(public_key, issuer, role, audience)` mapped to either all capabilities (when `capabilities` is absent) or an explicit set of capabilities. Entries with empty `roles`, empty `audiences`, or `capabilities: []` allow no combination and add nothing.
- `trustAcceptsMore(oldTrust, newTrust)` returns `true` if and only if `newTrust` allows any `(public_key, issuer, role, audience, capability)` that `oldTrust` did not allow. Reordering entries or lists, repeating entries or list elements, splitting or merging entries, and removing acceptance return `false`.
- `parseExamSteps` tracks the current `trust` list starting from the top-level `trust` of `directory.run` or `directory.export`, compares each `{"trust": [...]}` step against the immediately preceding `trust` list, and passes the result to `discovery.ReplaceAuth(tr, widened)`.
- Tests in `cmd/wwap-exam/review8_test.go`: `TestTrustStepAcceptsLaterInRunAndExport`, `TestTrustStepNoGapWhenNothingNewAccepted`, and `TestTrustPublicKeyForm`.

### 3. Command `wwap-go discover` (`go/cmd/wwap-go`)

Checked every command and example in `go/`:
- `capabilities`, `negotiate`, `conformance run`, `evidence examine`, `manifest publish`, `manifest validate`, and `examples/generate` keep no saved discovery state across runs.
- `discover [--init] [--all-sources] REQUEST STATE SOURCE...` keeps a saved discovery state at `STATE` across runs and reads `pins` from `REQUEST` on every run.

Implementation in `cmd/wwap-go/main.go`, `cmd/wwap-go/http.go`, `cmd/wwap-go/lock_unix.go`, and `cmd/wwap-go/lock_windows.go`:
- **Single-file state (`local-discovery-store/1`).** `discover` stores both the `local-discovery/2` journal and the active `pins` inside one JSON file at `STATE`:
  ```json
  {"journal":{"events":[...],"version":"local-discovery/2"},"pins":[...],"version":"local-discovery-store/1"}
  ```
  `save` writes the canonicalized JSON to a temporary file in the same directory, syncs and closes it, installs it atomically (`os.Link` + `os.Remove` on `--init`, `os.Rename` on update), and syncs the parent directory. The journal and the keys that belong to it always change in one step; no separate `.pins` file is written or read.
- **Older saved states without keys.** `loadStore` still reads older `local-discovery/2` state files that carry no `pins`. Because their accepted keys are unknown, `discover` calls `j.NoteKeyAccepted()` to open the first-row gap, and upgrades the file to `local-discovery-store/1` on save.
- **Offline key-widening detection.** On every non-`--init` run, `discover` compares the stored `pins` with the current `q.Pins` using `pinsAcceptMore`, which partitions `[1, wire.Max]` per key and checks whether `q.Pins.Verify` accepts any `(key, sequence, public key)` that `prevPins.Verify` did not accept (including new pins, widened sequence ranges, changed public keys, and unblocked overlapping ambiguous ranges; reordered, split, or narrowed ranges open no gap). When `pinsAcceptMore` returns `true` (or the state held no keys), `discover` calls `j.NoteKeyAccepted()`.
- **Ending gaps with `--all-sources`.** `--all-sources` (accepted in either order with `--init`, rejecting duplicate flags and zero `SOURCE` arguments with `USAGE`) runs ingestion inside `Journal.SourcesRead(ingest)`.
  - Without `--all-sources`, `Journal.SourcesRead` is never called and no gap ends, so sources are read before taking the store lock.
  - With `--all-sources`, `discover` takes the exclusive store lock **before** reading the first source and keeps it until the state is saved, so every source is read strictly after any prior run finalized its state (preventing a stale reading from ending a gap opened by an overlapping run that refused a record). `README.md` notes that a run with `--all-sources` makes other runs on the same state wait.
  - Every source read has a 5-second time limit (`fetchTimeout`): `http.Client.Timeout` bounds HTTP connection, TLS, headers, and body reads, and `fetchFile` applies the same 5-second timer to local file source reads, so a waiting run cannot wait forever.
  - `ingest` returns `true` only when every named source was fetched completely within budget and time limit (`item.ok`) and parsed by `wire.Extract` as a valid manifest. Unreachable, cut-off, timed-out, unsearched, or invalid-manifest sources return `false` so no gap ends. Refused records inside a valid manifest (`NO_AUTHORITY`, `BAD_SIGNATURE`, malformed record, `STALE_SEQUENCE`, etc.) count as read (`allRead` stays `true`). When `allRead` is `true`, `Journal.SourcesRead` ends only complete-reading gaps (row 1, row 2, row 3) while keeping withdrawals, conflicts, floors, unreadable handover records, and gaps that arise during the reading.
- **A key accepted later in the same run.** When `pins` widened before a `--all-sources` run (or an older `local-discovery/2` state had no stored keys), `j.NoteKeyAccepted()` runs under the lock before the first source is fetched and before `j.SourcesRead(ingest)`. Because every source is read completely under the new key list after the gap arose, a complete `--all-sources` reading ends that gap; omitting `--all-sources` or failing any source leaves it open. The deciding sentence is `PROFILE.md`, section 2 ("Handing over to another implementation"): "Reading the sources again means that every source was read completely after the gap arose. A record that was refused counts as read. A gap that arises during this reading stays, and when one source cannot be read, no gap ends by it."
- **State and lock-file guards.** `openState` uses `os.Lstat` (and `O_NOFOLLOW` on Unix) to refuse symlinks and non-regular files as `STATE` so another path cannot bypass the lock. Unix `lockStore` opens `.STATE.lock` with `O_NOFOLLOW` and rechecks `os.SameFile` against `os.Lstat(lockPath)` after acquiring `flock`, reacquiring the live lock file if the old one was deleted while waiting.

## First-read-to-last-write audit of `wwap-go discover`

Every step of `discover` was walked from the first read to the last write, asking at each point: (a) what if another run did something here, (b) what if the program stops here, and (c) what if a file was put back or left over?

| Step | What if another run did something here? | What if the program stops here? | What if a file was put back or left over? | Status / correction |
| --- | --- | --- | --- | --- |
| 1. Parse flags & args (`--init`, `--all-sources`, `REQUEST`, `STATE`, `SOURCE...`), clean `STATE` path | Independent; no shared state touched yet. | Nothing written or locked. | Irrelevant; `--all-sources` with zero sources is refused before touching any file. | Verified; added `filepath.Clean(args[1])` so trailing slashes normalize before deriving `.STATE.lock`. |
| 2. Read and validate `REQUEST` (`load(args[0], &q)` via `openRegular` + `wire.Exact`, `q.Validate()`) | `REQUEST` is read-only; atomic replacement gives a consistent old or new request, and the single in-memory `q.Pins` is used for the whole run. Partial overwrite fails `wire.Exact` before touching `STATE`. | Nothing written or locked. | Putting back an older `REQUEST` is compared against the `pins` stored inside `STATE`: widening opens row 1; narrowing updates stored `pins` so re-accepting later opens row 1. Non-regular files (FIFO/dir) are refused without blocking. | Verified safe. |
| 3. Fetch sources before lock (only when `!allSources`) | Another run may ingest a withdrawal or change `pins` and save. Because `!allSources` never calls `SourcesRead`, no gap ends; stale offers from early reads cannot overwrite newer withdrawals (`STALE_SEQUENCE`), and if the other run saved narrower `pins`, this run sees widening under the lock and opens row 1. | Nothing written to `STATE`; no lock held. | Leftover non-regular source files (FIFO/dir) are rejected without blocking; slow HTTP or file sources time out after 5 seconds. | **Corrected:** moved `--all-sources` fetching inside the lock (step 6 below) and added a 5-second time limit to local file source reads (`fetchFile`) in addition to `http.Client.Timeout`. |
| 4. Acquire exclusive lock (`lockStore(path)`) | Serializes every run on `STATE` (from restore through save, and from before the first source read for `--all-sources`). | Kernel releases `flock` / `LockFileEx` automatically on process exit or kill; next run is never stuck. | Leftover `.STATE.lock` is safely reused and holds no protocol state. Symlink/FIFO at `.STATE.lock` is refused (`STATE_LOCK`). If `.STATE.lock` was deleted while a run waited, Unix `lockStore` detects `!os.SameFile` after `flock`, drops the unlinked fd, and reacquires the live lock file. | **Corrected:** added `O_NOFOLLOW` and `os.SameFile` recheck loop in `lock_unix.go`. |
| 5. Check `--init` (`os.Lstat(path)`) or load existing `STATE` (`readStateFile` + `loadStore` + `pinsAcceptMore` -> `NoteKeyAccepted`) | Protected by exclusive lock; no other `discover` run can modify `STATE` here. A concurrent `--init` blocks on the lock and then sees `STATE_EXISTS`. | Nothing written; lock released by OS/defer; `STATE` unchanged. | **Symlink at `STATE`**: previously `file()` followed symlinks, which could read a target state under the symlink's lock and replace the symlink on rename. **Older `local-discovery/2` state without keys**: readable, opens row-1 gap (`!hasPins`). **Leftover `.pins` sidecar**: ignored (never read). **Restored backup of `STATE`**: carries the `pins` that belonged to that backup, so widening against current `pins` opens row 1. | **Corrected:** unified journal + `pins` into one file (`local-discovery-store/1`), removed all `.pins` code, and added `openState` (`os.Lstat` + `O_NOFOLLOW`) to refuse symlink `STATE` files. |
| 6. Fetch sources under lock (only when `allSources`) | Exclusive lock is already held, so no overlapping run can refuse a key, ingest records, or save `STATE` until this run finishes and saves. Every source is read strictly after any prior gap arose. | Nothing written to `STATE`; lock released by OS/defer; `STATE` unchanged. | Every source read (HTTP and local file) is bounded by `fetchTimeout` (5s) and `budget` (4 MiB) so a stalled source cannot hold the lock forever and fails closed (`allRead = false`). Non-regular files are refused without blocking. | **Corrected:** moved `--all-sources` fetching after `lockStore` and state restore; added `fetchFile` timeout and README warning that `--all-sources` makes other runs wait. |
| 7. Ingest fetched manifests (`j.SourcesRead(ingest)` if `allSources`, else `ingest()`) | Exclusive lock is held; in-memory `j` only. | Nothing written to `STATE`; lock released; `STATE` unchanged. | Unreachable, cut-off, timed-out, unsearched, or invalid-manifest sources keep `allRead = false` so no gap ends. Refused records inside valid manifests count as read. | Verified safe. |
| 8. Write and sync temp file (`os.CreateTemp`, `Write`, `syncFile`, `Close`) | Exclusive lock is held; unique `.journal-*` temp file cannot collide with other runs. | Temp file is removed on error or left as an unread `.journal-*` orphan on crash; `STATE` is untouched. | Leftover `.journal-*` files are never read and never collide with `os.CreateTemp`. | Verified safe. |
| 9. Install single-file state (`os.Link` + `os.Remove` on `--init`; `os.Rename` on update) | Exclusive lock is held. `os.Link` fails with `EEXIST` if an external actor created `STATE` without locking, avoiding overwrite. | Before `Link`/`Rename`: `STATE` is absent (`--init`) or holds the complete previous `(journal, pins)` pair. After `Link` (even before `Remove(tmp)`): `STATE` holds the complete synced new `(journal, pins)` pair, and the orphan `.journal-*` hard link is unread and never mutated in place (subsequent updates use `os.Rename`). After `Rename`: `STATE` holds the complete synced new `(journal, pins)` pair. Never a split between journal and keys. | Leftover `.pins` or `.journal-*` files cannot affect subsequent runs. | **Corrected:** single-file atomic install replaces two-file write ordering and `removePins`. |
| 10. Sync parent directory (`syncDirectory(dir)`) | Exclusive lock is held. | On process crash without power loss, `STATE` is already atomically installed; on power loss before dir sync, filesystem has either the complete old `(journal, pins)` or complete new `(journal, pins)`. Failure returns `STATE_SYNC` rather than success. | No split state possible. | Verified safe. |
| 11. Unlock (`unlock()`) and render `View` / `Search` to stdout | Another run may acquire the lock immediately after `unlock()`; this run's output reflects the exact state it saved before unlocking, and the other run runs strictly after it. | `STATE` is already durably saved and consistent; caller sees broken/empty stdout and non-zero exit/signal. | No files read or written here. | Verified safe. |

## What the text took back

The old sentence in `PROFILE.md` said that answers are complete for as long as a re-accepted key is accepted. That sentence was replaced by the AMB-054 rule that re-accepting a key opens row 1 and leaves answers incomplete until all sources are read again, and that a restart or handover at which a kept signature is accepted ends row 3 and not row 1. Existing tests and documents (`discovery/review5_test.go`, `discovery/review6_test.go`, `discovery/review7_test.go`, `cmd/wwap-exam/review6_test.go`, `cmd/wwap-exam/review7_test.go`, `README.md`, `TRACE.md`, `AMBIGUITIES.md`, `ASSUMPTIONS.md`) were updated accordingly.

## Choices where the text does not decide

1. **Single-file wrapper version (`local-discovery-store/1`).** `discovery.Journal.Save` and `discovery.Restore` remain unchanged for library callers (`local-discovery/2`), while `cmd/wwap-go` wraps the journal JSON and active `pins` together in `local-discovery-store/1` and still accepts older `local-discovery/2` files (opening row 1 because their keys are unknown).
2. **Fields compared by `pinsAcceptMore` in `wwap-go discover`.** `Journal.Add` calls `wire.Auth.Verify` and does not call `wire.Auth.Current`. Only `Verify` decides whether an incoming record was refused on arrival, so `pinsAcceptMore` compares what `Pins.Verify` accepts (`Key`, `First..Last`, canonical `Public`, and overlap ambiguity). Changes limited to `Current` fields (`active`, `start`, `end`, `skew`, `endpoint`, `control`) do not open row 1.
3. **Inert `trust` entries in `wwap-exam`.** A `trust` entry with empty `roles`, empty `audiences`, or `capabilities: []` authorizes zero combinations under `trust.Verify`. Adding or removing such an entry opens no gap.
4. **Per-source read time limit (`fetchTimeout = 5s`).** Both HTTP/HTTPS and local file source reads share the 5-second time limit so a `--all-sources` run holding the store lock has a bounded worst-case duration (at most 8 sources) and cannot block waiting runs indefinitely.

## Rule-removal checks

Each changed rule was removed or reversed in a separate copy of `go/` and run against its detecting test:

| Removed or reversed rule | Detecting test and observed failure |
| --- | --- |
| `NoteKeyAccepted` sets `j.refusedAt` | `TestNoteKeyAcceptedOpensRow1Gap`: `NoteKeyAccepted did not set Statement.RefusedKey`. |
| `NoteKeyAccepted` uses `j.curEpoch()` so gaps during `SourcesRead` stay | `TestNoteKeyAcceptedOpensRow1Gap/NoteKeyAccepted_during_SourcesRead...`: `NoteKeyAccepted during SourcesRead was cleared`. |
| `play` calls `NoteKeyAccepted` on `ReplaceAuth(a, true)` | `TestReplaceAuthStep`: `ReplaceAuth(true) in Resolve` returned `Complete:true`. |
| `play` rejects nil `auth` in `AuthChange` | `TestReplaceAuthStep`: `ReplaceAuth(nil): got <nil>, want RUN_INPUT`. |
| `wwap-exam` `trust` step widens via `trustAcceptsMore` | `TestTrustStepAcceptsLaterInRunAndExport/new_key_for_same_issuer`: `got complete=true, want false`. |
| `wwap-exam` `trust` step opens no gap when nothing new accepted | `TestTrustStepNoGapWhenNothingNewAccepted/identical_single_entry`: `got complete=false, want true`. |
| `wwap-exam` tracks `curTrust` across sequential `trust` steps | `TestTrustStepAcceptsLaterInRunAndExport/retire_then_reaccept...`: `Complete:true, want 1 candidate incomplete`. |
| `wwap-exam` `parseTrust` requires 64 lowercase hex digits in `public_key` | `TestTrustPublicKeyForm` (all 5 entry points across `offer.verify`, `directory.run`, `directory.export`): `offer.verify` returned `UNAUTHENTIC` instead of `MALFORMED`; `directory.run` and `directory.export` returned `ok` instead of `refused MALFORMED`. |
| `wwap-go discover` refuses `--all-sources` with zero sources | `TestDiscoverAllSources/all-sources_with_no_source_at_all_is_refused`: `got <nil>, want USAGE`. |
| Without `--all-sources`, never call `SourcesRead` | `TestDiscoverAllSources/without_all-sources...`: `without --all-sources, gap wrongly ended`. |
| With `--all-sources`, call `SourcesRead` | `TestDiscoverAllSources/without_all-sources...`: `--all-sources did not end gap`. |
| Mark `allRead = false` on unreachable / cut-off / unsearched / invalid-manifest source | `TestDiscoverAllSources/unreachable_source...`, `invalid_manifest...`: `wrongly ended gap`. |
| Refused records in valid manifest count as read | `TestDiscoverAllSources/refused_record_in_a_valid_manifest...`: `wrongly prevented gap from ending`. |
| Call `NoteKeyAccepted` before `SourcesRead` (same-run reading counts after change) | `TestDiscoverAllSources/key_accepted_later_in_the_same_run...`: `same-run --all-sources did not end widened-key gap`. |
| With `--all-sources`, take store lock before reading the first source | `TestDiscoverAllSourcesLocksBeforeReading/real_overlapping_processes...`: `Run B showed withdrawn offer as complete (read before lock)`; `synchronized_overlapping_runs...`: `Run A completed while Run B (--all-sources) was still reading sources`. |
| Without `--all-sources`, read sources before taking the lock | `TestDiscoverAllSourcesLocksBeforeReading/without_all-sources...`: `non---all-sources run blocked on lock before reading source`. |
| HTTP source read time limit (`http.Client.Timeout`) | `TestDiscoverSourceReadTimeLimit/http_header_hang...` and `http_body_hang...`: `discover --all-sources did not time out on hanging HTTP headers` / `body`. |
| Local file source read time limit (`fetchFile`) | `TestDiscoverSourceReadTimeLimit/local_file_stall...`: `discover --all-sources did not time out on stalled local file source`. |
| Older `local-discovery/2` state without keys opens row-1 gap | `TestDiscoverSingleFileState/older_local-discovery/2...`: `older state without keys failed to open gap`. |
| Stored `pins` inside single state file checked via `pinsAcceptMore` (backup rollback & stop-at-write) | `TestDiscoverSingleFileState/restoring_an_older_copy...`: `putting back older state file did not open gap`; `TestDiscoverStopAtEachWrite/widening_with_all-sources...`: `temp_sync: showed withdrawn offer as complete before rename`. |
| Refuse symlink `STATE` file (`openState`) | `TestDiscoverRefusesSymlinkStateAndReacquiresDeletedLock/symlink_state_file...`: `symlink state was not refused: got <nil>, want OPEN`. |
| Recheck live lock inode after `flock` (`os.SameFile`) | `TestDiscoverRefusesSymlinkStateAndReacquiresDeletedLock/waiter_reacquires_live_lock_file...`: `waiter acquired deleted lock inode concurrently with holder 2 on live lock file`. |

## Commands and results

All Go commands were run against `go/` with `GOCACHE=$PWD/.gocache GOTMPDIR=$PWD/.gotmp GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local GOTELEMETRY=off`:

- `gofmt -l .`: exit 0, empty output.
- `go build ./...`: exit 0, empty output.
- `go vet ./...`: exit 0, empty output.
- `go test ./...`: exit 0, all packages passed (`cmd/wwap-exam`, `cmd/wwap-go`, `conformance`, `discovery`, `evidence`, `wire`).
- `go test -race ./...`: exit 0, all packages passed with `-race`.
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
