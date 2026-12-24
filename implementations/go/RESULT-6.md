# Result 6

The sixth version uses only the Go standard library. Formatting, builds (host, Linux, and Windows), vet (host, Linux, and Windows), unit tests, race-enabled tests, and all 584 examination cases pass. None is unsupported or open.

Each changed rule was temporarily reversed in a separate copy and verified to fail its named test.

## Part 1: new sentences

### 1. Rules for reading in every version (AMB-048)

The deciding sentences in `PROFILE.md` and `CONFORMANCE.md` are: "A record is JSON in UTF-8. Text that is not valid UTF-8, a byte order mark at the start, an escape for one half of a surrogate pair, a duplicate member name at any depth, arrays and objects nested more than 64 deep, a number outside the rule below and trailing data MUST be refused. The outermost object is the first level. These rules for reading hold in every version of this profile. A record that breaks one of them cannot be read" and "The object is read with the rules for reading of the profile."

`wire.Canonical` (`wire/json.go`) explicitly checks for non-empty valid UTF-8, rejects a leading UTF-8 byte order mark (`0xEF 0xBB 0xBF`), rejects lone high and low surrogate escapes in both keys and values (while accepting valid surrogate pairs and escaped backslashes), checks container nesting depth up to 64 with the outermost object or array as level 1, enforces digits-only safe integers (0 to 9007199254740991), rejects trailing data after the root value, and rejects duplicate member names at any depth. Because `wire.Envelope` and `wire.ParseBody` call `wire.Canonical` before profile checks, these rules hold in every version. `conformance.EvaluateJSON` and `evidence.Assess` apply the same reading rules.

### 2. Endpoint form (AMB-049)

The deciding sentence in `PROFILE.md` is: "Begins with the lowercase text `https://`, followed by a host, optionally a colon and a port, and optionally a path that begins with `/`. The host consists of letters, digits, `.`, `-` and `_`, or it is an IPv6 address in square brackets without a zone. The port is a number from 1 to 65535, written with digits only and without a leading zero. The path contains none of the characters `@`, `?`, `#` and `\`, and two hexadecimal digits follow each `%` in it."

`wire.HTTPS` (`wire/offer.go`) parses the scheme, authority, and path directly without relying on permissive URL parsing. Non-IPv6 hosts allow only ASCII letters, digits, `.`, `-`, and `_`. Bracketed hosts must be valid IPv6 addresses with no zone (`%`). Ports must be 1 to 65535 using digits only and no leading zero. Paths reject `@`, `?`, `#`, and `\` and require two hexadecimal digits after every `%`.

### 3. Received record limit and manifest limit (AMB-050)

The deciding sentences in `PROFILE.md` are: "The text of a single record has at most 1048576 bytes as received. A longer one MUST be refused as malformed without being read, and it changes nothing. This limit holds in every version of this profile", "The canonical form of a record has at most 131072 bytes. A larger one MUST be refused. This is a rule like the others of this section: an authentic record above the limit still takes part in the order of arrival below", and "A reader has to be able to process a manifest of 1048576 bytes and a catalog of 32 records. It MAY stop beyond that. Then it MUST report the source as incompletely read."

`wire.Envelope` and `wire.ParseBody` (`wire/offer.go`) enforce `wire.MaxReceivedRecordBytes` (1048576) first before reading JSON, so every library entry point (`Envelope`, `Parse`, `ParseBody`, `Authenticate`, `Verify`, `Sign`, `ReadCatalog`, `ReadManifest`, `Journal.Add`) refuses a longer record as `RECEIVED_SIZE` (`MALFORMED`) without reading it and without changing journal state, even for other profile versions or unknown profiles. The 131072-byte canonical limit remains at step 5 of refusal order. In `cmd/wwap-go`, manifests up to the 4 MiB local budget (with any catalog size, above 32 records) are processed in full, and stopping at the 4 MiB limit reports the source status as `incomplete` and sets `truncated`.

### 4. Profile values that name a version (AMB-051)

The deciding sentence in `PROFILE.md` is: "The `profile` value that names a version is `WWAP-SERVICE/` followed by one or more groups of the digits 0 to 9, with a single dot between two groups. Every other value names no version of this profile. Two values name the same version only when all their characters are equal, so `WWAP-SERVICE/00.1` is not this version."

`profileVersion` in `wire/offer.go` matches `WWAP-SERVICE/` followed by one or more nonempty ASCII-digit groups separated by single dots. Values matching this grammar other than `WWAP-SERVICE/0.1` (including `WWAP-SERVICE/00.1`) authenticate at step 3 before step 4 `UNSUPPORTED` refusal and fence predecessors when authentic in `Journal.Add`. Every other valid identifier is refused as `UNSUPPORTED` at step 2 before authentication and changes nothing.

### 5. Valid needs and closed list of impossible needs (AMB-052, AMB-045)

The deciding sentences in `PROFILE.md` are: "Each value by itself follows the rule for its member in section 2. Whether an offer can have two of them together is no question of the form. Each of its lists holds distinct identifiers, at most 32. An empty list of operations asks for nothing. A need that breaks such a rule is malformed, whatever else it asks for" and "Nothing can hide a candidate from a need that no offer can meet, so the empty answer to it is complete. Such needs are exactly these: a settlement service for free, a free service or adapter together with an asset, a rail, another identifying member of a rail, an operation or a settlement operator, and an empty list of acceptable issuers or settlement operators. For every other need the reader assumes that an offer could meet it."

`discovery.ParseQuery` (`discovery/resolve.go`) adds `exponent`, `proof_policy`, and `finality`, checks `effect` by itself (`observe`, `execute`, or `settle`), checks `exponent` by itself (0 to 18), validates list uniqueness and length up to 32, and treats an empty `operations` list as asking for nothing. Cross-member pairs such as a service or adapter with `effect: "settle"`, a settlement need with `effect: "observe"` or `"execute"`, or `asset_id: "KNC-GENESIS"` with an exponent other than 6 are valid. Known-field validation runs before checking unknown requirements so a malformed need or query is refused as `MALFORMED` even when it also asks for an unsupported requirement such as `scope`, `authority`, or `exposure` (`TestMalformedQueryWithUnsupportedRequirementIsMalformed` and `TestMalformedQueryWithUnsupportedRequirementExam`). `tupleNeed`, `freeExcluded`, and `noOfferCanMeet` include `exponent`, `proof_policy`, and `finality`, and `noOfferCanMeet` matches the exact closed list, so valid cross-member needs outside that list find nothing and become incomplete when a known gap exists.

### 6. Held conflicts when all keys are retired

The deciding sentences in `PROFILE.md` are: "A held conflict stays one when the keys of its records are retired later" and "A conflict that the predecessor held stays a conflict until an authentic higher sequence arrives, also when the successor accepts only one of its records or none."

`Journal.View` (`discovery/journal.go`) checks `h.conflict` before `len(accepted) == 0`, so a held conflict reports `CONFLICT` and keeps matching queries incomplete even when all keys of its records are retired, both before and after a restart or handover. `Restore` and `ImportState` keep all conflicting bodies at the highest sequence and mark the head as conflicted regardless of how many signatures remain accepted. `SourcesRead` does not clear a held conflict; only an authentic higher sequence ends it.

Note on an older unit test: `TestConflictStaysConflictWhileAnyBodyAccepted` in `discovery/review5_test.go` previously expected a conflict with no accepted keys to become `UNAUTHENTIC` and complete. That contradicted the new sentence "A held conflict stays one when the keys of its records are retired later" and was updated to expect `CONFLICT` and incomplete. All 584 existing examination suite cases pass unchanged.

### 7. Handing over, kept signatures, held unaccepted records, and floors

The deciding sentences in `PROFILE.md` are: "A held record whose signatures are no longer accepted, for example since the keys were retired, offers nothing. Its sequence and its body still count in steps 2 to 4. The reader has checked this record and knows what it said, so this alone makes no answer incomplete. After a restart or a handover it does, as the next section says", "It consists of the held signed records: for each key the latest record with every signature that the reader kept, also one that is no longer accepted, or the conflicting records", "The predecessor adds what the records do not show: that it had to refuse a key, and the keys of which it dropped a signature, with their sequence", "A record without an accepted signature, for example since its key was retired, stays held. It offers nothing. Its sequence and its body still count in steps 2 to 4 above", "A sequence that comes without its record is the floor of its key. A lower sequence is stale", and "A dropped signature, or a held record without an accepted signature, can hide only the record of its own key, and only while no signature over that record is accepted. A higher sequence of the key ends that. Reading the sources again ends both. A floor whose record no source has stays a gap, since the successor knows that a newer record exists and not what it says. It ends when a record with that sequence or a higher one arrives. The successor cannot see why a signature is not accepted, so its answer can be incomplete where the answer of the predecessor was complete."

`Save`, `Restore`, `Portable`, `Export`, `ExportState`, and `ImportState` (`discovery/journal.go`, `discovery/resolve.go`) all preserve every kept signature up to the limit of eight per canonical body:
- Before a restart, key retirement of a non-conflicting held record with no dropped signature stays `UNAUTHENTIC` (offers nothing and makes no answer incomplete) while the held record stays in `j.heads[k]` so lower sequences are `STALE_SEQUENCE`, a different body at the same sequence triggers `CONFLICT`, and an accepted signature over the same body or re-acceptance of any kept key makes it usable again.
- `Portable` exports every kept signature in `h.records` for each key, including signatures that are no longer accepted, both when some signatures are accepted and when none is accepted, and for every body of a held conflict.
- `Restore` and `ImportState` share `replayPredecessor`. For each body at the highest sequence, it deduplicates signatures, orders accepted signatures ahead of unaccepted ones, and keeps up to eight signatures per body (including unaccepted signatures when some or none are accepted). If more than eight distinct signatures arrive for one body, it keeps eight and sets the dropped-signature marker. When any kept key is accepted again later, the record becomes usable and complete again; re-exporting clears any resolved named key from `Statement.RefusedKeys` while still exporting all kept signatures.
- After a restart or handover, a held record without an accepted signature stays in `j.heads[k]` (and in `j.log`) with `unacceptedHold = true`. It offers no candidate, makes queries its key can hide incomplete, rejects lower sequences as `STALE_SEQUENCE`, triggers `CONFLICT` on a different body at the same sequence, and becomes usable and complete if any kept key is accepted again, an accepted signature over the same body arrives, or a higher sequence arrives.
- `Statement` carries `Dropped []KeySequence` (dropped-signature keys with their sequence) and `Floors []KeySequence` (floors without records), and `Statement.Incomplete()` returns `true` when `Floors` is nonempty. A floor whose record is missing reports `INCOMPLETE` in `Journal.View`, makes matching answers for its key incomplete in `completeness` (leaving needs of other keys and impossible needs complete), and rejects lower sequences as `STALE_SEQUENCE`. `Journal.SourcesRead` still ends the gap of a refused key, of a dropped signature over a held record, and of a held record without an accepted signature, and does not end the gap of a floor whose record is missing. The same holds for a floor that came with the predecessor statement alone (via `Floors` or `Dropped` without a record), after export and import, and after a restart. An authentic record with the sequence of the floor or a higher one ends the gap of its key. A dropped-signature entry is cleared automatically when a higher sequence is held or arrives, and `NotePredecessor` keeps head-owned dropped signatures scoped and avoids copying superseded `DroppedKeys` when `Dropped` gives the sequence. Cleared statement slices normalize to `nil` so saved states round-trip cleanly through `Restore`.
- `TestAllKeptSignaturesSurviveRestartAndHandover`, `TestHeldRecordWithRetiredSignaturesBeforeAndAfterRestart`, `TestHandoverHeldUnacceptedRecordAndFloor`, `TestMissingRecordFloorGapAcrossSourcesReadExportAndRestart`, `TestDirectoryRestartAndExportKeepUnacceptedSignatures`, and `TestDirectoryTrustStepAndQueryOptions` cover these paths. Older unit tests in `discovery/review5_test.go` (`TestAcceptedRecordPreventsInferredLoss`, `TestCompleteHandoverHasNoStatementAndStaysComplete`) and `cmd/wwap-exam/review6_test.go` (`TestDirectoryTrustStepAndQueryOptions`) that expected `Portable` or `directory.export` to drop retired kept signatures were updated to match the exact sentence.

### 8. Examination interface

Following `INTERFACE.md` and `CONFORMANCE.md`:
- `trusted` (`cmd/wwap-exam/main.go`) supports optional `capabilities` (`*[]string`). Omitting it allows all capabilities; an empty list allows none; a non-empty list allows only listed capabilities, refusing others as `UNAUTHENTIC`.
- `directory.run` and `directory.export` support `{"trust": [...]}` steps via `discovery.Step.Auth`, replacing the active `wire.Auth` from that step onward.
- `capabilities` lists `exponent`, `proof_policy`, and `finality` in `query_requirements`.
- `evidence.assess` (`evidence/assess.go`) accepts either `rows` or `raw` (JSON text of rows validated under the profile reading rules) and accepts `outcome: "censored"`, counting it as `unknown` with no paid support.
- `case.evaluate` (`conformance.EvaluateCaseJSON` in `conformance/examples.go`, `cmd/wwap-exam/main.go`) accepts either `facts` or `raw` (JSON text of the observations object validated under the profile reading rules). Following `INTERFACE.md` ("A program checks the name of the operation, and for `case.evaluate` the name of the case, before anything else in the request") and `CONFORMANCE.md`, `slug` must be text (otherwise `MALFORMED`), and an unknown case name is refused as `UNSUPPORTED` before checking extra fields, `facts`/`raw` presence or types, or reading the observations object.
- Operation names are checked before anything else in the request (`handle` and `do` in `cmd/wwap-exam/main.go`). `op` must be text (otherwise `MALFORMED`). An unknown operation returns `status: "unsupported"` even when `input` is `null`, absent, or of the wrong type.
- `directory.run` never cuts its candidate list. `TestDirectoryRunNeverCutsCandidates` checks 17 settlement offers with 16 distinct rails each (272 settlement candidates and 272 joined paid service candidates).
- Malformed queries return `status: "refused", class: "MALFORMED"`, also when they carry an unsupported requirement; valid queries with an unknown requirement return `status: "unsupported"`.
- `id` is echoed verbatim and never inspected to alter behavior.

## Part 2: reviewer-reported faults and nearby faults

All six reported faults were confirmed in the code and fixed.

1. **Concurrent `discover` loses a withdrawal (`cmd/wwap-go/main.go`, `lock_unix.go`, `lock_windows.go`).** Confirmed: two processes could restore the same state and overwrite each other on rename. Fixed by fetching sources first, then holding an OS-managed exclusive file lock (`syscall.Flock` on Unix, `LockFileEx` on Windows) on a sibling lock file across restore (or `--init` existence check), ingestion, and save. Because the lock is kernel-managed, a killed or crashed process releases it automatically and never leaves an unusable store. Verified with two real concurrent `wwap-go` processes and a `SIGKILL` lock-holder test.
2. **`save` did not sync the folder (`cmd/wwap-go/main.go`, `lock_unix.go`, `lock_windows.go`).** Confirmed: `save` synced the temporary file but never synced the parent directory after `Link` or `Rename`. Fixed by calling `syncDirectory` after installing the new file (and removing the temp link after `os.Link`) and checking every write, sync, close, install, and directory-sync error before reporting success.
3. **Journal grew on repeated deliveries (`discovery/journal.go`).** Confirmed: `Add` appended every delivery to `j.log`, including exact copies, superseded lower sequences, replaced signatures, and dropped signatures. Fixed by deduplicating exact copies (same canonical body and signature from an already-seen source) while preserving the first timestamp and distinct sources, pruning superseded lower sequences when a higher sequence arrives, removing replaced refused signatures from `j.log`, and storing dropped-signature state in `state.Dropped` instead of appending dropped signatures to `j.log`. Alternating an old offer and its withdrawal now stays at one event.
4. **`Extract` accepted `null` as an empty manifest (`wire/agreement.go`).** Confirmed: `json.Unmarshal([]byte("null"), &obj)` succeeded with a nil map. Fixed by validating the manifest under Section 1 JSON rules (UTF-8, no BOM, no lone surrogates, no duplicate member names at any depth, no trailing data, while allowing non-record siblings to use arbitrary JSON numbers) and accepting only a JSON object or JSON array.
5. **Named pipe blocked `file` forever (`cmd/wwap-go/http.go`, `lock_unix.go`, `lock_windows.go`).** Confirmed: `os.Open` blocked on a FIFO with no writer. Fixed by checking `os.Stat` for a regular file, opening with `O_RDONLY | O_NONBLOCK` on Unix, and verifying `f.Stat().Mode().IsRegular()` on the open descriptor. Non-regular files (FIFOs, directories, devices) fail immediately without waiting.
6. **More than 128 candidates were not truncated and blocked selection (`cmd/wwap-go/main.go`).** Confirmed: `discover` set `Truncated = true` and `partial = true` without cutting `out.Cache.Candidates`, returning all candidates and skipping `q.Search`. Fixed by cutting `out.Cache.Candidates` to 128 without setting `partial`, running `q.Search` on the full journal so every hard requirement and ranking runs before truncation, and cutting any returned selection list (`Alternatives`, `Expired`, `Sponsored`) that exceeds 128.

### Nearby faults found and fixed

- `wire.Extract` also accepted `{"service_catalog": null}`, primitives, duplicate member names in nested manifest siblings, and a BOM. All are now refused.
- `cmd/wwap-go/lock_unix.go` and `lock_windows.go` also verify the lock file itself is a regular file (using `Lstat` and `O_NONBLOCK` + `f.Stat()` on Unix) so a FIFO at the lock path cannot block `discover`.
- `cmd/wwap-go/main.go` previously marked a single manifest of exact budget size as truncated/partial at the end of the loop even when no further source existed; it now marks truncation only when a source exceeds the budget or another source cannot be read.
- `cmd/wwap-exam/main.go` previously treated an absent `facts` member in `case.evaluate` as an empty map (`INCONCLUSIVE`), accepted `null` as a top-level `input` object, checked `input` shape before checking whether `op` was unknown, and checked extra fields and `facts`/`raw` presence or types before checking whether `slug` was a known case. All of these are now fixed: `op` and `slug` must be text, and both are checked before anything else in the request.
- `discovery.Journal.Add` previously did not clear a key from `statement.RefusedKeys` when a higher sequence or accepted same-body signature arrived after handover. It now clears it while keeping unscoped `RefusedKey` intact until `SourcesRead`.

## Rule-removal checks

| Removed or reversed rule | Detecting test and observed failure |
| --- | --- |
| Reject UTF-8 BOM at start | `TestReadingRulesEveryVersion`: `invalid utf8 bom accepted by Canonical`. |
| Reject lone surrogate escapes | `TestReadingRulesEveryVersion`: `invalid lone high surrogate accepted by Canonical`. |
| Reject nesting deeper than 64 | `TestReadingRulesEveryVersion`: `invalid 65 nested objects accepted by Canonical`. |
| Enforce endpoint host character set | `TestEndpointRulesAMB049`: `invalid endpoint accepted: "https://ex!ample.com"`. |
| Reject IPv6 zone in endpoint | `TestEndpointRulesAMB049`: `invalid endpoint accepted: "https://[fe80::1%eth0]/api"`. |
| Reject leading zero in endpoint port | `TestEndpointRulesAMB049`: `invalid endpoint accepted: "https://example.com:01"`. |
| Require two hex digits after `%` in path | `TestEndpointRulesAMB049`: `invalid endpoint accepted: "https://example.com/%"`. |
| Enforce 1048576-byte received limit in `Envelope` | `TestReceivedRecordLimitAMB050`: `1048577-byte Envelope: got <nil>, want RECEIVED_SIZE`. |
| Enforce 1048576-byte received limit in `ParseBody` | `TestReceivedRecordLimitAMB050`: `1048577-byte ParseBody: got <nil>, want RECEIVED_SIZE`. |
| Enforce `WWAP-SERVICE/` digit-group version grammar | `TestProfileVersionGrammarAMB051`: `WWAP-SERVICE/ with bad sig: got BAD_SIGNATURE, want UNSUPPORTED_PROFILE`. |
| Reject `null` and non-object/non-array in `Extract` | `TestManifestExtractRejectsNullAndDuplicates`: `string manifest was accepted by Extract`. |
| Allow cross-member `role`/`effect` pairs in `ParseQuery` | `TestQueryValidationAndNewOptions`: valid cross-member query with `role: service, effect: settle` refused with `QUERY`. |
| Allow `KNC-GENESIS` with exponent other than 6 in `ParseQuery` | `TestQueryValidationAndNewOptions`: valid cross-member query with `asset_id: KNC-GENESIS, exponent: 5` refused with `QUERY`. |
| Validate query `effect` by itself | `TestQueryValidationAndNewOptions`: malformed query with `effect: bogus` returned `<nil>`. |
| Validate query `exponent` range 0 to 18 | `TestQueryValidationAndNewOptions`: malformed query with `exponent: 19` returned `<nil>`. |
| Keep cross-member impossible needs outside `noOfferCanMeet` | `TestQueryValidationAndNewOptions`: cross-member query under conflict returned `Complete: true`. |
| Filter rails by `exponent`, `proof_policy`, `finality` | `TestQueryValidationAndNewOptions`: non-matching `exponent` returned a candidate. |
| Include rail identifying members in free impossible needs | `TestQueryValidationAndNewOptions`: free service with `exponent: 6` returned `Complete: false`. |
| Keep held conflict as `CONFLICT` when all keys retire | `TestHeldConflictStaysConflictWhenAllKeysRetired`: retired conflict before restart returned `Complete: true`. |
| Keep held record with retired signatures complete before restart | `TestHeldRecordWithRetiredSignaturesBeforeAndAfterRestart/before_restart/offers_nothing_and_completeness`: returned `Complete: false`. |
| Mark held record with retired signatures incomplete after restart | `TestHeldRecordWithRetiredSignaturesBeforeAndAfterRestart/after_restart/offers_nothing_and_completeness`: returned `Complete: true`. |
| Count held record with retired signatures in steps 2 to 4 | `TestHeldRecordWithRetiredSignaturesBeforeAndAfterRestart`: lower seq 4 returned `<nil>` instead of `STALE_SEQUENCE`, and different body at seq 5 returned `<nil>` instead of `CONFLICT`. |
| Keep unaccepted held record on restore/handover | `TestHandoverHeldUnacceptedRecordAndFloor/restore_stale_and_conflict` failed. |
| Enforce sequence floor in `Journal.Add` | `TestHandoverHeldUnacceptedRecordAndFloor`: `seq 4 below floor 5 was not stale: <nil>`. |
| Deduplicate exact copies in `Journal.Add` | `TestJournalDeduplicatesAndBoundsLog`: `exact copies grew journal or lost first time: 4 events`. |
| Accept `censored` outcome as `unknown` | `TestAssessCensoredOutcome`: `censored outcome refused: EVIDENCE_SCHEMA`. |
| Support `raw` rows in `evidence.Assess` | `TestAssessRawRowsAndReadingRules`: `raw rows assessment failed: EVIDENCE_SCHEMA`. |
| Enforce reading rules and object check in `EvaluateJSON` | `TestEvaluateJSONReadingRules`: `null was accepted by EvaluateJSON`. |
| Check `capabilities` on `trust` entry | `TestTrustCapabilitiesRestriction`: `capabilities other: got <nil>, want UNAUTHENTIC`. |
| Apply `trust` step in `directory.run` and `directory.export` | `TestDirectoryTrustStepAndQueryOptions`: `trust step did not retire single key in directory.run`. |
| List new query options in `capabilities` | `TestCapabilitiesNamesNewOptions`: `capabilities missing query option "exponent"`. |
| Hold cross-process store lock during `discover` | `TestConcurrentDiscoverTwoRealProcesses`: `round 2 lost withdrawal after concurrent processes`. |
| Sync parent directory in `save` | `TestSaveSyncsDirectoryAndChecksErrors`: `save init did not sync dir: calls=0`. |
| Accept regular files only without blocking on named pipes | `TestFileRejectsNamedPipeWithoutBlocking`: `file() blocked on named pipe`. |
| Cut returned candidate list at 128 | `TestDiscoverTruncatesReturnedListAndChoosesFromFullSet`: `Cache.Candidates len=135, want 128`. |
| Export every kept signature in `Portable` (including retired and conflict signatures) | `TestAllKeptSignaturesSurviveRestartAndHandover`: `restart dropped kept retired signature: got 1, want 2`, `export with all retired signatures: got 1 records`, `mixed conflict export: got 2 records, want 4`, `export of 8 retired signatures: got 1, want 8`. |
| Keep unaccepted signatures in `replayPredecessor` (`Restore` and `ImportState`) | `TestAllKeptSignaturesSurviveRestartAndHandover`: `kept 1 signatures, want 3`, `mixed/import dropped conflict signatures: got 2, want 4`, `restore of 8 retired signatures: got 1, want 8`. |
| Enforce 8-signature-per-body limit and drop marker in `replayPredecessor` | `TestAllKeptSignaturesSurviveRestartAndHandover`: `import of 10 unaccepted signatures kept 10, want 8`. |
| Clear resolved named `RefusedKeys` on re-export when a kept key returns | `TestAllKeptSignaturesSurviveRestartAndHandover`: `re-export with re-accepted key 0` still reported `RefusedKey: true`. |
| Refuse unknown case name as `UNSUPPORTED` before reading object (`EvaluateCaseJSON`) | `TestEvaluateCaseJSONUnknownNameIgnoresObject`: `slug="no-such-case" syntax error: got JSON, want UNSUPPORTED_CASE`. |
| Validate known query rules before checking unsupported requirements (`ParseQuery`) | `TestMalformedQueryWithUnsupportedRequirementIsMalformed`: `ParseQuery got UNSUPPORTED_REQUIREMENT, want malformed error`. |
| Treat `Statement.Floors` as incomplete in `Statement.Incomplete` | `TestMissingRecordFloorGapAcrossSourcesReadExportAndRestart`: `initial: Statement()=..., want incomplete with floor 5`. |
| Report missing-record floor as `INCOMPLETE` in `Journal.View` | `TestMissingRecordFloorGapAcrossSourcesReadExportAndRestart`: `initial: View issues=[], missing INCOMPLETE`. |
| Scope missing-record floor gap to its own key in `completeness` | `TestMissingRecordFloorGapAcrossSourcesReadExportAndRestart`: `unrelated key query got Complete: false, want 1 candidate complete`; removing both `View` and `completeness` floor checks returned `Complete: true` for the floor key. |
| Keep missing-record floor gap across `Journal.SourcesRead` | `TestMissingRecordFloorGapAcrossSourcesReadExportAndRestart`: `after SourcesRead missing_floor: got Complete: true, want incomplete`. |
| End floor gap at the exact floor sequence (not only higher) in `Journal.Add` | `TestMissingRecordFloorGapAcrossSourcesReadExportAndRestart`: `ends_at_floor_sequence`: `Add failed: STALE_SEQUENCE`. |
| Keep head-owned dropped signatures scoped in `NotePredecessor` | `TestMissingRecordFloorGapAcrossSourcesReadExportAndRestart`: `before SourcesRead unrelated: got Complete: false, want complete`. |
| Let `Dropped` sequence govern `DroppedKeys` in `NotePredecessor` | `TestMissingRecordFloorGapAcrossSourcesReadExportAndRestart`: `superseded DroppedKeys+Dropped kept seq 6 incomplete`. |
| Normalize cleared statement slices to `nil` before `Save` | `TestMissingRecordFloorGapAcrossSourcesReadExportAndRestart`: `ends_at_higher_sequence_without_sources_read`: `STATE_SCHEMA` on `Restore`. |
| Check operation name before `input` and other request fields | `TestOperationNameCheckedBeforeAnythingElse`: `handle absent input` and `null`, number, bool, string, array, extra-member, and non-text-id cases got `MALFORMED` instead of `unsupported`. |
| Require `op` to be text (reject `null` `op`) | `TestOperationNameCheckedBeforeAnythingElse`: `malformed null op: got ... Status:"unsupported" ... want refused MALFORMED`. |
| Check `case.evaluate` case name before extra fields, `facts`/`raw` presence, and types | `TestCaseEvaluateNameCheckedBeforeAnythingElse`: `unknown case both absent`, `both present`, `raw null`, `raw number`, `extra field`, and other cases got `MALFORMED` instead of `UNSUPPORTED`. |
| Require `slug` to be text (reject `null` `slug`) | `TestCaseEvaluateNameCheckedBeforeAnythingElse`: `malformed case.evaluate null slug: got ... Class:"UNSUPPORTED" ... want refused MALFORMED`. |
| Never cut `directory.run` candidate list | `TestDirectoryRunNeverCutsCandidates`: `got 128 candidates complete=true, want 272 complete=true`. |

## Open questions

AMB-033 remains open. The profile supplies no fee-floor value or observation field. Local history uses the caller's floor. Examination rows supply an already eligible net fee.

AMB-042 remains open for other global-reference forms. The exact digest form is settled. Other strings remain local revision names.

No new ambiguity entry after AMB-052 was needed.

## Final examination

The examination runner exited 0. Its last lines were:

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
