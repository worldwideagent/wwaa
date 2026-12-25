# WWAP-SERVICE/0.1 local Go review

This module implements the corrected service-discovery profile with the Go standard library only. Go 1.27 is required. Authentication is a caller-supplied callback. The examination adapter owns its Ed25519 and lowercase hexadecimal profile.

## Build and test

Run from this directory:

```sh
export GOCACHE=$PWD/../.gocache GOTMPDIR=$PWD/../.gotmp
export GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local GOTELEMETRY=off
mkdir -p "$GOCACHE" "$GOTMPDIR"
gofmt -l .
go build ./...
go vet ./...
go test ./...
go test -race ./...
```

The parser fuzz target runs its seed cases during `go test ./...`. The published cases and the two basis vectors are embedded for tests and default operation. No source checkout outside this directory is needed by those paths.

Regenerate the synthetic examples with `go run ./examples/generate`. Their public 32-zero-byte seed is not a trust anchor.

## Commands

Build the command program with `go build -o wwap-go ./cmd/wwap-go`. Each successful command prints one JSON object. A failure prints `{"error":"CODE","details":...}`. Exit status 1 means `UNRESOLVED` or `NO_MATCH`; other failures use status 2.

| Command | Effect |
| --- | --- |
| `wwap-go capabilities` | Prints `CAPABILITIES.json`. |
| `wwap-go manifest validate FILE [PINS]` | Validates a manifest, and optionally verifies its records at the wall clock. |
| `wwap-go manifest publish FILE ADDRESS` | Serves the named document on the two manifest paths. |
| `wwap-go discover [--init] [--all-sources] REQUEST STATE SOURCE...` | Reads only named sources, keeps a journal, ends complete-reading gaps with `--all-sources`, and selects compatible paths. |
| `wwap-go negotiate FILE` | Checks that both sides can use `WWAP-SERVICE/0.1`. |
| `wwap-go evidence examine FILE` | Evaluates a local evidence history at the wall clock. |
| `wwap-go conformance run [FILE]` | Runs the embedded published cases, or an explicitly named compatible vector file. |

The consumer does not follow redirects or advertised endpoints. Loopback HTTP is available for local checks; other network reads require HTTPS.

## Library use

- `wire.Parse`, `wire.ParseBody`, `wire.Envelope`, and `wire.Canonical` enforce the profile rules for reading (valid UTF-8, no byte order mark, no lone surrogate escapes, duplicate-free member names at any depth, container nesting up to 64 with the outermost object as level 1, digits-only safe integers, and no trailing data), closed schemas, exact endpoints (host characters, IPv6 without zone, ports without leading zero, and `%` followed by two hex digits in paths), the 1048576-byte received record limit across every version, and the 131072-byte canonical record limit for 0.1. `wire.Authenticate` applies received-size/reading/common-header checks, unknown-profile checks, authentication, later-version checks (for `WWAP-SERVICE/` followed by dot-separated digit groups), and version-rule checks in that order. `wire.ParseBody` and `wire.Sign` apply the same order without authentication. `wire.Extract` accepts a UTF-8 JSON object or array without duplicate member names at any depth, refuses `null` and `null` catalogs, and allows non-record manifest siblings to use other JSON numbers. `wire.Auth` and `wire.Signer` keep authentication outside the record. `wire.Pins` authenticates a later profile with its own profile value.
- `discovery.Resolve` searches all three roles and applies every declared query requirement, including `exponent`, `proof_policy`, and `finality`. Each query value is validated by itself against section 2 rules (`effect` in `observe`, `execute`, or `settle`, `exponent` 0 to 18, list uniqueness and length up to 32); an empty `operations` list asks for nothing, while empty `issuers` or `settlers` lists accept nobody. A query that breaks one of these rules is refused as malformed even when it also carries an unsupported requirement. `discovery.ReplaceAuth` replaces `wire.Auth` mid-run in a `discovery.Step` and requires the caller to state whether the new profile accepts any signature that the old profile did not accept. Contested or unusable records are not inspected for completeness. A closed list of impossible needs returns an empty complete answer. `discovery.ResolveJournal` searches imported or existing state. Unknown requirements are not discarded. `discovery.Request.Search` keeps current sponsored paths in a separate labelled list. A local history contradiction holds only its unit and leaves the findings of other units intact.
- `discovery.Journal` deduplicates exact copies (same canonical body and signature from an already-seen source), prunes superseded lower sequences and replaced signatures from its saved log, and keeps dropped-signature state bounded. Every signature that is not kept counts as dropped, including a signature that lost its place to an accepted signature. A held conflict stays a conflict when all keys of its records are retired, before and after a restart or handover, until an authentic higher sequence arrives. `discovery.Journal.NoteKeyAccepted` records that the authentication profile now accepts a signature that it did not accept before (a new key, a key accepted again, or a key with a wider scope), including a change made while the reader was not running. `discovery.Journal.Save`, `discovery.Restore`, `discovery.Journal.Portable`, `discovery.Journal.Export`, `discovery.ExportState`, `discovery.Journal.Import`, and `discovery.ImportState` transfer held signed records with every kept signature (up to eight per body), also ones that are no longer accepted and for every body of a held conflict, together with the four predecessor additions in `discovery.Statement` (`refused_key`, `dropped`, `floors`, and `unrecognized_record`). `discovery.Restore` still reads older saved states. A held record without an accepted signature is not a refused key. Each of the five gaps follows its row of the profile table: a refused key, or what a signing key signed before it was accepted, sets `refused_key`, reaches all non-impossible answers, and ends only by a complete reading of all sources that began after it; a dropped signature reaches answers needing its key while no kept signature is accepted and ends on a higher sequence or reading all sources again; a held record with no accepted signature at restart or handover reaches answers needing its key while no kept signature is accepted, stays open when a signing key is accepted again while nothing arrives (making the record usable while opening the first-row gap so answers stay incomplete until all sources are read again), ends on an authentic record at the same or higher sequence or on reading all sources again, and ends on a restart or handover where a kept signature is accepted (which does not end the first-row gap); a floor without its record (including a key without space on handover) reaches answers needing its key, rejects lower sequences as stale, and ends only when an authentic record at the floor sequence or higher arrives; an unreadable handed-over record reaches all non-impossible answers and never ends by reading. `discovery.Journal.SourcesRead` takes a callback and ends only gaps that existed before the reading, and only when the callback reports that every source was read completely (a refused record counts as read). A handover without loss omits `statement` in `discovery.PortableState` and stays complete. The examination `directory.export` JSON emits the five-member state (`records`, `refused`, `dropped`, `floors`, `unreadable`).
- `evidence.Assess` counts one observer, one scope, and one time, accepting either `rows` or a `raw` JSON string of rows validated under the rules for reading. `censored` outcomes count as `unknown` with no paid support. A history is one economic unit and one role. Every economic-unit member must be nonempty. Intact histories count by the last row. Broken histories, several fees, parties, start-allocation accounts, and `KNC-GENESIS` circles withhold paid support and keep the useful count. A correction through an exact digest can cross histories. If different used rows carry that digest, the correction leads nowhere. Expired participants remain parties. A partly unexpired broken history contributes every row to the circle graph. Row amounts are exact decimal text, each at most 9007199254740991. Totals use exact integer arithmetic and are decimal text.
- `wire.BasisReference` computes the portable `sha256:` reference for a paid rail or a free offer. `evidence.Bind` uses the same reference.
- `conformance.Run` checks the published cases. `conformance.EvaluateCaseJSON` checks the case name first so an unknown name is refused as unsupported whatever the object holds, then calls `conformance.EvaluateJSON` to read observations under the profile reading rules. `conformance.Published` returns their embedded copy.

## Examination

Run this command in a checkout of the specification:

```sh
python3 conformance/independent-implementation/runners/run.py --impl NAME=COMMAND
```

The adapter translates JSON and performs the examination signature encoding, including `capabilities` on `trust` entries, the `trust` step (comparing what the old and new lists allow across issuer, role, audience, and capability while ignoring order, repeated entries, and split entries, and opening the first-row gap when anything new is accepted), `handover` (first step only), and `all_sources` steps, five-member `directory.export` state (`records`, `refused`, `dropped`, `floors`, `unreadable`, where `refused` covers both a refused key and a signing key accepted later until all sources are read again), `raw` in `evidence.assess` and `case.evaluate`, all declared query requirements, strict request member and type checks for every operation (`capabilities` ignores its input, and a non-text or missing `id` is refused as `MALFORMED` with an empty `id` after checking operation and case names), and verbatim echoing of valid text `id` values. Matching, completeness, revision chains, evidence totals, and case comparison are library operations.

## State

The private journal is version `local-discovery/2`:

```json
{"version":"local-discovery/2","events":[{"source":"named-source","seen":1700000000,"signed":"signed record text"}]}
```

`wwap-go discover` writes a single state file of version `local-discovery-store/1` holding both the `local-discovery/2` journal and the active `pins` so the keys and the state they belong to always change in one atomic step (write and sync temporary file, link or rename into place, and sync the parent directory before reporting success). Older `local-discovery/2` state files without stored keys are still readable: their keys are unknown, so `discover` opens the first-row gap and upgrades the file on save. On each non-`--init` run, `discover` compares the stored `pins` with the current `pins` and calls `NoteKeyAccepted` if the new `pins` accept anything the previous `pins` did not.

`wwap-go discover` accepts regular input files only without blocking on named pipes, refuses a symlink as `STATE` so another path cannot bypass the lock, and holds a kernel-managed exclusive lock (verifying the live lock inode) so concurrent processes cannot lose a withdrawal and a killed process never leaves a stuck store. Passing `--all-sources` (which requires at least one `SOURCE`) tells `discover` that the named sources are every approved source and runs ingestion inside `Journal.SourcesRead`: when every named source is fetched completely and parsed as a valid manifest (refused records inside a valid manifest count as read, while an unreachable, cut-off, unsearched, timed-out, or invalid-manifest source does not), prior gaps that a complete reading ends are closed (including a key accepted later in the same run, because every source is read after the change) while withdrawals, conflicts, floors, and unreadable handover records are preserved. Without `--all-sources`, no gap ends, so sources are read before taking the lock. With `--all-sources`, `discover` takes the exclusive store lock before reading the first source and keeps it until the state is saved, so such a run makes other runs on the same state wait until it finishes; every source read (both HTTP and local file) has a 5-second time limit so a waiting run does not wait forever. When a store holds more than 128 candidates, `discover` selects from the full set, cuts returned lists to 128 entries, and sets `truncated`. Restore replays saved state under the current authentication callback, preserving conflicts (even when all keys are retired), unaccepted held records, floors, dropped signatures, and predecessor statements. The journal retains the latest sequence and conflicts without size-based eviction, keeps at most eight signatures per body, and does not duplicate exact copies or retain superseded lower sequences.

Local evidence history is version `local-evidence/2`. Its caller supplies observations and their authority. The program does not turn self-reports into authenticated history.

## What is not supported

The module does not execute MCP or A2A calls, discover unapproved origins, negotiate quotes, commit work, reserve funds, settle payments, or recover a remote `PAYMENT_UNKNOWN`. It does not supply live key status, delegation documents, Interest-Consult, remote NET-013 responses, or tamper-proof checkpoints. The higher-level command selection accepts one free adapter and does not select paid adapter chains. Ambiguous multi-fee support is withheld rather than partitioned. External authorities must establish issuer keys, label mappings, independence, finality, maturity, and settlement facts.
