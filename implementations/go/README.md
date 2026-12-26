# WWAP-SERVICE/0.1 local Go review

This module implements the corrected service-discovery profile with the Go standard library only. Go 1.27 is required. Authentication is a caller-supplied callback. The examination adapter owns its Ed25519 and lowercase hexadecimal profile.

## Distributed inference and compute exchange

The embedded set combines the original nine examples with the optional `inference` case in [CORE-104](https://github.com/worldwideagent/wwaa-spec/blob/review/core-104-inference-exchange/docs/proposals/service-discovery/INFERENCE.md). The existing `case.evaluate` operation compares observations for one execution, capacity release, member-credit debit and independent outcome. A match confers no execution authority. The Go program neither schedules work nor charges a rail. The standalone comparison runner accepts either the original nine-case pack or the combined ten. Historical reports cover the versions they name.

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
| `wwap-go discover [--init] REQUEST STATE SOURCE...` | Reads only named sources, keeps a journal, and selects compatible paths. |
| `wwap-go negotiate FILE` | Checks that both sides can use `WWAP-SERVICE/0.1`. |
| `wwap-go evidence examine FILE` | Evaluates a local evidence history at the wall clock. |
| `wwap-go conformance run [FILE]` | Runs the embedded published cases, or an explicitly named compatible vector file. |

The consumer does not follow redirects or advertised endpoints. Loopback HTTP is available for local checks; other network reads require HTTPS.

## Library use

- `wire.Parse`, `wire.ParseBody`, `wire.Envelope`, and `wire.Canonical` enforce the profile rules for reading (valid UTF-8, no byte order mark, no lone surrogate escapes, duplicate-free member names at any depth, container nesting up to 64 with the outermost object as level 1, digits-only safe integers, and no trailing data), closed schemas, exact endpoints (host characters, IPv6 without zone, ports without leading zero, and `%` followed by two hex digits in paths), the 1048576-byte received record limit across every version, and the 131072-byte canonical record limit for 0.1. `wire.Authenticate` applies received-size/reading/common-header checks, unknown-profile checks, authentication, later-version checks (for `WWAP-SERVICE/` followed by dot-separated digit groups), and version-rule checks in that order. `wire.ParseBody` and `wire.Sign` apply the same order without authentication. `wire.Extract` accepts a UTF-8 JSON object or array without duplicate member names at any depth, refuses `null` and `null` catalogs, and allows non-record manifest siblings to use other JSON numbers. `wire.Auth` and `wire.Signer` keep authentication outside the record. `wire.Pins` authenticates a later profile with its own profile value.
- `discovery.Resolve` searches all three roles and applies every declared query requirement, including `exponent`, `proof_policy`, and `finality`. Each query value is validated by itself against section 2 rules (`effect` in `observe`, `execute`, or `settle`, `exponent` 0 to 18, list uniqueness and length up to 32); an empty `operations` list asks for nothing, while empty `issuers` or `settlers` lists accept nobody. A query that breaks one of these rules is refused as malformed even when it also carries an unsupported requirement. `discovery.Step` supports replacing `wire.Auth` mid-run. Contested or unusable records are not inspected for completeness. A closed list of impossible needs returns an empty complete answer. `discovery.ResolveJournal` searches imported or existing state. Unknown requirements are not discarded. `discovery.Request.Search` keeps current sponsored paths in a separate labelled list. A local history contradiction holds only its unit and leaves the findings of other units intact.
- `discovery.Journal` deduplicates exact copies (same canonical body and signature from an already-seen source), prunes superseded lower sequences and replaced signatures from its saved log, and keeps dropped-signature state bounded. Every signature that is not kept counts as dropped, including a signature that lost its place to an accepted signature. A held conflict stays a conflict when all keys of its records are retired, before and after a restart or handover, until an authentic higher sequence arrives. `discovery.Journal.Save`, `discovery.Restore`, `discovery.Journal.Portable`, `discovery.Journal.Export`, `discovery.ExportState`, `discovery.Journal.Import`, and `discovery.ImportState` transfer held signed records with every kept signature (up to eight per body), also ones that are no longer accepted and for every body of a held conflict, together with the four predecessor additions in `discovery.Statement` (`refused_key`, `dropped`, `floors`, and `unrecognized_record`). `discovery.Restore` still reads older saved states. A held record without an accepted signature is not a refused key. Each of the five gaps follows its row of the profile table: a refused key reaches all non-impossible answers and ends by reading all sources again; a dropped signature reaches answers needing its key while no kept signature is accepted and ends on a higher sequence or reading all sources again; a held record with no accepted signature at restart or handover reaches answers needing its key while no kept signature is accepted, stays open when a key is accepted again without an arrival, and ends when an authentic record at the same or higher sequence arrives or all sources are read again; a floor without its record (including a key without space on handover) reaches answers needing its key, rejects lower sequences as stale, and ends only when an authentic record at the floor sequence or higher arrives; an unreadable handed-over record reaches all non-impossible answers and never ends by reading. `discovery.Journal.SourcesRead` takes a callback and ends only gaps that existed before the reading, and only when the callback reports that every source was read completely (a refused record counts as read). A handover without loss omits `statement` in `discovery.PortableState` and stays complete. The examination `directory.export` JSON emits the five-member state (`records`, `refused`, `dropped`, `floors`, `unreadable`).
- `evidence.Assess` counts one observer, one scope, and one time, accepting either `rows` or a `raw` JSON string of rows validated under the rules for reading. `censored` outcomes count as `unknown` with no paid support. A history is one economic unit and one role. Every economic-unit member must be nonempty. Intact histories count by the last row. Broken histories, several fees, parties, start-allocation accounts, and `KNC-GENESIS` circles withhold paid support and keep the useful count. A correction through an exact digest can cross histories. If different used rows carry that digest, the correction leads nowhere. Expired participants remain parties. A partly unexpired broken history contributes every row to the circle graph. Row amounts are exact decimal text, each at most 9007199254740991. Totals use exact integer arithmetic and are decimal text.
- `wire.BasisReference` computes the portable `sha256:` reference for a paid rail or a free offer. `evidence.Bind` uses the same reference.
- `conformance.Run` checks the published cases. `conformance.EvaluateCaseJSON` checks the case name first so an unknown name is refused as unsupported whatever the object holds, then calls `conformance.EvaluateJSON` to read observations under the profile reading rules. `conformance.Published` returns their embedded copy.

## Examination

Run this command in a checkout of the specification:

```sh
python3 conformance/independent-implementation/runners/run.py --impl NAME=COMMAND
```

The adapter translates JSON and performs the examination signature encoding, including `capabilities` on `trust` entries, the `trust`, `handover` (first step only), and `all_sources` steps, five-member `directory.export` state (`records`, `refused`, `dropped`, `floors`, `unreadable`), `raw` in `evidence.assess` and `case.evaluate`, all declared query requirements, strict request member and type checks for every operation (`capabilities` ignores its input, and a non-text or missing `id` is refused as `MALFORMED` with an empty `id` after checking operation and case names), and verbatim echoing of valid text `id` values. Matching, completeness, revision chains, evidence totals, and case comparison are library operations.

## State

The private journal is version `local-discovery/2`:

```json
{"version":"local-discovery/2","events":[{"source":"named-source","seen":1700000000,"signed":"signed record text"}]}
```

`wwap-go discover` accepts regular input files only without blocking on named pipes, holds a kernel-managed exclusive lock across restore, ingestion, and save so concurrent processes cannot lose a withdrawal and a killed process never leaves a stuck store, writes and syncs a temporary file, links or renames it into place, and syncs the parent directory before reporting success. When a store holds more than 128 candidates, `discover` selects from the full set, cuts returned lists to 128 entries, and sets `truncated`. Restore replays saved state under the current authentication callback, preserving conflicts (even when all keys are retired), unaccepted held records, floors, dropped signatures, and predecessor statements. The journal retains the latest sequence and conflicts without size-based eviction, keeps at most eight signatures per body, and does not duplicate exact copies or retain superseded lower sequences.

Local evidence history is version `local-evidence/2`. Its caller supplies observations and their authority. The program does not turn self-reports into authenticated history.

## What is not supported

The module does not execute MCP or A2A calls, discover unapproved origins, negotiate quotes, commit work, reserve funds, settle payments, or recover a remote `PAYMENT_UNKNOWN`. It does not supply live key status, delegation documents, Interest-Consult, remote NET-013 responses, or tamper-proof checkpoints. The higher-level command selection accepts one free adapter and does not select paid adapter chains. Ambiguous multi-fee support is withheld rather than partitioned. External authorities must establish issuer keys, label mappings, independence, finality, maturity, and settlement facts.
