# WWAP-SERVICE/0.1 local Go review

This module implements the corrected service-discovery profile with the Go standard library only. Go 1.27 is required. Authentication is a caller-supplied callback. The examination adapter owns its Ed25519 and lowercase hexadecimal profile.

## Build and test

Run from this directory:

```sh
export GOCACHE=$PWD/.gocache GOTMPDIR=$PWD/.gotmp
export GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local GOTELEMETRY=off
mkdir -p "$GOCACHE" "$GOTMPDIR"
gofmt -l .
go build ./...
go vet ./...
go test ./...
go test -race ./...
```

The parser fuzz target runs its seed cases during `go test ./...`. The nine published cases and the two basis vectors are embedded for tests and default operation. No source checkout outside this directory is needed by those paths.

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
| `wwap-go conformance run [FILE]` | Runs the embedded nine cases, or an explicitly named compatible vector file. |

The consumer does not follow redirects or advertised endpoints. Loopback HTTP is available for local checks; other network reads require HTTPS.

## Library use

- `wire.Parse`, `wire.ParseBody`, and `wire.Canonical` enforce JSON, schema, number, endpoint, and size rules. `wire.Auth` and `wire.Signer` keep authentication outside the record.
- `discovery.Resolve` searches all three roles and applies every supported query requirement. `discovery.ResolveJournal` searches imported or existing state. Unknown requirements are not discarded.
- `discovery.ExportState` and `discovery.ImportState` transfer held signed records. Imported answers stay incomplete without an authenticated checkpoint for retired keys.
- `evidence.Assess` counts one observer, one scope, and one time. A history is one economic unit and one role. Intact histories count by the last row. Broken histories, several fees, parties, and `KNC-GENESIS` circles withhold paid support and keep the useful count. Row amounts are decimal text, each at most 9007199254740991. Totals use exact integer arithmetic and are decimal text.
- `wire.BasisReference` computes the portable `sha256:` reference for a paid rail or a free offer. `evidence.Bind` uses the same reference.
- `conformance.Run` checks the nine cases. `conformance.Published` returns their embedded copy.

## Examination

From the repository root, run `./exam.sh`. It builds `cmd/wwap-exam` and runs all 437 cases. The adapter translates JSON and performs the examination signature encoding. Matching, completeness, revision chains, evidence totals, and case comparison are library operations.

## State

The private journal is version `local-discovery/2`:

```json
{"version":"local-discovery/2","events":[{"source":"named-source","seen":1700000000,"signed":"signed record text"}]}
```

The command writes a temporary file, syncs it, and renames it. Restore replays every event and rejects lost authentication. The journal retains the latest sequence and conflicts without size-based eviction. Portable export contains each held body and every accepted signature, including conflicting bodies. Portable import replays those records in any order. Since that format carries no authenticated retirement checkpoint, imported answers report incompleteness. The private `missing_checkpoint` member preserves that status across later restarts.

Local evidence history is version `local-evidence/2`. Its caller supplies observations and their authority. The program does not turn self-reports into authenticated history.

## What is not supported

The module does not execute MCP or A2A calls, discover unapproved origins, negotiate quotes, commit work, reserve funds, settle payments, or recover a remote `PAYMENT_UNKNOWN`. It does not supply live key status, delegation documents, Interest-Consult, remote NET-013 responses, or tamper-proof checkpoints. The higher-level command selection accepts one free adapter and does not select paid adapter chains. Ambiguous multi-fee support is withheld rather than partitioned. External authorities must establish issuer keys, label mappings, independence, finality, maturity, and settlement facts.
