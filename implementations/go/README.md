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
| `wwap-go discover [--init] REQUEST STATE SOURCE...` | Reads only named sources, keeps a journal, and selects compatible paths. |
| `wwap-go negotiate FILE` | Checks that both sides can use `WWAP-SERVICE/0.1`. |
| `wwap-go evidence examine FILE` | Evaluates a local evidence history at the wall clock. |
| `wwap-go conformance run [FILE]` | Runs the embedded published cases, or an explicitly named compatible vector file. |

The consumer does not follow redirects or advertised endpoints. Loopback HTTP is available for local checks; other network reads require HTTPS.

## Library use

- `wire.Parse`, `wire.ParseBody`, and `wire.Canonical` enforce JSON, schema, number, endpoint, and size rules. `wire.Authenticate` applies common-header checks, unknown-profile checks, authentication, later-version checks, and version-rule checks in that order. `wire.ParseBody` and `wire.Sign` apply the same order without authentication: another version with a missing or malformed kept member is malformed, and one with good kept members is unsupported. `wire.Auth` and `wire.Signer` keep authentication outside the record. `wire.Pins` authenticates a later profile with its own profile value. The journal authenticates an oversized recognizable record before retaining it as an unusable sequence head. It keeps at most eight signatures per body and replaces a currently refused signature with a new authentic one.
- `discovery.Resolve` searches all three roles and applies every supported query requirement. Omitted issuer and settler lists are unrestricted; present empty lists accept nobody. With the settlement role, the settler list filters the offer issuer. Contested or unusable records are not inspected for completeness. A contested, unsupported, or dropped settlement hides a service or adapter whenever a usable offer meets the need and one of its rails fits the need and allows the settlement issuer. For a contested record of the searched role itself, only the key and the lists of acceptable issuers decide completeness. `discovery.ResolveJournal` searches imported or existing state. Unknown requirements are not discarded. `discovery.Request.Search` keeps current sponsored paths in a separate labelled list. A local history contradiction holds only its unit and leaves the findings of other units intact.
- `discovery.Journal.Export`, `discovery.ExportState`, and `discovery.ImportState` transfer held signed records together with any handover statement. Export includes accepted signatures for non-conflicting heads while a signature is accepted, conflicting bodies for conflicts, and one held record per distinct body when none of a key's held signatures is accepted any more. The handover statement names keys with no accepted signature, refused keys, keys with dropped signatures, and any predecessor statement, so a second handover preserves them. A conflict stays a conflict while any held body has an accepted signature, including across restart and handover. A handover without loss omits `statement` and stays complete. The examination `directory.export` JSON contains only `records`. A lost or refused key is scoped to answers it could hide. A dropped signature affects only its key, and only while no retained signature over that record is accepted. A higher sequence ends that signature loss. Reading the sources again ends both kinds of loss. A missing retired-key floor stays incomplete. A need that no offer can meet has a complete empty answer.
- `evidence.Assess` counts one observer, one scope, and one time. A history is one economic unit and one role. Every economic-unit member must be nonempty. Intact histories count by the last row. Broken histories, several fees, parties, start-allocation accounts, and `KNC-GENESIS` circles withhold paid support and keep the useful count. A correction through an exact digest can cross histories. If different used rows carry that digest, the correction leads nowhere. Expired participants remain parties. A partly unexpired broken history contributes every row to the circle graph. Row amounts are exact decimal text, each at most 9007199254740991. Totals use exact integer arithmetic and are decimal text.
- `wire.BasisReference` computes the portable `sha256:` reference for a paid rail or a free offer. `evidence.Bind` uses the same reference.
- `conformance.Run` checks the published cases. `conformance.Published` returns their embedded copy.

## Examination

Run this command in a checkout of the specification:

```sh
python3 conformance/independent-implementation/runners/run.py --impl NAME=COMMAND
```

The adapter translates JSON and performs the examination signature encoding. Matching, completeness, revision chains, evidence totals, and case comparison are library operations.

## State

The private journal is version `local-discovery/2`:

```json
{"version":"local-discovery/2","events":[{"source":"named-source","seen":1700000000,"signed":"signed record text"}]}
```

The command writes a temporary file, syncs it, and renames it. Restore replays every event under the current authentication callback. An accepted higher sequence, or an accepted signature over the same canonical body at the same sequence, is the floor of its own key. An unaccepted conflicting body at the same sequence preserves the conflict, marks the key refused, and does not turn the remaining body into a usable offer. An unaccepted higher sequence drops the superseded lower sequence and marks the key refused. Without an accepted floor, a refused key leaves an incompleteness marker until sources are read again. A conflict stays a conflict while at least one held body has an accepted signature. Only when none of them has one is there no known conflict; then the state is incomplete if a signature or body was dropped or the key was refused, and unauthentic otherwise. The journal retains the latest sequence and conflicts without size-based eviction. It keeps at most eight signatures per body. Portable export contains accepted signatures for non-conflicting heads while a signature is accepted, conflicting bodies for conflicts, and one held record per distinct body when none of a key's held signatures is accepted any more. `Journal.Export` and `ExportState` carry both the records and any handover statement together, and `ImportState` applies both automatically across repeated handovers. A handover without loss stays complete, and source names do not decide completeness. A predecessor statement names refused keys and keys with dropped signatures. The private `statement` and `refused_keys` members preserve that status across later restarts.

Local evidence history is version `local-evidence/2`. Its caller supplies observations and their authority. The program does not turn self-reports into authenticated history.

## What is not supported

The module does not execute MCP or A2A calls, discover unapproved origins, negotiate quotes, commit work, reserve funds, settle payments, or recover a remote `PAYMENT_UNKNOWN`. It does not supply live key status, delegation documents, Interest-Consult, remote NET-013 responses, or tamper-proof checkpoints. The higher-level command selection accepts one free adapter and does not select paid adapter chains. Ambiguous multi-fee support is withheld rather than partitioned. External authorities must establish issuer keys, label mappings, independence, finality, maturity, and settlement facts.
