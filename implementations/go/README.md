# WWAP-SERVICE/0.1 local Go review

This module is an independent reading of `specification/docs/proposals/service-discovery/`. It does not speak for a second implementation. `AMBIGUITIES.md` lists sentences the text does not settle. `ASSUMPTIONS.md` lists local limits and the corrections made to an earlier draft. `CAPABILITIES.json` lists supported, partial and unsupported clauses. `TRACE.md` maps each requirement to tests.

The module path is `github.com/worldwideagent/wwaa/implementations/go`. It uses the Go standard library only. Go 1.27 is required.

## Build and test

From this directory:

```sh
export GOCACHE="$PWD/../.gocache" GOTMPDIR="$PWD/../.gotmp"
export GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local GOTELEMETRY=off
mkdir -p "$GOCACHE" "$GOTMPDIR"
go build ./...
go vet ./...
go test ./...
gofmt -l .
```

`go test -race ./...` is part of the same check when the machine can run it. Tests that open a local socket skip only when `listen` fails, or when `connect` fails with `EPERM` or `EACCES`, and the skip text says which. Path checks do not need a socket.

Regenerate the synthetic examples from the module root with `go run ./examples/generate`. The seed is 32 zero bytes. It is a fixture, not a trust anchor.

## Commands

`go build -o wwap-go ./cmd/wwap-go`

Every successful command prints one JSON object on standard output. Members use lower-case names with underscores. On failure the object is `{"error":"CODE","details":...}`.

| Exit | When |
| --- | --- |
| 0 | The command completed and did not return `UNRESOLVED` or `NO_MATCH`. |
| 1 | The error code is `UNRESOLVED` or `NO_MATCH`. Details may still hold coverage, the cache and the selection. |
| 2 | Any other error, including `USAGE` and a JSON encoding failure (`{"error":"OUTPUT"}`). |

| Command | Effect |
| --- | --- |
| `wwap-go capabilities` | Prints `CAPABILITIES.json`. |
| `wwap-go manifest validate FILE` | Checks manifest structure. Status `STRUCTURE_ONLY`. |
| `wwap-go manifest validate FILE PINS` | Also verifies each catalog signature against the pin file at the current wall clock. Status `RECORD_SIGNATURES_CHECKED`. |
| `wwap-go manifest publish FILE ADDRESS` | Serves that file at `ADDRESS` on `/wwap/manifest` and `/.well-known/wwap.json`. Prints `{"listening":"...","status":"HTTP_DEMO_ONLY"}` and then blocks. No default address. |
| `wwap-go discover [--init] REQUEST STATE SOURCE...` | Reads only the named files or URLs. `--init` creates `STATE` and refuses an existing path. A later run restores `STATE` and appends. |
| `wwap-go negotiate FILE` | `FILE` has `local`, `remote` and `required` string arrays. Prints `{"profile":"WWAP-SERVICE/0.1"}` or an error. No silent downgrade. |
| `wwap-go evidence examine FILE` | Examines one history document at the wall clock. |
| `wwap-go conformance run [FILE]` | Compares the nine published cases. The default path is `../specification/docs/proposals/service-discovery/vectors.json` relative to the working directory. |

There is no central directory and no built-in origin. An empty URL path is requested as `/wwap/manifest`. Any other path is `PATH`. Redirects are not followed. `http` is accepted only for a loopback IP. Other fetches must be `https`.

## State

Discovery state is version `local-discovery/2`:

```json
{"version":"local-discovery/2","events":[{"source":"FILE-OR-URL","seen":1700000000,"signed":"<original record text>"}]}
```

The file is replaced by write, sync, and rename. `--init` uses a hard link into a new path so an existing file is left untouched. Restore rejects any other version. Replay keeps conflicts and unsupported same-profile bodies. A bad signature on replay is `STATE_REPLAY` and does not become an empty success.

Evidence input is version `local-evidence/2`. The fields are the tagged members of `evidence.History`. A caller supplies the document. This program does not collect observations.

Pins are outside the record. Each pin binds issuer, role, capability, audience, raw-base64url Ed25519 public key, sequence window, time window, skew, endpoint and control identifier. See `examples/pins.json`.

## Examples

| File | Use |
| --- | --- |
| `examples/manifest.json` | One free signed offer inside `service_catalog`. |
| `examples/withdrawal.json` | A tombstone for the next sequence. |
| `examples/pins.json` | The local authentication profile for that key. |
| `examples/request.json` | A free discovery request with one history. |
| `examples/trial.json` | The same request with trial allowed and no history. |
| `examples/history.json` | One preserving examination, no fee. |
| `examples/versions.json` | Profile negotiation for `WWAP-SERVICE/0.1` only. |

A discovery that finds the example offer looks like this, with paths adjusted:

```sh
./wwap-go discover --init examples/request.json "$GOTMPDIR/journal.json" examples/manifest.json
```

Remove that journal when you are done. The signature key is public.

## Reason codes

Errors are `errors.New` values whose text is a stable code. They are local names, not a registry from the specification. Matching refusals are also strings on `issues`, including `AUDIENCE`, `CAPABILITY`, `RELEASE`, `TERMS`, `PROOF`, `EFFECT`, `TRANSPORT`, `CALLER_RAIL`, `SETTLER_ISSUER`, `MISSING_OPERATION`, `SETTLER_TUPLE`, `ROLE_NOT_REQUIRED`, `PAID_ADAPTER_UNSUPPORTED`, `PAID_REQUIRED`, `NO_SETTLER`, `NO_ADAPTER`, `EXPOSURE`, `TRIAL_REQUIRED`, `UNRESOLVED_MAPPING`, `MAPPING_STALE`, `MAPPING_CONFLICT`, `ADVERSE`, `HISTORY_UNKNOWN` and `NO_ELIGIBLE_PATH`. Payment findings use `PAYMENT_UNRESOLVED`, `NO_RETAINED_SUPPORT`, `IMMATURE`, `FLOOR`, `MULTIPLE_FEES` and `SUPPORTED`. None of these codes authorizes a transfer or a retry against a remote service.
