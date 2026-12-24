# Build an independent Go implementation from a written specification

You are an outside implementer. You have never seen any other program for this protocol. The folder `specification/` is all there is. Another team will later compare your program with one written by somebody else. The purpose of the exercise is to find out where the text is not enough. So a place where you had to guess is a valuable result, not a failure.

## Rules of the examination

1. Work only in this folder. Use only `specification/`, the Go standard library, and outside standards that the text names (from your own knowledge). There is no network. Do not search the machine for other programs of this project. The text mentions files and commands of a Python SDK. You do not have it. Never guess what it does. Where the text sends the reader to that SDK for a rule, write an ambiguity entry.
2. First run `sh isolation.sh > ISOLATION.txt 2>&1`.
3. Do not invent wire behavior where the text is silent. Choose the most careful provisional behavior, keep it in one visible place, and write it down in the register.
4. If something needed is not available, declare it as unsupported with the reason. Never replace it with something else to get a passing result.
5. Never turn missing, unknown or contradictory information into success. Keep unresolved states as unresolved.
6. Save your work as you go. Write files early, in small steps, so nothing is lost if your time ends. Build and test after each step. If files are already here, go on from them.

## What to read

Begin with `specification/docs/proposals/service-discovery/` (PROFILE.md is the wire profile, README.md has the clauses SD-01 to SD-08, CONFORMANCE.md the examinations, vectors.json the published cases). Then the pages of `specification/docs/v5.6.2/wwaa-master-specification-v5.6.2.md` that they link to (anchors `page-NNN`). That file is large, so search it and read parts. Then the neighbouring proposals in `specification/docs/proposals/` where the clauses need them.

## What to build

A Go module in `go/` with module path `github.com/worldwideagent/wwaa/implementations/go`, standard library only, Go 1.27. Set these first, because nothing outside this folder can be written: `export GOCACHE=$PWD/.gocache GOTMPDIR=$PWD/.gotmp GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local GOTELEMETRY=off` (create both folders).

It covers what the text requires for:
- creating, parsing and strictly validating a service offer and a withdrawal, a service catalog and a manifest with one
- signing and verifying, with a pluggable authentication profile (the text says what is agreed outside the record)
- discovery candidates from several sources: source attribution, issuer binding, sequence, expiry, conflicts, withdrawal, restart
- capability, version, scope, terms, evidence and settlement matching, negotiation of profile versions, and explicit reasons for every refusal
- evidence of useful work: freshness, correction, retraction, disputes, refunds, one unit counted once, paid support kept apart from usefulness, recognition of contributors
- a replaceable local selection policy, with the illustrative policy of the text as one example
- the nine published cases of vectors.json, and a machine-readable result for each: match, contradiction, inconclusive
- saving and restoring state in a documented, versioned, language-neutral JSON form
- unsupported capabilities, reported as such

Command line program `cmd/wwap-go`: `manifest validate FILE`, `manifest publish FILE`, `discover`, `negotiate`, `evidence examine FILE`, `conformance run`, `capabilities`. Output is JSON on standard output. Exit codes are documented. A minimal publisher (serves a manifest over HTTP on an address the user gives) and a minimal consumer that reads only origins the user names. No central server, no default origin.

Also write:
- `go/README.md`: build, test, use, for a developer from outside
- `go/CAPABILITIES.json`: what is supported, partly supported, unsupported, each with the clause
- `go/AMBIGUITIES.md`: the register. Number each entry AMB-001 and so on. For each: the exact sentence with file and line, what stays undefined, the plausible readings, what goes wrong between two programs, your provisional choice and where it is in the code, the clarification you ask for (as a replacement sentence).
- `go/ASSUMPTIONS.md`: every other assumption
- `go/TRACE.md`: a table with each requirement (SD-01 to SD-08 and each rule of PROFILE.md), whether it can be tested in a program, your code, your positive, negative and unresolved test
- examples in `go/examples/`

Quality: small packages, plain readable code, errors with stable reason codes, no panic on any input, tests that fail when the rule is removed. `go build ./...`, `go vet ./...`, `go test ./...` and `gofmt -l .` must be clean. `go test -race ./...` too if the machine can do it, otherwise say so. Tests that need a local socket may be refused here: make them skip with a clear message only when listening is refused.

Finish with `go/RESULTS.txt`: the exact commands and their real output. Your last message: what works, what does not, the number of ambiguities, and the five that matter most. Write plain English with short sentences.

## You continue the work of an earlier builder

Another outside builder worked under these same rules and had to stop. The folder `go/` holds that work: it builds and its tests pass. `earlier-builder.log` is its complete session, with its reading notes and reasons. That builder saw only this folder, as you do. `ISOLATION.txt` is its isolation check. Write yours to `ISOLATION-2.txt`.

What is missing: `go/AMBIGUITIES.md`, `go/ASSUMPTIONS.md`, `go/TRACE.md`, `go/README.md`, `go/RESULTS.txt`, and whatever part of the list above the code does not do yet. Do it in this order:

1. Read PROFILE.md and the clauses yourself, line by line, before you read the code. Write down every point where the text does not decide what a program has to do. Then read the code and the log, and see what the earlier builder decided there. Both lists go into `go/AMBIGUITIES.md`. Where you two would have chosen differently, say so. That is the best evidence that the text is not enough.
2. Check the code against the text, rule by rule. Correct what contradicts the text. Say each correction in `go/ASSUMPTIONS.md` with the earlier behavior.
3. Complete what is missing: the command line program with the commands of the list, reasons for each refusal, saving and restoring, the tests for each rule, a negative and an unresolved test beside each positive one. Remove an empty folder.
4. Write the remaining documents. JSON members in the output of the program use lower case names with underscores.
5. Take out ten important rules one at a time in a copy, and show in `go/RESULTS.txt` which test fails for each.

Do the register first and save it. It matters more than anything else.
