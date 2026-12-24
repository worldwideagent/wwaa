# Assumptions

These are choices that are not ambiguities about the wire text, or corrections where the earlier program contradicted a sentence that is clear enough to apply. Ambiguous sentences stay in `AMBIGUITIES.md`. Provisional behavior named there is not repeated as if the text required it.

## Corrections

The earlier program built and its tests passed. These behaviors contradicted the text, or the program-output rule of this examination, and were changed.

1. Legacy manifest. Earlier `Extract` treated a JSON object with no `service_catalog`, and any sibling member outside issuer, profiles and `service_catalog`, as an error (`NO_CATALOG` or a schema failure). PROFILE.md line 11 says a legacy catalog without that section offers no evidence, and that `service_catalog` is added to the existing manifest. Appendix A (master spec page 514) is an illustration and says extra fields are expected. Current behavior: a JSON object without `service_catalog` succeeds with an empty catalog. Unknown sibling members are ignored. A bad `service_catalog` value is `CATALOG`. A present `issuer` that is not an identifier is `MANIFEST_ISSUER`. A present `profiles` value that is not an identifier list is `PROFILE_LIST`. A JSON array is the catalog feed. Offer objects still reject extra fields. Code: `wire/agreement.go` `Extract`. Test: `TestWire` legacy and added-catalog cases.

2. Expired findings. Earlier classification put an expired-only score in `TRIAL` and then in `alternatives` when trial was requested. PROFILE.md line 87 says expired findings appear separately, and that unfamiliar or incomplete candidates require explicit trial inclusion. Current behavior: an expired-only score is category `EXPIRED` and is returned in `expired`, not in `alternatives`. A mix of current useful evidence and expired evidence stays `OBSERVED`. Unknown evidence stays `TRIAL`. Adverse evidence is excluded with `ADVERSE`. Code: `discovery/match.go` `Classify` and `Search`. Tests: `TestPolicy`, `TestExpiredSeparate`.

3. Program JSON names. Earlier saved discovery requests used the Go field names `Need`, `Pins`, `Approvals` and `Histories`. This examination requires lower-case underscore names on program JSON. Those four members are now `need`, `pins`, `approvals` and `histories`. Journal state was already `local-discovery/2` and evidence history was already `local-evidence/2`, both moved off the earlier PascalCase `local-discovery/1` and `local-evidence/1` documents. Old files fail closed as `STATE_SCHEMA`, `REQUIRED_FIELDS` or `HISTORY_UNRESOLVED`. Code: struct tags in `discovery/match.go`, `discovery/journal.go`, `evidence/history.go`, `wire/agreement.go`, `conformance/examples.go`. Examples were regenerated with `go run ./examples/generate`.

## Local limits

These numbers and closures are not profile constants. They are named in one place so a second program can see them.

| Limit | Value | Where |
| --- | --- | --- |
| Fetch and file byte budget | 4 MiB for one command's inputs, shared across discovery sources | `cmd/wwap-go/http.go` `budget` |
| Saved journal | 32 MiB | `cmd/wwap-go/main.go` `stateLimit` |
| Candidates copied into one discovery response | 128, then the response is `UNRESOLVED` and `truncated` | `candidateLimit` |
| HTTP header cap | 16 KiB | `http.go` |
| HTTP client and server timeouts | 5 seconds | `http.go` |
| Discovery arguments after the verb | at most 10, including the request and the state path | `discover` |
| JSON nesting | 64 | `wire.Decode` |
| Histories on one search | at most one document; more than one is `TRUST_INPUTS` | `Request.Validate` |
| Adapters on one need | at most one | `Need.Validate` |
| Paid adapter | rejected `PAID_ADAPTER_UNSUPPORTED` | `Search` |
| Settlement offer | at least one rail (`RAIL_COUNT`) | `Offer.Validate` |
| TCP port | port 0 is rejected by `HTTPS` | `wire.HTTPS` |
| Loopback fetch | `http` only when the host is a loopback IP; every other fetch must be `https` | `fetch` |
| Redirects | not followed | `CheckRedirect` |
| Manifest paths | only `/wwap/manifest` and `/.well-known/wwap.json`; an empty path is rewritten to `/wwap/manifest` | `fetch` |
| Signature string in the local test profile | raw base64url, no padding, Ed25519 | `wire/agreement.go` |
| Canonical JSON | RFC 8785 via `jsontext.Value.Canonicalize`; duplicate names fail | `wire/json.go` |
| Safe integer | `0` through `2^53-1` | `wire.Max` |
| Identifier bytes | `0x21` through `0x7E`, length 1 through 256 | `wire.IDs` |
| Operation names required by this program | the strings `status` and `reconcile` | `Rail.Validate` |
| Illustrative policy name | `illustrative/1` | `discovery.Illustrative` |
| Tie-break | SHA-256 of the canonical list of candidate body references and subject bases | `Search` `wire.Ref` |
| Ranking caps | `min(useful, 8)` then `min(groups, 3)`, service role then settlement role | `Illustrative.Compare` |
| One fee object per unit | a second fee is `MULTIPLE_FEES` and support is withheld | `evidence.paid` |
| `preserving: false` | the finding is not `USEFUL` | `evidence.utility` |
| `DISPUTED` and `RETRACTED` | not `USEFUL` | `evidence.utility` |
| Comparison precedence | any contradiction beats a missing field | `conformance.Evaluate` |
| CLI clock | `evidence examine` and `discover` use wall-clock Unix seconds | `cmd/wwap-go` `now` |
| Expiry gate | Exclusive in `Verify` (`expires <= now` is stale) and again in `Pins.Current` (`now+skew >= expires` is stale) | `wire/offer.go`, `wire/agreement.go` |
| Publisher | one process, user-supplied address, no default origin, demo only | `publish` |

## Readings kept from the earlier program

These were checked against the text. They are fail-closed local choices. They are not claimed as the only reading. The register records where a second reading would diverge.

- A query string on `endpoint` is accepted. Userinfo, `#` and `\` are not. See AMB-004.
- A bare `sponsored: true` is ranked after unsponsored offers. No NET-013 disclosure object is required or checked. See AMB-010.
- A signature whose `profile` is not `WWAP-SERVICE/0.1` is rejected before the journal stores it, so it does not fence a predecessor. A same-profile body that fails later checks is stored and does fence. See AMB-013.
- The evidence subject is the canonical offer with `sequence` and `expires` removed, plus the selected rail tuple or the token `free`. See AMB-025.
- The illustrative tie-break is a hash of the selected records, not issuer-then-sequence. See AMB-024.
- Null on one required comparison field does not hide a mismatch on another. See AMB-029.
- The local authentication profile binds issuer, role, capability, audience, key bytes, sequence window, time window, skew, endpoint and control id. The offer is not a key source. See AMB-003.
- Repeated identical signatures add a source and do not create a second candidate. A different body at the same sequence quarantines the key.
- A lower sequence never replaces a head, including after expiry, withdrawal or an unsupported same-profile successor.
- Failed signature verification does not append a journal event.
- Restart replays the saved event log. `CONFLICT` and `UNSUPPORTED_BODY` during replay are kept. Any other replay error is `STATE_REPLAY`.
- There is no cache eviction.
- Free selection requires `allow_free: true` and an empty rail list on both the need and the offer. Omission is `SETTLEMENT_NEED`, not a match.
- A paid join needs the caller's rail, the settler's issuer in both allowed-issuer lists, and settler operations covering both operation lists.
- One beneficiary subject per fee. The 95/5 split in the profile's example is represented as qualified 95 and excluded 5 on one fee, so only the named beneficiary receives a KNC group.
- `floor == 0` or `qualified < floor` withholds KNC support. Other assets do not increment KNC groups.
- A full refund that leaves `qualified` at 0 withholds KNC support and can leave utility in place (`TestCorrection` at time 4).
- Self-issued or non-independent observations do not count as useful.
- Quote, commitment, settlement execution, MCP, A2A, Interest-Consult, EigenVouch propagation and remote NET-013 responses are not implemented. `CAPABILITIES.json` lists them as unsupported.
- Reason codes are local. There is no shared vocabulary in the text.
- The nine `vectors.json` cases compare required fields only. Verdict tokens stay the uppercase labels in that file. Authority text is checked only as an identifier. Extra fields are ignored. A non-integer JSON number is not a match against an integer.
- Synthetic examples use a public 32-zero Ed25519 seed. That seed is not a trust anchor.

## What stays unresolved on purpose

A missing source, a source over the byte budget, a truncated candidate list, a conflict, an unsupported body, a stale mapping, a missing history, or an incomplete payment does not become a successful match. `discover` then exits 1 with `UNRESOLVED` or `NO_MATCH` and still writes the journal when the state file itself can be saved. `PAYMENT_UNKNOWN` is neither success nor failure of the work. It withholds KNC support.
