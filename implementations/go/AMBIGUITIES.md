# Ambiguity register

Independent reading of the service-discovery proposal and the master-spec pages and neighbouring proposals it cites. The first draft of each entry was written before the implementation was opened. Line numbers refer to the first version.

The "Code:" paths in the entries below were guesses written before the code was opened. They are wrong as paths. The real files are `wire/json.go`, `wire/offer.go`, `wire/agreement.go`, `discovery/journal.go`, `discovery/match.go`, `evidence/history.go`, `conformance/examples.go` and `cmd/wwap-go`. The verified comparison is the next section. Where that section disagrees with an "Earlier builder" paragraph, the verified section wins.

Provisional choices are fail-closed. They are not a claim that the text requires them.

## What the code actually does

Checked against the source after the register was saved.

| Entry | What the earlier code does | Difference from this reading |
| --- | --- | --- |
| AMB-001 | `jsontext.Value.Canonicalize` in `wire/json.go`, which is the standard library's RFC 8785 implementation. Duplicate names fail. | None. |
| AMB-002 | Preimage is the constant `WWAP-SERVICE/0.1`, one `0x00` byte, then the canonical body without `signature` (`wire/offer.go` `Message`). The local profile encodes the signature with raw base64url, no padding (`wire/agreement.go`). | I had guessed standard base64. The encoding is outside the record, so this is not a wire rule. The constant matches the field for every record this program accepts. |
| AMB-003 | `Pins.Verify` binds the key to the issuer, role, capability and audience. `Pins.Current` applies endpoint, skew and active status from that outside pin. | None. |
| AMB-004 | Extra offer fields fail `Exact`. Userinfo, `#` and `\` fail `HTTPS`. A query string on `endpoint` is accepted. `http` endpoints fail. | I would withhold any endpoint that has a query, because "credentials in URLs" is not limited to userinfo. The code accepts those URLs. Left as-is. |
| AMB-005 | Identifiers are 1–256 bytes in `0x21`–`0x7E`. Integers are at most `2^53-1`. `sequence` must be at least 1. `1.0` and `5e1` fail. | None. |
| AMB-006 | At most 16 rails. Uniqueness is the join tuple (`rail_id`, `asset_id`, `exponent`, `proof_policy`, `finality`), not operations. Duplicate names in a list fail. The SDK file is not used. | I would have treated the whole rail object as the tuple. The code follows the join sentence. I did not change it. |
| AMB-007 | Empty `rails` is allowed on a service. A settlement rail needs an empty issuer list and at least one rail. Required operation names are `status` and `reconcile`. Adapters use the service issuer rule. | None on the `reconcile` token. Adapter rails are still unspecified by the text. |
| AMB-008 | Roles, transports and effects are closed, case-sensitive. | None. |
| AMB-009 | `sponsored` is required. Omission fails `Exact`. | None. |
| AMB-010 | `sponsored` is a label. Sponsored paths sort after unsponsored ones. No NET-013 bid object is required. | I would keep a bare flag out of a ranked category until a disclosure object exists. The code ranks them in a segregated tail. Left as-is. |
| AMB-011 | Any higher sequence is accepted. Fresh means `expires > now`. No default skew. Age is seconds since local receipt. | None. |
| AMB-012 | A first tombstone is stored and selects nothing. `withdrawn: false` fails. | None. |
| AMB-013 | Same sequence and different canonical bodies set a conflict and select nothing. A later higher sequence is the forward move. A 0.1 body that fails later checks is stored and blocks the predecessor (`UNSUPPORTED_BODY`). A different `profile` string is rejected before it is stored. | I would also block the predecessor when a verified body uses another profile string. The words "unsupported signed successor in this profile" support the narrower code. Left as-is. |
| AMB-014 | Nothing is evicted. The saved log is replayed. | None. |
| AMB-015 | Before the correction recorded in `ASSUMPTIONS.md`, a manifest without `service_catalog`, and any member outside issuer, profiles and service_catalog, was an error. | The sentence says a legacy catalog offers no evidence, and that `service_catalog` is added to the existing manifest. That was a contradiction. It is now corrected. |
| AMB-016 | The consumer fetches the given URL, fills an empty path with `/wwap/manifest`, allows only that path and `/.well-known/wwap.json`, and does not follow redirects. Loopback `http` is allowed. Other `http` URLs are not. Interest-Consult is not implemented. | I would not rewrite an empty path. Filling it with the one path the profile names is a fair reading. Left as-is. |
| AMB-017 | A record is admitted only when the pin binds the signature to the body's key. No delegation document. | None. |
| AMB-018 | A need must carry a full `scope` (observer, domain, policy, cohort, use, audience) before search. The offer is compared to `scope.audience`. There is no second scope field on the offer. | I had guessed that a set scope became a non-match. That was wrong. The code requires the scope and uses its audience. |
| AMB-019 | A paid join requires the need's rail list, and the settler issuer must sit in both the caller's `allowed_issuers` and the service's. | I had guessed the code joined without a caller issuer set. That was wrong. |
| AMB-020 | `allow_free: false` together with no rails is `SETTLEMENT_NEED` and the search does not run. A free offer matches only when `allow_free` is true. | Same outcome as this reading. The code reports a need error rather than an unresolved candidate. |
| AMB-021 | Role is a hard filter. Paid adapters are rejected as unsupported. Evidence binding includes role. | None material. |
| AMB-022 | Coverage is per source. A byte cap is local (`4 MiB` in `cmd/wwap-go/http.go`). Candidate truncation at 128 is local, in `cmd/wwap-go/main.go`. Neither number is in the profile. | None on the distinction. The numbers are assumptions. |
| AMB-023 | `negotiate` agrees a profile string only. It does not make a quote or a reservation. | None. |
| AMB-024 | Higher `min(useful, 8)` then higher `min(groups, 3)`, service role then settlement role. Sponsored paths sort after other paths. Tie-break is a sha256 of the candidate references. Before the correction in `ASSUMPTIONS.md`, an expired-only score was classified as `TRIAL`. | The tie-break is a record hash, not issuer then sequence. I had guessed the wrong tie-break. Expired-as-trial contradicted "Expired findings appear separately" and is corrected. |
| AMB-025 | The subject hash is the canonical offer without `sequence` and `expires`, plus the selected tuple or `free`. Transport and `sponsored` changes reset it. | None. The second sentence of the profile still names a shorter field list than the code hashes. |
| AMB-026 | A choice is not eligible without an approval whose mapping is current. Discovery labels still compare the opaque strings. | None. |
| AMB-027 | One fee per unit. A full refund zeroes qualified support and leaves utility. `DISPUTED` and `RETRACTED` are not useful. A missing group component fails the revision. | I would have left utility in place on a dispute. The code withholds the useful count when the caller marks the outcome disputed. Left as-is. |
| AMB-028 | Two fee objects withhold support. One fee can name one beneficiary. The 95/5 fixture keeps 95 qualified and 5 excluded, so only the named beneficiary gets a KNC group. | A partition with two beneficiaries is not represented. Richer VOUCH splits stay unsupported. |
| AMB-029 | If any required field differs, the result is `CONTRADICTION` even when another required field is null. Null or absence alone is `INCONCLUSIVE`. Extra fields are ignored. `1.0` is not equal to `1`. Verdict tokens stay the uppercase labels from `vectors.json`. | I would return `inconclusive` whenever any required field is null, even if another field differs. `TestMixed` locks the code's reading. Left as-is. |
| AMB-030 | Disproved predicates are local reason strings. Missing mapping or missing history is a named unresolved reason, not a match. | None. |
| AMB-031 | No commitment object is created. Missing closure rules stay unsupported. | None. |
| AMB-032 | Utility requires the caller to set independence, completeness, a source other than the subject, a window containing `now`, and `preserving`. No default maturity. KNC support also needs finality, a maturity instant, a non-zero floor and a qualified amount. | `preserving` is an extra gate. The sentence "Check a preserving case as well" reads as an extra test, not as a flag every useful finding must set. Left as a withhold. |
| AMB-033 | `floor == 0` or `qualified < floor` withholds the fee-bearing cohort. Other assets do not increment KNC groups. | None. |
| AMB-034 | Issuer and endpoint host are not required to be equal. The example offer depends on that. | None. |
| AMB-035 | Adverse, trial, observed, sponsored and unknown are separate. There is no single score in the result. Affiliation is not a boolean default. | Expired is now separate as well. |
| AMB-036 | A share is not inferred. The fee's beneficiary must be set. Several roles can be listed on one unit. | None. |
| AMB-037 | The process speaks manifest GET, not quote, consult, capture or refund. | None. |
| AMB-038 | A higher revision replaces a unit for future counts. The old revision stays in the input. A changed offer hash does not reuse the old subject. | None. |
| AMB-039 | The Python paths are not executed. | None. |
| AMB-040 | An ordinary revision name is local to its unit and role. An exact `sha256:` digest reference that crosses histories breaks both. No row releases that damage. | Settled by the new private-accounting sentence and Counting rule 1. |
| AMB-041 | An expired row still makes its issuer a party of the unit, so that funder gets no paid support. | Settled by the new party sentence in Counting rule 6. |
| AMB-042 | Only the profile's exact `sha256:` digest form is treated as a reference that can identify a row anywhere. Other revision strings stay local names. | Other globally identifying reference forms are not defined. |

## AMB-001

**Sentence.** PROFILE.md:15. "For this profile use the canonical JSON rules of the negotiated envelope."

**Undefined.** No envelope in this profile names those rules. The master spec calls RFC 8785 (JCS) the canonical JSON for several other objects, and page 514 says the reference envelope "remains proposed and versioned." UNC-02 says to use "the negotiated canonical representation" without an algorithm. Page 524's section key is `route_envelope`, and that page is an illustration, not a canonicalization spec.

**Readings.** (A) RFC 8785 over the unsigned JSON object. (B) Whatever the parties agreed outside the record, so two conforming programs need not canonicalize alike. (C) The key order of the example object.

**Divergence.** Signatures and "same body" comparisons disagree. One program verifies a record the other rejects, or treats two serializations as a conflict.

**Provisional choice.** RFC 8785, reject duplicate names rather than last-wins, integers only. Code: `go/internal/canonical`. This is the reading most named by the master spec. Reading (B) is still available because the profile never says "RFC 8785".

**Earlier builder.** Same choice: RFC 8785 in `canonical.go`, duplicate keys rejected. No disagreement.

**Ask.** "Canonicalize the unsigned JSON object with RFC 8785 (JCS). Reject duplicate member names. Do not use the example's key order as the canonical order."

**Settled.** “The canonical form is RFC 8785 in UTF-8. Text that is not valid UTF-8, a duplicate member name at any depth and trailing data MUST be refused.”

## AMB-002

**Sentence.** PROFILE.md:15. "A single advertisement has the body below plus exactly one `signature` string. Sign the ASCII profile followed by a zero byte and the canonical unsigned body."

**Undefined.** What the ASCII profile is when the `profile` field is absent or different. Whether `signature` is a sibling field or a wrapper. How the signature string is encoded (raw, hex, base64, base64url, JWS compact). Whether the zero byte is the single octet `0x00`. Whether the signed bytes include a trailing newline.

**Readings.** (A) UTF-8 of the `profile` field, then `0x00`, then JCS bytes of the object with `signature` removed; the string is whatever the outside profile defines. (B) Always the literal `WWAP-SERVICE/0.1`, even if the field differs. (C) A JWS whose payload is that preimage, and the string is the compact serialization. The master spec prefers JWS in other chapters and also warns against ambiguous concatenation.

**Divergence.** No cross-implementation verification.

**Provisional choice.** Sibling field `signature`. Preimage is the UTF-8 profile field value, one `0x00` octet, then the JCS bytes of the object without that field. The authentication profile alone decides the string encoding and algorithm. Empty signature strings are rejected. Code: `go/internal/offer` (preimage) and `go/internal/auth` (encoding).

**Earlier builder.** Same preimage. The test profile uses raw Ed25519 as standard base64. The interface does not require Ed25519. No disagreement on the preimage. Encoding remains outside the record, as the text says.

**Ask.** "The signature string is a sibling of the body fields and is omitted from the signed bytes. The signed bytes are the UTF-8 value of `profile`, then the single octet 0x00, then the JCS encoding of the remaining object. The authentication profile defines the signature algorithm and the encoding of the signature string."

**Settled.** “The signing input is the ASCII value of `profile`, one zero byte, and the canonical form of the record without `signature`.” The authentication profile owns signature encoding.

## AMB-003

**Sentence.** PROFILE.md:15. "The agreed authentication profile binds the algorithm, verification authority, allowed signer roles, audience, key status and endpoint policy outside this record. Never take the verifying authority from its own advertisement."

**Undefined.** The interface of that profile. How a key is chosen when the record carries no key identifier. Whether audience and endpoint policy constraints are rechecked at verification. What happens when the profile binds the key to a different issuer than the `issuer` field.

**Readings.** (A) Verification fails closed unless the outside profile binds this signature to the body's issuer, role and audience. (B) Any signature that verifies under a locally trusted key is enough, and the issuer field is informational. (C) The record may carry a key id in an extra field (forbidden by the extra-field rule if that field is inside the offer).

**Divergence.** One program accepts an offer signed by a key the other does not bind to that issuer. A program that trusts the issuer string appoints the advertiser as its own authority.

**Provisional choice.** The profile returns the issuer it binds. The body's issuer, role and audience must equal that binding. The record is not a key source. Code: `go/internal/auth`.

**Earlier builder.** Same. `Authenticator.Verify` returns the bound issuer, which must equal the body. No disagreement.

**Ask.** "A verifier MUST ignore issuer, role, audience and endpoint claims in the record until an outside authentication profile, identified before this record is parsed, binds the signature to an issuer. If that issuer differs from the body's `issuer`, the record is not authenticated."

**Settled.** “The agreed authentication profile lies outside the record and is chosen before the record is read.” It binds issuer, role, capability, audience, key status, and endpoint policy.

## AMB-004

**Sentence.** PROFILE.md:55. "The pilot rejects extra fields, duplicate keys, floats, ambiguous identifiers, credentials in URLs, non-HTTPS locators and unknown critical versions."

**Undefined.** Depth of "extra fields" (manifest wrapper versus offer versus rail). Which identifier strings count as ambiguous. Which URL forms are credentials (userinfo only, or also query and fragment). Whether "non-HTTPS" applies to manifest fetch URLs as well as `endpoint`. Which versions are critical.

**Readings.** (A) Reject unknown names at every object inside an offer or tombstone; reject userinfo only; require `https` only on `endpoint`; the only critical version is the `profile` string. (B) Also reject query parameters that look like secrets, and reject any non-https URL the program will contact. (C) "Ambiguous" means Unicode confusables, so ASCII lookalikes of different strings are one identifier.

**Divergence.** One program accepts `https://host/path?token=1` and a manifest field such as `issuer`; the other rejects them. Confusable folding merges distinct issuers.

**Provisional choice.** Unknown names rejected on offers, tombstones and rail objects. Manifest wrappers may carry the fields from the page 514 illustration plus `service_catalog`. Userinfo is rejected. Query and fragment are not scanned for secret names (that list is not in the text) and are therefore not treated as proven credential-free: see the limitation in ASSUMPTIONS. `endpoint` must be an absolute `https` URL. The only accepted profile string is `WWAP-SERVICE/0.1`. Identifiers are not case-folded. Code: `go/internal/offer`.

**Earlier builder.** Same extra-field and userinfo rules. Query and fragment are left in place when they contain no userinfo. I would have preferred to withhold acceptance when a query is present, because "credentials in URLs" is not limited to userinfo. The earlier program accepts those URLs. That is a real disagreement.

**Ask.** "Reject any `endpoint` whose URI has a userinfo component, a query, or a fragment. Require the scheme `https`. Reject any object member inside an offer, tombstone or rail that this profile does not name. The only non-critical profile value is `WWAP-SERVICE/0.1`; any other `profile` value is an unknown critical version."

**Settled.** “A body, a withdrawal and a rail with a member that this profile does not name MUST be refused.” The endpoint rule also excludes userinfo, query, fragment, backslash, and percent before the path.

## AMB-005

**Sentence.** PROFILE.md:55. "Identifiers are 1–256 printable non-space ASCII characters. Counters use safe unsigned JSON integers. Exponent is 0–18, exactly 6 for KNC-GENESIS."

**Undefined.** Which fields are identifiers (`endpoint`, `transport`, `effect`, operation names, `finality`). Whether "printable" includes DEL or only `0x21`–`0x7E`. Whether "safe" means I-JSON's range up to `2^53-1` (the master spec mentions I-JSON beside RFC 8785) or a 64-bit unsigned range. Whether expiry may be zero. Whether a JSON integer written as `1.0` or `1e0` is a float.

**Readings.** (A) Every string field except none is an identifier, including `endpoint`; safe means `0 .. 2^53-1`; only JSON integer tokens (no `.`, no exponent) are counters. (B) `endpoint` is a URL, not an identifier, so it may exceed 256 characters. (C) Safe means `uint64`, and `1.0` is an integer value.

**Divergence.** A long but lawful URL is rejected by (A) and accepted by (B). A counter above `2^53-1` verifies on a 64-bit program and fails on a program that uses I-JSON. `1.0` is a float to one parser and an integer to another after the parse.

**Provisional choice.** Every string in the offer, including `endpoint`, operations and issuers, is an identifier of 1–256 octets in `0x21`–`0x7E`. Counters and exponents are JSON integer tokens in `0 .. 2^53-1`. `sequence` must be at least 1. `expires` may be 0. `1.0` and `1e2` are floats and are rejected. Code: `go/internal/offer`.

**Earlier builder.** Same bounds and the same `2^53-1` ceiling. No disagreement.

**Ask.** "Every string value in an offer or tombstone is an identifier: 1 to 256 octets, each in the closed range U+0021 to U+007E. Integer fields are JSON numbers with no fraction and no exponent, in the closed range 0 to 9007199254740991. `sequence` is at least 1. `expires` may be 0."

**Settled.** “Every number | An integer written with digits only, without sign, fraction, exponent or leading zero, from 0 to 9007199254740991.” The identifier range is U+0021 through U+007E.

## AMB-006

**Sentence.** PROFILE.md:55. "Each offer carries at most 16 unique rail tuples and at most 32 distinct identifiers per operation or issuer list. Use the SDK validator for the trial subset."

**Undefined.** The members of a rail tuple. Whether the cap of 16 counts array length or distinct tuples. Whether duplicate operation names are errors. What the SDK's trial subset adds or removes. The SDK is not in this checkout. Its validator is not a rule this implementation can copy.

**Readings.** (A) A tuple is all rail fields; more than 16 array elements fail even if some repeat; duplicate names in one list fail. (B) The cap counts distinct tuples, and duplicate names count once toward 32. (C) The SDK file is the real schema and this prose is a summary.

**Divergence.** A 17th repeated rail is accepted by (B) and rejected by (A). Programs that follow the unseen SDK may reject fields this prose allows.

**Provisional choice.** At most 16 rail elements. A repeated tuple is its own error. Each of `operations` and `allowed_issuers` has at most 32 distinct values and no duplicates. The unseen SDK subset is not implemented. Code: `go/internal/offer`. Recorded as a limit, not as conformance with `services.py`.

**Earlier builder.** Same caps. The log agrees the SDK validator must not be guessed. No disagreement.

**Ask.** "A rail tuple is the whole rail object. An offer has at most 16 rail elements and no two equal elements. Each `operations` list and each `allowed_issuers` list has at most 32 entries, all distinct. This paragraph is the whole pilot check; an unseen SDK does not add checks."

**Settled.** “The five members `rail_id`, `asset_id`, `exponent`, `proof_policy` and `finality` identify a rail, and no two rails of one offer agree in all five.” The limits are 16 rails and 32 distinct list entries.

## AMB-007

**Sentence.** PROFILE.md:53. "A service names required operations and nonempty accepted issuer set. A settlement operator advertises supported operations with an empty allowed-issuer list. Include status and reconciliation."

**Undefined.** The adapter case. Whether a service may use an empty rail list (the next row allows it) while this row requires a nonempty issuer set. The operation name: the prose says "reconciliation" and the example uses `reconcile`. Whether those names are mandatory strings. The closed set of operation names.

**Readings.** (A) `service` rails, when present, have nonempty `operations` and nonempty `allowed_issuers` and must include the strings `status` and `reconcile`. `adapter` follows the service rule. Empty `rails` means no fee. (B) The mandatory string is `reconciliation`, so the published example is invalid. (C) "Include status and reconciliation" means the settler is able to do those jobs, not that the strings appear.

**Divergence.** The example offer is valid in one program and invalid in another. Adapter offers are dropped by one program and matched by another.

**Provisional choice.** Empty `rails` is allowed on `service` and `adapter` and means no fee. A non-empty rail on `service` or `adapter` has nonempty operations, nonempty `allowed_issuers`, and contains `status` and `reconcile`. A `settlement` rail has nonempty operations, an empty `allowed_issuers` list, and those same two names. No other operation names are rejected. Code: `go/internal/offer`.

**Earlier builder.** Same, including treating `reconcile` as the required token because the example uses it. I agree, and the disagreement with a literal reading of "reconciliation" stays open.

**Ask.** "On a `service` or `adapter` offer, `rails` may be empty, which authorizes no fee. Each non-empty rail of those roles has a non-empty `operations` array that contains `status` and `reconcile`, and a non-empty `allowed_issuers` array. A `settlement` rail has the same two operation names, a non-empty `operations` array, and an empty `allowed_issuers` array."

**Settled.** “For a service or adapter it names the operations that a settler has to support, and `allowed_issuers` names at least one accepted settler. For a settlement offer it names the supported operations, and `allowed_issuers` is empty.” Both mandatory operation tokens are named.

## AMB-008

**Sentence.** PROFILE.md:47. "Use `service`, `adapter` or `settlement` and a nonexclusive capability identifier." PROFILE.md:49. "A service or adapter declares `observe` or `execute`. A settlement operator declares `settle`." PROFILE.md:49. "`MCP`, `A2A` and `HTTPS` are adapter choices over an authorized HTTPS endpoint in this pilot."

**Undefined.** Whether the three roles, three transports and three effects are closed lists. Whether `transport` `MCP` still requires an `https` endpoint. Whether a settlement offer may say `observe`.

**Readings.** (A) Closed lists, exact case, and every role uses an `https` `endpoint`. (B) The lists are examples; other role strings are identifiers. (C) `MCP` and `A2A` are schemes, so the endpoint need not be `https`.

**Divergence.** An offer with `role: "directory"` or `effect: "observe"` on a settler is admitted by one program only.

**Provisional choice.** Closed lists, case-sensitive. Every endpoint is `https` regardless of transport. Speaking MCP or A2A is unsupported; the label may be stored. Code: `go/internal/offer`.

**Earlier builder.** Same closed lists. No disagreement.

**Ask.** "The only `role` values are `service`, `adapter` and `settlement`. The only `transport` values are `MCP`, `A2A` and `HTTPS`. `service` and `adapter` use effect `observe` or `execute`. `settlement` uses effect `settle`. `endpoint` is always an absolute https URL."

**Settled.** “The role is `service`, `adapter` or `settlement`.” The same field table closes the transport and effect values.

## AMB-009

**Sentence.** PROFILE.md:51. "Explicit Boolean."

**Undefined.** Whether `sponsored` may be omitted. Whether JSON `true` and `false` are the only accepted forms.

**Readings.** (A) The field is required and must be a JSON boolean. (B) Omission means not sponsored. (C) The strings `"true"` and `"false"` are accepted.

**Divergence.** A record without the field is a free offer in one program and a reject in the other.

**Provisional choice.** Required JSON boolean. Omission and strings fail validation. Code: `go/internal/offer`.

**Earlier builder.** Same. No disagreement.

**Ask.** "`sponsored` is required and is a JSON boolean. No other type, and no default, is accepted."

**Settled.** “Every member shown in the example is required. There are no defaults. `null` is never allowed.”

## AMB-010

**Sentence.** PROFILE.md:51. "Every paid inclusion or ranking influence needs separate NET-013–016 disclosure. An origin flag does not attest to relay neutrality."

**Undefined.** NET-013's sponsor fields (payer, campaign, bid asset, amount, placement terms) have no place in the offer. A bare `sponsored: true` does not carry them.

**Readings.** (A) `sponsored: true` is only a label; without a separate disclosure record the offer cannot be ranked as a paid placement and must be reported incomplete. (B) The boolean is itself the disclosure. (C) Sponsored offers are rejected until the extra NET fields are added inside the offer (which the extra-field rule forbids).

**Divergence.** One program ranks a sponsored offer as ordinary. Another hides it. A third rejects the record.

**Provisional choice.** Keep the boolean as a label and segregate it. Do not treat it as a NET-013 disclosure. A sponsored offer is not eligible for the illustrative OBSERVED list unless a separate disclosure object is supplied by the caller. Missing disclosure is a local reason, not a signature failure. Code: `go/internal/selectpol`.

**Earlier builder.** The boolean segregates the offer during selection. Missing NET-013 bid fields do not reject the signature. The earlier policy still returns sponsored offers in a sponsored category rather than withholding them. I would withhold ranking influence until the disclosure object exists, and only display them as incomplete. Disagreement on whether a bare flag is enough to enter a ranked category.

**Ask.** "A `sponsored` boolean does not satisfy NET-013. Paid placement also requires a separate unsigned disclosure naming sponsor authority, campaign identifier, bid asset, exponent, amount and placement terms. Without it, a consumer may display the offer as sponsored and incomplete, and MUST NOT use the flag as a quality or rank input."

**Settled.** “It MUST NOT count as a sign of quality.” The illustrative policy separately says “Keep sponsored offers in a separate labelled list.”

## AMB-011

**Sentence.** PROFILE.md:50. "Positive monotone sequence per (issuer, role, capability, audience). Expiry is exclusive integer Unix seconds. Enforce freshness, status authority, skew and rotation independently. Never reuse an old sequence after key replacement."

**Undefined.** Whether sequence must increase by exactly 1. The exclusive comparison (`now < expires` versus `now <= expires`). Whose clock, and what skew is allowed. What a status authority is. How the program learns that a key was replaced rather than that a new issuer appeared. There is no issued-at field from which to compute age.

**Readings.** (A) Any strictly greater sequence is accepted; an offer is fresh only when `now < expires`; skew is zero unless the outside profile supplies one; key identity is not an issuer. (B) Gaps are attacks. (C) A fixed skew such as the 30 second example on page 524 applies.

**Divergence.** Sequence 1 then 3 is a live offer in one program and a reject in another. At the expiry second one program still serves the offer. A program that resets sequence on a new key resurrects a withdrawn issuer.

**Provisional choice.** Strictly greater sequence, gaps allowed. Fresh iff `now < expires`, with `now` supplied by the caller. No default skew. The outside profile binds keys to a stable issuer so rotation cannot reset the sequence. Age in results is seconds since local receipt, because the offer has no issued time. Code: `go/internal/discover`.

**Earlier builder.** Same sequence and exclusive expiry. Receipt age is used. No default skew. No disagreement.

**Ask.** "The next authenticated sequence for the same issuer, role, capability and audience is any integer greater than the latest authenticated sequence, including after a key change for that issuer. An offer is fresh only when the caller's current Unix second is strictly less than `expires`. This profile defines no skew and no status-authority field."

**Settled.** “The next record for the same (issuer, role, capability, audience) has any higher number.” Expiry is exclusive, and the profile grants no default tolerance.

## AMB-012

**Sentence.** PROFILE.md:59. "The signed tombstone body contains only profile, issuer, role, capability, audience, a higher sequence and `withdrawn: true`."

**Undefined.** Whether a withdrawal may be the first record. Whether `withdrawn: false` can appear. Whether the signature field sits inside the JSON that "contains only" those members. Whether a tombstone expires. Whether "higher" is judged against authenticated state only.

**Readings.** (A) The signed body has exactly those seven members; `signature` is a sibling as in AMB-002; a first withdrawal is kept and selects nothing; `withdrawn: false` is rejected; tombstones do not expire. (B) A withdrawal with no predecessor is an error. (C) `withdrawn: false` is an ordinary offer.

**Divergence.** A feed that starts with a tombstone empties one cache and is rejected by another. A `withdrawn: false` object becomes an offer in one program.

**Provisional choice.** Reading (A). Code: `go/internal/offer` for the body and `go/internal/discover` for admission.

**Earlier builder.** Same. A first tombstone is stored and yields no candidate. No disagreement.

**Ask.** "A tombstone's signed body has exactly these members: `profile`, `issuer`, `role`, `capability`, `audience`, `sequence`, `withdrawn`. `withdrawn` is the JSON boolean true. The signature is a sibling and is not part of the body. A tombstone does not expire. It is valid state even when no earlier offer was seen, and it selects no candidate."

**Settled.** “It is valid state even when the consumer never saw an earlier offer.” The withdrawal body is closed and has no expiry.

## AMB-013

**Sentence.** PROFILE.md:59. "Keep the latest authenticated sequence and conflicts through restart. A stale mirror, expired successor, unsupported signed successor in this profile or withdrawal MUST NOT restore a predecessor. Quarantine divergent bodies at the same sequence. Repeated signatures on one body count once. Resolve by authenticated forward correction under the conflict policy."

**Undefined.** The conflict policy is not defined. Whether the first verified body at a sequence stays usable when a second body arrives. Whether an expired or unsupported successor is stored as the latest sequence. How a successor is authenticated when its profile version is not the one this program parses. Whether two signatures over one canonical body, or two different whitespace serializations, are "one body". Whether a bad signature at a higher sequence blocks anything.

**Readings.** (A) First body wins; later divergent bodies are ignored. (B) Any authenticated divergence quarantines every body at that sequence, including the one already accepted; a higher authenticated sequence is the only forward move; failed signatures do not advance state; an unsupported but verified successor blocks selection without becoming selectable. (C) The highest sequence that this program can fully validate wins, so an unknown profile version is ignored and the predecessor returns.

**Divergence.** This is the split most likely to return a withdrawn or stale endpoint from one program and not the other. Reading (C) violates the sentence. Reading (A) violates "quarantine".

**Provisional choice.** Reading (B). No configured conflict policy means quarantine stays unresolved. Canonical body equality decides "one body"; extra valid signatures do not quarantine. An unverified blob does not advance the sequence. A verified body whose profile is not `WWAP-SERVICE/0.1`, or whose offer fails a pilot check after the signature verifies, is stored as a blocking successor and is not a candidate. Code: `go/internal/discover`.

**Earlier builder.** Quarantine of divergent same-sequence bodies, including after one was accepted. Expired and withdrawn successors block predecessors. The log shows the same reading (B) for those cases. Unsupported successors were only partly stored: a record that fails schema checks before verification does not become a blocking successor. I would block whenever the signature verifies and the sequence key can be read, even if the rest of the body is not a valid 0.1 offer. Disagreement.

**Ask.** "Two authenticated bodies with the same issuer, role, capability, audience and sequence, and different JCS encodings, are both unusable until a later authenticated sequence exists. Different signatures on one JCS body are one record. A signature that does not verify does not change stored state. A signature that verifies, with a readable sequence key and any profile other than `WWAP-SERVICE/0.1` or any body this profile refuses, becomes the latest sequence, selects nothing, and does not restore an older sequence."

**Settled.** “A record that arrives is handled in this order.” The five steps now settle conflicts, duplicate bodies, unusable higher records, and later profile versions.

## AMB-014

**Sentence.** PROFILE.md:59. "Never evict a controlling tombstone merely to free cache space."

**Undefined.** Which tombstone controls when several exist. Whether offers, conflicts and unsupported successors may be evicted. The retention bound.

**Readings.** (A) Never delete the latest tombstone for a key; other records may be dropped. (B) No record that is latest, conflicted, or blocking may be dropped. There is no size-based eviction in this profile.

**Divergence.** After a cache trim, one program replays an older offer and the other still has the tombstone.

**Provisional choice.** Reading (B). This program does not evict. Code: `go/internal/discover`.

**Earlier builder.** No eviction. No disagreement.

**Ask.** "A consumer MUST retain, across restart, the latest authenticated record of each key and every quarantined body. It MUST NOT delete those records to reclaim space. Older selectable offers may be discarded only after a later authenticated sequence is retained."

**Settled.** “Keep the latest sequence, its record and any conflict through a restart. Never evict them to free space.”

## AMB-015

**Sentence.** PROFILE.md:11. "A publisher MAY add `service_catalog`, an array of signed origin records, to `GET /wwap/manifest` or provide those same records in a scoped feed. A legacy catalog without this section offers no evidence under this profile."

**Undefined.** The manifest's required members, media type, and whether the wrapper is signed. The feed's document shape. Whether a legacy manifest is an error or a successful empty result. Whether catalog order matters.

**Readings.** (A) A manifest is a JSON object with a `service_catalog` array of signed records; other page 514 members are allowed; absence of the array is a valid document with zero evidence. (B) Absence is a validation failure. (C) The catalog is a bare JSON array, and a wrapper is an error.

**Divergence.** The same `GET /wwap/manifest` body is a hard failure in one client and an empty candidate list in another.

**Provisional choice.** Accept a bare signed record, a bare array of them, or an object with `service_catalog`. Other manifest members from the page 514 illustration are ignored, not treated as offer fields. A legacy object without `service_catalog` validates and contributes zero offers. Code: `go/internal/manifest`.

**Earlier builder.** Same three document shapes. Legacy catalogs validate with zero evidence. No disagreement.

**Ask.** "`GET /wwap/manifest` returns one JSON object, media type `application/json`. Signed records are the value of `service_catalog`. Other manifest members are not offer fields. If `service_catalog` is absent, the document is valid and supplies no WWAP-SERVICE/0.1 evidence. A feed is a JSON array of the same signed records."

**Settled.** “A manifest without `service_catalog` is valid and offers no evidence under this profile.” Other manifest members are ignored, and a feed is an array.

## AMB-016

**Sentence.** PROFILE.md:11. "When available, use the existing `/.well-known/wwap.json` alias or a bounded Interest-Consult to locate it."

**Undefined.** When the alias is "available". The Interest-Consult exchange that locates a manifest: page 524's body is a route request illustration, not a manifest-lookup response. Hop, byte and contact numbers on that page are examples.

**Readings.** (A) Fetch only URLs the operator named; do not invent a path, do not follow a redirect, and do not implement Interest-Consult. (B) Given a scheme and host, try `/.well-known/wwap.json` and then `/wwap/manifest`. (C) Implement the page 524 request as a POST and read candidates from the response.

**Divergence.** (B) and (C) contact URLs the operator did not name. Redirects turn one origin into another. Two clients build different Interest-Consult requests because the lookup response is not specified.

**Provisional choice.** Reading (A). Interest-Consult lookup is unsupported. The minimal publisher serves the same body at `/wwap/manifest` and `/.well-known/wwap.json` on the address the operator gave. The consumer fetches the exact URLs it was given and does not follow redirects. Code: `go/internal/httpx`.

**Earlier builder.** The consumer fetches exact URLs and does not follow redirects. The publisher serves both paths. Interest-Consult is not implemented. No disagreement. I would not have served the well-known path unless the operator asked for it; serving both is a mild extra. It matches the two names the text gives, so I accept it.

**Ask.** "A consumer fetches only manifest URLs supplied by its operator and MUST NOT follow redirects or advertised endpoints. Interest-Consult is not a way to discover those URLs in this profile. A publisher that speaks this profile serves the manifest at `GET /wwap/manifest`."

**Settled.** “A consumer contacts only origins that its operator approved. It MUST NOT follow a redirect to another origin, and it MUST NOT contact an endpoint or a locator learned from a record as part of matching.”

## AMB-017

**Sentence.** PROFILE.md:11. "A directory MAY forward an intact record. It cannot sign for the origin without delegation."

**Undefined.** The delegation document. How "intact" is checked. Whether a directory signature replaces or accompanies the origin signature.

**Readings.** (A) Forwarding means copying the original signed bytes unchanged. There is no delegation document in this profile, so directory signatures are unsupported. (B) A delegation is an ordinary offer with role `adapter`.

**Divergence.** One program treats a re-signed body as a new issuer. Another rejects it. A third accepts it as the origin.

**Provisional choice.** Admit a record only when the outside profile binds the signature to the body's issuer. Re-encoding or a second party's signature is a different record. Delegation documents are unsupported. Code: `go/internal/discover`.

**Earlier builder.** Same. No disagreement.

**Ask.** "Forwarding copies the received signed bytes unchanged. A directory signature does not authenticate the origin. This profile defines no delegation document."

**Settled.** “A record is intact when its canonical form and its signature are unchanged.” The profile defines no delegation document.

## AMB-018

**Sentence.** PROFILE.md:63. "Derive a need from the local contract. Bind the role, exact capability, scope, audience, effect, authority, terms, required evidence, operations, acceptable settlement domains and exposure. Validate before any private lookup."

**Undefined.** The local-contract schema. `scope` is not an offer field. Which of these bindings are mandatory for a search. What "validate" checks before lookup.

**Readings.** (A) Every named binding is required, and a missing one refuses the search. (B) Only role, capability and audience are required; the rest refine the search when present. (C) `scope` is the audience.

**Divergence.** The same request runs a search in one program and is rejected in another. `scope` is compared to different fields.

**Provisional choice.** A need must name role, exact capability and audience before any lookup. Effect, terms, operations, settlement constraints and exposure refine the match when present. `scope` is not read as audience. If `scope` is present and no agreed scope binding is configured, the match result is unresolved rather than a hit. Code: `go/internal/match`.

**Earlier builder.** Requires role, capability and audience. `scope`, when set, is compared to a scope string the caller attaches; offers do not carry scope, so a set scope yields no match. That is stricter than "unresolved" and can look like a clean no-match. I would return unresolved. Disagreement.

**Ask.** "A need names `role`, `capability` and `audience`, each an identifier. Lookup does not start without them. `scope` is not an offer field. If a need sets `scope` and this profile has no scope binding, the result is unresolved, not a non-match."

**Settled.** “A need names a role, an exact capability and an audience.” An uncheckable requirement makes the result unresolved and is not dropped.

## AMB-019

**Sentence.** PROFILE.md:65. "For each paid candidate join only matching tuples of rail, asset, exponent, proof policy and finality. Intersect the caller and seller issuer sets. Require the settler to cover the union of required operations."

**Undefined.** The caller's issuer set when the need does not name one. Whether "matching tuples" includes operations. Whether an offer with several rails can join on one rail and ignore the others. What "cover" means (superset of names, exact list, or a quote-time check).

**Readings.** (A) Missing caller issuers means the intersection cannot be established, so a paid join is unresolved. (B) Missing caller issuers means every settler issuer is acceptable. (C) The join is a full rail-object equality.

**Divergence.** A service with a fee and a compatible settler is a paid pair in one program and an inconclusive result in another. That changes who gets a candidate.

**Provisional choice.** Join on rail identifier, asset, exponent, proof policy and finality. The settler's operations must be a superset of the service's operations for that rail. If the need names no accepted issuer set, the paid join is unresolved, not successful. One matching rail is enough. Empty service rails are the free path and do not join a settler. Code: `go/internal/match`.

**Earlier builder.** A missing caller issuer set does not block a join; the settler's allowed issuers (empty on the settler side, nonempty on the service side) are intersected with each other. I require an explicit caller set before calling a paid join successful. Disagreement. This changes paid matches.

**Ask.** "A paid join succeeds only when the need lists the caller's accepted settlement issuers, the intersection of that list with the service rail's `allowed_issuers` is non-empty, the settler is in that intersection, and one rail matches on `rail_id`, `asset_id`, `exponent`, `proof_policy` and `finality`, with the settler's operations a superset of the service's. If the caller lists no issuers, the paid result is unresolved."

**Settled.** “The settlement issuer is in the `allowed_issuers` of the service rail. If the need names acceptable settlement operators, it is among them too.” No settler list means no caller restriction.

## AMB-020

**Sentence.** PROFILE.md:65. "For a free path check that the caller does not require a paid facility." PROFILE.md:52. "An empty list on a service means no fee for this offering. It cannot authorize a later charge."

**Undefined.** Whether a caller who says nothing about payment may use a free offer. Whether an adapter with empty rails is a free path. Whether a later quote may add a fee the offer did not list.

**Readings.** (A) Silence is not a requirement for payment, so a free offer matches. (B) Silence means payment compatibility is not established, so the result is unresolved. (C) A free offer matches only when the need says `paid: false`.

**Divergence.** Free offers appear or disappear depending on the default.

**Provisional choice.** A free offer matches only when the need says it does not require a paid facility. Silence leaves the free path unresolved. A later charge is never inferred from an empty rail list. Code: `go/internal/match`.

**Earlier builder.** An empty rail list matches a need that does not require payment, including a need that omits the flag. I treat omission as unresolved. Disagreement.

**Ask.** "An empty `rails` array authorizes no fee, now or later. It satisfies a need only when that need sets `requires_paid` to false. If the need omits the flag, a free offer is unresolved, not a match."

**Settled.** “It satisfies a need that asks for a free service or says nothing about payment.” Asset, rail, operation, settler, and paid requirements exclude it.

## AMB-021

**Sentence.** PROFILE.md:66. "Match adapters separately. Bind their input/output types, principal, release, rights, source and downstream target in accepted terms. The service cannot donate its history to an adapter. An endpoint that accepts the same JSON is insufficient evidence of compatible meaning."

**Undefined.** Offers have no input or output type fields. "Separately" does not say which fields must be equal. Donation of history has no record shape.

**Readings.** (A) An adapter never matches a service need. An adapter need matches role, capability, audience and effect, and still does not prove semantic compatibility. Service evidence is not reused. (B) Same capability and endpoint is enough to treat the adapter as the service.

**Divergence.** Adapter substitution succeeds in one program. History collected for a service is shown on an adapter in one program.

**Provisional choice.** Role is a hard predicate. Evidence keys include the whole signed offer except sequence and expiry, so a service record cannot satisfy an adapter. Same endpoint or same JSON is not a match. Input and output types are unsupported until a binding exists outside the offer. Code: `go/internal/match` and `go/internal/evidence`.

**Earlier builder.** Role is a hard filter. Evidence is not shared across roles. I/O types are not read from the offer. No material disagreement. Both leave semantic compatibility unresolved.

**Ask.** "An adapter matches only a need whose role is `adapter`. Capability, audience and endpoint equality do not establish compatible meaning. Evidence bound to a service offer MUST NOT be read as evidence about an adapter."

**Settled.** “Match adapters separately, with the role `adapter`.” Input, output, principal, rights, source, and target are bound in the terms document.

## AMB-022

**Sentence.** PROFILE.md:67. "Return eligible alternatives, sponsorship labels, local reasons, query and policy references, coverage, age and truncation. A remote response MUST follow NET-013–016. A local shortlist need not be published. Distinguish an unsearched or stale source from no compatible candidates in the searched set."

**Undefined.** The JSON shape of that return value. How age is measured (AMB-011). Which coverage words are required. Numeric contact, byte, hop, fee and disclosure budgets are "existing" and not stated. Page 524's numbers are examples and must not become defaults.

**Readings.** (A) Invent a response schema and default budgets. (B) Return a local object with explicit source states `unsearched`, `stale`, `error` and `searched`, and apply budgets only when the caller sets them. No default hop cap.

**Divergence.** One client reports "no candidates" when another reports "source not searched". Default budgets drop different tails of the same catalog.

**Provisional choice.** Reading (B). Codes are local (`go/internal/reason`). A source that was not contacted is never reported as an empty candidate set. Code: `go/internal/discover`.

**Earlier builder.** Same distinction. Budgets apply only when set. No disagreement on this sentence.

**Ask.** "A discovery result names each source as `unsearched`, `stale`, `unreachable` or `searched`. An empty candidate list from a searched source is a different result from an unsearched source. This profile sets no numeric default for contact, byte, hop, fee or disclosure budgets."

**Settled.** “Name each source as `searched`, `stale`, `unreachable`, `incomplete` or `unsearched`.” The text also distinguishes an empty searched source from an unsearched one.

## AMB-023

**Sentence.** PROFILE.md:68. "Before committing, revalidate the exact selected records and negotiate the quote under existing policy. Persist original intent and funding reservation. Do not issue a command while resolving a route. An outcome of `PAYMENT_UNKNOWN` requires original-owner recovery."

**Undefined.** The quote object for this profile. Appendix B is an illustration and "not a conformance vector." Funding-reservation storage. What a negotiation result contains when price, beneficiary, refund and deadlines are absent. Those four are "validated again at quote" (PROFILE.md:53) and are not offer fields.

**Readings.** (A) Fill a quote from the offer and treat it as committed. (B) Negotiation without those quote fields returns unresolved and stores no reservation. (C) Use Appendix B as a binding schema.

**Divergence.** One program emits a payable quote. Another refuses to commit. A third requires Appendix B fields the offer does not have.

**Provisional choice.** Reading (B). Discovery does not contact endpoints and does not reserve funds. `PAYMENT_UNKNOWN` is retained as unknown and is not a success or a failure of the underlying work. Code: `go/internal/negotiate`.

**Earlier builder.** Negotiate refuses to commit when quote fields are missing and does not contact endpoints. No disagreement.

**Ask.** "This profile's offer is not a quote. Commitment requires a separate quote naming price, asset, exponent, beneficiary, refund capability and deadlines, bound to the exact offer bytes. Until that quote is present, negotiation returns unresolved and creates no reservation and no payment command."

**Settled.** “An offer is no quote. A commitment needs a quote with price, asset, exponent, beneficiary, refund capability and deadlines, bound to the exact records.”

## AMB-024

**Sentence.** PROFILE.md:87. "The SDK first excludes observed adverse candidates and requires current independent utility on each selected role for its OBSERVED list. Unfamiliar or incomplete candidates require explicit TRIAL inclusion. Expired findings appear separately. Label and segregate sponsored offers. Within a category order by useful units capped at eight, then distinct qualified KNC funding groups capped at three, then the same comparison for the settlement role, then deterministic record references."

**Undefined.** Sort direction. Whether the cap replaces the count (`min(n, 8)`) or drops candidates above the cap. The category order between OBSERVED, TRIAL, EXPIRED and sponsored. Whether sponsored offers are removed, placed after, or split into their own list. What the deterministic reference is. Whether "each selected role" means a service with no settler cannot be OBSERVED. The SDK is credited with the rule and is not here; the sentences are the only rule.

**Readings.** (A) Higher capped counts sort first; caps collapse values above the cap onto the cap; categories are OBSERVED, then TRIAL, then EXPIRED; sponsored offers form a parallel labelled list and are not inside OBSERVED; the tie-break is the JCS bytes of the evidence key. (B) Lower counts sort first. (C) Sponsored offers stay in their evidence category and only carry a label. (D) Candidates with more than eight useful units are excluded.

**Divergence.** Two programs using "the illustrative policy" return different first choices. Operators cannot compare rankings.

**Provisional choice.** Reading (A). Adverse candidates are excluded from OBSERVED and listed under exclusions, because SD-03 requires exclusions to be disclosable. Unknown history is TRIAL, never adverse. The policy is one replaceable implementation, not a network rule. Code: `go/internal/selectpol`.

**Earlier builder.** Higher counts first, caps via `min`, sponsored segregated into their own category, tie-break on issuer then sequence then canonical key. TRIAL requires an explicit caller flag. I would use full JCS evidence-key bytes as the only tie-break, not issuer and sequence (sequence is outside the evidence binding). Disagreement on the tie-break. Category order otherwise matches.

**Ask.** "The illustrative policy orders OBSERVED, then TRIAL, then EXPIRED, and keeps sponsored offers in a separate labelled list. Inside a list, sort by descending min(useful units, 8), then descending min(distinct qualified KNC funding groups, 3), then the same two keys for the joined settlement role, then ascending JCS bytes of the evidence key. These caps are local examples."

**Settled.** “Within a list, order by descending useful units, capped at eight, then descending distinct qualified KNC funding groups, capped at three, then the same two for the settlement role, then any stable order.”

## AMB-025

**Sentence.** PROFILE.md:89. "The example binds the canonical unsigned offer except sequence and expiry, plus the selected rail tuple. Changing the endpoint, role, proof, terms, audience, effect, rail or release resets this comparison even under the same release label."

**Undefined.** The two sentences do not list the same fields. The first keeps capability, issuer, transport and `sponsored` in the key. The second does not say that changing transport, capability, issuer or `sponsored` resets the comparison. "Rail tuple" may mean the join fields or the whole rail object. "Selected" rail is undefined when the offer has several.

**Readings.** (A) Key is JCS of the offer with `sequence` and `expires` removed, plus the whole selected rail. Any change of transport or sponsor resets evidence. (B) Only the fields named in the second sentence reset evidence; transport and sponsor changes keep history. (C) The release label is ignored when a separate digest is equal.

**Divergence.** History collected under one endpoint's transport survives a transport change in one program and is dropped in the other. Credibility carries across a change the other program treats as a new subject.

**Provisional choice.** Reading (A). If no rail was selected, the key uses no rail and evidence is not "current" for a paid comparison. Every rail field is part of the tuple. Code: `go/internal/evidence`.

**Earlier builder.** Drops `sequence` and `expires` and then hashes the rest of the offer, including every rail. Transport and sponsor changes reset the key. No disagreement on (A). The second sentence is still narrower than the code.

**Ask.** "The evidence subject is the JCS encoding of the unsigned offer after removing `sequence` and `expires`, plus the JCS encoding of the one selected rail object, including every rail field. A change to any remaining field, including `transport`, `issuer`, `capability` or `sponsored`, is a new subject. The release string is not continuity evidence."

**Settled.** “The evidentiary basis is the unsigned offer without `sequence` and `expires`, together with the five identifying members of the selected rail, or `null` for a free offer.” The next sentence defines the exact hash domain.

## AMB-026

**Sentence.** PROFILE.md:48. "Resolve immutable versioned references before acceptance. Bind actual release digest, permitted use, licenses, duties, data boundary, delivery test, negative evidence, fees, limits, recovery, dispute, correction and exit. An opaque label needs a separately verified mapping."

**Undefined.** Where the mapping and the digest live. Whether equal `terms` or `release` strings are enough to accept. Whether discovery may return an offer whose labels are still opaque.

**Readings.** (A) Equal labels match at discovery, and acceptance is unresolved until a mapping document is supplied. (B) Equal labels are acceptance. (C) Opaque labels never match, even at discovery.

**Divergence.** One program commits to `terms-v1`. Another refuses. A third refuses to show the offer.

**Provisional choice.** Discovery compares labels only when the need asks for a label. `negotiate` does not accept an opaque label without a caller-supplied mapping digest. No mapping is invented. Code: `go/internal/negotiate`.

**Earlier builder.** Same split between discover and negotiate. No disagreement.

**Ask.** "A `release`, `terms` or `proof` string is an opaque label. Discovery MAY compare the strings. Acceptance MUST also cite a mapping, obtained outside the offer, from that label to a digest and to the duties in this sentence. Without the mapping, acceptance is unresolved."

**Settled.** “Without such a mapping acceptance stays unresolved. A label that already is a digest, written `sha256:` and 64 lowercase hexadecimal digits, needs no separate mapping.”

## AMB-027

**Sentence.** PROFILE.md:83. "Group by (series, source authority, original operation, delivered unit) before considering role. [...] An ambiguous reversal holds the affected paid evidence." PROFILE.md:79. "Service remains valid, fee refunded in full | Preserve the supported result | Zero for the reversed amount."

**Undefined.** What `series` is. Whether a missing group component may be treated as a new unit. How a dispute differs from an ambiguous reversal and from "the work never occurred" (README.md:49). Partial refunds are specified only by LIQ-012, which quarantines a mixed refund that lacks item attribution.

**Readings.** (A) Any missing group component, dispute, or unscoped reversal holds paid support and does not create a unit. A full refund zeroes paid support and keeps utility if utility was independent. A finding that the work never occurred removes both. (B) A dispute removes utility too. (C) Missing components are counted as their own group, so incomplete reports inflate units.

**Divergence.** Refunds and disputes change credibility and KNC support differently. Duplicate detection fails open in reading (C).

**Provisional choice.** Reading (A). One economic unit is counted once. A second fee that cannot be partitioned withholds support for that unit. Principal is not support. Code: `go/internal/evidence`.

**Earlier builder.** Same categories and the same full-refund split. Disputes hold paid evidence and do not erase utility. No disagreement.

**Ask.** "An economic unit key is the tuple (series, source authority, original operation, delivered unit). If any component is missing, do not allocate a new unit; hold the amount. A full refund of a fee sets that fee's paid support to zero and does not erase independent utility. A finding that the work never occurred removes utility and paid support. A dispute or any other ambiguous reversal holds paid support and leaves already admitted utility in place."

**Settled.** “The economic unit is (series, source authority, original operation, delivered unit).” The same paragraph defines correction damage, and the history table preserves utility when only payment is disputed.

## AMB-028

**Sentence.** PROFILE.md:91. "The SDK models one paid fee per economic unit and one subject per role. It conservatively withholds ambiguous multi-fee credit."

**Undefined.** This states an SDK limit, not a duty of every implementation. "Rich allocations retain the full VOUCH rules," which are not restated here. The SDK is not available.

**Readings.** (A) Implement the conservative withhold, and refuse richer allocations as unsupported. (B) Implement full VOUCH allocation from the master spec's 70/28/2 examples. (C) Accept every multi-fee report at face value.

**Divergence.** The same two-fee unit produces support credit in one program and a withhold in another.

**Provisional choice.** Reading (A) for support credit. The 95/5 example in PROFILE.md:85 is one fee partitioned by an explicit agreement, so it is not withheld. A second fee without a partition is withheld. Full recursive royalty allocation is unsupported. Code: `go/internal/evidence`.

**Earlier builder.** Same withhold. The 95/5 case is accepted when the parts sum to the fee. No disagreement.

**Ask.** "A consumer that does not implement full VOUCH allocation MUST withhold independent paid-support credit when one economic unit has more than one fee and no explicit partition that sums to the fee. It MUST NOT invent a 70/28/2 split."

**Settled.** “If a unit has more than one fee and no explicit partition that sums to the total, a reader MUST withhold independent paid support for it and MUST NOT invent a split.”

## AMB-029

**Sentence.** vectors.json instructions (for example lines 8–12) and CONFORMANCE.md:7. "Use null for unavailable evidence. Compare observations with evaluate(slug, facts)." "They exercise comparison logic."

**Undefined.** `evaluate` is not defined. The published examples cover one equal case, one one-field difference, and one null. They do not say what to do when a field is missing rather than null, when one field is null and another mismatches, when a number is `800.0`, when an extra field is present, or when a required authority disagrees. The Python file named in CONFORMANCE.md:37 is a program, not a rule in this prose, and it is not used here.

**Readings.** (A) All required fields present and equal → `match`. Any required field null or absent → `inconclusive`, even if another field mismatches. Any required field present, non-null, and unequal, and none missing → `contradiction`. Extra fields are ignored. JSON integers only; `800.0` is not equal to `800`. Authority metadata is not an input. (B) Any mismatch beats a null and yields `contradiction`. (C) A missing key is `contradiction`. (D) `800.0` equals `800`.

**Divergence.** The same observation file is a contradiction in one program and inconclusive in another. Numeric encoding changes the nine cases after a parse that uses floating point.

**Provisional choice.** Reading (A). Outcome tokens in results are the lowercase words required of this program's JSON. The published example labels stay uppercase inside `vectors.json`. Code: `go/internal/vertical`.

**Earlier builder.** Null or absent required field yields inconclusive even when another field mismatches. Extra fields are ignored. Numbers must be integer tokens. I agree with (A). The earlier results use lowercase outcome strings. No disagreement.

**Ask.** "evaluate(slug, facts) uses only the `required` fields of that slug. A missing key or a JSON null is unavailable. If any required field is unavailable, the result is inconclusive, including when another required field differs. Otherwise, if every required field is equal to its expected value, the result is match. Otherwise the result is contradiction. Extra fields and the `authority` metadata are not inputs. JSON numbers compare equal only when both are integer tokens with the same mathematical value."

**Settled.** “One established field that differs from the expected value gives `CONTRADICTION`, also when others are missing.” Extra fields, cross-type values, unsafe numbers, and empty text are malformed. “A name that is not in the list of cases MUST be refused as unsupported, whatever the object holds.” So an unknown case name is refused as `UNSUPPORTED` also when the text of the object cannot be read.

## AMB-030

**Sentence.** README.md:21. "A match MUST satisfy every required predicate at once. [...] Return a scoped failure or uncertainty when compatibility cannot be established."

**Undefined.** The vocabulary that distinguishes failure from uncertainty. The vectors use match, contradiction and inconclusive. Temporal standing uses PRESERVED, DEFEATED and UNRESOLVED. NET and route pages use still other codes. None is bound to discovery compatibility.

**Readings.** (A) Use standing's three words for admission and the vectors' three words for examinations. (B) Invent one shared code list and treat it as the profile. (C) Any non-match is a failure, so uncertainty becomes a clean refusal.

**Divergence.** Callers treat "refused" and "not established" as the same event and drop a candidate a more careful program would hold.

**Provisional choice.** Compatibility that is disproved is a refusal with a stable local reason. Compatibility that is not established is `unresolved` and is not a refusal and not a match. Local reason codes are not a shared wire vocabulary (README does not define one; section 3 of the profile calls them local). Code: `go/internal/reason`.

**Earlier builder.** Same split. No disagreement.

**Ask.** "When a required predicate is false on established facts, discovery returns a refusal and a reason. When a required predicate cannot be established, discovery returns `unresolved` and the missing predicate. Neither result is a match. Reason strings are local and are not profile identifiers."

**Settled.** The profile now defines `MALFORMED`, `UNSUPPORTED`, `UNAUTHENTIC`, `STALE`, `WITHDRAWN`, `EXPIRED`, `CONFLICT`, `INCOMPATIBLE`, and `INCOMPLETE` in “Classes of refusal”.

## AMB-031

**Sentence.** README.md:29. "Before commitment, the parties MUST agree on exact offers, terms, rights, outcome predicate, economic unit, maximum all-in exposure, evidence custody, correction route and fallback under participant choice. [...] Recheck Temporal Standing at each consequential boundary [...]. Apply existing closure and atomic replacement rules before reassignment."

**Undefined.** The agreement object. "The preaccepted rule" is not defined (README.md:33 uses that phrase). Closure rules are cited from TS-06 as CLS-008–012 in a file this profile does not include. Standing's material predicates for a discovery commitment are not listed.

**Readings.** (A) Without an explicit agreement object and a standing outcome of PRESERVED, do not commit. Do not implement closure by guessing CLS. (B) A selected offer is the agreement. (C) Implement a private substitute for the missing closure rules.

**Divergence.** One program commits on selection. Another always holds. A third invents a replacement protocol the text does not contain.

**Provisional choice.** Reading (A). Closure and atomic replacement beyond "do not restore a predecessor" and "do not issue a second effect" are unsupported. Code: `go/internal/negotiate`. Standing outcomes, when the caller supplies the facts of a consequence, are computed only from those facts. Missing facts stay UNRESOLVED. Code: `go/internal/standing`.

**Earlier builder.** Negotiate will not commit without the agreement fields and a PRESERVED standing result. CLS replacement is unsupported. No disagreement.

**Ask.** "Commitment requires one object that names the exact offer bytes, terms mapping, outcome predicate, economic unit, maximum exposure, evidence custodian, correction route and fallback. It also requires a Temporal Standing outcome of PRESERVED for that consequence. This profile does not define a replacement or closure protocol; a missing closure rule leaves the operation unresolved."

**Settled.** “Until then the negotiation is unresolved, reserves nothing and commands nothing.” The corrected README also says a match grants no permission to execute, spend, or disclose.

## AMB-032

**Sentence.** README.md:39. "The relying observer MUST bind each finding to the subject, role, capability, release, domain, policy, cohort, evidence window and intended use. [...] A refusal for the wrong reason, blanket denial, absence of complaints or a self-issued success receipt cannot establish that finding."

**Undefined.** Domain, policy, cohort, window and intended use are not offer fields. "Wrong reason" is not a test. "Independent" is defined only by reference to CORE-103. No maturity duration is given for SD-07 ("after finality and maturity").

**Readings.** (A) A finding counts toward current utility only when the caller supplies those bindings, an evidence window containing `now`, a reason that matches the required reason, and a source that is not the subject. Otherwise it is incomplete. Empty adverse history is not utility. No default maturity window. (B) The offer's audience is the cohort, and a missing window means "still valid".

**Divergence.** The same receipts make one program show OBSERVED and the other show TRIAL or EXPIRED.

**Provisional choice.** Reading (A). Absence of complaints is not a finding. A self-issued success receipt is not independent utility. KNC support additionally requires finality and a maturity instant that is not after `now`, both supplied in the evidence record. Code: `go/internal/evidence`.

**Earlier builder.** Same withhold when the window, independence, or maturity is missing. No disagreement.

**Ask.** "A finding has no current utility unless the observer records subject, role, capability, release, domain, policy, cohort, evidence window and intended use, the window contains the observation instant, and the source is not the subject. A missing complaint list is not a favorable finding. KNC support also requires a recorded finality instant and a recorded maturity instant that is not after the observation instant. This profile sets no default maturity delay."

**Settled.** “It has no current utility without them, outside its window, or when its only source is its subject.” Paid support needs finality and maturity, and “This profile sets no default for the maturity delay.”

## AMB-033

**Sentence.** README.md:43. "Where an observer admits KNC evidence, it MUST be able to recognize qualified, independently funded, useful service after finality and maturity. [...] A million KNC in transit cannot be attributed to a two-KNC settlement fee. [...] No currency or custody requirement follows." LIQ-017 (master spec page 283a). "A genuine paid unit must meet a published fee floor after credits and reversals to qualify for the fee-bearing cohort."

**Undefined.** The published fee floor is not in this profile. "Qualified" and "effective funder" are policy words. Whether KNC-GENESIS is mandatory. Whether transit amounts can be stored as if they might later qualify.

**Readings.** (A) No floor configured means fee-bearing qualification is unresolved, not granted. Transit and principal are excluded. Other rails stay in their own ledgers. (B) The floor is zero. (C) Only KNC counts as evidence at all.

**Divergence.** Unconfigured observers either mint support credit or withhold it.

**Provisional choice.** Reading (A). The illustrative ranker counts distinct qualified funding groups, never balances. Other rails can qualify utility and cannot qualify KNC support. Epoch-0 minting is unsupported. Code: `go/internal/evidence`.

**Earlier builder.** Same. A missing fee floor withholds the fee-bearing cohort. No disagreement.

**Ask.** "If the observer has not published a fee floor, no amount enters the fee-bearing KNC cohort. Principal, transit, and amounts on other rails are not that cohort. They may still be evidence of utility under the observer's other-rail rule."

**Still open.** The profile still gives no fee-floor value or observation field. Local history keeps a caller-supplied floor; examination rows supply an already eligible net fee.

## AMB-034

**Sentence.** README.md:15. "A translator advertising compatibility on its own authority may advertise only its own service. Listing another party's endpoint cannot enroll, impersonate, obligate or claim endorsement from that party. Record delegation separately."

**Undefined.** How endorsement or impersonation is detected when the endpoint host is not the issuer. The delegation record is unnamed (see AMB-017).

**Readings.** (A) The endpoint host is not checked against the issuer, because the text never requires them to be equal; impersonation is refused only when a second party's name is claimed in a field this profile does not have. (B) The issuer identifier must equal the endpoint host.

**Divergence.** `issuer: "demo:service"` with an example.com endpoint is valid in one program and forged in the other. The published example would fail reading (B).

**Provisional choice.** Reading (A). Do not infer endorsement from a listing. Do not require the issuer string to equal the host. The outside profile's issuer binding is the authenticity check. Code: `go/internal/offer`.

**Earlier builder.** Same. The example issuer is not a host. No disagreement.

**Ask.** "An offer authorizes only the issuer named in its signed body. It does not enroll or endorse the host of `endpoint`. This profile has no endorsement field. A missing delegation record is not delegation."

**Settled.** “An offer binds only the issuer named in it. It neither enrolls the operator of `endpoint` nor claims their endorsement.”

## AMB-035

**Sentence.** README.md:25. "An unknown history MUST NOT be displayed as a failed history. Paid placement, sponsorship, affiliation, empirical performance and uncertainty MUST stay distinguishable through caching, forwarding and local re-ranking."

**Undefined.** The display states that keep those five apart. Whether affiliation has a field. Whether a cache may store a collapsed "score".

**Readings.** (A) Results carry separate members for unknown, adverse, sponsored, affiliated, empirical and unresolved, and never a single score. Affiliation without a record stays unknown, not a boolean false. (B) One numeric rank is allowed if the labels are also present.

**Divergence.** A cached rank hides sponsorship. Unknown history is shown as zero successes, which readers treat as failure.

**Provisional choice.** Reading (A). No score is emitted. Affiliation is a distinct optional input; absence is `unknown`, not `false`. Code: `go/internal/selectpol`.

**Earlier builder.** Separate categories, no numeric score. Affiliation absence is `unknown`. No disagreement.

**Ask.** "A selection result MUST NOT collapse unknown history, adverse history, sponsorship, affiliation, empirical utility and unresolved evidence into one number. Absent affiliation is `unknown`, not unaffiliated and not failed."

**Settled.** “A result MUST NOT merge unknown history, adverse history, sponsorship, affiliation, observed utility and unresolved evidence into one number. Affiliation that was not stated is unknown.”

## AMB-036

**Sentence.** README.md:33. "The utilization owner MUST record actual use under the preaccepted rule. Preserve separately the originator of the idea, the operator doing the work, the exact translator or verifier release actually used, and each settlement or distribution service. [...] Never infer a beneficiary from a citation, dependency declaration, publisher name, discovery position or a successful downstream result alone."

**Undefined.** "The preaccepted rule" is not defined in the cited pages. The contributor record has no fields. FLW-025 requires an accepted grant before a share, which is clear, but the share formula is not.

**Readings.** (A) Store the four roles when the caller names them, and allocate a share only when an accepted grant and a funded amount are both present. Never derive a beneficiary from the other hints. (B) The issuer of the offer is the beneficiary by default.

**Divergence.** Publishers and cited names receive shares in one program and not in the other.

**Provisional choice.** Reading (A). Missing grant or missing amount yields no share and an explicit unresolved beneficiary, not a zero that looks final. Code: `go/internal/evidence`.

**Earlier builder.** Same. No default beneficiary. No disagreement.

**Ask.** "A contributor share exists only when an accepted grant names that contributor and a funded integer amount for this unit. The idea originator, the operator, the translator release and the settlement service are four separate records. None of them is inferred from a citation, a dependency, a publisher name, a discovery position or a downstream success."

**Settled.** “Four records stay separate: who had the idea, who did the work, which translator or verifier release was used, and which settlement service.”

## AMB-037

**Sentence.** PROFILE.md:9. "Use existing WWAP discovery, origin advertisements, manifest and settlement driver contracts." Page 116 and page 140 then describe many endpoints and driver operations.

**Undefined.** Which of those endpoints and driver operations this profile requires a program to speak, as opposed to naming as owners. Page 140's driver is a contract for a rail adapter, not a discovery message.

**Readings.** (A) This profile requires only manifest fetch, signed offers and local selection. Quote, consult, route interest, capture and refund RPCs are other contracts and are unsupported here. (B) A conforming program implements every endpoint in the page 116 table.

**Divergence.** One program exposes a payment API and accepts work. The other only discovers. Callers treat a discovery response as a booking.

**Provisional choice.** Reading (A). Settlement driver operations are unsupported. The program records rail descriptors and does not capture, reserve or refund. Code: `go/internal/httpx` and `go/CAPABILITIES.json`.

**Earlier builder.** Same boundary. No disagreement.

**Ask.** "WWAP-SERVICE/0.1 speaks signed offers, tombstones and `GET /wwap/manifest`. It does not speak quote, consult, route-interest, capture, reserve or refund. Those remain the existing contracts of their owners."

**Settled.** “This profile speaks signed offers, signed withdrawals and `GET /wwap/manifest`. It has no message for a quote, a consultation, a reservation, a capture or a refund.”

## AMB-038

**Sentence.** README.md:47–49. "On a dispute, expiry, refund, reassignment or withdrawal, affected observers MUST recompute future use of the evidence. Preserve the prior basis and original liabilities under lawful retention. [...] A changed release or controller needs demonstrated continuity for any carryover. [...] A correction to reputation alone neither seizes collateral nor extinguishes an earned payable."

**Undefined.** The continuity demonstration. Whether expiry of a finding retracts it or only stops future use. Whether a reputation correction may still change the illustrative rank. "Reassignment" has no record.

**Readings.** (A) Future selection stops using evidence after these events, prior records stay append-only, and no continuity shortcut exists: a changed release is a new subject (AMB-025). A reputation correction does not change stored payables. Collateral seizure is unsupported. (B) A signed statement of continuity from the same issuer carries the old score onto the new release.

**Divergence.** Reputation and payables move together in one program. History is rewritten in one program and appended in the other.

**Provisional choice.** Reading (A). Corrections are new records linked to the previous ones. Code: `go/internal/evidence`.

**Earlier builder.** Append-only corrections. Changed release does not carry evidence. Payables are not edited by a reputation correction. No disagreement.

**Ask.** "After a dispute, expiry, refund, reassignment or withdrawal, recompute future eligibility from the appended record. Do not delete or rewrite the prior basis or an earned payable. A release or controller change carries no evidence forward unless a separate continuity record, whose fields this profile would still have to define, is present. This profile defines no such record."

**Settled.** “This profile defines no record that shows continuity, so nothing carries over.” Renewal alone cannot extend evidence validity.

## AMB-039

**Sentence.** CONFORMANCE.md:33–49. The reproduction section sends the reader to `python -B composition/test_service_discovery.py` and to `python -m wwaa_core...`.

**Undefined.** Those programs are not a rule in the prose. The SDK line in PROFILE.md:55 is the same kind of gap. Guessing either program would hide the gaps above.

**Readings.** (A) The nine published examples in `vectors.json` are the whole automatic examination. (B) The unseen Python files define further refusals.

**Divergence.** A program that copied the SDK would refuse records this prose accepts, and would look more compatible with that SDK than with the text.

**Provisional choice.** Reading (A). The commands are unsupported sources, not tests of this module. Code: none, on purpose.

**Earlier builder.** Did not read or port the Python. The log says the same. No disagreement.

**Ask.** "The nine `vectors.json` examples are the conformance fixture for this profile. A Python path in this section is not an additional requirement."

**Settled.** “The examples in `vectors.json` are portable across languages.” The comparison rule now defines malformed inputs, missing facts, contradiction precedence, and match results.

## AMB-040

**Sentence.** PROFILE.md, private accounting. “A correction that names another unit or subject holds both histories until the original owner reverses the first.”

**Undefined.** The rows have no field for that reversal. The text does not say whether a later amount of 0, a new root, or a correction of the citing row is the reversal.

**Readings.** (A) Both histories stay unresolved while any used row cites a revision held by the other history. Nothing in these rows releases them. (B) A later row from the cited history, or a zero amount, releases both.

**Divergence.** One reader can pay the cited history again after a refund. Another reader keeps both unresolved.

**Provisional choice.** Reading (A). A name that no history holds breaks only the citing history. A shared revision name with no citation breaks neither history. Counting then gives the numbers: unknown once for each subject, or expired when every row of that history has expired. Code: `evidence/assess.go`.

**Earlier builder.** There was no separate release rule. This entry does not replace an older one.

**Ask.** "Name the row that reverses a citation of another unit or subject. Until that record exists, both histories stay unresolved."

**Settled.** “Nothing in this profile reverses a correction that leads to another unit or subject. The histories that it breaks stay broken, and new evidence needs a new unit.” Counting rule 1 also says: “A reference that identifies one row anywhere, for example by a digest, can lead to a row of another history. Then both histories are broken.”

## AMB-041

**Sentence.** PROFILE.md, Counting rule 6. “A funder is not independent when it is the issuer of a subject in the unit, or when the rows show a circle.” The next sentences define the payment graph and then say: “A history that has expired no longer counts here, so an old purchase in the other direction does not cancel a current fee for ever.”

**Undefined.** Whether an expired row's issuer is still a party of the unit. The expiry sentence gives a reason about purchases. It does not say the issuer test expires.

**Readings.** (A) Expiry removes the row from the payment graph only. The issuer of an expired subject in the same unit is still not an independent funder. (B) An expired history counts in neither test, so an old issuer does not withhold a current fee.

**Divergence.** A current fee whose funder once issued another role of the same unit is paid under (B) and withheld under (A).

**Provisional choice.** Reading (A). The payment graph drops expired, refunded, and other-series rows. The party test uses every used row of a real unit. Code: `evidence/assess.go`.

**Earlier builder.** There was no separate party test. This entry does not replace an older one.

**Ask.** "Does an expired subject still make its issuer a party of the unit, or does expiry remove that issuer from the independence test as well as from the payment graph?"

**Settled.** “Whoever took part in a unit stays a party of it, also when that part has expired.”

## AMB-042

**Sentence.** PROFILE.md, Counting rule 1. “A reference that identifies one row anywhere, for example by a digest, can lead to a row of another history. Then both histories are broken.”

**Undefined.** The profile defines `sha256:` followed by 64 lowercase hexadecimal digits as a digest form for labels and references. It does not list other reference forms that identify a row across histories. The examination interface describes `corrects` as text and gives no other global-reference grammar.

**Readings.** (A) Only the exact digest form is a global reference. Every other string is a revision name local to its unit and role. (B) Other identifier forms can also be global when both parties understand them.

**Divergence.** A non-digest reference shared by two histories breaks both under one reading and only the citing history under the other.

**Provisional choice.** Reading (A). It uses the only global-reference form defined by this profile and avoids treating an ordinary shared name as a citation. Code: `evidence/assess.go`.

**Settled in part.** The exact form `sha256:` with 64 lowercase hexadecimal digits identifies one row anywhere. A correction can cross unit and role. If different rows used by the assessment carry that name, the correction leads nowhere. Other names stay local to unit and role.

**Still open.** Name any reference form besides the exact digest form that can identify one row anywhere.

## Differences that survived inspection

These are the places where this reading and the earlier code still would not do the same thing. They are evidence that the text does not decide. The code was not changed for them. Corrections of behavior that contradicted a sentence are listed in `ASSUMPTIONS.md`.

| Entry | This reading | Earlier code, kept |
| --- | --- | --- |
| AMB-004 | Withhold an endpoint that has a query, because credentials are not defined as userinfo only. | Accepts an `https` URL with a query and no userinfo. Rejects `#` and userinfo. |
| AMB-010 | Do not put a bare `sponsored: true` into a ranked category without a NET-013 disclosure. | Ranks it after unsponsored paths and labels `sponsored`. |
| AMB-013 | A verified body with a different profile string should also block the old sequence. | Stores a blocking body only when `profile` is `WWAP-SERVICE/0.1` and a later check fails. |
| AMB-024 | Tie-break on the evidence subject only. | Tie-break is a sha256 over the stored record references, which include sequence. |
| AMB-027 | A dispute holds paid support and leaves an already useful finding useful. | A work outcome of `DISPUTED` is not counted as useful. |
| AMB-029 | Any null required field yields inconclusive, even if another field differs. | A differing field yields `CONTRADICTION` even when another required field is null. |
| AMB-032 | "Check a preserving case as well" asks for an extra case, not a flag on every finding. | `preserving: false` withholds the useful count. |

## AMB-043

**Settled.** The start allocation and endowment accounts are named by the profile. They are never independent funders. A subject whose issuer is one of them has no independent paid support. Its verified work still counts.

## AMB-044

**Settled.** The profile gives the refusal order for overlapping classes. Common-header malformation comes first. An unknown profile comes second. Lack of an accepted signature comes third. A later version of this profile comes fourth. A rule of the current version, including the size limit, comes last. This order does not change arrival order.

## AMB-045

**Settled.** A need that no offer can meet has an empty and complete answer. Conflicts and predecessor loss cannot hide a candidate from it. The profile now gives a closed list: a settlement service for free, a free service or adapter together with an asset, a rail, another identifying member of a rail, an operation or a settlement operator, and an empty list of acceptable issuers or settlement operators. For every other need the reader assumes that an offer could meet it.

## AMB-046

**Settled.** Portable state consists of the held signed records: for each key the latest record with every signature that the reader kept, also one that is no longer accepted, or the conflicting records, plus the four predecessor additions: whether a key had to be refused or a signing key was accepted later, each key of which a signature was dropped with its sequence, each key of which a sequence is known without its record (floor) with that sequence, and whether a record from an earlier handover could not be read. A restart follows the same rules. All kept signatures (up to the kept-signature limit per body) go through restart, export, and import, also when none is accepted at that moment and for the bodies of a held conflict. When a successor cannot keep every signature over one body, it keeps accepted ones first, whatever the order was. A conflict held by the predecessor stays a conflict until an authentic higher sequence arrives, even when the successor accepts one record or none. A record without an accepted signature stays held, offers nothing, and still counts in arrival steps 2 to 4. A sequence without its record is the floor of its key, so a lower sequence is stale; a key for which the successor has no space becomes such a floor too. See AMB-053 and AMB-054 for the exact five-gap table and source re-reading rules.

## AMB-048

**Settled.** The rules for reading hold in every version of this profile. A record is JSON in UTF-8. Invalid UTF-8, a byte order mark at the start, an escape for one half of a surrogate pair, a duplicate member name at any depth, arrays and objects nested more than 64 deep (with the outermost object as level 1), a number outside the number rule, and trailing data MUST be refused. The same rules for reading apply to observation objects in `case.evaluate`.

## AMB-049

**Settled.** The endpoint rule is exact. It begins with lowercase `https://`, followed by a host, an optional colon and port, and an optional path starting with `/`. The host consists of letters, digits, `.`, `-` and `_`, or an IPv6 address in square brackets without a zone. The port is 1 to 65535 with digits only and no leading zero. The path has none of `@`, `?`, `#` and `\`, and two hexadecimal digits follow each `%`.

## AMB-050

**Settled.** The text of a single record has at most 1048576 bytes as received. A longer one MUST be refused as malformed without being read, and it changes nothing. This limit holds in every version of this profile. The canonical form limit of 131072 bytes remains a rule of version 0.1 at step 5 of refusal order. A manifest reader has to process at least 1048576 bytes and 32 records and MUST report the source as incompletely read if it stops beyond its limit.

## AMB-051

**Settled.** A `profile` value names a version of this profile if and only if it is `WWAP-SERVICE/` followed by one or more groups of digits 0 to 9 separated by a single dot. Every other valid identifier names no version and is refused as unsupported before authentication. Version equality is exact character equality, so `WWAP-SERVICE/00.1` is another version, not `WWAP-SERVICE/0.1`.

## AMB-052

**Settled.** Each value of a need by itself follows the rule for its member in section 2 (`effect` is `observe`, `execute`, or `settle`; `exponent` is 0 to 18). Whether an offer can have two of them together is no question of the form, so a service with `effect: "settle"` or `KNC-GENESIS` with another exponent than 6 is valid, finds nothing, and becomes incomplete on a known gap. Each list (`operations`, `issuers`, `settlers`) holds at most 32 distinct identifiers. An empty `operations` list asks for nothing. A need that breaks such a rule is malformed, whatever else it asks for, also when it carries an unsupported requirement.

## AMB-053

**Settled.** Every signature that a reader does not keep counts as dropped, also one that lost its place when an accepted signature replaced an unaccepted one. The five gaps have exact reach and end rules: (1) a refused key, or what a signing key signed before it was accepted (AMB-054), reaches all non-impossible answers and ends by reading the sources again; (2) a dropped signature reaches answers needing its key while no kept signature is accepted and ends on a higher sequence or reading the sources again; (3) a held record with no accepted signature at restart or handover reaches answers needing its key while no kept signature is accepted and ends when an authentic record of the key at that sequence or higher arrives, when all sources are read again, or on a restart or handover where a kept signature is accepted (which ends row 3 and not row 1), while re-accepting a signing key with no arrival makes the record usable, does not end row 3, and opens row 1 so answers stay incomplete until all sources are read again; (4) the record of a floor (including a key without space on handover) reaches answers needing its key and ends when an authentic record at that sequence or higher arrives; (5) a handed-over record that nobody can read reaches all non-impossible answers and never ends by reading, requiring a new handover. Reading the sources again requires reading every source completely after the gap arose; a refused record counts as read, a gap arising during the reading stays, and if any source cannot be read no gap ends. A held record whose signatures are no longer accepted (including a record of a later version) offers nothing and alone makes no answer incomplete before a restart or handover, and is not a refused key on export.

## AMB-054

**Settled.** When the authentication profile accepts a signature that it did not accept before (a new key, a key accepted again, or a key with a wider scope), including when the change happened while the reader was not running, this opens the first-row gap: it concerns all non-impossible answers until a complete reading of all sources that began after the change. Whoever changes the authentication profile must tell the reader. A change that only takes acceptance away opens no gap. In handover and saved state, the gap uses the same flag as a refused key (`refused_key` in `discovery.Statement` and `refused` in `directory.export`). In the examination interface, `{"trust": [...]}` compares what the old and new lists allow across issuer, role, audience, and capability (omitting `capabilities` allows all); list order, repeated entries, and entries split in two change nothing.

## Other points settled by the second, third, fourth, and fifth reviews

AMB-027 now has a precise empty-member rule. An empty authority, operation, delivered unit, or series is malformed. A missing member still means that the observer holds the amount and passes no row.

AMB-042 now has a precise duplicate-digest rule. Only rows used by the assessment count. Different used rows with the same digest make a correction of that digest lead nowhere. Other global-reference forms remain open.

Section 2 step 4 settles retired conflicts: a held conflict stays a conflict when the keys of its records are retired later, before and after a restart. Section 1 settles manifest JSON: the manifest is JSON in UTF-8 without a duplicate member name at any depth, and the number rule applies to its records and not to its other members. The examination interface settles `censored` outcomes as unknown, `capabilities` on `trust` entries, the `trust` step (including AMB-054 acceptance widening), `handover` (first step only), and `all_sources` steps, five-member `directory.export` state (`records`, `refused`, `dropped`, `floors`, `unreadable`), `exponent`, `proof_policy`, and `finality` query options, `raw` in place of `rows` and `facts`, and strict request validation (operation and case names checked first, non-text `id` refused as `MALFORMED` with an empty `id`, `capabilities` ignoring its input, and missing, wrong-type, or unknown members refused as `MALFORMED` for every operation).

AMB-053 and AMB-054 are now settled. AMB-033 and AMB-042 remain open.
