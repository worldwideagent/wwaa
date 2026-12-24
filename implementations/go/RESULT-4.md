# Result 4

The library follows the latest settled sentences. It uses only the standard library. Formatting, build, vet, ordinary tests, race-enabled tests, and the examination pass. All 437 examination cases pass. None is unsupported or open.

Each handover and restart rule in this update was removed or reversed once in a disposable copy. All checked rules caused a named test to fail. The original source was kept intact throughout.

## Authentic records above the size limit

The sentences are: “The canonical form of a record has at most 131072 bytes. A larger one MUST be refused. This is a rule like the others of this section: an authentic record above the limit still takes part in the order of arrival below.”

Envelope parsing now returns a recognizable record together with its size refusal. The journal verifies authenticity before applying sequence order. An authentic oversized successor offers nothing and fences its predecessor. It survives restart. A later authentic sequence replaces it. An unauthentic oversized record changes nothing. Direct parsing and signing still refuse the size.

## Signatures over one body

The sentences are: “Several valid signatures over it count once. The record stays usable while one of them is accepted. A reader MAY limit how many it keeps, to no fewer than eight. An accepted signature then takes the place of one that is no longer accepted. When it dropped a signature and accepts none of those it kept, its answer is incomplete.”

The local limit is eight signatures per canonical body. Conflicting bodies have separate limits. A new authentic signature replaces the first retained signature that the current authentication callback refuses. If all eight are still accepted, the new signature is not retained. The body produces at most one candidate. If a drop occurred and none of the retained signatures is accepted, the issue is `INCOMPLETE`.

## Refused keys and loss through restart or handover

The sentences are: “If a key has been retired since, the successor also needs the sequence of each key as a floor, from an authenticated checkpoint of the predecessor. Without it the successor MUST report its answers as incomplete. The same holds when the predecessor had to refuse a key or drop a signature: it says so with the records, and the successor reports its answers as incomplete until it has read the sources again. Records that come without such a statement are everything that the predecessor held, and a handover alone makes no answer incomplete. A restart follows the same rule.”

Restart (`Restore`) replays saved events under the current authentication callback. It does not discard the whole state when a key is refused. A saved mark for a refused key stays across restart and across replayed saved events. It clears only when a current authentic record for that key arrives from a source, or when `SourcesRead` is called. A reconstructed signature drop also marks the affected answer incomplete and survives a later restart.

`Add` for an ordinary arriving record is unchanged. When an arriving record is not authentic, nothing changes. Source names such as `portable` or `handover:` never decide completeness.

`ImportState` imports the records that a predecessor held. When every record is authentic and no incomplete statement is given, the handover stays complete. When a record in `ImportState` is readable under the profile and not authentic for this reader, and no floor for its key was given, `ImportState` marks that key refused, just like after a restart with a refused key. Unrelated keys stay complete, and the hold survives save and restore. A later authentic record for that key from a source clears it. When a record in `ImportState` is not a recognizable record of the profile, `ImportState` marks the handed-over state incomplete (`UnrecognizedRecord`), since something the predecessor held is missing. That hold survives save and restore.

An explicit predecessor statement can also report a refused key, a dropped signature, a missing floor of a retired key, or an unrecognized record. The library saves and restores that statement in its journal state. A caller can pass the statement with `ImportState` or `NotePredecessor`. `SourcesRead` clears refused-key and dropped-signature holds after sources are read again. A missing retired-key floor or an unrecognized handed-over record stays incomplete. The examination interface has no field for this statement, so the adapter does not pass one. Portable export still contains the retained signed records.

## Revision names, global references, and correction damage

The sentences are: “Revision names belong to their unit and role. A name that the history does not hold is an unknown revision, also when another unit uses the same name.” Also: “A reference that identifies one row anywhere, for example by a digest, can lead to a row of another history. Then both histories are broken.”

An ordinary revision name is now local to unit and role. Another unit or role can use the same spelling without becoming the target of a correction. Only the exact `sha256:` digest form is treated as a global reference. A cross-history digest reference breaks both histories.

The private-accounting sentence is: “Nothing in this profile reverses a correction that leads to another unit or subject. The histories that it breaks stay broken, and new evidence needs a new unit.” A later root or zero amount releases neither history. This settles AMB-040.

## Parties after expiry

The sentence is: “Whoever took part in a unit stays a party of it, also when that part has expired.”

Party collection uses every used row of the unit. An expired issuer therefore remains a party. Expiry affects the payment graph only under its separate rule. This settles AMB-041.

## Circles with broken and expired histories

The sentences are: “The last row of an intact history counts, every row of a broken one” and “A history that has expired no longer counts here.” Rule 3 says that a broken history counts as expired when every row has expired.

A partly unexpired broken history now contributes every row to the payment graph, including an expired row. A wholly expired broken history contributes none. The last row of an intact history still counts only when that history has not expired.

## Empty issuer and settler lists

The sentences are: “`issuers` and `settlers` list the only acceptable ones. An empty list accepts nobody. With the role `settlement`, `settlers` applies to the issuer of the offer itself.”

An omitted list has no restriction. A present empty list rejects every candidate. This applies to free offers, paid joins, and settlement offers. An empty settler requirement excludes a free offer. For a settlement query, the settler list filters the offer issuer.

Completeness uses the same filters. A conflict or unusable record excluded by an empty issuer or settler list cannot make the answer incomplete.

## Settlement candidates that look alike

The sentences are: “Two settlement offers of one settler can give two entries that look the same here. Both are listed. Inside, a program keeps the exact records apart.”

The resolver retains both entries. It does not deduplicate the public candidate objects. The journal keeps the exact offers under their own keys. A new test uses two settlement capabilities that produce byte-identical public candidates for one service query.

The interface also says that this operation does not report whole-search source names, states, age, truncation, reasons, and policy references. The capability and design documents now state that boundary.

## Exact `net` text

The sentence is: “`net` | retained eligible fee in the smallest unit as decimal text, 0 to 9007199254740991, without sign, space or leading zero. Another JSON type is malformed.”

The existing parser already enforced this rule. New tests cover zero, ordinary values, the upper boundary, leading zeroes, signs, spaces, fractions, exponents, overflow, and a numeric JSON value. Totals still use exact integer arithmetic.

## Space-only comparison text

The sentence is: “An empty text is malformed.”

Only empty text is refused on this ground. Text containing one space is an established observation. It returns `MATCH` when expected and `CONTRADICTION` otherwise. The existing comparison code already had this result. A new test locks it.

## Rule-removal checks

| Removed or reversed rule | Detecting test and observed failure |
| --- | --- |
| Authenticate an oversized record before arrival ordering | `TestOversizedAuthenticRecordStillOrdersArrival` kept sequence 1 as a candidate. |
| Eight-signature retention limit | `TestSignatureRetentionLimit` kept 9 signatures instead of 8. |
| Replace a refused retained signature | `TestAcceptedSignatureReplacesRefusedOne` retained the refused signature. |
| Report loss when no retained signature is accepted | `TestNoAcceptedKeptSignatureIsIncomplete` reported `BAD_SIGNATURE` instead of `INCOMPLETE`. |
| Carry signature loss through restart | `TestDroppedSignatureAfterRestartNeedsSourceRead` returned complete true. |
| Carry refused-key loss through restart | `TestRefusedKeyAfterRestartNeedsSourceRead` returned complete true. |
| Keep saved refused-key marks across restart and replayed events | `TestRestartPreservesSavedRefusedKeyUntilAuthenticArrival` returned complete true after restart. |
| Keep complete handover answers complete regardless of source name | `TestCompleteHandoverStaysComplete` returned complete false. |
| Leave state unchanged on an unauthentic arriving record | `TestCompleteHandoverStaysComplete` returned complete false. |
| Keep complete portable import complete when every record is authentic | `TestCompleteHandoverEveryRecordAuthenticStaysComplete` returned complete false. |
| Mark key refused when `ImportState` receives a readable unauthentic record | `TestImportStateUnauthenticRecordMarksKeyIncomplete` returned complete true. |
| Mark handover incomplete when `ImportState` receives an unrecognized record | `TestImportStateUnrecognizedRecordMakesHandoverIncomplete` returned complete true. |
| Mark handover incomplete when a predecessor statement is passed | `TestHandoverWithStatementIncompleteUntilSourcesRead` returned complete true. |
| Persist predecessor statement across save and restore | `TestHandoverWithStatementIncompleteUntilSourcesRead` returned complete true after restart. |
| Clear refused-key and dropped-signature holds when sources are read | `TestHandoverWithStatementIncompleteUntilSourcesRead` returned complete false after reading sources. |
| Keep missing retired-key floor incomplete after reading sources | `TestHandoverWithStatementIncompleteUntilSourcesRead` returned complete true after reading sources. |
| Distinguish omitted and empty query lists | `TestEmptyIssuerAndSettlerListsAcceptNobody` accepted candidates. |
| Let an empty settler list exclude a free offer | `TestEmptyIssuerAndSettlerListsAcceptNobody/settlers_on_free_offer` returned one candidate. |
| Apply empty settlers to completeness | `TestEmptySettlerListAlsoScopesCompleteness` returned complete false. |
| Apply empty issuers to completeness | `TestEmptyIssuerListAlsoScopesCompleteness/settlement` returned complete false. |
| Keep ordinary revision names local | `TestOrdinaryCorrectsNameIsLocalToUnitAndRole` broke the other unit and role. |
| Let a digest reference cross histories | `TestCrossUnitCitationHoldsBothHistories` and `TestCitationOfAnotherRoleHoldsBothHistories` left the cited history intact. |
| Prevent a later zero amount from releasing cross-history damage | `TestCrossHistoryDigestHasNoReversal` restored paid support to the cited owner. |
| Keep expired participants in the party set | `TestExpiredSubjectIssuerIsStillAParty` added one funder and net 30. |
| Use expired rows in a partly live broken history | `TestExpiredPartOfABrokenHistoryStillClosesACircle` added one funder and net 30. |
| Drop a wholly expired broken history from the graph | `TestFullyExpiredBrokenHistoryDoesNotCloseACircle` withheld paid support. |
| Reject leading zeroes in `net` | `TestNetRequiresExactDecimalText` accepted `00` and `01`. |
| Accept space-only text as established | `TestSpaceOnlyTextIsEstablished` returned `OBSERVATION_TYPE`. |
| Apply `settlers` to a settlement offer issuer | `TestSettlementSettlerFilter` accepted a different issuer. |
| Keep identical-looking settlement candidates | `TestIdenticalLookingSettlementJoinsAreBothListed` returned one candidate instead of two. |

## Open questions

AMB-033 remains open. The profile supplies no fee-floor value or observation field. Local history uses the caller's floor. Examination rows supply an already eligible net fee.

AMB-042 is new. The profile gives an exact digest form but does not list other reference forms that can identify one row anywhere. The careful choice is to treat only `sha256:` and 64 lowercase hexadecimal digits as global. Other strings remain local revision names.

AMB-040 and AMB-041 are settled with the sentences quoted above.

## Final examination

The examination runner exited 0. Its last lines were:

```text
Directions:
Signer/From    Consumer/To     Pass  Fail Unsup  Open HO-Ok HO-Fl HO-Un
-----------------------------------------------------------------------
(unsigned)     go               305     0     0     0     0     0     0
go             go               132     0     0     0     0     0     0

Summary: cases=437 pass=437 fail=0 unsupported=0 open=0 (open_cases=0) skipped=0 disagreements=0 (open=0) handover_pass=0 handover_fail=0 handover_unsupported=0 exit=0

Untested (unsupported) by program:
  go: operations=none; query_options=none
Result written to exam-result.json
```
