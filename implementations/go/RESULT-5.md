# Result 5

The corrected library uses only the standard library. Formatting, build, vet, ordinary tests, race-enabled tests, and the examination pass. All 521 examination cases pass. None is unsupported or open.

Each new or corrected rule was temporarily reversed and verified to fail its named test, then restored.

## Refusal order

The sentences are: “When several classes fit one record, the first of these decides” and “A body without a signature is judged in the same order, without step 3.”

`wire.Authenticate` applies the five classes in their stated order. Common-header damage comes first. An unknown profile comes before authentication. An unauthentic record comes before a later-version refusal. A later-version refusal comes before current-version rules, including the size limit. `wire.ParseBody` and `wire.Sign` apply the same order without authentication for `offer.check`, `offer.signing_input`, and `offer.sign`. A body of another version or an unknown profile with a missing or malformed kept member is `MALFORMED`. One with good kept members is `UNSUPPORTED`, including when non-kept members are `null`, missing, extra, or oversized. Arrival order in section 2 is unchanged.

Positive checks accept valid current-version bodies and authenticate a later version. Negative checks cover malformed common fields, unknown profiles, bad signatures, later versions with missing or malformed kept members, later versions with `null` or oversized non-kept members, and oversized current-version records.

## Needs that no offer can meet

The sentence is: “Nothing can hide a candidate from a need that no offer can meet, so the empty answer to it is complete.”

The resolver returns a complete empty answer for a free settlement need, an incompatible free service or adapter need, and an empty issuer or settler list. Conflicts and predecessor loss do not change that answer. A possible need with the same state remains incomplete.

## Restart, handover, and dropped signatures

The sentences are: “A held record with an accepted signature is the floor of its own key,” “A dropped signature can hide only the record of its own key, and only while no signature over that record is accepted,” and “A higher sequence of the key ends that.”

`Restore` and `ImportState` do not infer key loss when an accepted higher sequence is held, or when an accepted signature covers the same canonical body at the same sequence. When an unaccepted record at the same key and sequence has a different body, `Restore` and `ImportState` preserve the conflict, mark the key refused, and do not return the remaining body as a usable offer. When an unaccepted record has a higher sequence than the accepted record, they discard the superseded lower sequence and mark the key refused. Tests cover sequence 1 signed by one key followed by sequence 2 signed by another, two signatures over one body, and conflicts with a withdrawn signature.

`Portable` includes only accepted signatures for a non-conflicting head while at least one signature is accepted. For a conflict with at least one accepted signature, it includes the accepted signatures and one held record for each unaccepted conflicting body so handover cannot make the remaining body usable. When none of a key's held signatures is accepted any more, `Portable` includes one held record per distinct body instead of leaving that key out silently. `Journal.Export` returns both `Records` and `Statement`, naming keys whose held signatures are no longer accepted, refused keys, keys with dropped signatures, and any predecessor statement. `ExportState` returns `Journal.Export` and `ImportState` applies `state.Statement` automatically together with `state.Records`, so a caller using those two functions cannot drop the loss statement and a second handover preserves it. A handover without loss omits `statement` and stays complete. The examination `directory.export` answer returns only `records`.

Predecessor statements name refused keys and keys with dropped signatures. A lost or refused key affects only answers that it could change. A dropped-signature hold affects only its key. It ends when a retained signature is accepted, when a higher sequence arrives, or when sources are read again. Unscoped legacy statements remain conservative.

## Accounts of the start

The sentences are: “These accounts are never an independent funder, and a subject whose issuer is one of them has no independent paid support. Its verified work still counts.”

Both evidence paths apply every fixed account name to funders and issuers. Paid support is withheld. Useful work remains countable.

## Global revision names

The sentences are: “A name of the form `sha256:` with 64 lowercase hexadecimal digits identifies one row anywhere” and “When two different rows carry it, a correction of it leads nowhere.”

A unique digest can link a correction to another unit or role. Different used rows with that digest make the correction lead nowhere. Rows outside the observer, scope, or assessment time do not create ambiguity. Existing cross-history damage and local ordinary names remain intact.

## Empty economic-unit members

The sentence is: “An empty one is `MALFORMED`.”

Assessment refuses an empty authority, operation, delivered unit, or series. This replaces the older unknown-history result for those inputs.

## Contested and unusable records during completeness

Section 3, step 6 says: “A settlement record can hide a candidate for a service or an adapter only when a usable offer meets the need and one of its rails fits the need and allows the settlement issuer. What a contested or unusable record itself says does not count here, since nobody knows what its issuer offers now.”

`settlementCanHide` does not inspect the rails or operations of a contested, unsupported, or dropped settlement record. When a usable service or adapter offer meets the need and one of its rails fits the need and allows the settlement issuer, the answer is incomplete regardless of what the contested settlement records say. For a contested record of the searched role itself, its release, terms, proof, effect, sponsorship, and rails do not decide completeness. Only the key (issuer, role, capability, audience) and the lists of acceptable issuers do.

## Accepted signatures and conflicts

Section 2, step 4 says: “None of these bodies is usable until an authentic higher sequence arrives.” Section 2 also says: “Ask again at every use, since keys expire and are withdrawn” and “An accepted signature then takes the place of one that is no longer accepted.”

`Journal.View` keeps a conflict as `CONFLICT` while at least one held body still has an accepted signature. Only when none of the held bodies has an accepted signature is there no known conflict. Then the state is `INCOMPLETE` if a signature or body was dropped or the key was refused, and `UNAUTHENTIC` otherwise. All distinct conflicting bodies are kept (up to eight signatures per body), so a third different body is checked rather than dropped. `Portable`, `Restore`, and `ImportState` apply the same reading so a conflict with one withdrawn signature never comes out of a restart or handover as a usable offer.

`retainSignature` does not mark a replacement of a refused signature as a drop.

## Manifest members and later profile authentication

Section 1 says: “A consumer ignores the other members of the manifest for this profile.” `Extract` no longer validates `issuer` or `profiles`. Unexpected values in those members do not refuse a valid catalog.

Section 2 says: “The signing input is the ASCII value of `profile`, one zero byte, and the canonical form of the record without `signature`.” `Pins.Verify` now uses the record's own profile value. A later version can authenticate and suppress an older record before being refused as unsupported.

## Per-unit history contradictions

The text says that a contradiction holds its unit and that other units are not affected. `History.Examine` now reports the conflicting unit and omits its findings. Findings from other units remain. Search propagates the history issue.

## Sponsored selection

The illustrative policy says: “Keep sponsored offers in a separate labelled list.” `Request.Search` now returns current sponsored paths in `Sponsored`, separately from ordinary alternatives.

## Nearby corrections

Portable export filters unaccepted signatures on non-conflicting heads that still have an accepted signature, keeps held conflicting bodies, and carries one held record per distinct body when none of a key's held signatures is accepted any more. `Journal.Export`, `ExportState`, and `ImportState` carry the handover statement together with the records across repeated handovers, while `directory.export` emits only `records`. Unsigned inspection and signing follow the same refusal order as signed verification without step 3. Local history applies the start-account exclusions as well as examination assessment. Search reports local history issues instead of discarding them. Unscoped predecessor warnings stay unscoped when keyed warnings are added later.

The examination command and capability descriptions do not state a fixed case count.

## Rule-removal checks

| Removed or reversed rule | Detecting test and observed failure |
| --- | --- |
| Authenticate before current-version body rules | `TestAuthenticateRefusalPrecedence` returned `SCHEMA` instead of `BAD_SIGNATURE`. |
| Put a later version before the size rule | `TestAuthenticateOversizedRefusalPrecedence` returned `RECORD_SIZE` instead of `UNSUPPORTED_PROFILE`. |
| Check kept members and profile before `null` body rules in `ParseBody` | `TestUnsignedBodyRefusalOrder` returned `JSON` instead of `UNSUPPORTED_PROFILE` for another version with a `null` non-kept member. |
| Authenticate with the record's own profile | `TestPinsAuthenticateLaterProfileValue` returned `BINDING`. |
| Ignore manifest `issuer` and `profiles` | `TestManifestIgnoresIssuerAndProfiles` returned `MANIFEST_ISSUER`. |
| Complete an impossible need | `TestImpossibleNeedsAreCompleteDespiteLoss` returned complete false. |
| Do not inspect contested settlement operations or rails in `settlementCanHide` | `TestContestedSettlementContentsDoNotCount` returned complete true. |
| Clear inferred loss on restart with an accepted higher or same-body record | `TestAcceptedRecordPreventsInferredLoss` returned complete false after restart. |
| Clear inferred loss on import with an accepted higher or same-body record | `TestAcceptedRecordPreventsInferredLoss` returned complete false after import. |
| Export only accepted signatures for non-conflicting heads | `TestAcceptedRecordPreventsInferredLoss` exported both same-body signatures. |
| Export conflicting bodies in `Portable` while any held body is accepted | `TestConflictWithdrawnSignatureAcrossPortableRestoreImport` exported only one body. |
| Include held records in `Portable` when no signature of a key is accepted any more | `TestConflictWithdrawnSignatureAcrossPortableRestoreImport` exported an empty slice; `TestJournalExportDoesNotLoseRetiredKeySilently` returned complete true for the lost key and resurrected a stale offer. |
| Carry the handover statement in `Journal.Export` and `ExportState` | `TestJournalExportDoesNotLoseRetiredKeySilently` and `TestExportStateAndImportStatePassLossAcrossHandovers` returned complete true on first or second handover and omitted dropped-signature state. |
| Apply `state.Statement` automatically in `ImportState` | `TestExportStateAndImportStatePassLossAcrossHandovers` returned complete true for dropped-signature and retired-key handovers. |
| Omit empty `statement` in clean `PortableState` JSON and project only `records` in `directory.export` | `TestCompleteHandoverHasNoStatementAndStaysComplete` and `TestDirectoryExportJSONMatchesInterface` saw an unexpected `statement` member. |
| Keep a conflict in `Journal.View` while any held body has an accepted signature | `TestConflictStaysConflictWhileAnyBodyAccepted` returned the remaining body as a usable candidate. |
| Preserve conflict and mark key refused in `Restore` and `ImportState` on same-sequence unaccepted different body | `TestConflictWithdrawnSignatureAcrossPortableRestoreImport` returned the remaining body as usable with complete true. |
| Do not count signature replacement as a drop | `TestAcceptedSignatureReplacesRefusedOne` set the drop marker. |
| End dropped-signature loss while a retained signature is accepted | `TestDroppedSignatureIsScopedAndEndsAtHigherSequence` returned complete false with an accepted signature. |
| End dropped-signature loss at a higher sequence | `TestDroppedSignatureIsScopedAndEndsAtHigherSequence` retained the hold at sequence 2. |
| Keep sponsored paths separate | `TestSponsoredPathsUseSeparateList` returned the path in ordinary alternatives. |
| Exclude start accounts in assessment | `TestStartAccountsAreNotIndependentFunders` added funders and net support. |
| Exclude start accounts in local history | `TestLocalHistoryStartAccountsKeepOnlyWork` returned `SUPPORTED`. |
| Make duplicate global revisions lead nowhere | `TestAmbiguousGlobalRevisionLeadsNowhere` broke a cited owner instead of leaving it intact. |
| Count only used rows for duplicate revisions | `TestGlobalRevisionDuplicatesCountOnlyUsedRows` treated a future duplicate as used. |
| Refuse an empty economic-unit member | `TestAssessIncompleteEconomicUnit` and `TestEmptyUnitMemberIsMalformed` accepted empty members. |
| Keep findings from other units after a history conflict | `TestHistoryConflictHoldsOnlyItsUnit` returned `REVISION_CONFLICT` for the whole history. |

## Open questions

AMB-033 remains open. The profile supplies no fee-floor value or observation field. Local history uses the caller's floor. Examination rows supply an already eligible net fee.

AMB-042 remains open for other global-reference forms. The exact digest form is settled. Other strings remain local revision names.

No new ambiguity entry was needed.

## Final examination

The examination runner exited 0. Its last lines were:

```text
Directions:
Signer/From    Consumer/To     Pass  Fail Unsup  Open HO-Ok HO-Fl HO-Un
-----------------------------------------------------------------------
(unsigned)     go               368     0     0     0     0     0     0
go             go               153     0     0     0     0     0     0

Summary: cases=521 pass=521 fail=0 unsupported=0 open=0 (open_cases=0) skipped=0 disagreements=0 (open=0) handover_pass=0 handover_fail=0 handover_unsupported=0 exit=0

Untested (unsupported) by program:
  go: operations=none; query_options=none
Result written to exam-result.json
```
