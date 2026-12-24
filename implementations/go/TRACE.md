# Requirement trace

A negative test must fail when the named rule is removed. An unresolved result is a successful operation that withholds a candidate or support; it is not a match.

| Requirement | Code | Positive check | Negative or withheld check |
| --- | --- | --- | --- |
| RFC 8785, UTF-8, no duplicates or trailing data | `wire/json.go` | `TestStrictJSON` accepts valid JSON | `TestStrictJSON`; `FuzzParseRecord` seeds |
| Digits-only safe integers and no null record values | `wire/json.go` | `TestStrictJSON` accepts both integer boundaries | `TestStrictJSON`, `TestWire`, `TestAssessExactLargeTotal` |
| Required and closed body, withdrawal, and rail members | `wire/offer.go` | `TestWire` signs an offer and withdrawal | `TestWire` rejects omission, extras, null, and false withdrawal |
| Closed roles, transports, effects, and identifier limits | `wire/offer.go` | `TestWire`, `TestRails` | replacements in `TestWire` and `TestRails` |
| Exact HTTPS endpoint and port rule | `wire/offer.go` `HTTPS` | `TestEndpointRule` | query, fragment, userinfo, bad port, percent host, and backslash cases |
| At most 131072 canonical record bytes | `wire/offer.go` | `TestWire`; examination `OFF-182` at the boundary | `TestRecordSizeLimit`; examination `OFF-183` |
| At most 16 rails and 32 distinct list entries | `wire/offer.go` | `TestRails` | duplicate rail, operation, and issuer cases |
| Signing input uses the body profile, zero byte, and unsigned canonical body | `wire/offer.go` `Message` | `TestWire` | tamper and empty-signature cases |
| Authentication and signature encoding stay outside the wire library | `wire.Auth`, `wire.Signer`; examination adapter | `TestWire`, `TestMultipleAcceptedSignatures` | nil authority and bad signature cases |
| A valid identifier other than `WWAP-SERVICE/0.1` is unsupported; any other profile value is malformed | `wire/offer.go` | `TestProfileClassification` admits only the exact profile | other profiles, a non-version identifier, a space, a missing field, and null |
| Five ordered update steps, including unusable higher records | `discovery/journal.go` | `TestJournal` forward correction | stale, conflict, expiry, withdrawal, and unsupported successor cases |
| Multiple valid signatures keep one body usable | `discovery/journal.go` | `TestMultipleAcceptedSignatures` | one key is removed at the next view |
| Restart and portable state retain heads and conflicts | `discovery/journal.go`, `discovery/resolve.go` | `TestJournal`, `TestPortableImport` | import without checkpoint is incomplete in `TestPortableImport` |
| Validate role, exact capability, and audience; unknown needs stay unresolved | `discovery/resolve.go` | `TestResolveRolesAndSponsorship` | `TestResolveQueryValidation` |
| Service, adapter, and settlement searches | `discovery/resolve.go` | `TestResolveRolesAndSponsorship`, `TestResolveSettlement` | adapter absent from service results |
| Release, terms, proof, effect, issuer, rail, asset, and operation filters | `discovery/resolve.go` | `TestResolvePaidJoin` | missing operation in `TestResolvePaidJoin`; predicate cases in `TestJoin` |
| Paid join checks tuple, audience, allowed issuer, settler restriction, and operations | `discovery/resolve.go` | `TestResolvePaidJoin` | wrong operation and settler cases |
| Free offers satisfy only compatible free or unrestricted needs | `discovery/resolve.go` | `TestResolveRolesAndSponsorship` | `TestFreeNeedsFlag`; paid and operation filters |
| Joined sponsorship comes from either offer; free sponsorship is retained | `discovery/resolve.go` | `TestResolvePaidJoin`, `TestResolveRolesAndSponsorship` | default and explicit sponsored exclusion |
| Completeness is scoped to records that could hide this query | `discovery/resolve.go` | `TestResolveCompleteness` | conflict is incomplete; expired successor does not hide work |
| A search uses the given time and does not hold a record seen at a later time | `discovery/journal.go` | `TestSearchUsesTheGivenTime` returns the record with age 0 | expiry at that time removes it and stays complete |
| A settlement conflict or unusable settlement hides a service or adapter only when a usable rail fits and allows that issuer | `discovery/resolve.go` | `TestSettlementConflictHidesOnlyAFittingOffer`, `TestUnusableSettlementHidesOnlyAFittingOffer` | another issuer, asset, operation, free need, expired offer, excluded sponsorship, and a settlement-role conflict |
| No quote, commitment, execution, or payment command | `cmd/wwap-go`, `CAPABILITIES.json` | `TestManifestAndNegotiate` checks profile only | unsupported capabilities are declared |
| Findings bind to the portable evidentiary basis | `wire/basis.go`, `evidence.Bind` | `TestBasisVectors` paid and free vectors; `TestScope` renewal | wrong rail in `TestBasisVectors`; field changes in `TestScope` |
| A history is one unit and one role, with one subject and one chain; an exact copy counts once | `evidence/assess.go` | `TestAllowedCorrectionUsesTheLastRow`, `TestExactCopyCountsOnce`, `TestLongCorrectionChainUsesTheLastRow` | `TestTwoSubjectsInOneRoleAreUnresolved`, `TestLoopIsUnresolved`, `TestSelfCorrectionIsUnresolved`, `TestTwoCorrectionsOfOneRevisionAreUnresolved`, `TestDifferentRowsWithOneRevisionAreUnresolved` |
| A cited revision in another history holds both; an unknown name holds only the citing history | `evidence/assess.go` | `TestUnknownRevisionDoesNotHoldAnotherUnit`, `TestSharedRevisionNameWithoutCitationStaysIntact` | `TestCrossUnitCitationHoldsBothHistories`, `TestCitationOfAnotherRoleHoldsBothHistories` |
| A correction may lower the amount and move time forward or expiry earlier, and must not change the funder or funding class | `evidence/assess.go` | `TestAllowedCorrectionUsesTheLastRow`, `TestEqualCorrectionStaysIntact`, `TestCorrectionMayChangeFinality` | `TestForbiddenCorrectionBreaksTheHistory` |
| A broken history is unknown once per subject, and expired when every row has expired | `evidence/assess.go` | `TestExpiredBrokenHistoryCountsAsExpired`, `TestExpiredBrokenHistoryExpiresEachSubject` | `TestPartlyExpiredBrokenHistoryStaysUnknown`, `TestBrokenHistoryCountsOncePerSubject` |
| An unexpired broken history withholds paid support for every role of that unit | `evidence/assess.go` | `TestBrokenUnexpiredHistoryWithholdsOtherRoleMoney` keeps the other useful count | `TestExpiredBrokenHistoryDoesNotWithholdOtherRoleMoney` |
| More than one positive role amount withholds support; the last intact row and any broken row decide, and an expired fee still counts | `evidence/assess.go` | `TestExpiredFeeStillWithholds`, `TestBrokenHistoryFeeUsesAnyRow`, `TestAssessMultipleFeesWithholdSupport` | `TestRefundedIntactHistoryIsNotAFee`, `TestZeroAmountIsNotASecondFee` |
| A funder who is an issuer in the unit is not independent | `evidence/assess.go` | `TestFunderWhoIsAnIssuerIsNotIndependent` | `TestExpiredSubjectIssuerIsStillAParty` |
| A `KNC-GENESIS` path from the issuer back to the funder withholds that history only | `evidence/assess.go` | `TestCircleOfTwoParties`, `TestCircleOfThreeParties`, `TestPaymentIntoACircleStillCounts` | disputed, sponsored, unfinal, immature, and broken parts; expired, refunded, other-series, missing-funder, and future parts |
| Rows observed after the assessment time are not used | `evidence/assess.go` | `TestRowObservedAtNowIsUsed` | `TestRowObservedAfterNowIsUnused`, `TestFutureRowDoesNotCloseACircle` |
| Result disputes, independence, expiry, and adverse outcomes stay distinct | `evidence/assess.go` | `TestAssessOutcomeAndPaymentAreSeparate` | adverse, disputed, and expired cases |
| Payment maturity never hides useful work | `evidence/assess.go` | `TestAssessMaturityDoesNotHideWork` | no funder or net amount before maturity |
| Payment dispute holds support but preserves utility | `evidence/assess.go` | `TestAssessOutcomeAndPaymentAreSeparate` | zero funders and zero net with useful work |
| Two fees on one unit give no paid support | `evidence/assess.go` | `TestAssessMultipleFeesWithholdSupport` keeps useful work | zero funders and net for both subjects |
| Missing economic-unit components invent no unit | `evidence/assess.go` | `TestAssessIncompleteEconomicUnit` | one unknown and no paid support |
| Row amounts are bounded and totals exceed one safe integer exactly | `evidence/assess.go` | `TestAssessExactLargeTotal` | oversized row is malformed |
| Adverse results never add paid support | `evidence/assess.go` | `TestAssessOutcomeAndPaymentAreSeparate` | adverse one, funders zero, net zero |
| Local history separates finality, refunds, sources, and roles | `evidence/history.go` | `TestCorrection`, `TestRoles` | `TestSeparation` |
| Illustrative policy caps counts and keeps expired and sponsored separate | `discovery/match.go` | `TestPolicy`, `TestExpiredSeparate` | adverse and trial-required cases |
| Nine cases use strict types, closed observation fields, and contradiction precedence | `conformance/examples.go` | `TestPublished`, `TestNumberKind`, `TestMixed` | `TestMalformedObservations`, extra and empty-text cases |
| Embedded published cases work from the module directory | `conformance/vectors.json`, `conformance.Published` | `TestPublished`, `TestConformanceOutput` | no external default vector path |
| Manifest may omit the catalog and may contain other members | `wire/agreement.go` | `TestWire` added catalog | legacy manifest returns zero records, not an error |
| Named origins only; no redirects or endpoint calls | `cmd/wwap-go/http.go` | `TestFetchOnlyNamedPath`, `TestDiscoverNamedFile` | bad path and origin cases; missing source is unresolved |
| Parser remains safe on arbitrary input | `wire/offer.go`, `wire/json.go` | `FuzzParseRecord` valid offer and withdrawal seeds | malformed, duplicate, truncated, invalid UTF-8, and later-version seeds |
