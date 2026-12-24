# Result 3

The library follows the newer sentences. Each new rule was removed on its own, the named test was run, and the rule was put back before the next removal. The examination exited 0. All 437 cases passed.

Two questions stay open. They are AMB-040 and AMB-041.

## Profile values

The sentence is: “Another version of this profile, any other `profile` value that is a valid identifier, or a requirement that the reader cannot check.”

`WWAP-SERVICE/0.1` is the supported value. Every other valid identifier is unsupported. A missing value, null, or a value that is not an identifier is malformed. A later numeric version of this profile is still stored, so it can fence an older record, and that body is unsupported as a 0.1 record. A valid identifier that is not a version of this profile is refused before it is stored.

Removal: classification treated only a numeric version as unsupported, and treated every other valid identifier as malformed. `TestProfileClassification` failed.

## Settlement records and a complete answer

The sentence is: “A settlement record can hide a candidate for a service or an adapter only when a usable offer meets the need and one of its rails fits the need and allows the settlement issuer.”

A conflict, or a body this version cannot use, hides a service or adapter answer only in that case. The offer must match the query fields. A sponsored offer counts only when the need asks for sponsored offers. A rail fits when the asset, the rail, and the operations match, and when it allows that settlement issuer. A free need does not hide the answer. A query for the settlement role is unchanged: a settlement conflict still makes that answer incomplete.

Removals:

- Every settlement issue was treated as able to hide a service or adapter answer. `TestSettlementConflictHidesOnlyAFittingOffer` failed in `rail_allows_another_issuer`, `no_usable_offer`, `asset_does_not_fit`, `operation_does_not_fit`, `expired_offer`, `sponsored_offer_excluded`, and `issuer_is_outside_the_need`.
- A settlement issue never hid an answer. `TestSettlementConflictHidesOnlyAFittingOffer` and `TestUnusableSettlementHidesOnlyAFittingOffer` failed.
- A body this version cannot use was ignored. `TestUnusableSettlementHidesOnlyAFittingOffer` failed.
- The operations match was left out of the rail test. `TestSettlementConflictHidesOnlyAFittingOffer/operation_does_not_fit` failed.
- A free need was allowed to hide the answer. `TestSettlementConflictHidesOnlyAFittingOffer/free_need` failed.
- Every offer was treated as meeting the need, including a sponsored offer the need does not ask for. `TestSettlementConflictHidesOnlyAFittingOffer/sponsored_offer_excluded` failed.

## The time of a search

The sentences are: “A clock that has gone back is uncertain” and “`now` is the time that the reader uses, after it has applied the rule for an uncertain clock.”

The search uses the time it is given. It does not hold a record back because that record was first seen at a later time. Expiry uses the same time. When the given time is earlier than receipt, age is 0 so the count does not wrap. That age choice is assumption 25. It is not a new open question.

Removals:

- A record first seen later than the given time was held back. `TestSearchUsesTheGivenTime` failed.
- Age was `now` minus the time of receipt, with no floor. `TestSearchUsesTheGivenTime` failed.

## Counting, one observer and one scope

The sentences are: “It uses the rows of that observer and scope that were observed up to that time” and “A row observed after `now` is not used.”

A row observed at `now` is used. A later row does not replace a current row and does not close a circle.

Removals:

- Rows from another observer and another scope were kept. `TestOtherObserverAndScopeAreUnused` failed with “other observer was counted”. The test stops at that assertion, so this run did not reach the scope assertion.
- Only the scope check was removed, and the observer check stayed. The same test failed with “other scope was counted”.
- The time limit was removed. `TestRowObservedAfterNowIsUnused` and `TestFutureRowDoesNotCloseACircle` failed.
- A row observed at `now` was dropped. `TestRowObservedAtNowIsUsed` failed.

The restored observer test passed after the original line was put back.

## Counting, rule 1

The sentences are: “A history is all rows of one unit with one role. It is intact when exactly one row corrects nothing, every other row corrects the row before it, no row is corrected twice, and all rows name one subject. An exact copy counts once.” Also: “Revision names belong to their unit and role. A name that the history does not hold is an unknown revision, also when another unit uses the same name.”

An exact copy counts once. Two different rows with one revision are unresolved. A loop, a self-correction, and two corrections of one revision are unresolved. A missing series, authority, operation, or delivered unit is not a new unit.

A citation of a revision that another history holds keeps both unresolved. Nothing in these rows releases them (AMB-040). A name that no history holds breaks only the citing history. A shared spelling with no citation breaks neither history.

Removals:

- Exact copies were counted again. `TestExactCopyCountsOnce` failed.
- Two subjects in one role were allowed. `TestTwoSubjectsInOneRoleAreUnresolved` failed.
- A missing unit was allowed to form an intact history. `TestAssessIncompleteEconomicUnit` failed.
- A citation no longer held the other history. `TestCrossUnitCitationHoldsBothHistories` and `TestCitationOfAnotherRoleHoldsBothHistories` failed.
- A shared revision name with no citation was treated as broken. `TestSharedRevisionNameWithoutCitationStaysIntact` failed.
- A history with no single root was accepted. The self-correction check stayed. `TestBrokenHistoryCountsOncePerSubject` and `TestLoopIsUnresolved` failed. `TestSelfCorrectionIsUnresolved` did not fail on this removal, because a row that corrects its own name is rejected first.
- That self-correction check was removed as well, and a history with no single root was accepted. `TestSelfCorrectionIsUnresolved` failed.
- One revision was allowed more than one correction, and a chain no longer had to cover every row. `TestTwoCorrectionsOfOneRevisionAreUnresolved` failed.
- Two different rows with one revision were skipped instead of breaking the history. `TestDifferentRowsWithOneRevisionAreUnresolved` failed.

## Counting, rule 2

The sentence is: “A correction may change the outcome, the marks for independence, dispute and finality, lower the amount, set an earlier expiry, and set a later observation or maturity. It MUST NOT change the funder or the class of funding, raise the amount, set an earlier observation or maturity, or set a later expiry.”

A forbidden change breaks the whole history. An equal amount and equal times stay intact. The last row of an intact chain is the row that counts.

Removal: every correction was allowed. `TestForbiddenCorrectionBreaksTheHistory` failed in `raise`, `funder`, `funding`, `later_expiry`, `earlier_observed`, and `earlier_mature`.

## Counting, rule 3

The sentence is: “An intact history counts once, by its last row. A broken history counts as unknown once for each subject that it names. When every row of a broken history has expired, it counts as expired, since it makes no present claim.”

A missing unit follows the same unknown or expired count. It does not block another unit.

Removal: a broken history was never counted as expired. `TestExpiredBrokenHistoryCountsAsExpired`, `TestExpiredBrokenHistoryExpiresEachSubject`, and `TestMissingUnitThatHasExpiredCountsAsExpired` failed.

## Counting, rule 4

The sentence is: “As long as a unit has a broken history with a row that has not expired, its money is not reconciled. No role of that unit has independent paid support. The supported work of another role stays.”

The other role keeps its useful count. A broken history whose every row has expired does not withhold that support.

Removals:

- The block on paid support was removed. `TestBrokenUnexpiredHistoryWithholdsOtherRoleMoney` failed.
- Every broken history blocked support, including one whose rows have all expired. `TestExpiredBrokenHistoryDoesNotWithholdOtherRoleMoney` failed.

## Counting, rule 5

The sentence is: “A unit has more than one fee when more than one of its roles has an amount above 0. The last row of an intact history decides, any row of a broken one. An expired fee is still a fee.”

A zero amount is not a fee. A full refund, whose last intact row is 0, is not a fee. Paid support is withheld and the useful counts stay.

Removals:

- An expired history was not a fee. `TestExpiredFeeStillWithholds` failed.
- A broken fee used only the latest observed row. `TestBrokenHistoryFeeUsesAnyRow` failed.
- An intact fee used any row above 0, not only the last row. `TestRefundedIntactHistoryIsNotAFee` failed.
- An intact zero amount was treated as a fee. `TestZeroAmountIsNotASecondFee` failed. The service stayed useful 1, with funders 0 and net `0`. The restored test passed.

## Counting, rule 6

The sentences are: “A funder is not independent when it is the issuer of a subject in the unit, or when the rows show a circle” and “When the payments in the series `KNC-GENESIS` lead from the issuer back to the funder, the support of that history counts for nobody.”

Each history with an amount above 0 is a payment from its funder to its issuer. The last row of an intact history counts. Every unexpired row of a broken history counts, including a disputed, sponsored, not final, or not yet mature row. An expired row, a zero amount, a missing funder, and a payment in another series do not form an edge. A circle of two or of three parties withholds support for each history on that circle. A payment into a circle from outside it still counts. Useful counts stay.

An expired subject's issuer remains a party of the unit (AMB-041). The expiry sentence drops the old purchase from the payment graph. It does not say the issuer test expires.

A not yet mature payment still forms an edge. The text names disputed, sponsored, and not final rows, and it states expiry as the exclusion. That reading is assumption 31. It is not a new open question. The circle walk is iterative.

Removals:

- The party test was removed and the circle test stayed. `TestFunderWhoIsAnIssuerIsNotIndependent` and `TestExpiredSubjectIssuerIsStillAParty` failed.
- The circle test was removed and the party test stayed. `TestCircleOfTwoParties` failed.
- Only a direct reverse payment counted as a circle. `TestCircleOfThreeParties` failed.
- Any payment to an issuer who sits in a circle was withheld, including a payment from outside it. `TestPaymentIntoACircleStillCounts` failed.
- A disputed row formed no edge. `TestDisputedPaymentStillClosesACircle` failed.
- A sponsored row formed no edge. `TestSponsoredPaymentStillClosesACircle` failed.
- A row that is not final formed no edge. `TestUnfinalPaymentStillClosesACircle` failed.
- An intact edge also required maturity. `TestImmaturePaymentStillClosesACircle` failed.
- A broken history formed no edge. `TestBrokenPaymentStillClosesACircle` failed.
- Expiry was ignored when edges were added. `TestExpiredPaymentDoesNotCloseACircle` and `TestExpiredPartOfABrokenHistoryDoesNotCloseACircle` failed.
- An intact history added an edge for every unexpired row, not only the last. `TestRefundedPaymentDoesNotCloseACircle` failed.
- A payment in another series formed an edge. `TestCircleInAnotherSeriesStaysInvisible` failed.
- A missing funder was used as a party. `TestMissingFunderDoesNotCloseACircle` failed. The changed copy stopped on a nil pointer. The restored code checks for a missing funder before it uses it.

## Censored findings

The sentence is: “An outcome is censored when it could not be observed in full, for example since the window closed first. It counts as unknown, never as useful or adverse.”

Examination rows have no censored outcome. The local history format already counts a censored finding as unknown. This sentence did not change a result, so no rule was removed for it.

## Open questions

AMB-040. The sentence is: “A correction that names another unit or subject holds both histories until the original owner reverses the first.” The rows have no field for that reversal. The careful choice is that both histories stay unresolved while any used row cites a revision the other history holds. A later amount of 0 is not that reversal. A name that no history holds breaks only the citing history. A shared name with no citation breaks neither.

AMB-041. The party sentence is quoted under rule 6. The following sentence is: “A history that has expired no longer counts here, so an old purchase in the other direction does not cancel a current fee for ever.” The text does not say whether an expired subject's issuer is still a party. The careful choice is that expiry removes the payment edge only. The issuer of an expired subject in the same unit still withholds paid support.

## Examination

`./exam.sh` exited 0. Its result lines were:

```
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
