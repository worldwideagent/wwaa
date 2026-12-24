package evidence

import (
	"strconv"
	"testing"

	"github.com/worldwideagent/wwaa/implementations/go/wire"
)

func strptr(s string) *string { return &s }

func assessAll(t *testing.T, now uint64, rows ...Observation) []Assessment {
	t.Helper()
	raw, err := wire.Canon(assessmentInput{Observer: "observer", Scope: "scope", Now: now, Rows: rows})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Assess(raw)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func subject(t *testing.T, got []Assessment, issuer, role string) Assessment {
	t.Helper()
	for _, item := range got {
		if item.Subject.Issuer == issuer && item.Subject.Role == role {
			return item
		}
	}
	t.Fatalf("missing %s/%s in %#v", issuer, role, got)
	return Assessment{}
}

func expectPaid(t *testing.T, got Assessment, net string) {
	t.Helper()
	if got.Useful != 1 || got.Adverse != 0 || got.Unknown != 0 || got.Expired != 0 || got.Funders != 1 || got.Net != net {
		t.Fatalf("paid %#v", got)
	}
}

func expectUsefulUnpaid(t *testing.T, got Assessment) {
	t.Helper()
	if got.Useful != 1 || got.Adverse != 0 || got.Unknown != 0 || got.Expired != 0 || got.Funders != 0 || got.Net != "0" {
		t.Fatalf("unpaid useful %#v", got)
	}
}

func expectUnknown(t *testing.T, got Assessment) {
	t.Helper()
	if got.Unknown != 1 || got.Useful != 0 || got.Adverse != 0 || got.Expired != 0 || got.Funders != 0 || got.Net != "0" {
		t.Fatalf("unknown %#v", got)
	}
}

func expectExpired(t *testing.T, got Assessment) {
	t.Helper()
	if got.Expired != 1 || got.Unknown != 0 || got.Useful != 0 || got.Adverse != 0 || got.Funders != 0 || got.Net != "0" {
		t.Fatalf("expired %#v", got)
	}
}

func payment(unit, issuer, funder, revision string) Observation {
	row := observation(revision)
	row.Unit = unit
	row.Subject.Issuer = issuer
	row.Subject.Basis = issuer + "-basis"
	row.Funder = strptr(funder)
	return row
}

func adapterRow(revision, net string) Observation {
	row := observation(revision)
	row.Subject.Role = "adapter"
	row.Subject.Issuer = "adapter"
	row.Subject.Basis = "adapter-basis"
	row.Net = net
	return row
}

func TestOtherObserverAndScopeAreUnused(t *testing.T) {
	other := observation("rev-1")
	other.Observer = "someone"
	if len(assessAll(t, 2, other)) != 0 {
		t.Fatal("other observer was counted")
	}
	other = observation("rev-1")
	other.Scope = "elsewhere"
	if len(assessAll(t, 2, other)) != 0 {
		t.Fatal("other scope was counted")
	}
}

func TestRowObservedAfterNowIsUnused(t *testing.T) {
	future := observation("future")
	future.Observed = 50
	if got := assessAll(t, 10, future); len(got) != 0 {
		t.Fatalf("future row counted: %#v", got)
	}
	current := observation("current")
	correction := observation("later")
	correction.Corrects = strptr("current")
	correction.Observed = 50
	correction.Outcome = "adverse"
	correction.Net = "0"
	expectPaid(t, assessObservations(t, 10, current, correction), "30")
}

func TestRowObservedAtNowIsUsed(t *testing.T) {
	row := observation("rev-1")
	row.Observed = 10
	expectPaid(t, assessObservations(t, 10, row), "30")
}

func TestFutureRowDoesNotCloseACircle(t *testing.T) {
	clean := payment("clean-unit", "party-a", "party-b", "clean")
	future := payment("return-unit", "party-b", "party-a", "future")
	future.Observed = 50
	got := assessAll(t, 10, clean, future)
	if len(got) != 1 {
		t.Fatalf("future subject counted: %#v", got)
	}
	expectPaid(t, subject(t, got, "party-a", "service"), "30")
}

func TestTwoSubjectsInOneRoleAreUnresolved(t *testing.T) {
	root := observation("root")
	other := observation("other")
	other.Subject.Issuer = "other-issuer"
	other.Subject.Basis = "other-basis"
	other.Corrects = strptr("root")
	got := assessAll(t, 2, root, other)
	expectUnknown(t, subject(t, got, "service", "service"))
	expectUnknown(t, subject(t, got, "other-issuer", "service"))
}

func TestBrokenHistoryCountsOncePerSubject(t *testing.T) {
	expectUnknown(t, assessObservations(t, 2, observation("a"), observation("b")))
}

func TestExactCopyCountsOnce(t *testing.T) {
	row := observation("rev-1")
	expectPaid(t, assessObservations(t, 2, row, row), "30")
}

func TestDifferentRowsWithOneRevisionAreUnresolved(t *testing.T) {
	first := observation("rev-1")
	second := first
	second.Net = "10"
	expectUnknown(t, assessObservations(t, 2, first, second))
}

func TestSelfCorrectionIsUnresolved(t *testing.T) {
	row := observation("rev-1")
	row.Corrects = strptr("rev-1")
	expectUnknown(t, assessObservations(t, 2, row))
}

func TestLoopIsUnresolved(t *testing.T) {
	a := observation("a")
	b := observation("b")
	a.Corrects = strptr("b")
	b.Corrects = strptr("a")
	expectUnknown(t, assessObservations(t, 2, a, b))
}

func TestTwoCorrectionsOfOneRevisionAreUnresolved(t *testing.T) {
	root := observation("root")
	left := observation("left")
	left.Corrects = strptr("root")
	left.Net = "20"
	left.Observed = 2
	right := observation("right")
	right.Corrects = strptr("root")
	right.Net = "10"
	right.Observed = 3
	expectUnknown(t, assessObservations(t, 3, root, left, right))
}

func TestCrossUnitCitationHoldsBothHistories(t *testing.T) {
	owner := payment("owner-unit", "owner", "buyer", rowDigest)
	citing := payment("citing-unit", "citing", "buyer", "cite")
	citing.Corrects = strptr(rowDigest)
	got := assessAll(t, 2, owner, citing)
	expectUnknown(t, subject(t, got, "owner", "service"))
	expectUnknown(t, subject(t, got, "citing", "service"))
}

func TestCitationOfAnotherRoleHoldsBothHistories(t *testing.T) {
	service := observation(rowDigest)
	adapter := adapterRow("cite", "30")
	adapter.Corrects = strptr(rowDigest)
	got := assessAll(t, 2, service, adapter)
	expectUnknown(t, subject(t, got, "service", "service"))
	expectUnknown(t, subject(t, got, "adapter", "adapter"))
}

func TestUnknownRevisionDoesNotHoldAnotherUnit(t *testing.T) {
	broken := observation("broken")
	broken.Corrects = strptr("missing")
	good := payment("other-unit", "other", "buyer", "good")
	got := assessAll(t, 2, broken, good)
	expectUnknown(t, subject(t, got, "service", "service"))
	expectPaid(t, subject(t, got, "other", "service"), "30")
}

func TestSharedRevisionNameWithoutCitationStaysIntact(t *testing.T) {
	left := payment("unit-a", "issuer-a", "buyer", "same")
	right := payment("unit-b", "issuer-b", "buyer", "same")
	got := assessAll(t, 2, left, right)
	expectPaid(t, subject(t, got, "issuer-a", "service"), "30")
	expectPaid(t, subject(t, got, "issuer-b", "service"), "30")
}

func TestForbiddenCorrectionBreaksTheHistory(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Observation)
	}{
		{"raise", func(row *Observation) { row.Net = "31" }},
		{"funder", func(row *Observation) { row.Funder = strptr("other-buyer") }},
		{"funding", func(row *Observation) { row.Funding = "sponsored" }},
		{"later expiry", func(row *Observation) { row.Expires = 200 }},
		{"earlier observed", func(row *Observation) { row.Observed = 0 }},
		{"earlier mature", func(row *Observation) { row.Mature = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := observation("rev-1")
			next := observation("rev-2")
			next.Corrects = strptr("rev-1")
			next.Observed = 2
			next.Mature = 2
			next.Net = "20"
			tc.edit(&next)
			expectUnknown(t, assessObservations(t, 3, first, next))
		})
	}
}

func TestAllowedCorrectionUsesTheLastRow(t *testing.T) {
	first := observation("rev-1")
	next := observation("rev-2")
	next.Corrects = strptr("rev-1")
	next.Net = "12"
	next.Observed = 2
	next.Mature = 3
	next.Expires = 80
	expectPaid(t, assessObservations(t, 3, first, next), "12")
}

func TestEqualCorrectionStaysIntact(t *testing.T) {
	first := observation("rev-1")
	next := observation("rev-2")
	next.Corrects = strptr("rev-1")
	expectPaid(t, assessObservations(t, 2, first, next), "30")
}

func TestCorrectionMayChangeFinality(t *testing.T) {
	first := observation("rev-1")
	next := observation("rev-2")
	next.Corrects = strptr("rev-1")
	next.Final = false
	next.Observed = 2
	next.Net = "12"
	expectUsefulUnpaid(t, assessObservations(t, 2, first, next))
}

func TestLongCorrectionChainUsesTheLastRow(t *testing.T) {
	rows := []Observation{observation("rev-0")}
	rows[0].Net = "80"
	for i := 1; i <= 40; i++ {
		row := observation("rev-" + strconv.Itoa(i))
		row.Corrects = strptr("rev-" + strconv.Itoa(i-1))
		row.Net = strconv.Itoa(80 - i)
		row.Observed = uint64(1 + i)
		row.Mature = uint64(2 + i)
		rows = append(rows, row)
	}
	expectPaid(t, assessObservations(t, 50, rows...), "40")
}

func TestExpiredBrokenHistoryCountsAsExpired(t *testing.T) {
	left := observation("a")
	right := observation("b")
	left.Expires = 5
	right.Expires = 5
	expectExpired(t, assessObservations(t, 5, left, right))
}

func TestExpiredBrokenHistoryExpiresEachSubject(t *testing.T) {
	left := observation("a")
	right := observation("b")
	right.Subject.Issuer = "other"
	right.Subject.Basis = "other-basis"
	left.Expires = 5
	right.Expires = 5
	got := assessAll(t, 5, left, right)
	expectExpired(t, subject(t, got, "service", "service"))
	expectExpired(t, subject(t, got, "other", "service"))
}

func TestPartlyExpiredBrokenHistoryStaysUnknown(t *testing.T) {
	left := observation("a")
	right := observation("b")
	left.Expires = 5
	expectUnknown(t, assessObservations(t, 5, left, right))
}

func TestBrokenUnexpiredHistoryWithholdsOtherRoleMoney(t *testing.T) {
	broken := observation("broken")
	broken.Net = "0"
	broken.Corrects = strptr("missing")
	got := assessAll(t, 2, broken, adapterRow("adapter", "30"))
	expectUnknown(t, subject(t, got, "service", "service"))
	expectUsefulUnpaid(t, subject(t, got, "adapter", "adapter"))
}

func TestExpiredBrokenHistoryDoesNotWithholdOtherRoleMoney(t *testing.T) {
	broken := observation("broken")
	broken.Net = "0"
	broken.Expires = 5
	broken.Corrects = strptr("missing")
	got := assessAll(t, 5, broken, adapterRow("adapter", "30"))
	expectExpired(t, subject(t, got, "service", "service"))
	expectPaid(t, subject(t, got, "adapter", "adapter"), "30")
}

func TestExpiredFeeStillWithholds(t *testing.T) {
	service := observation("service")
	service.Expires = 5
	service.Net = "40"
	got := assessAll(t, 5, service, adapterRow("adapter", "10"))
	expectExpired(t, subject(t, got, "service", "service"))
	expectUsefulUnpaid(t, subject(t, got, "adapter", "adapter"))
}

func TestBrokenHistoryFeeUsesAnyRow(t *testing.T) {
	early := observation("early")
	early.Net = "25"
	early.Expires = 5
	late := observation("late")
	late.Net = "0"
	late.Observed = 4
	late.Mature = 4
	late.Expires = 5
	got := assessAll(t, 5, early, late, adapterRow("adapter", "15"))
	expectExpired(t, subject(t, got, "service", "service"))
	expectUsefulUnpaid(t, subject(t, got, "adapter", "adapter"))
}

func TestRefundedIntactHistoryIsNotAFee(t *testing.T) {
	first := observation("rev-1")
	refund := observation("rev-2")
	refund.Corrects = strptr("rev-1")
	refund.Net = "0"
	refund.Observed = 2
	refund.Mature = 2
	got := assessAll(t, 2, first, refund, adapterRow("adapter", "20"))
	expectUsefulUnpaid(t, subject(t, got, "service", "service"))
	expectPaid(t, subject(t, got, "adapter", "adapter"), "20")
}

func TestZeroAmountIsNotASecondFee(t *testing.T) {
	service := observation("service")
	service.Net = "100"
	got := assessAll(t, 2, service, adapterRow("adapter", "0"))
	expectPaid(t, subject(t, got, "service", "service"), "100")
	expectUsefulUnpaid(t, subject(t, got, "adapter", "adapter"))
}

func TestFunderWhoIsAnIssuerIsNotIndependent(t *testing.T) {
	service := observation("service")
	service.Subject.Issuer = "seller"
	service.Subject.Basis = "seller-basis"
	service.Funder = strptr("buyer")
	adapter := adapterRow("adapter", "0")
	adapter.Subject.Issuer = "buyer"
	adapter.Subject.Basis = "buyer-basis"
	got := assessAll(t, 2, service, adapter)
	expectUsefulUnpaid(t, subject(t, got, "seller", "service"))
	expectUsefulUnpaid(t, subject(t, got, "buyer", "adapter"))
}

func TestExpiredSubjectIssuerIsStillAParty(t *testing.T) {
	adapter := adapterRow("adapter", "0")
	adapter.Subject.Issuer = "buyer"
	adapter.Subject.Basis = "buyer-basis"
	adapter.Expires = 5
	service := observation("service")
	service.Subject.Issuer = "seller"
	service.Subject.Basis = "seller-basis"
	service.Funder = strptr("buyer")
	got := assessAll(t, 5, adapter, service)
	expectExpired(t, subject(t, got, "buyer", "adapter"))
	expectUsefulUnpaid(t, subject(t, got, "seller", "service"))
}

func TestCircleOfTwoParties(t *testing.T) {
	left := payment("unit-a", "party-a", "party-b", "ab")
	right := payment("unit-b", "party-b", "party-a", "ba")
	got := assessAll(t, 2, left, right)
	expectUsefulUnpaid(t, subject(t, got, "party-a", "service"))
	expectUsefulUnpaid(t, subject(t, got, "party-b", "service"))
}

func TestPaymentIntoACircleStillCounts(t *testing.T) {
	left := payment("unit-a", "party-a", "party-b", "ab")
	right := payment("unit-b", "party-b", "party-a", "ba")
	into := payment("unit-c", "party-a", "party-c", "into")
	got := assessAll(t, 2, left, right, into)
	expectUsefulUnpaid(t, subject(t, got, "party-b", "service"))
	paid := subject(t, got, "party-a", "service")
	if paid.Useful != 2 || paid.Funders != 1 || paid.Net != "30" || paid.Unknown != 0 {
		t.Fatalf("payment into a circle: %#v", paid)
	}
}

func TestCircleOfThreeParties(t *testing.T) {
	ab := payment("unit-ab", "party-b", "party-a", "ab")
	bc := payment("unit-bc", "party-c", "party-b", "bc")
	ca := payment("unit-ca", "party-a", "party-c", "ca")
	got := assessAll(t, 2, ab, bc, ca)
	expectUsefulUnpaid(t, subject(t, got, "party-a", "service"))
	expectUsefulUnpaid(t, subject(t, got, "party-b", "service"))
	expectUsefulUnpaid(t, subject(t, got, "party-c", "service"))
}

func cleanSide(t *testing.T, now uint64, rows ...Observation) Assessment {
	t.Helper()
	all := append([]Observation{payment("clean-unit", "party-a", "party-b", "clean")}, rows...)
	return subject(t, assessAll(t, now, all...), "party-a", "service")
}

func TestDisputedPaymentStillClosesACircle(t *testing.T) {
	dirty := payment("return-unit", "party-b", "party-a", "return")
	dirty.Disputed = true
	expectUsefulUnpaid(t, cleanSide(t, 2, dirty))
}

func TestSponsoredPaymentStillClosesACircle(t *testing.T) {
	dirty := payment("return-unit", "party-b", "party-a", "return")
	dirty.Funding = "sponsored"
	expectUsefulUnpaid(t, cleanSide(t, 2, dirty))
}

func TestUnfinalPaymentStillClosesACircle(t *testing.T) {
	dirty := payment("return-unit", "party-b", "party-a", "return")
	dirty.Final = false
	expectUsefulUnpaid(t, cleanSide(t, 2, dirty))
}

func TestImmaturePaymentStillClosesACircle(t *testing.T) {
	dirty := payment("return-unit", "party-b", "party-a", "return")
	dirty.Mature = 40
	expectUsefulUnpaid(t, cleanSide(t, 10, dirty))
}

func TestBrokenPaymentStillClosesACircle(t *testing.T) {
	first := payment("return-unit", "party-b", "party-a", "r1")
	second := payment("return-unit", "party-b", "party-a", "r2")
	expectUsefulUnpaid(t, cleanSide(t, 2, first, second))
}

func TestExpiredPaymentDoesNotCloseACircle(t *testing.T) {
	dirty := payment("return-unit", "party-b", "party-a", "return")
	dirty.Expires = 5
	expectPaid(t, cleanSide(t, 5, dirty), "30")
}

func TestExpiredPartOfABrokenHistoryStillClosesACircle(t *testing.T) {
	expired := payment("return-unit", "party-b", "party-a", "old")
	expired.Expires = 5
	live := payment("return-unit", "party-b", "party-x", "live")
	live.Net = "0"
	expectUsefulUnpaid(t, cleanSide(t, 5, expired, live))
}

func TestRefundedPaymentDoesNotCloseACircle(t *testing.T) {
	root := payment("return-unit", "party-b", "party-a", "root")
	root.Net = "40"
	fix := root
	fix.Revision = "fix"
	fix.Corrects = strptr("root")
	fix.Net = "0"
	fix.Observed = 2
	fix.Mature = 2
	expectPaid(t, cleanSide(t, 2, root, fix), "30")
}

func TestCircleInAnotherSeriesStaysInvisible(t *testing.T) {
	dirty := payment("return-unit", "party-b", "party-a", "return")
	dirty.Series = "OTHER-SERIES"
	expectPaid(t, cleanSide(t, 2, dirty), "30")
}

func TestMissingFunderDoesNotCloseACircle(t *testing.T) {
	dirty := payment("return-unit", "party-b", "party-a", "return")
	dirty.Funder = nil
	dirty.Funding = "free"
	expectPaid(t, cleanSide(t, 2, dirty), "30")
}

func TestMissingUnitDoesNotBlockAnotherUnit(t *testing.T) {
	bad := observation("bad")
	bad.Observed = 3
	good := observation("good")
	good.Unit = "other-unit"
	got := assessObservations(t, 2, bad, good)
	if got.Useful != 1 || got.Funders != 1 || got.Net != "30" {
		t.Fatalf("%#v", got)
	}
}

func TestEmptyUnitMemberIsMalformed(t *testing.T) {
	for _, edit := range []func(*Observation){
		func(r *Observation) { r.Authority = "" },
		func(r *Observation) { r.Operation = "" },
		func(r *Observation) { r.Unit = "" },
		func(r *Observation) { r.Series = "" },
	} {
		row := observation("bad")
		edit(&row)
		raw, err := wire.Canon(assessmentInput{Observer: "observer", Scope: "scope", Now: 2, Rows: []Observation{row}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Assess(raw); err == nil {
			t.Fatal("accepted an empty economic-unit member")
		}
	}
}
