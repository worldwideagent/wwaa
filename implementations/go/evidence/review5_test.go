package evidence

import (
	"slices"
	"testing"
)

func TestStartAccountsAreNotIndependentFunders(t *testing.T) {
	accounts := []string{
		"SPEC_COMMONS_BOUNTY_POOL", "FOUNDER_CUSTODIAN_TREASURY", "UPSTREAM_SPEC_RIGHTS_POOL", "VERIFIER_AUDIT_POOL",
		"worker_builtin_0", "worker_builtin_1", "worker_builtin_2", "worker_builtin_3",
		"worker_builtin_4", "worker_builtin_5", "worker_builtin_6", "worker_builtin_7", "HUMAN_CONTINUITY_ENDOWMENT",
	}
	for _, account := range accounts {
		t.Run(account+" funder", func(t *testing.T) {
			row := observation("rev")
			row.Funder = strptr(account)
			expectUsefulUnpaid(t, assessObservations(t, 2, row))
		})
		t.Run(account+" issuer", func(t *testing.T) {
			row := observation("rev")
			row.Subject.Issuer = account
			expectUsefulUnpaid(t, assessObservations(t, 2, row))
		})
	}
}

func TestLocalHistoryStartAccountsKeepOnlyWork(t *testing.T) {
	h := fixture()
	h.Revisions[0].Fees[0].Group = "SPEC_COMMONS_BOUNTY_POOL"
	report, err := h.Examine(3)
	if err != nil || report.Score(h.Revisions[0].Work[0].Subject).Useful != 1 || report.Score(h.Revisions[0].Work[0].Subject).Groups != 0 {
		t.Fatalf("start-allocation funder gained support: %#v %v", report, err)
	}
	h = fixture()
	h.Revisions[0].Work[0].Control = "HUMAN_CONTINUITY_ENDOWMENT"
	h.Revisions[0].Fees[0].Beneficiary.Control = "HUMAN_CONTINUITY_ENDOWMENT"
	report, err = h.Examine(3)
	if err != nil || report.Score(h.Revisions[0].Work[0].Subject).Useful != 1 || report.Score(h.Revisions[0].Work[0].Subject).Groups != 0 {
		t.Fatalf("start-allocation issuer gained support: %#v %v", report, err)
	}
}

func TestAmbiguousGlobalRevisionLeadsNowhere(t *testing.T) {
	left := payment("left", "left-issuer", "buyer", rowDigest)
	right := payment("right", "right-issuer", "buyer", rowDigest)
	citing := payment("citing", "citing-issuer", "buyer", "cite")
	citing.Corrects = strptr(rowDigest)
	got := assessAll(t, 2, left, right, citing)
	expectPaid(t, subject(t, got, "left-issuer", "service"), "30")
	expectPaid(t, subject(t, got, "right-issuer", "service"), "30")
	expectUnknown(t, subject(t, got, "citing-issuer", "service"))
}

func TestGlobalRevisionDuplicatesCountOnlyUsedRows(t *testing.T) {
	for _, unused := range []func(*Observation){
		func(r *Observation) { r.Observed = 3 },
		func(r *Observation) { r.Observer = "other" },
		func(r *Observation) { r.Scope = "other" },
	} {
		owner := payment("owner", "owner-issuer", "buyer", rowDigest)
		duplicate := payment("duplicate", "duplicate-issuer", "buyer", rowDigest)
		unused(&duplicate)
		citing := payment("citing", "citing-issuer", "buyer", "cite")
		citing.Corrects = strptr(rowDigest)
		got := assessAll(t, 2, owner, duplicate, citing)
		expectUnknown(t, subject(t, got, "owner-issuer", "service"))
		expectUnknown(t, subject(t, got, "citing-issuer", "service"))
	}
}

func TestHistoryConflictHoldsOnlyItsUnit(t *testing.T) {
	h := fixture()
	other := fixture().Revisions[0]
	other.Delivered = "other-unit"
	other.Work[0].Basis = "other-basis"
	other.Fees[0].Beneficiary.Basis = "other-basis"
	h.Revisions = append(h.Revisions, other)
	conflict := h.Revisions[0]
	conflict.Exposure++
	h.Revisions = append(h.Revisions, conflict)
	report, err := h.Examine(2)
	if err != nil || len(report.Findings) != 1 || report.Findings[0].Delivered != "other-unit" || !slices.Contains(report.Issues, "REVISION_CONFLICT") {
		t.Fatalf("one conflict removed another unit: %#v %v", report, err)
	}
}
