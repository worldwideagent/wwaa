package evidence

import "testing"

func fixture() History {
	s := Subject{"basis", "control", "service"}
	w := Work{s, "name", "grant", "v1", "reader", "test", "CORRECT_REFUSAL", true, true, true, true}
	p := Fee{Allocation: "fee", Source: "ledger", Asset: "KNC-GENESIS", Group: "buyer", Status: "FINAL", Exponent: 6, Gross: 100, Qualified: 95, Excluded: 5, Floor: 1, Matures: 3, Reconciled: true, Independent: true, Beneficiary: s}
	return History{Version, Scope{"o", "d", "p", "c", "u", "a"}, 1, 100, true, []Revision{{Unit{"series", "issuer", "op", "item"}, 1, 1, 50, 100, "observer", "appeal", []Work{w}, []Fee{p}}}}
}
func TestCorrection(t *testing.T) {
	h := fixture()
	r := h.Revisions[0]
	s := r.Work[0].Subject
	h.Revisions = append(h.Revisions, r)
	check := func(n uint64, u, g int) {
		rep, e := h.Examine(n)
		v := rep.Score(s)
		if e != nil || v.Total != 1 || v.Useful != u || v.Groups != g {
			t.Fatal(e, v, rep)
		}
	}
	check(2, 1, 0)
	check(3, 1, 1)
	check(50, 0, 0)
	r = fixture().Revisions[0]
	r.Number = 2
	r.Fees[0].Qualified = 0
	r.Fees[0].Refund = 95
	h.Revisions = append(h.Revisions, r)
	check(4, 1, 0)
	for _, x := range []string{"RETRACTED", "DISPUTED", "UNKNOWN", "CENSORED", "WITHDRAWN", "ADVERSE", ""} {
		r = fixture().Revisions[0]
		r.Number = uint64(len(h.Revisions) + 1)
		r.Work[0].Outcome = x
		h.Revisions = append(h.Revisions, r)
		check(5, 0, 0)
	}
	r.Exposure++
	h.Revisions = append(h.Revisions, r)
	report, err := h.Examine(6)
	if err != nil || len(report.Findings) != 0 || len(report.Issues) != 1 || report.Issues[0] != "REVISION_CONFLICT" {
		t.Fatal(report, err)
	}
}
func TestSeparation(t *testing.T) {
	for i := range 13 {
		h := fixture()
		r := &h.Revisions[0]
		p := &r.Fees[0]
		w := &r.Work[0]
		switch i {
		case 0:
			p.Qualified = 0
			p.Sponsored = 95
		case 1:
			p.Status = "PAYMENT_UNKNOWN"
		case 2:
			p.Refund = 50
		case 3:
			p.Group = w.Control
		case 4:
			p.Independent = false
		case 5:
			p.Reconciled = false
		case 6:
			p.Asset = "USD"
		case 7:
			r.Fees = append(r.Fees, *p)
		case 8:
			x := *r
			x.Delivered = "2"
			h.Revisions = append(h.Revisions, x)
		case 9:
			r.Fees = nil
		case 10:
			w.Preserving = false
		case 11:
			w.Independent = false
		case 12:
			w.Used = false
		}
		rep, e := h.Examine(3)
		v := rep.Score(w.Subject)
		if e != nil || v.Groups != 0 || (v.Useful > 0) != (i < 10) {
			t.Error(i, v, e)
		}
	}
}
func TestRoles(t *testing.T) {
	h := fixture()
	r := &h.Revisions[0]
	w := r.Work[0]
	w.Role = "adapter"
	w.Basis = "adapter-release"
	r.Work = append(r.Work, w)
	rep, e := h.Examine(3)
	if e != nil || rep.Score(w.Subject).Useful != 1 || rep.Score(w.Subject).Groups != 0 || rep.Score(r.Work[0].Subject).Groups != 1 {
		t.Fatal(rep, e)
	}
	h.Complete = false
	if _, e = h.Examine(3); e == nil {
		t.Fatal("incomplete")
	}
}
