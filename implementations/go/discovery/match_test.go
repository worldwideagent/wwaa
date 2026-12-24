package discovery

import (
	"github.com/worldwideagent/wwaa/implementations/go/evidence"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"slices"
	"testing"
)

func requirement(o wire.Offer) Criteria {
	return Criteria{o.Capability, o.Release, o.Terms, o.Proof, o.Effect, o.Transport}
}
func setup(t *testing.T, paid bool) (Request, *Journal) {
	o := sample()
	n := Need{Scope: evidence.Scope{Observer: "obs", Domain: "d", Policy: "p", Cohort: "c", Use: "u", Audience: "a"}, Principal: "user", Authority: "grant", Service: requirement(o), Trial: true, AllowFree: !paid, MaxExposure: 100}
	var q Request
	var j Journal
	add := func(o wire.Offer, tup wire.Tuple) {
		q.Pins = append(q.Pins, pin(o))
		b, e := wire.Sign(o, seed)
		if e != nil {
			t.Fatal(e)
		}
		if e = j.Add(q.Pins, "origin", 1, b); e != nil {
			t.Fatal(e)
		}
		s, e := evidence.Bind(o, tup, "owner")
		if e != nil {
			t.Fatal(e)
		}
		q.Approvals = append(q.Approvals, Approval{s, n.Scope, n.Principal, n.Authority, "", "resolved", 0, 90})
	}
	var tup wire.Tuple
	if paid {
		tup = wire.Tuple{RailID: "r", Asset: "USD", Exponent: 2, ProofPolicy: "book", Finality: "final"}
		r := wire.Rail{Tuple: tup, Allowed: []string{"bank"}, Operations: []string{"status", "reconcile"}}
		o.Rails = []wire.Rail{r}
		r.Operations = append(r.Operations, "refund")
		n.Rails = []wire.Rail{r}
		bank := sample()
		bank.Role = "settlement"
		bank.Effect = "settle"
		bank.Issuer = "bank"
		r.Allowed = nil
		bank.Rails = []wire.Rail{r}
		n.Settlement = []Criteria{requirement(bank)}
		add(bank, tup)
	}
	add(o, tup)
	q.Need = n
	return q, &j
}
func TestJoin(t *testing.T) {
	for i := range 14 {
		q, j := setup(t, true)
		n := &q.Need
		reason := ""
		switch i {
		case 1:
			n.Rails[0].Exponent++
			reason = "CALLER_RAIL"
		case 2:
			n.Rails[0].Allowed = []string{"other"}
			reason = "SETTLER_ISSUER"
		case 3:
			n.Rails[0].Operations = append(n.Rails[0].Operations, "reserve")
			reason = "MISSING_OPERATION"
		case 4:
			n.Service.Proof = "other"
			reason = "PROOF"
		case 5:
			n.Service.Terms = "other"
			reason = "TERMS"
		case 6:
			n.Service.Release = "other"
			reason = "RELEASE"
		case 7:
			q.Approvals[0].Exposure = 101
			reason = "EXPOSURE"
		case 8:
			n.Trial = false
			reason = "TRIAL_REQUIRED"
		case 9:
			n.Service.Capability = "other"
			reason = "CAPABILITY"
		case 10:
			n.Scope.Audience = "other"
			reason = "AUDIENCE"
		case 11:
			q.Approvals = nil
			reason = "UNRESOLVED_MAPPING"
		case 12:
			n.Service.Effect = "execute"
			reason = "EFFECT"
		case 13:
			n.Adapter = []Criteria{n.Service}
			reason = "NO_ADAPTER"
		}
		v, e := q.Search(j, 2, Illustrative{})
		if e != nil || i == 0 && len(v.Alternatives) != 1 || i != 0 && (len(v.Alternatives) != 0 || !slices.ContainsFunc(v.Issues, func(x Issue) bool { return x.Reason == reason })) {
			t.Error(i, v, e)
		}
	}
}
func TestScope(t *testing.T) {
	o := sample()
	bind := func(o wire.Offer) string {
		s, e := evidence.Bind(o, wire.Tuple{}, "c")
		if e != nil {
			t.Fatal(e)
		}
		return s.Basis
	}
	b := bind(o)
	o.Expires++
	o.Sequence++
	if bind(o) != b {
		t.Fatal("renewal")
	}
	for i := range 8 {
		x := o
		switch i {
		case 0:
			x.Terms += "2"
		case 1:
			x.Proof += "2"
		case 2:
			x.Effect = "execute"
		case 3:
			x.Role = "adapter"
		case 4:
			x.Audience += "2"
		case 5:
			x.Endpoint += "/"
		case 6:
			x.Release += "2"
		case 7:
			x.Sponsored = true
		}
		if bind(x) == b {
			t.Error(i)
		}
	}
	q, j := setup(t, false)
	q.Pins[0].Control = "new"
	v, e := q.Search(j, 2, Illustrative{})
	if e != nil || len(v.Alternatives) > 0 {
		t.Fatal(v, e)
	}
}
func TestExpiredSeparate(t *testing.T) {
	q, j := setup(t, false)
	s := q.Approvals[0].Subject
	w := evidence.Work{Subject: s, Attribution: "name", Grant: "grant", Release: "v1", Source: "reader", Predicate: "kept", Outcome: "USEFUL", Used: true, Independent: true, Preserving: true, Complete: true}
	q.Histories = []evidence.History{{Version: evidence.Version, Scope: q.Need.Scope, AsOf: 1, ValidUntil: 100, Complete: true, Revisions: []evidence.Revision{{
		Unit: evidence.Unit{Series: "series", Authority: "issuer", Operation: "op", Delivered: "item"}, Number: 1, From: 1, Until: 2,
		BasisSource: "observer", Challenge: "appeal", Work: []evidence.Work{w},
	}}}}
	q.Need.Trial = false
	v, e := q.Search(j, 2, Illustrative{})
	if e != nil || len(v.Alternatives) != 0 || len(v.Expired) != 1 || v.Expired[0].Category != "EXPIRED" {
		t.Fatal(e, v)
	}
}
func TestFreeNeedsFlag(t *testing.T) {
	q, _ := setup(t, false)
	q.Need.AllowFree = false
	if q.Need.Validate() == nil {
		t.Fatal("silent free path")
	}
	q.Need.AllowFree = true
	if q.Need.Validate() != nil {
		t.Fatal("explicit free path")
	}
}
func TestPolicy(t *testing.T) {
	p := Illustrative{}
	for i, score := range []evidence.Score{{Useful: 1}, {}, {Expired: 1}, {Useful: 2, Unknown: 1}, {Adverse: 1}, {Useful: 1, Expired: 2}} {
		cat, e := p.Classify([]evidence.Score{score})
		if cat != []string{"OBSERVED", "TRIAL", "EXPIRED", "TRIAL", "", "OBSERVED"}[i] || (e != nil) != (i == 4) {
			t.Error(i, cat, e)
		}
	}
	path := func(u, g int) Path {
		return Path{Roles: []Choice{{Subject: evidence.Subject{Role: "service"}, Score: evidence.Score{Useful: u, Groups: g}}}}
	}
	if p.Compare(path(8, 3), path(99, 9)) != 0 || p.Compare(path(7, 3), path(8, 0)) <= 0 || p.Compare(path(8, 2), path(8, 3)) <= 0 {
		t.Fatal("caps")
	}
}
