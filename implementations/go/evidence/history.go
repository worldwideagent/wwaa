// Package evidence recomputes a private observer's findings from verified inputs.
// Never import an untrusted self-report as a History.
package evidence

import (
	"bytes"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"slices"
)

type Scope struct {
	Observer string `json:"observer"`
	Domain   string `json:"domain"`
	Policy   string `json:"policy"`
	Cohort   string `json:"cohort"`
	Use      string `json:"use"`
	Audience string `json:"audience"`
}

func (s Scope) Valid() bool {
	return wire.IDs(s.Observer, s.Domain, s.Policy, s.Cohort, s.Use, s.Audience)
}

type Unit struct {
	Series    string `json:"series"`
	Authority string `json:"authority"`
	Operation string `json:"operation"`
	Delivered string `json:"delivered"`
}
type Subject struct {
	Basis   string `json:"basis"`
	Control string `json:"control"`
	Role    string `json:"role"`
}

// Bind excludes only the renewal fields. A zero tuple denotes a free offer.
func Bind(o wire.Offer, t wire.Tuple, control string) (Subject, error) {
	if o.Validate() != nil || !wire.IDs(control) {
		return Subject{}, wire.Err("BASIS")
	}
	if len(o.Rails) == 0 && t != (wire.Tuple{}) || len(o.Rails) > 0 && !slices.ContainsFunc(o.Rails, func(r wire.Rail) bool { return r.Tuple == t }) {
		return Subject{}, wire.Err("BASIS_RAIL")
	}
	b, e := wire.Canon(o)
	if e != nil {
		return Subject{}, e
	}
	var m wire.Object
	if e = wire.Decode(b, &m); e != nil {
		return Subject{}, e
	}
	delete(m, "sequence")
	delete(m, "expires")
	var selected any = "free"
	if len(o.Rails) > 0 {
		selected = t
	}
	b, e = wire.Canon([]any{m, selected})
	if e != nil {
		return Subject{}, e
	}
	return Subject{wire.Ref(b), control, o.Role}, nil
}

type Work struct {
	Subject
	Attribution string `json:"attribution"`
	Grant       string `json:"grant"`
	Release     string `json:"release"`
	Source      string `json:"source"`
	Predicate   string `json:"predicate"`
	Outcome     string `json:"outcome"`
	Used        bool   `json:"used"`
	Independent bool   `json:"independent"`
	Preserving  bool   `json:"preserving"`
	Complete    bool   `json:"complete"`
}
type Fee struct {
	Allocation  string  `json:"allocation"`
	Source      string  `json:"source"`
	Asset       string  `json:"asset"`
	Group       string  `json:"group"`
	Status      string  `json:"status"`
	Exponent    uint64  `json:"exponent"`
	Gross       uint64  `json:"gross"`
	Refund      uint64  `json:"refund"`
	Recapture   uint64  `json:"recapture"`
	Offset      uint64  `json:"offset"`
	Qualified   uint64  `json:"qualified"`
	Sponsored   uint64  `json:"sponsored"`
	Related     uint64  `json:"related"`
	Unresolved  uint64  `json:"unresolved"`
	Excluded    uint64  `json:"excluded"`
	Floor       uint64  `json:"floor"`
	Matures     uint64  `json:"matures"`
	Reconciled  bool    `json:"reconciled"`
	Independent bool    `json:"independent"`
	Beneficiary Subject `json:"beneficiary"`
}
type Revision struct {
	Unit
	Number      uint64 `json:"number"`
	From        uint64 `json:"from"`
	Until       uint64 `json:"until"`
	Exposure    uint64 `json:"exposure"`
	BasisSource string `json:"basis_source"`
	Challenge   string `json:"challenge"`
	Work        []Work `json:"work"`
	Fees        []Fee  `json:"fees"`
}
type History struct {
	Version    string     `json:"version"`
	Scope      Scope      `json:"scope"`
	AsOf       uint64     `json:"as_of"`
	ValidUntil uint64     `json:"valid_until"`
	Complete   bool       `json:"complete"`
	Revisions  []Revision `json:"revisions"`
}

const Version = "local-evidence/2"

type Finding struct {
	Unit
	Number    uint64 `json:"number"`
	Work      Work   `json:"work"`
	Utility   string `json:"utility"`
	Payment   string `json:"payment"`
	Qualified uint64 `json:"qualified"`
	Asset     string `json:"asset"`
	Group     string `json:"group"`
}
type Report struct {
	Scope    Scope     `json:"scope"`
	Now      uint64    `json:"now"`
	Findings []Finding `json:"findings"`
	Issues   []string  `json:"issues"`
}
type Score struct {
	Total   int `json:"total"`
	Useful  int `json:"useful"`
	Groups  int `json:"groups"`
	Expired int `json:"expired"`
	Unknown int `json:"unknown"`
	Adverse int `json:"adverse"`
}

func utility(r Revision, w Work, now uint64) string {
	if now < r.From {
		return "FUTURE"
	}
	if now >= r.Until {
		return "EXPIRED"
	}
	switch w.Outcome {
	case "RETRACTED", "DISPUTED", "CENSORED", "UNKNOWN", "WITHDRAWN":
		return w.Outcome
	}
	if !w.Independent || !w.Complete || w.Source == w.Control {
		return "UNRESOLVED"
	}
	if w.Outcome == "ADVERSE" {
		return "ADVERSE"
	}
	if !w.Used || !w.Preserving {
		return "UNRESOLVED"
	}
	if w.Outcome == "USEFUL" || w.Outcome == "CORRECT_REFUSAL" {
		return "USEFUL"
	}
	return "UNRESOLVED"
}
func paid(r Revision, f *Finding, now uint64, reused map[string]bool) string {
	if len(r.Fees) == 0 {
		return "NO_FEE_EVIDENCE"
	}
	if len(r.Fees) != 1 {
		return "MULTIPLE_FEES"
	}
	p := r.Fees[0]
	f.Asset = p.Asset
	if !wire.IDs(p.Asset, p.Source, p.Allocation) || p.Exponent > 18 || p.Asset == "KNC-GENESIS" && p.Exponent != 6 {
		return "FEE_SCHEMA"
	}
	if reused[p.Allocation] {
		return "REUSED_ALLOCATION"
	}
	remaining := p.Gross
	for _, part := range []uint64{p.Refund, p.Recapture, p.Offset, p.Qualified, p.Sponsored, p.Related, p.Unresolved, p.Excluded} {
		if part > remaining {
			return "UNBALANCED"
		}
		remaining -= part
	}
	if remaining != 0 || p.Gross > wire.Max {
		return "UNBALANCED"
	}
	if p.Status != "FINAL" || !p.Reconciled {
		return "PAYMENT_UNRESOLVED"
	}
	if p.Qualified == 0 {
		return "NO_RETAINED_SUPPORT"
	}
	if p.Matures == 0 || p.Matures > now {
		return "IMMATURE"
	}
	if p.Floor == 0 || p.Qualified < p.Floor {
		return "FLOOR"
	}
	if !p.Independent || !wire.IDs(p.Group) || p.Group == f.Work.Control {
		return "SOURCE_UNRESOLVED"
	}
	if p.Beneficiary != f.Work.Subject {
		return "OTHER_ROLE"
	}
	if f.Utility != "USEFUL" {
		return "NO_USEFUL_FINDING"
	}
	f.Qualified = p.Qualified
	f.Group = p.Group
	return "SUPPORTED"
}

// Examine treats a revision as a whole-unit replacement, never a delta.
func (h History) Examine(now uint64) (Report, error) {
	out := Report{Scope: h.Scope, Now: now}
	if h.Version != Version || !h.Scope.Valid() || !h.Complete || h.AsOf == 0 || now < h.AsOf || now >= h.ValidUntil || h.ValidUntil > wire.Max {
		return out, wire.Err("HISTORY_UNRESOLVED")
	}
	latest := map[Unit]Revision{}
	conflict := map[Unit]bool{}
	owners := map[string]Unit{}
	reused := map[string]bool{}
	var order []Unit
	for _, r := range h.Revisions {
		if !wire.IDs(r.Series, r.Authority, r.Operation, r.Delivered, r.BasisSource, r.Challenge) || r.Number == 0 || r.From == 0 || r.From >= r.Until || len(r.Work) == 0 {
			return out, wire.Err("REVISION")
		}
		for _, p := range r.Fees {
			if u, ok := owners[p.Allocation]; ok && u != r.Unit {
				reused[p.Allocation] = true
			}
			owners[p.Allocation] = r.Unit
		}
		roles := map[string]bool{}
		for _, w := range r.Work {
			if !wire.IDs(w.Role, w.Control, w.Basis, w.Grant, w.Release, w.Attribution, w.Source, w.Predicate) || roles[w.Role] {
				return out, wire.Err("CONTRIBUTION")
			}
			roles[w.Role] = true
		}
		prev, ok := latest[r.Unit]
		if !ok {
			order = append(order, r.Unit)
		}
		if r.Number > prev.Number {
			latest[r.Unit] = r
			conflict[r.Unit] = false
		} else if r.Number == prev.Number {
			a, e := wire.Canon(r)
			b, err := wire.Canon(prev)
			if e != nil || err != nil || !bytes.Equal(a, b) {
				conflict[r.Unit] = true
			}
		}
	}
	for _, u := range order {
		if conflict[u] {
			return out, wire.Err("REVISION_CONFLICT")
		}
		r := latest[u]
		for _, w := range r.Work {
			f := Finding{Unit: u, Number: r.Number, Work: w, Utility: utility(r, w, now)}
			f.Payment = paid(r, &f, now, reused)
			out.Findings = append(out.Findings, f)
		}
	}
	return out, nil
}
func (r Report) Score(s Subject) Score {
	groups := map[string]bool{}
	var v Score
	for _, f := range r.Findings {
		if f.Work.Subject != s {
			continue
		}
		v.Total++
		switch f.Utility {
		case "USEFUL":
			v.Useful++
			if f.Asset == "KNC-GENESIS" && f.Payment == "SUPPORTED" {
				groups[f.Group] = true
			}
		case "ADVERSE":
			v.Adverse++
		case "EXPIRED":
			v.Expired++
		default:
			v.Unknown++
		}
	}
	v.Groups = len(groups)
	return v
}
