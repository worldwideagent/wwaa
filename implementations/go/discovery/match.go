package discovery

import (
	"cmp"
	"github.com/worldwideagent/wwaa/implementations/go/evidence"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"slices"
)

type Criteria struct {
	Capability string `json:"capability"`
	Release    string `json:"release"`
	Terms      string `json:"terms"`
	Proof      string `json:"proof"`
	Effect     string `json:"effect"`
	Transport  string `json:"transport"`
}
type Need struct {
	Scope       evidence.Scope `json:"scope"`
	Principal   string         `json:"principal"`
	Authority   string         `json:"authority"`
	Service     Criteria       `json:"service"`
	Adapter     []Criteria     `json:"adapter"`
	Settlement  []Criteria     `json:"settlement"`
	Rails       []wire.Rail    `json:"rails"`
	AllowFree   bool           `json:"allow_free"`
	Trial       bool           `json:"trial"`
	MaxExposure uint64         `json:"max_exposure"`
}

// Approval attests an externally verified mapping of the exact immutable
// references and permitted scope. Target pins the adapter's downstream basis.
type Approval struct {
	Subject   evidence.Subject `json:"subject"`
	Scope     evidence.Scope   `json:"scope"`
	Principal string           `json:"principal"`
	Authority string           `json:"authority"`
	Target    string           `json:"target"`
	Mapping   string           `json:"mapping"`
	Exposure  uint64           `json:"exposure"`
	Until     uint64           `json:"until"`
}
type Choice struct {
	Candidate Candidate        `json:"candidate"`
	Subject   evidence.Subject `json:"subject"`
	Score     evidence.Score   `json:"score"`
	Mapping   string           `json:"mapping"`
	Exposure  uint64           `json:"exposure"`
}
type Path struct {
	Roles     []Choice     `json:"roles"`
	Rail      []wire.Tuple `json:"rail"`
	Sponsored bool         `json:"sponsored"`
	Category  string       `json:"category"`
	Reference string       `json:"reference"`
}
type Result struct {
	Query        string  `json:"query"`
	Policy       string  `json:"policy"`
	Status       string  `json:"status"`
	Alternatives []Path  `json:"alternatives"`
	Expired      []Path  `json:"expired"`
	Sponsored    []Path  `json:"sponsored"`
	Issues       []Issue `json:"issues"`
}

func (c Criteria) valid(settler bool) bool {
	return wire.IDs(c.Capability, c.Release, c.Terms, c.Proof) && (c.Transport == "HTTPS" || c.Transport == "MCP" || c.Transport == "A2A") && (settler && c.Effect == "settle" || !settler && (c.Effect == "observe" || c.Effect == "execute"))
}
func (n Need) Validate() error {
	if !n.Scope.Valid() || !wire.IDs(n.Principal, n.Authority) || !n.Service.valid(false) || n.MaxExposure > wire.Max {
		return wire.Err("NEED")
	}
	if len(n.Adapter) > 1 || len(n.Adapter) == 1 && !n.Adapter[0].valid(false) {
		return wire.Err("ADAPTER_NEED")
	}
	if !n.AllowFree && len(n.Rails) == 0 || len(n.Rails) > 16 || len(n.Rails) > 0 && (len(n.Settlement) != 1 || !n.Settlement[0].valid(true) || n.MaxExposure == 0) || len(n.Rails) == 0 && len(n.Settlement) > 0 {
		return wire.Err("SETTLEMENT_NEED")
	}
	seen := map[wire.Tuple]bool{}
	for _, r := range n.Rails {
		if e := r.Validate(false); e != nil {
			return e
		}
		if seen[r.Tuple] {
			return wire.Err("DUPLICATE_RAIL")
		}
		seen[r.Tuple] = true
	}
	return nil
}
func (c Criteria) reason(o wire.Offer, audience string) string {
	switch {
	case o.Audience != audience:
		return "AUDIENCE"
	case c.Capability != o.Capability:
		return "CAPABILITY"
	case c.Release != o.Release:
		return "RELEASE"
	case c.Terms != o.Terms:
		return "TERMS"
	case c.Proof != o.Proof:
		return "PROOF"
	case c.Effect != o.Effect:
		return "EFFECT"
	case c.Transport != o.Transport:
		return "TRANSPORT"
	}
	return ""
}
func join(n Need, s wire.Rail, b wire.Offer) string {
	i := slices.IndexFunc(n.Rails, func(r wire.Rail) bool { return r.Tuple == s.Tuple })
	if i < 0 {
		return "CALLER_RAIL"
	}
	r := n.Rails[i]
	if !slices.Contains(r.Allowed, b.Issuer) || !slices.Contains(s.Allowed, b.Issuer) {
		return "SETTLER_ISSUER"
	}
	for _, x := range b.Rails {
		if x.Tuple != s.Tuple {
			continue
		}
		for _, ops := range [][]string{s.Operations, r.Operations} {
			for _, op := range ops {
				if !slices.Contains(x.Operations, op) {
					return "MISSING_OPERATION"
				}
			}
		}
		return ""
	}
	return "SETTLER_TUPLE"
}

type Policy interface {
	Name() string
	Classify([]evidence.Score) (string, error)
	Compare(Path, Path) int
}
type Illustrative struct{}

func (Illustrative) Name() string { return "illustrative/1" }
func (Illustrative) Classify(scores []evidence.Score) (string, error) {
	cat := "OBSERVED"
	for _, s := range scores {
		if s.Adverse > 0 {
			return "", wire.Err("ADVERSE")
		}
		switch {
		case s.Useful > 0 && s.Unknown == 0:
		case s.Useful == 0 && s.Expired > 0 && s.Unknown == 0:
			if cat == "OBSERVED" {
				cat = "EXPIRED"
			}
		default:
			cat = "TRIAL"
		}
	}
	return cat, nil
}
func (Illustrative) Compare(a, b Path) int {
	for _, role := range []string{"service", "settlement"} {
		get := func(p Path) evidence.Score {
			for _, x := range p.Roles {
				if x.Subject.Role == role {
					return x.Score
				}
			}
			return evidence.Score{}
		}
		x, y := get(a), get(b)
		if d := cmp.Compare(min(y.Useful, 8), min(x.Useful, 8)); d != 0 {
			return d
		}
		if d := cmp.Compare(min(y.Groups, 3), min(x.Groups, 3)); d != 0 {
			return d
		}
	}
	return 0
}

type Request struct {
	Need      Need               `json:"need"`
	Pins      wire.Pins          `json:"pins"`
	Approvals []Approval         `json:"approvals"`
	Histories []evidence.History `json:"histories"`
}

func (q Request) Validate() error {
	if e := q.Need.Validate(); e != nil {
		return e
	}
	if len(q.Pins) == 0 || len(q.Histories) > 1 {
		return wire.Err("TRUST_INPUTS")
	}
	return nil
}
func (q Request) choice(c Candidate, t wire.Tuple, target string, now uint64, rep evidence.Report) (Choice, error) {
	o := c.Offer
	p, e := q.Pins.At(o.Key, o.Sequence)
	if e != nil {
		return Choice{}, e
	}
	s, e := evidence.Bind(o, t, p.Control)
	if e != nil {
		return Choice{}, e
	}
	n := q.Need
	var x Choice
	for _, a := range q.Approvals {
		if a.Subject != s || a.Target != target || a.Principal != n.Principal || a.Scope != n.Scope || a.Authority != n.Authority {
			continue
		}
		if a.Until <= now || !wire.IDs(a.Mapping) {
			return Choice{}, wire.Err("MAPPING_STALE")
		}
		if x.Mapping != "" {
			return Choice{}, wire.Err("MAPPING_CONFLICT")
		}
		x = Choice{c, s, rep.Score(s), a.Mapping, a.Exposure}
	}
	if x.Mapping == "" {
		return Choice{}, wire.Err("UNRESOLVED_MAPPING")
	}
	return x, nil
}
func (q Request) Search(j *Journal, now uint64, policy Policy) (Result, error) {
	n := q.Need
	if e := q.Validate(); e != nil {
		return Result{}, e
	}
	if j == nil || policy == nil {
		return Result{}, wire.Err("SEARCH_INPUTS")
	}
	raw, e := wire.Canon(n)
	if e != nil {
		return Result{}, e
	}
	snapshot := j.View(q.Pins, now)
	out := Result{Query: wire.Ref(raw), Policy: policy.Name(), Status: "NO_MATCH", Issues: snapshot.Issues}
	reject := func(ref, code string) { out.Issues = append(out.Issues, Issue{ref, code}) }
	var report evidence.Report
	if len(q.Histories) > 0 {
		h := q.Histories[0]
		if h.Scope != n.Scope {
			return Result{}, wire.Err("HISTORY_SCOPE")
		}
		report, e = h.Examine(now)
		if e != nil {
			return Result{}, e
		}
		for _, issue := range report.Issues {
			reject(out.Query, issue)
		}
	} else {
		reject(out.Query, "HISTORY_UNKNOWN")
	}
	byRole := map[string][]Candidate{}
	criteria := map[string][]Criteria{"service": {n.Service}, "adapter": n.Adapter, "settlement": n.Settlement}
	for _, c := range snapshot.Candidates {
		role := c.Offer.Role
		cs := criteria[role]
		if len(cs) == 0 {
			reject(c.Reference, "ROLE_NOT_REQUIRED")
			continue
		}
		if reason := cs[0].reason(c.Offer, n.Scope.Audience); reason != "" {
			reject(c.Reference, reason)
			continue
		}
		if role == "adapter" && len(c.Offer.Rails) > 0 {
			reject(c.Reference, "PAID_ADAPTER_UNSUPPORTED")
			continue
		}
		byRole[role] = append(byRole[role], c)
	}
	emit := func(xs []Choice, rail []wire.Tuple) {
		p := Path{Roles: xs, Rail: rail}
		refs := []string{}
		scores := []evidence.Score{}
		left := n.MaxExposure
		for _, x := range xs {
			if x.Exposure > left {
				reject(x.Candidate.Reference, "EXPOSURE")
				return
			}
			left -= x.Exposure
			p.Sponsored = p.Sponsored || x.Candidate.Offer.Sponsored
			scores = append(scores, x.Score)
			refs = append(refs, x.Candidate.Reference, x.Subject.Basis)
		}
		b, _ := wire.Canon(refs)
		p.Reference = wire.Ref(b)
		category, e := policy.Classify(scores)
		if e != nil {
			reject(p.Reference, e.Error())
			return
		}
		if category != "EXPIRED" && category != "OBSERVED" && category != "TRIAL" {
			reject(p.Reference, "POLICY_UNKNOWN")
			return
		}
		if category == "TRIAL" && !n.Trial {
			reject(p.Reference, "TRIAL_REQUIRED")
			return
		}
		p.Category = category
		if category == "EXPIRED" {
			out.Expired = append(out.Expired, p)
			return
		}
		if p.Sponsored {
			out.Sponsored = append(out.Sponsored, p)
			return
		}
		out.Alternatives = append(out.Alternatives, p)
	}
	finish := func(xs []Choice, rail []wire.Tuple) {
		if len(n.Adapter) == 0 {
			emit(xs, rail)
			return
		}
		if len(byRole["adapter"]) == 0 {
			reject(xs[0].Candidate.Reference, "NO_ADAPTER")
		}
		for _, c := range byRole["adapter"] {
			a, e := q.choice(c, wire.Tuple{}, xs[0].Subject.Basis, now, report)
			if e != nil {
				reject(c.Reference, e.Error())
				continue
			}
			emit(append(slices.Clone(xs), a), rail)
		}
	}
	for _, c := range byRole["service"] {
		if len(c.Offer.Rails) == 0 {
			if !n.AllowFree {
				reject(c.Reference, "PAID_REQUIRED")
				continue
			}
			s, e := q.choice(c, wire.Tuple{}, "", now, report)
			if e != nil {
				reject(c.Reference, e.Error())
				continue
			}
			finish([]Choice{s}, nil)
			continue
		}
		for _, r := range c.Offer.Rails {
			if len(byRole["settlement"]) == 0 {
				reject(c.Reference, "NO_SETTLER")
				continue
			}
			for _, bank := range byRole["settlement"] {
				if reason := join(n, r, bank.Offer); reason != "" {
					reject(bank.Reference, reason)
					continue
				}
				s, e := q.choice(c, r.Tuple, "", now, report)
				if e != nil {
					reject(c.Reference, e.Error())
					continue
				}
				b, e := q.choice(bank, r.Tuple, "", now, report)
				if e != nil {
					reject(bank.Reference, e.Error())
					continue
				}
				finish([]Choice{s, b}, []wire.Tuple{r.Tuple})
			}
		}
	}
	order := func(a, b Path) int {
		if a.Sponsored != b.Sponsored {
			if a.Sponsored {
				return 1
			}
			return -1
		}
		if d := cmp.Compare(a.Category, b.Category); d != 0 {
			return d
		}
		if d := policy.Compare(a, b); d != 0 {
			return d
		}
		return cmp.Compare(a.Reference, b.Reference)
	}
	slices.SortFunc(out.Alternatives, order)
	slices.SortFunc(out.Expired, order)
	slices.SortFunc(out.Sponsored, order)
	if len(out.Alternatives) > 0 || len(out.Sponsored) > 0 {
		out.Status = "ALTERNATIVES"
	} else {
		reject(out.Query, "NO_ELIGIBLE_PATH")
	}
	return out, nil
}
