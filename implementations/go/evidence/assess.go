package evidence

import (
	"bytes"
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"math/big"
	"slices"
)

type FindingSubject struct {
	Issuer     string `json:"issuer"`
	Role       string `json:"role"`
	Capability string `json:"capability"`
	Release    string `json:"release"`
	Basis      string `json:"basis"`
}

type Observation struct {
	Subject         FindingSubject `json:"subject"`
	Observer        string         `json:"observer"`
	Scope           string         `json:"scope"`
	Authority       string         `json:"authority"`
	Operation       string         `json:"operation"`
	Unit            string         `json:"unit"`
	Series          string         `json:"series"`
	Revision        string         `json:"revision"`
	Corrects        *string        `json:"corrects"`
	Observed        uint64         `json:"observed"`
	Mature          uint64         `json:"mature"`
	Expires         uint64         `json:"expires"`
	Outcome         string         `json:"outcome"`
	Independent     bool           `json:"independent"`
	Disputed        bool           `json:"disputed"`
	PaymentDisputed bool           `json:"payment_disputed"`
	Funding         string         `json:"funding"`
	Funder          *string        `json:"funder"`
	Net             string         `json:"net"`
	Final           bool           `json:"final"`
}

type Assessment struct {
	Subject FindingSubject `json:"subject"`
	Useful  int            `json:"useful"`
	Adverse int            `json:"adverse"`
	Unknown int            `json:"unknown"`
	Expired int            `json:"expired"`
	Funders int            `json:"funders"`
	Net     string         `json:"net"`
}

type assessmentInput struct {
	Observer string        `json:"observer"`
	Scope    string        `json:"scope"`
	Now      uint64        `json:"now"`
	Rows     []Observation `json:"rows"`
}

type economicUnit struct {
	series, authority, operation, delivered string
}
type total struct {
	useful, adverse, unknown, expired int
	funders                           map[string]bool
	net                               big.Int
}

func observationUnit(r Observation) economicUnit {
	return economicUnit{r.Series, r.Authority, r.Operation, r.Unit}
}

func parseAssessmentRows(raw []byte) (assessmentInput, []Observation, error) {
	canon, err := wire.Canonical(raw)
	if err != nil {
		return assessmentInput{}, nil, err
	}
	if len(canon) == 0 || canon[0] != '{' {
		return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
	}
	var top map[string]wire.Raw
	if json.Unmarshal(raw, &top) != nil {
		return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
	}
	for name := range top {
		switch name {
		case "observer", "scope", "now", "rows", "raw":
		default:
			return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
		}
	}
	for _, name := range []string{"observer", "scope", "now"} {
		v, ok := top[name]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
		}
	}
	rawRowsField, hasRows := top["rows"]
	rawTextField, hasRaw := top["raw"]
	if hasRows == hasRaw {
		return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
	}
	var rowsBytes []byte
	if hasRaw {
		if bytes.Equal(bytes.TrimSpace(rawTextField), []byte("null")) {
			return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
		}
		var rawText string
		if json.Unmarshal(rawTextField, &rawText) != nil {
			return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
		}
		rowsCanon, err := wire.Canonical([]byte(rawText))
		if err != nil {
			return assessmentInput{}, nil, err
		}
		if len(rowsCanon) == 0 || rowsCanon[0] != '[' {
			return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
		}
		rowsBytes = []byte(rawText)
	} else {
		trimmed := bytes.TrimSpace(rawRowsField)
		if len(trimmed) == 0 || trimmed[0] != '[' {
			return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
		}
		rowsBytes = trimmed
	}
	var rows []wire.Raw
	if json.Unmarshal(rowsBytes, &rows) != nil {
		return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
	}
	required := []string{"subject", "observer", "scope", "authority", "operation", "unit", "series", "revision", "corrects", "observed", "mature", "expires", "outcome", "independent", "disputed", "payment_disputed", "funding", "funder", "net", "final"}
	for _, rawRow := range rows {
		trimmedRow := bytes.TrimSpace(rawRow)
		if len(trimmedRow) == 0 || trimmedRow[0] != '{' {
			return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
		}
		var row map[string]wire.Raw
		if json.Unmarshal(rawRow, &row) != nil || len(row) != len(required) {
			return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
		}
		for _, name := range required {
			v, ok := row[name]
			if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) && name != "corrects" && name != "funder" {
				return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
			}
		}
		trimmedSub := bytes.TrimSpace(row["subject"])
		if len(trimmedSub) == 0 || trimmedSub[0] != '{' {
			return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
		}
		var subject map[string]wire.Raw
		if json.Unmarshal(row["subject"], &subject) != nil || len(subject) != 5 {
			return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
		}
		for _, name := range []string{"issuer", "role", "capability", "release", "basis"} {
			v, ok := subject[name]
			if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
			}
		}
	}
	var in struct {
		Observer string `json:"observer"`
		Scope    string `json:"scope"`
		Now      uint64 `json:"now"`
	}
	if json.Unmarshal(raw, &in) != nil || !wire.IDs(in.Observer, in.Scope) || in.Now > wire.Max {
		return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
	}
	var obs []Observation
	if json.Unmarshal(rowsBytes, &obs, json.RejectUnknownMembers(true)) != nil {
		return assessmentInput{}, nil, wire.Err("EVIDENCE_SCHEMA")
	}
	return assessmentInput{Observer: in.Observer, Scope: in.Scope, Now: in.Now}, obs, nil
}

func validObservation(r Observation) bool {
	s := r.Subject
	if !wire.IDs(s.Issuer, s.Capability, s.Release, s.Basis, r.Observer, r.Scope, r.Revision, r.Authority, r.Operation, r.Unit, r.Series) || (s.Role != "service" && s.Role != "adapter" && s.Role != "settlement") {
		return false
	}
	if r.Corrects != nil && !wire.IDs(*r.Corrects) || r.Funder != nil && !wire.IDs(*r.Funder) {
		return false
	}
	if r.Outcome != "useful" && r.Outcome != "adverse" && r.Outcome != "unknown" && r.Outcome != "censored" {
		return false
	}
	switch r.Funding {
	case "independent_knc", "sponsored", "related", "free", "other":
	default:
		return false
	}
	if r.Net == "" || len(r.Net) > 1 && r.Net[0] == '0' {
		return false
	}
	for _, c := range []byte(r.Net) {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, ok := new(big.Int).SetString(r.Net, 10)
	return ok && n.Cmp(new(big.Int).SetUint64(wire.Max)) <= 0
}

type histKey struct {
	unit economicUnit
	role string
}

type history struct {
	unit   economicUnit
	rows   []Observation
	chain  []Observation
	intact bool
	real   bool
}

func (u economicUnit) real() bool {
	return wire.IDs(u.series, u.authority, u.operation, u.delivered)
}

func dedupeRows(rows []Observation) ([]Observation, bool) {
	seen := map[string]bool{}
	byRev := map[string]string{}
	out := []Observation{}
	for _, r := range rows {
		b, err := wire.Canon(r)
		if err != nil {
			return nil, false
		}
		key := string(b)
		if seen[key] {
			continue
		}
		if prev, ok := byRev[r.Revision]; ok && prev != key {
			return nil, false
		}
		seen[key] = true
		byRev[r.Revision] = key
		out = append(out, r)
	}
	return out, true
}

func subjectsOf(rows []Observation) []FindingSubject {
	seen := map[FindingSubject]bool{}
	out := []FindingSubject{}
	for _, r := range rows {
		if !seen[r.Subject] {
			seen[r.Subject] = true
			out = append(out, r.Subject)
		}
	}
	return out
}

func linkChain(rows []Observation) ([]Observation, bool) {
	if len(rows) == 0 {
		return nil, false
	}
	byName := map[string]Observation{}
	children := map[string][]string{}
	roots := []string{}
	for _, r := range rows {
		if _, ok := byName[r.Revision]; ok {
			return nil, false
		}
		byName[r.Revision] = r
	}
	for _, r := range rows {
		if r.Corrects == nil {
			roots = append(roots, r.Revision)
			continue
		}
		if *r.Corrects == r.Revision {
			return nil, false
		}
		if _, ok := byName[*r.Corrects]; !ok {
			return nil, false
		}
		children[*r.Corrects] = append(children[*r.Corrects], r.Revision)
	}
	if len(roots) != 1 {
		return nil, false
	}
	seen := map[string]bool{}
	chain := []Observation{}
	current := roots[0]
	for {
		if seen[current] {
			return nil, false
		}
		seen[current] = true
		chain = append(chain, byName[current])
		next := children[current]
		if len(next) == 0 {
			break
		}
		if len(next) != 1 {
			return nil, false
		}
		current = next[0]
	}
	return chain, len(seen) == len(rows)
}

func sameFunder(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func netCmp(a, b string) int {
	x, _ := new(big.Int).SetString(a, 10)
	y, _ := new(big.Int).SetString(b, 10)
	if x == nil || y == nil {
		return 0
	}
	return x.Cmp(y)
}

func correctionsAllowed(chain []Observation) bool {
	for i := 1; i < len(chain); i++ {
		prev, next := chain[i-1], chain[i]
		if !sameFunder(prev.Funder, next.Funder) || prev.Funding != next.Funding {
			return false
		}
		if netCmp(next.Net, prev.Net) > 0 || next.Observed < prev.Observed || next.Mature < prev.Mature || next.Expires > prev.Expires {
			return false
		}
	}
	return true
}

func globalRevision(s string) bool {
	if len(s) != len("sha256:")+64 || s[:len("sha256:")] != "sha256:" {
		return false
	}
	for _, c := range []byte(s[len("sha256:"):]) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

var startAccounts = map[string]bool{
	"SPEC_COMMONS_BOUNTY_POOL": true, "FOUNDER_CUSTODIAN_TREASURY": true,
	"UPSTREAM_SPEC_RIGHTS_POOL": true, "VERIFIER_AUDIT_POOL": true,
	"worker_builtin_0": true, "worker_builtin_1": true, "worker_builtin_2": true, "worker_builtin_3": true,
	"worker_builtin_4": true, "worker_builtin_5": true, "worker_builtin_6": true, "worker_builtin_7": true,
	"HUMAN_CONTINUITY_ENDOWMENT": true,
}

func startAccount(s string) bool { return startAccounts[s] }

func (h *history) prepare() {
	deduped, ok := dedupeRows(h.rows)
	if ok {
		h.rows = deduped
	}
	if !ok || !h.real || len(subjectsOf(h.rows)) != 1 {
		h.intact = false
		return
	}
	chain, linked := linkChain(h.rows)
	if !linked || !correctionsAllowed(chain) {
		h.intact = false
		return
	}
	h.chain = chain
	h.intact = true
}

func rowExpired(r Observation, now uint64) bool { return now >= r.Expires }

func allExpired(rows []Observation, now uint64) bool {
	if len(rows) == 0 {
		return false
	}
	for _, r := range rows {
		if !rowExpired(r, now) {
			return false
		}
	}
	return true
}

func hasFee(h *history) bool {
	if h.intact {
		return h.chain[len(h.chain)-1].Net != "0"
	}
	for _, r := range h.rows {
		if r.Net != "0" {
			return true
		}
	}
	return false
}

func classifyObservation(r Observation, now uint64) string {
	if rowExpired(r, now) {
		return "expired"
	}
	if r.Disputed || !r.Independent || r.Outcome == "censored" {
		return "unknown"
	}
	return r.Outcome
}

type payGraph struct {
	adj  map[string][]string
	comp map[string]int
	size map[int]int
}

func (g *payGraph) add(from, to string) {
	if g.adj == nil {
		g.adj = map[string][]string{}
	}
	g.adj[from] = append(g.adj[from], to)
	if _, ok := g.adj[to]; !ok {
		g.adj[to] = nil
	}
}

func (g *payGraph) pay(r Observation) {
	if r.Series != "KNC-GENESIS" || r.Funder == nil || r.Net == "0" {
		return
	}
	g.add(*r.Funder, r.Subject.Issuer)
}

func (g *payGraph) solve() {
	g.comp = map[string]int{}
	g.size = map[int]int{}
	if len(g.adj) == 0 {
		return
	}
	seen := map[string]bool{}
	order := []string{}
	type frame struct {
		name string
		i    int
	}
	for start := range g.adj {
		if seen[start] {
			continue
		}
		stack := []frame{{start, 0}}
		seen[start] = true
		for len(stack) > 0 {
			f := &stack[len(stack)-1]
			edges := g.adj[f.name]
			if f.i < len(edges) {
				next := edges[f.i]
				f.i++
				if !seen[next] {
					seen[next] = true
					stack = append(stack, frame{next, 0})
				}
				continue
			}
			order = append(order, f.name)
			stack = stack[:len(stack)-1]
		}
	}
	rev := map[string][]string{}
	for from, tos := range g.adj {
		if _, ok := rev[from]; !ok {
			rev[from] = nil
		}
		for _, to := range tos {
			rev[to] = append(rev[to], from)
		}
	}
	seen = map[string]bool{}
	id := 0
	for i := len(order) - 1; i >= 0; i-- {
		start := order[i]
		if seen[start] {
			continue
		}
		stack := []string{start}
		seen[start] = true
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			g.comp[n] = id
			g.size[id]++
			for _, m := range rev[n] {
				if !seen[m] {
					seen[m] = true
					stack = append(stack, m)
				}
			}
		}
		id++
	}
}

func (g *payGraph) circled(funder, issuer string) bool {
	if funder == issuer {
		return true
	}
	cf, okF := g.comp[funder]
	ci, okI := g.comp[issuer]
	return okF && okI && cf == ci && g.size[cf] > 1
}

func addCount(t *total, kind string) {
	switch kind {
	case "useful":
		t.useful++
	case "adverse":
		t.adverse++
	case "expired":
		t.expired++
	default:
		t.unknown++
	}
}

func Assess(raw []byte) ([]Assessment, error) {
	in, rows, err := parseAssessmentRows(raw)
	if err != nil {
		return nil, err
	}
	groups := map[histKey]*history{}
	order := []histKey{}
	subjects := map[FindingSubject]bool{}
	heldBy := map[string][]histKey{}
	for _, r := range rows {
		if !validObservation(r) {
			return nil, wire.Err("EVIDENCE_SCHEMA")
		}
		if r.Observer != in.Observer || r.Scope != in.Scope || r.Observed > in.Now {
			continue
		}
		k := histKey{observationUnit(r), r.Subject.Role}
		h := groups[k]
		if h == nil {
			h = &history{unit: k.unit, real: k.unit.real()}
			groups[k] = h
			order = append(order, k)
		}
		h.rows = append(h.rows, r)
		subjects[r.Subject] = true
	}
	for k, h := range groups {
		h.prepare()
		for _, r := range h.rows {
			if globalRevision(r.Revision) {
				heldBy[r.Revision] = append(heldBy[r.Revision], k)
			}
		}
	}
	for k, h := range groups {
		local := map[string]bool{}
		for _, r := range h.rows {
			local[r.Revision] = true
		}
		for _, r := range h.rows {
			if r.Corrects == nil {
				continue
			}
			name := *r.Corrects
			if !globalRevision(name) {
				if local[name] {
					continue
				}
				h.intact = false
				h.chain = nil
				continue
			}
			owners := heldBy[name]
			if len(owners) != 1 {
				h.intact = false
				h.chain = nil
				continue
			}
			if owners[0] != k {
				h.intact = false
				h.chain = nil
				groups[owners[0]].intact = false
				groups[owners[0]].chain = nil
			}
		}
	}
	fees := map[economicUnit]int{}
	blocked := map[economicUnit]bool{}
	parties := map[economicUnit]map[string]bool{}
	var pays payGraph
	for _, k := range order {
		h := groups[k]
		if !h.real {
			continue
		}
		if parties[h.unit] == nil {
			parties[h.unit] = map[string]bool{}
		}
		for _, r := range h.rows {
			parties[h.unit][r.Subject.Issuer] = true
		}
		if hasFee(h) {
			fees[h.unit]++
		}
		if !h.intact && !allExpired(h.rows, in.Now) {
			blocked[h.unit] = true
		}
		if h.intact {
			last := h.chain[len(h.chain)-1]
			if !rowExpired(last, in.Now) {
				pays.pay(last)
			}
			continue
		}
		if allExpired(h.rows, in.Now) {
			continue
		}
		for _, r := range h.rows {
			pays.pay(r)
		}
	}
	pays.solve()
	totals := map[FindingSubject]*total{}
	for s := range subjects {
		totals[s] = &total{funders: map[string]bool{}}
	}
	for _, k := range order {
		h := groups[k]
		if !h.intact {
			kind := "unknown"
			if allExpired(h.rows, in.Now) {
				kind = "expired"
			}
			for _, s := range subjectsOf(h.rows) {
				addCount(totals[s], kind)
			}
			continue
		}
		last := h.chain[len(h.chain)-1]
		kind := classifyObservation(last, in.Now)
		addCount(totals[last.Subject], kind)
		if kind != "useful" || !h.real || blocked[h.unit] || fees[h.unit] > 1 {
			continue
		}
		if h.unit.series != "KNC-GENESIS" || last.Funding != "independent_knc" || last.Funder == nil || !last.Final || last.PaymentDisputed || last.Mature > in.Now || last.Net == "0" {
			continue
		}
		if startAccount(*last.Funder) || startAccount(last.Subject.Issuer) || parties[h.unit][*last.Funder] || pays.circled(*last.Funder, last.Subject.Issuer) {
			continue
		}
		n, _ := new(big.Int).SetString(last.Net, 10)
		t := totals[last.Subject]
		t.net.Add(&t.net, n)
		t.funders[*last.Funder] = true
	}
	out := []Assessment{}
	for s, t := range totals {
		out = append(out, Assessment{Subject: s, Useful: t.useful, Adverse: t.adverse, Unknown: t.unknown,
			Expired: t.expired, Funders: len(t.funders), Net: t.net.String()})
	}
	slices.SortFunc(out, func(a, b Assessment) int {
		x, _ := wire.Canon(a.Subject)
		y, _ := wire.Canon(b.Subject)
		return bytes.Compare(x, y)
	})
	return out, nil
}
