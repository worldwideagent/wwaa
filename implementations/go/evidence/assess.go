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
type chainKey struct {
	unit    economicUnit
	subject FindingSubject
}
type total struct {
	useful, adverse, unknown, expired int
	funders                           map[string]bool
	net                               big.Int
}

func observationUnit(r Observation) economicUnit {
	return economicUnit{r.Series, r.Authority, r.Operation, r.Unit}
}

func validateAssessmentJSON(raw []byte) error {
	var top map[string]wire.Raw
	if json.Unmarshal(raw, &top) != nil {
		return wire.Err("EVIDENCE_SCHEMA")
	}
	for _, name := range []string{"observer", "scope", "now", "rows"} {
		v, ok := top[name]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return wire.Err("EVIDENCE_SCHEMA")
		}
	}
	var rows []wire.Raw
	if json.Unmarshal(top["rows"], &rows) != nil {
		return wire.Err("EVIDENCE_SCHEMA")
	}
	required := []string{"subject", "observer", "scope", "authority", "operation", "unit", "series", "revision", "corrects", "observed", "mature", "expires", "outcome", "independent", "disputed", "payment_disputed", "funding", "funder", "net", "final"}
	for _, rawRow := range rows {
		var row map[string]wire.Raw
		if json.Unmarshal(rawRow, &row) != nil {
			return wire.Err("EVIDENCE_SCHEMA")
		}
		for _, name := range required {
			v, ok := row[name]
			if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) && name != "corrects" && name != "funder" {
				return wire.Err("EVIDENCE_SCHEMA")
			}
		}
		var subject map[string]wire.Raw
		if json.Unmarshal(row["subject"], &subject) != nil {
			return wire.Err("EVIDENCE_SCHEMA")
		}
		for _, name := range []string{"issuer", "role", "capability", "release", "basis"} {
			v, ok := subject[name]
			if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
				return wire.Err("EVIDENCE_SCHEMA")
			}
		}
	}
	return nil
}

func validObservation(r Observation) bool {
	s := r.Subject
	if !wire.IDs(s.Issuer, s.Capability, s.Release, s.Basis, r.Observer, r.Scope, r.Revision) || (s.Role != "service" && s.Role != "adapter" && s.Role != "settlement") {
		return false
	}
	if r.Corrects != nil && !wire.IDs(*r.Corrects) || r.Funder != nil && !wire.IDs(*r.Funder) {
		return false
	}
	if r.Outcome != "useful" && r.Outcome != "adverse" && r.Outcome != "unknown" {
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

func uniqueRows(rows []Observation) ([]Observation, bool) {
	seen := map[string]Observation{}
	for _, r := range rows {
		b, _ := wire.Canon(r)
		key := r.Revision + "\x00" + string(b)
		seen[key] = r
	}
	byRevision := map[string]Observation{}
	for _, r := range seen {
		b, _ := wire.Canon(r)
		if old, ok := byRevision[r.Revision]; ok {
			previous, _ := wire.Canon(old)
			if !bytes.Equal(previous, b) {
				return nil, false
			}
			continue
		}
		byRevision[r.Revision] = r
	}
	out := make([]Observation, 0, len(byRevision))
	for _, r := range byRevision {
		out = append(out, r)
	}
	return out, true
}

func latestRevision(rows []Observation) (Observation, bool) {
	rows, ok := uniqueRows(rows)
	if !ok || len(rows) == 0 {
		return Observation{}, false
	}
	byName := map[string]Observation{}
	children := map[string][]string{}
	roots := []string{}
	for _, r := range rows {
		byName[r.Revision] = r
	}
	for _, r := range rows {
		if r.Corrects == nil {
			roots = append(roots, r.Revision)
			continue
		}
		if _, ok := byName[*r.Corrects]; !ok || *r.Corrects == r.Revision {
			return Observation{}, false
		}
		children[*r.Corrects] = append(children[*r.Corrects], r.Revision)
	}
	if len(roots) != 1 {
		return Observation{}, false
	}
	visited := map[string]bool{}
	current := roots[0]
	var latest Observation
	for {
		if visited[current] {
			return Observation{}, false
		}
		visited[current] = true
		latest = byName[current]
		next := children[current]
		if len(next) == 0 {
			break
		}
		if len(next) != 1 {
			return Observation{}, false
		}
		current = next[0]
	}
	return latest, len(visited) == len(rows)
}

func classifyObservation(r Observation, now uint64) string {
	if now >= r.Expires {
		return "expired"
	}
	if now < r.Observed || r.Disputed || !r.Independent {
		return "unknown"
	}
	return r.Outcome
}

func Assess(raw []byte) ([]Assessment, error) {
	if _, e := wire.Canonical(raw); e != nil {
		return nil, e
	}
	if e := validateAssessmentJSON(raw); e != nil {
		return nil, e
	}
	var in assessmentInput
	if json.Unmarshal(raw, &in, json.RejectUnknownMembers(true)) != nil || !wire.IDs(in.Observer, in.Scope) || in.Now > wire.Max {
		return nil, wire.Err("EVIDENCE_SCHEMA")
	}
	groups := map[chainKey][]Observation{}
	subjects := map[FindingSubject]bool{}
	owners := map[string][]chainKey{}
	for _, r := range in.Rows {
		if !validObservation(r) {
			return nil, wire.Err("EVIDENCE_SCHEMA")
		}
		if r.Observer != in.Observer || r.Scope != in.Scope {
			continue
		}
		k := chainKey{observationUnit(r), r.Subject}
		groups[k] = append(groups[k], r)
		subjects[r.Subject] = true
		owners[r.Revision] = append(owners[r.Revision], k)
	}
	broken := map[chainKey]bool{}
	for k, rows := range groups {
		_, ok := latestRevision(rows)
		u := k.unit
		broken[k] = !ok || !wire.IDs(u.series, u.authority, u.operation, u.delivered)
	}
	for k, rows := range groups {
		for _, r := range rows {
			if r.Corrects == nil {
				continue
			}
			found := false
			for _, own := range groups[k] {
				if own.Revision == *r.Corrects {
					found = true
					break
				}
			}
			if !found {
				for _, other := range owners[*r.Corrects] {
					if other != k {
						broken[k], broken[other] = true, true
					}
				}
			}
		}
	}
	latest := map[chainKey]Observation{}
	multipleFees := map[economicUnit]bool{}
	for k, rows := range groups {
		if broken[k] {
			continue
		}
		r, _ := latestRevision(rows)
		latest[k] = r
		if r.Net != "0" {
			seen := 0
			for other := range latest {
				if other != k && other.unit == k.unit && latest[other].Net != "0" {
					seen++
				}
			}
			if seen > 0 {
				multipleFees[k.unit] = true
			}
		}
	}
	totals := map[FindingSubject]*total{}
	for s := range subjects {
		totals[s] = &total{funders: map[string]bool{}}
	}
	for k := range groups {
		t := totals[k.subject]
		if broken[k] {
			t.unknown++
			continue
		}
		r := latest[k]
		switch classifyObservation(r, in.Now) {
		case "useful":
			t.useful++
		case "adverse":
			t.adverse++
			continue
		case "expired":
			t.expired++
			continue
		default:
			t.unknown++
			continue
		}
		if k.unit.series != "KNC-GENESIS" || multipleFees[k.unit] || r.Funding != "independent_knc" || r.Funder == nil || !r.Final || r.PaymentDisputed || r.Mature > in.Now || r.Net == "0" {
			continue
		}
		n, _ := new(big.Int).SetString(r.Net, 10)
		t.net.Add(&t.net, n)
		t.funders[*r.Funder] = true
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
