// Command wwap-exam connects the frozen first Go implementation to the examination
// interface WWAA-IMPL-EXAM/0.1. It was written after the freeze by the examiner and
// adds no rule. What the library cannot express is answered with "unsupported".
//
// The library accepts one local signature text (base64url) and one list of pins. The
// suite signs with the same algorithm and writes the signature in hexadecimal. The
// adapter verifies that text first and changes only its encoding.
package main

import (
	"bufio"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/worldwideagent/wwaa/implementations/go/conformance"
	"github.com/worldwideagent/wwaa/implementations/go/discovery"
	"github.com/worldwideagent/wwaa/implementations/go/evidence"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
)

//go:embed vectors.json
var vectors []byte

type answer struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Value  any    `json:"value,omitzero"`
	Class  string `json:"class,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type problem struct{ status, class, reason string }

func (p problem) Error() string { return p.reason }

func unsupported(reason string) error { return problem{"unsupported", "", reason} }

// classed gives the reason codes of the library the words of the interface.
func classed(e error) error {
	if e == nil {
		return nil
	}
	if p, ok := e.(problem); ok {
		return p
	}
	code := e.Error()
	switch code {
	case "UNSUPPORTED_PROFILE":
		return problem{"refused", "UNSUPPORTED", code}
	case "NO_AUTHORITY", "BAD_SIGNATURE", "AMBIGUOUS_AUTHORITY":
		return problem{"refused", "UNAUTHENTIC", code}
	case "HISTORY_UNRESOLVED":
		return problem{"unresolved", "INCOMPLETE", code}
	case "REVISION_CONFLICT":
		return problem{"unresolved", "CONFLICT", code}
	}
	return problem{"refused", "MALFORMED", code}
}

type trusted struct {
	Issuer    string   `json:"issuer"`
	PublicKey string   `json:"public_key"`
	Roles     []string `json:"roles"`
	Audiences []string `json:"audiences"`
}
type trust []trusted

// key returns the listed key that verifies the message. One issuer can have several.
func (t trust) key(k wire.Key, message []byte, signature string) string {
	sig, e := hex.DecodeString(signature)
	if e != nil || signature != strings.ToLower(signature) {
		return ""
	}
	for _, x := range t {
		pub, e := hex.DecodeString(x.PublicKey)
		if e == nil && len(pub) == ed25519.PublicKeySize && x.Issuer == k.Issuer && slices.Contains(x.Roles, k.Role) &&
			slices.Contains(x.Audiences, k.Audience) && ed25519.Verify(pub, message, sig) {
			return x.PublicKey
		}
	}
	return ""
}

// Verify is the authentication profile EXAM-ED25519/0.1.
func (t trust) Verify(k wire.Key, message []byte, signature string) error {
	if t.key(k, message, signature) == "" {
		return wire.Err("BAD_SIGNATURE")
	}
	return nil
}
func (t trust) Current(wire.Offer, uint64) error { return nil }

type hexSeed []byte

func (s hexSeed) Sign(_ wire.Key, b []byte) (string, error) {
	return hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(s), b)), nil
}

// unsigned parses a body through the record parser of the library.
func unsigned(raw string) (wire.Record, error) {
	var m wire.Object
	if e := wire.Decode([]byte(raw), &m); e != nil {
		return wire.Record{}, e
	}
	if _, ok := m["signature"]; ok {
		return wire.Record{}, wire.Err("SCHEMA")
	}
	m["signature"] = wire.Raw(`"none"`)
	b, e := wire.Canon(m)
	if e != nil {
		return wire.Record{}, e
	}
	return wire.Parse(b)
}

func body(r wire.Record) map[string]any {
	kind := "withdrawal"
	if r.Offer != nil {
		kind = "offer"
	}
	return map[string]any{"kind": kind, "body": r.Body}
}

type step struct {
	Ingest  *string `json:"ingest"`
	Source  string  `json:"source"`
	Restart bool    `json:"restart"`
	Now     *uint64 `json:"now"`
}
type run struct {
	Now   uint64      `json:"now"`
	Trust trust       `json:"trust"`
	Steps []step      `json:"steps"`
	Query wire.Object `json:"query"`
}

const fence = "\x00"

func recode(raw, signature string) (string, error) {
	var m wire.Object
	if e := json.Unmarshal([]byte(raw), &m); e != nil {
		return "", e
	}
	m["signature"], _ = wire.Canon(signature)
	b, e := wire.Canon(m)
	return string(b), e
}

// play feeds the steps to a journal. It returns pins that the library accepts.
func (r *run) play() (*discovery.Journal, wire.Pins, error) {
	j, pins := new(discovery.Journal), wire.Pins{}
	for _, s := range r.Steps {
		switch {
		case s.Now != nil:
			r.Now = *s.Now
		case s.Restart:
			saved, e := j.Save()
			if e != nil {
				return nil, nil, e
			}
			if j, e = discovery.Restore(saved, pins); e != nil {
				return nil, nil, e
			}
		case s.Ingest != nil:
			rec, e := wire.Envelope([]byte(*s.Ingest))
			if e != nil || r.Trust.Verify(rec.Key, rec.Message(), rec.Signature) != nil {
				continue // Refused. This does not end the run.
			}
			sig, _ := hex.DecodeString(rec.Signature)
			text, e := recode(*s.Ingest, base64.RawURLEncoding.EncodeToString(sig))
			if e != nil {
				continue
			}
			known := slices.ContainsFunc(pins, func(p wire.Pin) bool { return p.Key == rec.Key && p.First == rec.Sequence })
			if !known {
				var at struct {
					Endpoint string `json:"endpoint"`
				}
				json.Unmarshal(rec.Body, &at)
				pub, _ := hex.DecodeString(r.Trust.key(rec.Key, rec.Message(), rec.Signature))
				pins = append(pins, wire.Pin{Key: rec.Key, Public: base64.RawURLEncoding.EncodeToString(pub),
					First: rec.Sequence, Last: rec.Sequence, End: wire.Max, Endpoint: at.Endpoint, Control: rec.Issuer, Active: true})
			}
			source := s.Source
			if source == "" {
				source = "unnamed"
			}
			j.Add(pins, source, r.Now, []byte(text))
		}
	}
	return j, pins, nil
}

func (r *run) export() (any, error) {
	j, _, e := r.play()
	if e != nil {
		return nil, e
	}
	saved, e := j.Save()
	if e != nil {
		return nil, e
	}
	var state struct {
		Events []struct {
			Signed string `json:"signed"`
		} `json:"events"`
	}
	if e := json.Unmarshal(saved, &state); e != nil {
		return nil, e
	}
	records := []string{}
	for _, v := range state.Events {
		rec, e := wire.Envelope([]byte(v.Signed))
		if e != nil {
			return nil, e
		}
		sig, _ := base64.RawURLEncoding.DecodeString(rec.Signature)
		text, e := recode(v.Signed, hex.EncodeToString(sig))
		if e != nil {
			return nil, e
		}
		records = append(records, text)
	}
	return map[string]any{"records": records}, nil
}

type query struct {
	Role, Capability, Audience, Effect, Terms, Proof, Release string
	AssetID                                                   string `json:"asset_id"`
	RailID                                                    string `json:"rail_id"`
	Operations                                                []string
	Settlers                                                  []string
	IncludeSponsored                                          bool `json:"include_sponsored"`
	Paid                                                      string
}

func (r *run) search() (any, error) {
	names := []string{"role", "capability", "audience", "effect", "terms", "proof", "release", "asset_id", "rail_id",
		"operations", "settlers", "include_sponsored", "paid"}
	for k := range r.Query {
		if !slices.Contains(names, k) {
			return nil, unsupported("the need of this program has no member for " + k)
		}
	}
	raw, _ := wire.Canon(r.Query)
	var q query
	if e := json.Unmarshal(raw, &q, json.MatchCaseInsensitiveNames(true)); e != nil {
		return nil, wire.Err("SCHEMA")
	}
	if q.Role != "service" {
		return nil, unsupported("this program searches for services only")
	}
	j, pins, e := r.play()
	if e != nil {
		return nil, e
	}
	seen := j.View(pins, r.Now)
	complete := !slices.ContainsFunc(seen.Issues, func(i discovery.Issue) bool {
		return !slices.Contains([]string{"WITHDRAWN", "EXPIRED", "STATUS_UNRESOLVED"}, i.Reason)
	})
	found := map[string]any{}
	for _, c := range seen.Candidates {
		o := c.Offer
		if o.Role != "service" || o.Capability != q.Capability || o.Audience != q.Audience {
			continue
		}
		if len(o.Rails) == 0 {
			if e := q.ask(j, pins, r.Now, o, nil, nil, found); e != nil {
				return nil, e
			}
			continue
		}
		for _, s := range seen.Candidates {
			if s.Offer.Role != "settlement" || s.Offer.Audience != q.Audience {
				continue
			}
			for _, rail := range o.Rails {
				if q.AssetID != "" && rail.Asset != q.AssetID || q.RailID != "" && rail.RailID != q.RailID {
					continue // The need of the library lists the accepted rails by name.
				}
				if e := q.ask(j, pins, r.Now, o, &s.Offer, &rail, found); e != nil {
					return nil, e
				}
			}
		}
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	list := []any{}
	for _, k := range keys {
		list = append(list, found[k])
	}
	return map[string]any{"candidates": list, "complete": complete}, nil
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ask builds one complete need for one pair. The library decides whether it matches.
func (q query) ask(j *discovery.Journal, pins wire.Pins, now uint64, o wire.Offer, bank *wire.Offer, rail *wire.Rail, found map[string]any) error {
	scope := evidence.Scope{Observer: "exam", Domain: "exam", Policy: "exam", Cohort: "exam", Use: "exam", Audience: q.Audience}
	need := discovery.Need{Scope: scope, Principal: "exam", Authority: "exam", Trial: true, MaxExposure: 1,
		AllowFree: q.Paid != "paid" && q.AssetID == "" && q.RailID == "" && len(q.Operations) == 0 && len(q.Settlers) == 0,
		Service: discovery.Criteria{Capability: q.Capability, Release: or(q.Release, o.Release), Terms: or(q.Terms, o.Terms),
			Proof: or(q.Proof, o.Proof), Effect: or(q.Effect, o.Effect), Transport: o.Transport}}
	var approvals []discovery.Approval
	approve := func(x wire.Offer, t wire.Tuple) error {
		s, e := evidence.Bind(x, t, x.Issuer)
		approvals = append(approvals, discovery.Approval{Subject: s, Scope: scope, Principal: "exam", Authority: "exam", Mapping: "exam", Until: wire.Max})
		return e
	}
	if bank == nil {
		if !need.AllowFree {
			return nil // A need without a free path and without rails is refused by the library.
		}
		if e := approve(o, wire.Tuple{}); e != nil {
			return e
		}
	} else {
		if q.Paid == "free" {
			return nil
		}
		ops := []string{"status", "reconcile"}
		for _, op := range q.Operations {
			if !slices.Contains(ops, op) {
				ops = append(ops, op)
			}
		}
		accepted := q.Settlers
		if len(accepted) == 0 {
			accepted = []string{bank.Issuer} // The caller names no operator, the library demands one.
		}
		need.Rails = []wire.Rail{{Tuple: rail.Tuple, Operations: ops, Allowed: accepted}}
		need.Settlement = []discovery.Criteria{{Capability: bank.Capability, Release: bank.Release, Terms: bank.Terms,
			Proof: bank.Proof, Effect: bank.Effect, Transport: bank.Transport}}
		if e := approve(o, rail.Tuple); e != nil {
			return e
		}
		if !slices.ContainsFunc(bank.Rails, func(x wire.Rail) bool { return x.Tuple == rail.Tuple }) {
			return nil
		}
		if e := approve(*bank, rail.Tuple); e != nil {
			return e
		}
	}
	got, e := discovery.Request{Need: need, Pins: pins, Approvals: approvals}.Search(j, now, discovery.Illustrative{})
	if e != nil {
		return e
	}
	for _, p := range got.Alternatives {
		if p.Sponsored && !q.IncludeSponsored {
			continue
		}
		a := p.Roles[0].Candidate.Offer
		entry := map[string]any{"issuer": a.Issuer, "sequence": a.Sequence, "release": a.Release,
			"settler": nil, "settler_sequence": nil, "rail": nil, "sponsored": p.Sponsored}
		if len(p.Roles) > 1 {
			b := p.Roles[1].Candidate.Offer
			entry["settler"], entry["settler_sequence"], entry["rail"] = b.Issuer, b.Sequence, p.Rail[0]
		}
		found[p.Reference] = entry
	}
	return nil
}

type subject struct {
	Issuer     string `json:"issuer"`
	Role       string `json:"role"`
	Capability string `json:"capability"`
	Release    string `json:"release"`
	Basis      string `json:"basis"`
}
type row struct {
	Subject                            subject
	Observer, Scope                    string
	Authority, Operation, Unit, Series string
	Revision                           string
	Corrects                           *string
	Observed, Mature, Expires          uint64
	Outcome                            string
	Independent, Disputed              bool
	PaymentDisputed                    bool `json:"payment_disputed"`
	Funding                            string
	Funder                             *string
	Net                                string
	Final                              bool
}

func (r row) work() evidence.Work {
	basis, _ := wire.Canon(r.Subject)
	outcome := map[string]string{"useful": "USEFUL", "adverse": "ADVERSE"}[r.Outcome]
	if outcome == "" {
		outcome = "UNKNOWN"
	}
	if r.Disputed {
		outcome = "DISPUTED"
	}
	return evidence.Work{Subject: evidence.Subject{Basis: wire.Ref(basis), Control: r.Subject.Issuer, Role: r.Subject.Role},
		Attribution: "exam", Grant: "exam", Release: r.Subject.Release, Source: "exam-observer", Predicate: "exam",
		Outcome: outcome, Used: true, Independent: r.Independent, Preserving: true, Complete: true}
}

func (r row) fee(unit evidence.Unit) (evidence.Fee, bool, error) {
	net, e := strconv.ParseUint(r.Net, 10, 64)
	if e != nil {
		return evidence.Fee{}, false, wire.Err("INTEGER")
	}
	f := evidence.Fee{Allocation: wire.Ref(fmt.Append(nil, unit, r.Subject.Role)), Source: "exam-observer", Asset: r.Series, Exponent: 6,
		Status: "FINAL", Gross: net, Floor: 1, Matures: r.Mature, Reconciled: true, Independent: true, Beneficiary: r.work().Subject}
	if r.Funder != nil {
		f.Group = *r.Funder
	}
	if !r.Final || r.PaymentDisputed {
		f.Status = "PENDING"
	}
	switch r.Funding {
	case "independent_knc":
		f.Qualified = net
	case "sponsored":
		f.Sponsored = net
	case "related":
		f.Related = net
	default:
		f.Excluded = net
	}
	return f, net > 0, nil
}

func assess(raw wire.Raw) (any, error) {
	var in struct {
		Observer, Scope string
		Now             uint64
		Rows            []row
	}
	if json.Unmarshal(raw, &in, json.MatchCaseInsensitiveNames(true)) != nil {
		return nil, wire.Err("SCHEMA")
	}
	type place struct{ unit, role, revision string }
	units := map[string]evidence.Unit{}
	depth := map[place]uint64{}
	latest := map[string]map[uint64][]row{} // unit, number, rows
	subjects := map[subject]evidence.Subject{}
	waiting := slices.DeleteFunc(in.Rows, func(r row) bool { return r.Observer != in.Observer || r.Scope != in.Scope })
	id := func(r row) string { return strings.Join([]string{r.Series, r.Authority, r.Operation, r.Unit}, fence) }
	for len(waiting) > 0 {
		var left []row
		for _, r := range waiting {
			n := uint64(1)
			if r.Corrects != nil {
				before, ok := depth[place{id(r), r.Subject.Role, *r.Corrects}]
				if !ok {
					left = append(left, r)
					continue
				}
				n = before + 1
			}
			u := id(r)
			depth[place{u, r.Subject.Role, r.Revision}] = n
			units[u] = evidence.Unit{Series: r.Series, Authority: r.Authority, Operation: r.Operation, Delivered: r.Unit}
			subjects[r.Subject] = r.work().Subject
			if latest[u] == nil {
				latest[u] = map[uint64][]row{}
			}
			latest[u][n] = append(latest[u][n], r)
		}
		if len(left) == len(waiting) {
			return nil, problem{"unresolved", "INCOMPLETE", "a row corrects a revision that is missing"}
		}
		waiting = left
	}
	history := evidence.History{Version: evidence.Version, AsOf: in.Now, ValidUntil: in.Now + 1, Complete: true,
		Scope: evidence.Scope{Observer: in.Observer, Domain: in.Scope, Policy: "exam", Cohort: "exam", Use: "exam", Audience: "exam"}}
	for u, numbers := range latest {
		current := map[string]row{} // role
		for n := uint64(1); n <= uint64(len(numbers)); n++ {
			versions := map[string]map[string]row{} // role, canonical row
			for _, r := range numbers[n] {
				b, _ := wire.Canon([]any{r.work(), r.Net, r.Funding, r.Funder, r.Final, r.PaymentDisputed, r.Observed, r.Mature, r.Expires})
				if versions[r.Subject.Role] == nil {
					versions[r.Subject.Role] = map[string]row{}
				}
				versions[r.Subject.Role][string(b)] = r
			}
			split := []map[string]row{{}}
			for role, vs := range versions {
				var next []map[string]row
				for _, base := range split {
					for _, v := range vs {
						m := map[string]row{}
						for k, x := range base {
							m[k] = x
						}
						m[role] = v
						next = append(next, m)
					}
				}
				split = next
			}
			for _, change := range split { // Several entries mean different rows with one number.
				merged := map[string]row{}
				for k, x := range current {
					merged[k] = x
				}
				for k, x := range change {
					merged[k] = x
				}
				rev, e := revision(units[u], n, merged)
				if e != nil {
					return nil, e
				}
				history.Revisions = append(history.Revisions, rev)
				if len(split) == 1 {
					current = merged
				}
			}
		}
	}
	slices.SortStableFunc(history.Revisions, func(a, b evidence.Revision) int { return int(a.Number) - int(b.Number) })
	report, e := history.Examine(in.Now)
	if e != nil {
		return nil, e
	}
	out := []any{}
	for s, bound := range subjects {
		score := report.Score(bound)
		net := uint64(0)
		for _, f := range report.Findings {
			if f.Work.Subject == bound && f.Payment == "SUPPORTED" && f.Asset == "KNC-GENESIS" {
				net += f.Qualified
			}
		}
		out = append(out, map[string]any{"subject": s, "useful": score.Useful, "adverse": score.Adverse, "unknown": score.Unknown,
			"expired": score.Expired, "funders": score.Groups, "net": strconv.FormatUint(net, 10)})
	}
	return out, nil
}

func revision(u evidence.Unit, n uint64, roles map[string]row) (evidence.Revision, error) {
	r := evidence.Revision{Unit: u, Number: n, BasisSource: "exam", Challenge: "exam"}
	names := make([]string, 0, len(roles))
	for k := range roles {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		x := roles[k]
		r.From, r.Until = x.Observed, x.Expires
		r.Work = append(r.Work, x.work())
		f, ok, e := x.fee(u)
		if e != nil {
			return r, e
		}
		if ok {
			r.Fees = append(r.Fees, f)
		}
	}
	return r, nil
}

func capabilities() any {
	return map[string]any{"schema": "WWAA-IMPL-CAPABILITIES/0.1",
		"implementation": map[string]any{"name": "wwap-go", "version": "first", "vendor": "WWAA", "language": "Go", "runtime": runtime.Version(),
			"source_available": true, "source_reference": "https://github.com/worldwideagent/wwaa"},
		"interface": "WWAA-IMPL-EXAM/0.1", "profiles": []string{wire.Profile}, "auth_profiles": []string{"EXAM-ED25519/0.1"},
		"operations":         []string{"canonical", "capabilities", "case.evaluate", "directory.export", "directory.run", "evidence.assess", "offer.check", "offer.sign", "offer.signing_input", "offer.verify"},
		"roles":              []string{"service", "adapter", "settlement"},
		"query_requirements": []string{"role", "capability", "audience", "effect", "terms", "proof", "release", "asset_id", "rail_id", "operations", "settlers", "include_sponsored", "paid"},
		"limits": []string{"Searches for the role service only.", "A need cannot name acceptable service issuers.",
			"The library knows one signature text. The adapter changes the encoding of the signature after it has verified it."}}
}

func do(op string, raw wire.Raw) (any, error) {
	var in struct {
		Raw       string      `json:"raw"`
		SecretKey string      `json:"secret_key"`
		Record    string      `json:"record"`
		Trust     trust       `json:"trust"`
		Slug      string      `json:"slug"`
		Facts     wire.Object `json:"facts"`
	}
	switch op {
	case "capabilities":
		return capabilities(), nil
	case "directory.run", "directory.export":
		var r run
		if json.Unmarshal(raw, &r) != nil {
			return nil, wire.Err("SCHEMA")
		}
		if op == "directory.export" {
			return r.export()
		}
		return r.search()
	case "evidence.assess":
		return assess(raw)
	}
	if json.Unmarshal(raw, &in) != nil {
		return nil, wire.Err("SCHEMA")
	}
	switch op {
	case "canonical":
		b, e := wire.Canon(wire.Raw(in.Raw))
		return map[string]any{"bytes": hex.EncodeToString(b)}, e
	case "offer.check":
		r, e := unsigned(in.Raw)
		if e != nil {
			return nil, e
		}
		return body(r), nil
	case "offer.signing_input":
		r, e := unsigned(in.Raw)
		if e != nil {
			return nil, e
		}
		return map[string]any{"bytes": hex.EncodeToString(r.Message())}, nil
	case "offer.sign":
		r, e := unsigned(in.Raw)
		if e != nil {
			return nil, e
		}
		seed, e := hex.DecodeString(in.SecretKey)
		if e != nil || len(seed) != ed25519.SeedSize {
			return nil, wire.Err("SEED")
		}
		var b any = wire.Withdrawal{Header: r.Header, Withdrawn: true}
		if r.Offer != nil {
			b = *r.Offer
		}
		signed, e := wire.Sign(b, hexSeed(seed))
		return map[string]any{"record": string(signed)}, e
	case "offer.verify":
		r, e := wire.Parse([]byte(in.Record))
		if e != nil {
			return nil, e
		}
		if e = in.Trust.Verify(r.Key, r.Message(), r.Signature); e != nil {
			return nil, e
		}
		return body(r), nil
	case "case.evaluate":
		var cases map[string]conformance.Case
		if json.Unmarshal(vectors, &cases) != nil {
			return nil, wire.Err("VECTORS")
		}
		c, ok := cases[in.Slug]
		if !ok {
			return nil, problem{"refused", "UNSUPPORTED", "unknown case"}
		}
		return map[string]any{"result": conformance.Evaluate(c, in.Facts).Result}, nil
	}
	return nil, unsupported("unknown operation")
}

func main() {
	in := bufio.NewReader(os.Stdin)
	for {
		line, e := in.ReadBytes('\n')
		if len(line) > 0 {
			var q struct {
				ID    string   `json:"id"`
				Op    string   `json:"op"`
				Input wire.Raw `json:"input"`
			}
			out := answer{Status: "refused", Class: "MALFORMED", Reason: "request"}
			if json.Unmarshal(line, &q) == nil {
				if len(q.Input) == 0 {
					q.Input = wire.Raw("{}")
				}
				value, failure := do(q.Op, q.Input)
				out = answer{ID: q.ID, Status: "ok", Value: value}
				if p, bad := classed(failure).(problem); bad {
					out = answer{ID: q.ID, Status: p.status, Class: p.class, Reason: p.reason}
				}
			}
			b, _ := json.Marshal(out, json.Deterministic(true))
			fmt.Println(string(b))
		}
		if e != nil {
			return
		}
	}
}
