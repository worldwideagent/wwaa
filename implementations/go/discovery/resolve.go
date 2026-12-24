package discovery

import (
	"bytes"
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"slices"
)

type Step struct {
	Ingest  *string `json:"ingest"`
	Source  string  `json:"source"`
	Restart bool    `json:"restart"`
	Now     *uint64 `json:"now"`
}

type Query struct {
	Role             string   `json:"role"`
	Capability       string   `json:"capability"`
	Audience         string   `json:"audience"`
	Effect           string   `json:"effect"`
	Terms            string   `json:"terms"`
	Proof            string   `json:"proof"`
	Release          string   `json:"release"`
	Asset            string   `json:"asset_id"`
	Rail             string   `json:"rail_id"`
	Operations       []string `json:"operations"`
	Issuers          []string `json:"issuers"`
	Settlers         []string `json:"settlers"`
	IncludeSponsored bool     `json:"include_sponsored"`
	Paid             string   `json:"paid"`
}

type Match struct {
	Issuer          string      `json:"issuer"`
	Sequence        uint64      `json:"sequence"`
	Release         string      `json:"release"`
	Settler         *string     `json:"settler"`
	SettlerSequence *uint64     `json:"settler_sequence"`
	Rail            *wire.Tuple `json:"rail"`
	Sponsored       bool        `json:"sponsored"`
}
type Matches struct {
	Candidates []Match `json:"candidates"`
	Complete   bool    `json:"complete"`
}
type PortableState struct {
	Records []string `json:"records"`
}

func ParseQuery(raw []byte) (Query, error) {
	var q Query
	var names map[string]wire.Raw
	if e := wire.Decode(raw, &names); e != nil {
		return q, e
	}
	if json.Unmarshal(raw, &names) != nil {
		return q, wire.Err("QUERY")
	}
	allowed := map[string]bool{}
	for _, name := range []string{"role", "capability", "audience", "effect", "terms", "proof", "release", "asset_id", "rail_id", "operations", "issuers", "settlers", "include_sponsored", "paid"} {
		allowed[name] = true
	}
	for name := range names {
		if !allowed[name] {
			return q, wire.Err("UNSUPPORTED_REQUIREMENT")
		}
	}
	if json.Unmarshal(raw, &q, json.RejectUnknownMembers(true)) != nil {
		return q, wire.Err("QUERY")
	}
	if !q.valid(names) {
		return Query{}, wire.Err("QUERY")
	}
	return q, nil
}

func (q Query) valid(names map[string]wire.Raw) bool {
	_, role := names["role"]
	_, capability := names["capability"]
	_, audience := names["audience"]
	if !role || !capability || !audience || !(wire.Key{Issuer: "query", Role: q.Role, Capability: q.Capability, Audience: q.Audience}.Valid()) {
		return false
	}
	for name, value := range map[string]string{"effect": q.Effect, "terms": q.Terms, "proof": q.Proof, "release": q.Release, "asset_id": q.Asset, "rail_id": q.Rail} {
		if _, present := names[name]; present && !wire.IDs(value) {
			return false
		}
	}
	if _, present := names["paid"]; present && q.Paid != "free" && q.Paid != "paid" {
		return false
	}
	return wire.List(q.Operations) && wire.List(q.Issuers) && wire.List(q.Settlers)
}

func play(now uint64, steps []Step, a wire.Auth) (*Journal, uint64, error) {
	if now > wire.Max || a == nil {
		return nil, now, wire.Err("RUN_INPUT")
	}
	j := new(Journal)
	for _, s := range steps {
		switch {
		case s.Now != nil:
			if *s.Now > wire.Max {
				return nil, now, wire.Err("RUN_INPUT")
			}
			now = *s.Now
		case s.Restart:
			saved, e := j.Save()
			if e != nil {
				return nil, now, e
			}
			j, e = Restore(saved, a)
			if e != nil {
				return nil, now, e
			}
		case s.Ingest != nil:
			source := s.Source
			if source == "" {
				source = "unnamed"
			}
			_ = j.Add(a, source, now, []byte(*s.Ingest))
		}
	}
	return j, now, nil
}

func ExportState(now uint64, steps []Step, a wire.Auth) (PortableState, error) {
	j, _, e := play(now, steps, a)
	if e != nil {
		return PortableState{}, e
	}
	return PortableState{Records: j.Portable()}, nil
}

// ImportState replays portable held records from a predecessor.
// A readable record that this reader cannot authenticate marks its key refused
// until an authentic record for that key arrives from a source. An
// unrecognizable record marks the handed-over state incomplete. When every
// record is authentic and no incomplete statement is given, answers stay complete.
func ImportState(state PortableState, a wire.Auth, now uint64, statements ...Statement) (*Journal, error) {
	if a == nil || now > wire.Max {
		return nil, wire.Err("RUN_INPUT")
	}
	j := new(Journal)
	var lost []wire.Key
	for _, record := range state.Records {
		raw := []byte(record)
		r, envelopeErr := wire.Envelope(raw)
		if envelopeErr != nil && envelopeErr.Error() != "RECORD_SIZE" {
			j.statement.UnrecognizedRecord = true
			continue
		}
		if a.Verify(r.Key, r.Message(), r.Signature) != nil {
			if !slices.Contains(lost, r.Key) {
				lost = append(lost, r.Key)
			}
			continue
		}
		_ = j.Add(a, "handover", now, raw)
	}
	for _, k := range lost {
		if !slices.Contains(j.refusedKeys, k) {
			j.refusedKeys = append(j.refusedKeys, k)
		}
	}
	for k, h := range j.heads {
		if slices.Contains(lost, k) {
			h.needsReread = true
		}
	}
	for _, s := range statements {
		j.NotePredecessor(s)
	}
	return j, nil
}

func accepted(list []string, s string) bool {
	return list == nil || slices.Contains(list, s)
}

func fields(q Query, o wire.Offer) bool {
	return o.Role == q.Role && o.Capability == q.Capability && o.Audience == q.Audience && accepted(q.Issuers, o.Issuer) &&
		(q.Effect == "" || q.Effect == o.Effect) && (q.Terms == "" || q.Terms == o.Terms) &&
		(q.Proof == "" || q.Proof == o.Proof) && (q.Release == "" || q.Release == o.Release)
}
func tupleNeed(q Query, t wire.Tuple) bool {
	return (q.Asset == "" || q.Asset == t.Asset) && (q.Rail == "" || q.Rail == t.RailID)
}
func operations(required []string, available []string) bool {
	for _, op := range required {
		if !slices.Contains(available, op) {
			return false
		}
	}
	return true
}
func freeExcluded(q Query) bool {
	return q.Paid == "paid" || q.Asset != "" || q.Rail != "" || len(q.Operations) != 0 || q.Settlers != nil
}

func relevant(q Query, k wire.Key) bool {
	if k.Audience != q.Audience || !accepted(q.Issuers, k.Issuer) && (k.Role != "settlement" || q.Role == "settlement") {
		return false
	}
	if q.Role == "settlement" {
		return k.Role == "settlement" && k.Capability == q.Capability && accepted(q.Settlers, k.Issuer)
	}
	if k.Role == "settlement" {
		return q.Paid != "free" && accepted(q.Settlers, k.Issuer)
	}
	return k.Role == q.Role && k.Capability == q.Capability
}

func offerMeets(q Query, o wire.Offer) bool {
	if !fields(q, o) || o.Role != q.Role {
		return false
	}
	return q.IncludeSponsored || !o.Sponsored
}

// settlementCanHide reports whether this settlement issuer could still join a usable offer for a service or adapter need.
func settlementCanHide(q Query, bank wire.Key, snapshot Snapshot) bool {
	if q.Paid == "free" || bank.Audience != q.Audience || !accepted(q.Settlers, bank.Issuer) {
		return false
	}
	for _, c := range snapshot.Candidates {
		o := c.Offer
		if !offerMeets(q, o) {
			continue
		}
		for _, rail := range o.Rails {
			if tupleNeed(q, rail.Tuple) && operations(q.Operations, rail.Operations) && slices.Contains(rail.Allowed, bank.Issuer) {
				return true
			}
		}
	}
	return false
}

func completeness(j *Journal, snapshot Snapshot, q Query) bool {
	if j.statement.Incomplete() {
		return false
	}
	keys := map[string]wire.Key{}
	for k, h := range j.heads {
		keys[wire.Ref(h.records[0].Body)] = k
	}
	for _, k := range j.refusedKeys {
		raw, _ := wire.Canon(k)
		keys[wire.Ref(raw)] = k
		if k.Role == "settlement" && q.Role != "settlement" {
			if settlementCanHide(q, k, snapshot) {
				return false
			}
			continue
		}
		if relevant(q, k) {
			return false
		}
	}
	for _, issue := range snapshot.Issues {
		if issue.Reason == "EXPIRED" || issue.Reason == "WITHDRAWN" || issue.Reason == "ENDPOINT_POLICY" {
			continue
		}
		k, ok := keys[issue.Ref]
		if !ok {
			return false
		}
		if k.Role == "settlement" && q.Role != "settlement" {
			if settlementCanHide(q, k, snapshot) {
				return false
			}
			continue
		}
		if relevant(q, k) {
			return false
		}
	}
	return true
}

func Resolve(now uint64, steps []Step, rawQuery []byte, a wire.Auth) (Matches, error) {
	q, e := ParseQuery(rawQuery)
	if e != nil {
		return Matches{}, e
	}
	j, now, e := play(now, steps, a)
	if e != nil {
		return Matches{}, e
	}
	return resolve(j, now, q, a), nil
}

// ResolveJournal searches an existing journal without reading new sources.
func ResolveJournal(j *Journal, now uint64, rawQuery []byte, a wire.Auth) (Matches, error) {
	if j == nil {
		return Matches{}, wire.Err("RUN_INPUT")
	}
	q, err := ParseQuery(rawQuery)
	if err != nil {
		return Matches{}, err
	}
	return resolve(j, now, q, a), nil
}

func resolve(j *Journal, now uint64, q Query, a wire.Auth) Matches {
	snapshot := j.View(a, now)
	out := Matches{Candidates: []Match{}, Complete: completeness(j, snapshot, q)}
	for _, c := range snapshot.Candidates {
		o := c.Offer
		if !fields(q, o) {
			continue
		}
		if o.Role == "settlement" {
			if q.Paid == "free" || !accepted(q.Settlers, o.Issuer) {
				continue
			}
			for _, rail := range o.Rails {
				if tupleNeed(q, rail.Tuple) && operations(q.Operations, rail.Operations) {
					t := rail.Tuple
					out.Candidates = append(out.Candidates, Match{Issuer: o.Issuer, Sequence: o.Sequence, Release: o.Release, Rail: &t, Sponsored: o.Sponsored})
				}
			}
			continue
		}
		if len(o.Rails) == 0 {
			if !freeExcluded(q) {
				out.Candidates = append(out.Candidates, Match{Issuer: o.Issuer, Sequence: o.Sequence, Release: o.Release, Sponsored: o.Sponsored})
			}
			continue
		}
		if q.Paid == "free" {
			continue
		}
		for _, rail := range o.Rails {
			if !tupleNeed(q, rail.Tuple) {
				continue
			}
			for _, other := range snapshot.Candidates {
				bank := other.Offer
				if bank.Role != "settlement" || bank.Audience != q.Audience || !accepted(q.Settlers, bank.Issuer) || !slices.Contains(rail.Allowed, bank.Issuer) {
					continue
				}
				for _, joined := range bank.Rails {
					if joined.Tuple != rail.Tuple || !operations(rail.Operations, joined.Operations) || !operations(q.Operations, joined.Operations) {
						continue
					}
					t := rail.Tuple
					issuer, sequence := bank.Issuer, bank.Sequence
					out.Candidates = append(out.Candidates, Match{Issuer: o.Issuer, Sequence: o.Sequence, Release: o.Release,
						Settler: &issuer, SettlerSequence: &sequence, Rail: &t, Sponsored: o.Sponsored || bank.Sponsored})
				}
			}
		}
	}
	filtered := out.Candidates[:0]
	for _, m := range out.Candidates {
		if q.IncludeSponsored || !m.Sponsored {
			filtered = append(filtered, m)
		}
	}
	out.Candidates = filtered
	slices.SortFunc(out.Candidates, func(a, b Match) int {
		x, _ := wire.Canon(a)
		y, _ := wire.Canon(b)
		return bytes.Compare(x, y)
	})
	return out
}
