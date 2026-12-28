package discovery

import (
	"bytes"
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"slices"
)

// AuthChange replaces the authentication profile in a Step.
// Construct it with ReplaceAuth so the caller explicitly states whether the
// new profile accepts any signature that the old profile did not accept.
type AuthChange struct {
	auth        wire.Auth
	keyAccepted bool
}

// ReplaceAuth returns a Step that replaces the authentication profile with a.
// Set keyAccepted to true whenever a accepts any signature that the previous
// authentication profile did not accept (a new key, a key accepted again, or a
// key with a wider scope). Doing so opens the first-row gap (all
// non-impossible answers are incomplete, and Export reports RefusedKey: true)
// until a complete SourcesRead begins after this step. Set keyAccepted to
// false only when the change only takes acceptance away or changes nothing.
func ReplaceAuth(a wire.Auth, keyAccepted bool) Step {
	return Step{Auth: &AuthChange{auth: a, keyAccepted: keyAccepted}}
}

type Step struct {
	Ingest     *string        `json:"ingest"`
	Source     string         `json:"source"`
	Restart    bool           `json:"restart"`
	Now        *uint64        `json:"now"`
	Auth       *AuthChange    `json:"-"`
	Handover   *PortableState `json:"-"`
	AllSources *[]string      `json:"-"`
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
	Exponent         *uint64  `json:"exponent"`
	ProofPolicy      string   `json:"proof_policy"`
	Finality         string   `json:"finality"`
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
	Records   []string  `json:"records"`
	Statement Statement `json:"statement,omitzero"`
}

func ParseQuery(raw []byte) (Query, error) {
	var q Query
	var names map[string]wire.Raw
	if e := wire.Decode(raw, &names); e != nil {
		return q, e
	}
	if names == nil {
		return q, wire.Err("QUERY")
	}
	if json.Unmarshal(raw, &q) != nil {
		return q, wire.Err("QUERY")
	}
	if !q.valid(names) {
		return Query{}, wire.Err("QUERY")
	}
	allowed := map[string]bool{}
	for _, name := range []string{"role", "capability", "audience", "effect", "terms", "proof", "release", "asset_id", "rail_id", "exponent", "proof_policy", "finality", "operations", "issuers", "settlers", "include_sponsored", "paid"} {
		allowed[name] = true
	}
	for name := range names {
		if !allowed[name] {
			return Query{}, wire.Err("UNSUPPORTED_REQUIREMENT")
		}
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
	for name, value := range map[string]string{
		"effect":       q.Effect,
		"terms":        q.Terms,
		"proof":        q.Proof,
		"release":      q.Release,
		"asset_id":     q.Asset,
		"rail_id":      q.Rail,
		"proof_policy": q.ProofPolicy,
		"finality":     q.Finality,
	} {
		if _, present := names[name]; present && !wire.IDs(value) {
			return false
		}
	}
	if _, present := names["effect"]; present && q.Effect != "observe" && q.Effect != "execute" && q.Effect != "settle" {
		return false
	}
	if q.Exponent != nil && *q.Exponent > 18 {
		return false
	}
	if _, present := names["paid"]; present && q.Paid != "free" && q.Paid != "paid" {
		return false
	}
	return wire.List(q.Operations) && wire.List(q.Issuers) && wire.List(q.Settlers)
}

func play(now uint64, steps []Step, a wire.Auth) (*Journal, uint64, wire.Auth, error) {
	if now > wire.Max || a == nil {
		return nil, now, a, wire.Err("RUN_INPUT")
	}
	j := new(Journal)
	for i, s := range steps {
		switch {
		case s.Handover != nil:
			if i != 0 {
				return nil, now, a, wire.Err("RUN_INPUT")
			}
			var e error
			j, e = ImportState(*s.Handover, a, now)
			if e != nil {
				return nil, now, a, e
			}
		case s.AllSources != nil:
			j.SourcesRead(func() bool {
				for _, rec := range *s.AllSources {
					_ = j.Add(a, "all_sources", now, []byte(rec))
				}
				return true
			})
		case s.Auth != nil:
			if s.Auth.auth == nil {
				return nil, now, a, wire.Err("RUN_INPUT")
			}
			a = s.Auth.auth
			if s.Auth.keyAccepted {
				j.NoteKeyAccepted()
			}
		case s.Now != nil:
			if *s.Now > wire.Max {
				return nil, now, a, wire.Err("RUN_INPUT")
			}
			now = *s.Now
		case s.Restart:
			saved, e := j.Save()
			if e != nil {
				return nil, now, a, e
			}
			j, e = Restore(saved, a)
			if e != nil {
				return nil, now, a, e
			}
		case s.Ingest != nil:
			source := s.Source
			if source == "" {
				source = "unnamed"
			}
			_ = j.Add(a, source, now, []byte(*s.Ingest))
		}
	}
	return j, now, a, nil
}

func ExportState(now uint64, steps []Step, a wire.Auth) (PortableState, error) {
	j, _, a, e := play(now, steps, a)
	if e != nil {
		return PortableState{}, e
	}
	return j.Export(a), nil
}

// Import replaces the journal's state with portable held records and statements
// from a predecessor, preserving any configured key cap.
func (j *Journal) Import(state PortableState, a wire.Auth, now uint64, statements ...Statement) error {
	if a == nil || now > wire.Max || !validStatement(state.Statement) {
		return wire.Err("RUN_INPUT")
	}
	for _, s := range statements {
		if !validStatement(s) {
			return wire.Err("RUN_INPUT")
		}
	}
	limit := j.maxKeys
	*j = Journal{maxKeys: limit}
	entries := make([]lostRecord, 0, len(state.Records))
	for _, record := range state.Records {
		raw := []byte(record)
		r, envelopeErr := wire.Envelope(raw)
		if envelopeErr != nil && envelopeErr.Error() != "RECORD_SIZE" {
			j.unreadable = true
			continue
		}
		entries = append(entries, lostRecord{"handover", now, r})
	}
	j.replayPredecessor(a, entries)
	j.NotePredecessor(state.Statement)
	for _, s := range statements {
		j.NotePredecessor(s)
	}
	return nil
}

// ImportState replays portable held records from a predecessor together with
// any handover statement carried in state or passed separately.
func ImportState(state PortableState, a wire.Auth, now uint64, statements ...Statement) (*Journal, error) {
	j := new(Journal)
	if err := j.Import(state, a, now, statements...); err != nil {
		return nil, err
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
	return (q.Asset == "" || q.Asset == t.Asset) &&
		(q.Rail == "" || q.Rail == t.RailID) &&
		(q.Exponent == nil || *q.Exponent == t.Exponent) &&
		(q.ProofPolicy == "" || q.ProofPolicy == t.ProofPolicy) &&
		(q.Finality == "" || q.Finality == t.Finality)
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
	return q.Paid == "paid" || q.Asset != "" || q.Rail != "" ||
		q.Exponent != nil || q.ProofPolicy != "" || q.Finality != "" ||
		len(q.Operations) != 0 || q.Settlers != nil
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

func noOfferCanMeet(q Query) bool {
	if q.Issuers != nil && len(q.Issuers) == 0 || q.Settlers != nil && len(q.Settlers) == 0 {
		return true
	}
	if q.Role == "settlement" && q.Paid == "free" {
		return true
	}
	return q.Paid == "free" && (q.Asset != "" || q.Rail != "" ||
		q.Exponent != nil || q.ProofPolicy != "" || q.Finality != "" ||
		len(q.Operations) > 0 || q.Settlers != nil)
}

// settlementCanHide checks only whether a usable offer meets the need and has
// a fitting rail that allows the settlement issuer. Contested or unusable
// settlement records are not inspected.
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
			if tupleNeed(q, rail.Tuple) && slices.Contains(rail.Allowed, bank.Issuer) {
				return true
			}
		}
	}
	return false
}

func keyCanHide(q Query, k wire.Key, snapshot Snapshot) bool {
	if k.Role == "settlement" && q.Role != "settlement" {
		return settlementCanHide(q, k, snapshot)
	}
	return relevant(q, k)
}

func completeness(j *Journal, snapshot Snapshot, q Query) bool {
	if noOfferCanMeet(q) {
		return true
	}
	if j.refusedAt > 0 || j.unreadable {
		return false
	}
	keys := map[string]wire.Key{}
	for k, h := range j.heads {
		for _, r := range h.records {
			keys[wire.Ref(r.Body)] = k
		}
	}
	for k := range j.floors {
		if j.heads[k] != nil {
			continue
		}
		raw, _ := wire.Canon(k)
		keys[wire.Ref(raw)] = k
		if keyCanHide(q, k, snapshot) {
			return false
		}
	}
	for _, issue := range snapshot.Issues {
		if issue.Reason == "EXPIRED" || issue.Reason == "WITHDRAWN" || issue.Reason == "ENDPOINT_POLICY" || issue.Reason == "UNAUTHENTIC" {
			continue
		}
		k, ok := keys[issue.Ref]
		if !ok {
			return false
		}
		if keyCanHide(q, k, snapshot) {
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
	j, now, a, e := play(now, steps, a)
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
