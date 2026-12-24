// Package discovery performs local, non-executing discovery decisions.
package discovery

import (
	"bytes"
	"cmp"
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"slices"
)

const StateVersion = "local-discovery/2"

type Event struct {
	Source string `json:"source"`
	Seen   uint64 `json:"seen"`
	Signed string `json:"signed"`
}
type state struct {
	Version string  `json:"version"`
	Events  []Event `json:"events"`
}
type head struct {
	r        wire.Record
	conflict bool
	sources  []string
	first    uint64
}
type Journal struct {
	log   []Event
	heads map[wire.Key]*head
}
type Candidate struct {
	Offer     wire.Offer `json:"offer"`
	Reference string     `json:"reference"`
	Sources   []string   `json:"sources"`
	Age       uint64     `json:"age"`
}
type Issue struct {
	Ref    string `json:"ref"`
	Reason string `json:"reason"`
}
type Snapshot struct {
	Candidates []Candidate `json:"candidates"`
	Issues     []Issue     `json:"issues"`
}

func (j *Journal) Add(a wire.Auth, source string, now uint64, b []byte) error {
	if a == nil || source == "" || now > wire.Max {
		return wire.Err("SOURCE_AUTH")
	}
	r, e := wire.Envelope(b)
	if e != nil {
		return e
	}
	if e = a.Verify(r.Key, r.Message(), r.Signature); e != nil {
		return e
	}
	if j.heads == nil {
		j.heads = map[wire.Key]*head{}
	}
	h := j.heads[r.Key]
	if h != nil && r.Sequence < h.r.Sequence {
		return wire.Err("STALE_SEQUENCE")
	}
	if h == nil || r.Sequence > h.r.Sequence {
		h = &head{r: r, first: now}
		j.heads[r.Key] = h
	} else if !bytes.Equal(h.r.Body, r.Body) {
		h.conflict = true
	}
	if !slices.Contains(h.sources, source) {
		h.sources = append(h.sources, source)
	}
	j.log = append(j.log, Event{source, now, string(b)})
	if h.conflict {
		return wire.Err("CONFLICT")
	}
	if _, e := wire.Parse(b); e != nil {
		return wire.Err("UNSUPPORTED_BODY")
	}
	return nil
}
func (j *Journal) Save() ([]byte, error) { return json.Marshal(state{StateVersion, j.log}) }
func Restore(b []byte, a wire.Auth) (*Journal, error) {
	var s state
	if wire.Exact(b, &s) != nil || s.Version != StateVersion {
		return nil, wire.Err("STATE_SCHEMA")
	}
	j := new(Journal)
	for _, v := range s.Events {
		e := j.Add(a, v.Source, v.Seen, []byte(v.Signed))
		if e != nil && e.Error() != "CONFLICT" && e.Error() != "UNSUPPORTED_BODY" {
			return nil, wire.Err("STATE_REPLAY")
		}
	}
	return j, nil
}
func (j *Journal) View(a wire.Auth, now uint64) Snapshot {
	var v Snapshot
	for _, h := range j.heads {
		ref := wire.Ref(h.r.Body)
		code := ""
		switch {
		case h.conflict:
			code = "CONFLICT"
		case now < h.first:
			code = "CLOCK"
		default:
			r, e := wire.Verify(h.r.Original, a, now)
			if e != nil {
				code = e.Error()
			} else if r.Offer == nil {
				code = "WITHDRAWN"
			} else {
				v.Candidates = append(v.Candidates, Candidate{*r.Offer, ref, slices.Clone(h.sources), now - h.first})
			}
		}
		if code != "" {
			v.Issues = append(v.Issues, Issue{ref, code})
		}
	}
	slices.SortFunc(v.Candidates, func(a, b Candidate) int { return cmp.Compare(a.Reference, b.Reference) })
	slices.SortFunc(v.Issues, func(a, b Issue) int { return cmp.Compare(a.Ref, b.Ref) })
	return v
}
