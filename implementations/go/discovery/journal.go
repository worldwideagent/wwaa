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
	Version           string  `json:"version"`
	Events            []Event `json:"events"`
	MissingCheckpoint bool    `json:"missing_checkpoint,omitempty"`
}
type head struct {
	records  []wire.Record
	conflict bool
	sources  []string
	first    uint64
}
type Journal struct {
	log               []Event
	heads             map[wire.Key]*head
	missingCheckpoint bool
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

func sameRecord(a, b wire.Record) bool {
	return bytes.Equal(a.Body, b.Body) && a.Signature == b.Signature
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
	if h != nil && r.Sequence < h.records[0].Sequence {
		return wire.Err("STALE_SEQUENCE")
	}
	if h == nil || r.Sequence > h.records[0].Sequence {
		h = &head{first: now}
		j.heads[r.Key] = h
	}
	duplicate := false
	for _, old := range h.records {
		if sameRecord(old, r) {
			duplicate = true
			break
		}
	}
	if !duplicate {
		h.records = append(h.records, r)
	}
	if !slices.Contains(h.sources, source) {
		h.sources = append(h.sources, source)
	}
	j.log = append(j.log, Event{source, now, string(b)})
	for _, old := range h.records {
		if !bytes.Equal(old.Body, r.Body) {
			h.conflict = true
			break
		}
	}
	if h.conflict {
		return wire.Err("CONFLICT")
	}
	if _, e := wire.Parse(b); e != nil {
		return wire.Err("UNSUPPORTED_BODY")
	}
	return nil
}
func (j *Journal) Save() ([]byte, error) {
	log := j.log
	if log == nil {
		log = []Event{}
	}
	return json.Marshal(state{Version: StateVersion, Events: log, MissingCheckpoint: j.missingCheckpoint})
}
func Restore(b []byte, a wire.Auth) (*Journal, error) {
	var s state
	if wire.Exact(b, &s) != nil || s.Version != StateVersion {
		return nil, wire.Err("STATE_SCHEMA")
	}
	j := &Journal{missingCheckpoint: s.MissingCheckpoint}
	for _, v := range s.Events {
		e := j.Add(a, v.Source, v.Seen, []byte(v.Signed))
		if e != nil && e.Error() != "CONFLICT" && e.Error() != "UNSUPPORTED_BODY" {
			return nil, wire.Err("STATE_REPLAY")
		}
	}
	return j, nil
}

// Portable returns every held body and accepted signature needed by a successor.
func (j *Journal) Portable() []string {
	out := []string{}
	for _, h := range j.heads {
		for _, r := range h.records {
			out = append(out, string(r.Original))
		}
	}
	slices.Sort(out)
	return out
}

func (j *Journal) View(a wire.Auth, now uint64) Snapshot {
	var v Snapshot
	for _, h := range j.heads {
		first := h.records[0]
		ref := wire.Ref(first.Body)
		code := ""
		found := false
		switch {
		case h.conflict:
			code = "CONFLICT"
		default:
			authenticated := false
			withdrawn := false
			unsupported := false
			var last error
			for _, signed := range h.records {
				if a == nil {
					last = wire.Err("AUTH_REQUIRED")
					continue
				}
				if e := a.Verify(signed.Key, signed.Message(), signed.Signature); e != nil {
					last = e
					continue
				}
				authenticated = true
				r, e := wire.Parse(signed.Original)
				if e != nil {
					unsupported = true
					last = e
					continue
				}
				if r.Offer == nil {
					withdrawn = true
					continue
				}
				if r.Offer.Expires <= now {
					last = wire.Err("EXPIRED")
					continue
				}
				if e = a.Current(*r.Offer, now); e != nil {
					last = e
					continue
				}
				age := uint64(0)
				if now >= h.first {
					age = now - h.first
				}
				v.Candidates = append(v.Candidates, Candidate{*r.Offer, ref, slices.Clone(h.sources), age})
				found = true
				break
			}
			switch {
			case !authenticated:
				if last != nil {
					code = last.Error()
				} else {
					code = "UNAUTHENTIC"
				}
			case unsupported:
				code = "UNSUPPORTED_BODY"
			case withdrawn:
				code = "WITHDRAWN"
			case last != nil:
				code = last.Error()
			default:
				code = "UNAUTHENTIC"
			}
		}
		if code != "" && !found {
			v.Issues = append(v.Issues, Issue{ref, code})
		}
	}
	slices.SortFunc(v.Candidates, func(a, b Candidate) int { return cmp.Compare(a.Reference, b.Reference) })
	slices.SortFunc(v.Issues, func(a, b Issue) int { return cmp.Compare(a.Ref, b.Ref) })
	return v
}
