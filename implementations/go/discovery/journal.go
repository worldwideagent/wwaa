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
const keptSignatures = 8

type Event struct {
	Source string `json:"source"`
	Seen   uint64 `json:"seen"`
	Signed string `json:"signed"`
}

// Statement reports incomplete predecessor state on a handover.
type Statement struct {
	RefusedKey          bool `json:"refused_key,omitempty"`
	DroppedSignature    bool `json:"dropped_signature,omitempty"`
	MissingRetiredFloor bool `json:"missing_retired_floor,omitempty"`
	UnrecognizedRecord  bool `json:"unrecognized_record,omitempty"`
}

func (s Statement) Incomplete() bool {
	return s.RefusedKey || s.DroppedSignature || s.MissingRetiredFloor || s.UnrecognizedRecord
}

type state struct {
	Version     string     `json:"version"`
	Events      []Event    `json:"events"`
	Statement   Statement  `json:"statement,omitzero"`
	RefusedKeys []wire.Key `json:"refused_keys,omitempty"`
}
type head struct {
	records     []wire.Record
	conflict    bool
	sources     []string
	first       uint64
	dropped     bool
	needsReread bool
}
type Journal struct {
	log         []Event
	heads       map[wire.Key]*head
	statement   Statement
	refusedKeys []wire.Key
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

func retainSignature(a wire.Auth, h *head, r wire.Record) {
	for _, old := range h.records {
		if sameRecord(old, r) {
			return
		}
	}
	kept := 0
	for _, old := range h.records {
		if bytes.Equal(old.Body, r.Body) {
			kept++
		}
	}
	if kept < keptSignatures {
		h.records = append(h.records, r)
		return
	}
	for i, old := range h.records {
		if bytes.Equal(old.Body, r.Body) && a.Verify(old.Key, old.Message(), old.Signature) != nil {
			h.records[i] = r
			h.dropped = true
			return
		}
	}
	h.dropped = true
}

func (j *Journal) Add(a wire.Auth, source string, now uint64, b []byte) error {
	if a == nil || source == "" || now > wire.Max {
		return wire.Err("SOURCE_AUTH")
	}
	r, envelopeErr := wire.Envelope(b)
	if envelopeErr != nil && envelopeErr.Error() != "RECORD_SIZE" {
		return envelopeErr
	}
	if e := a.Verify(r.Key, r.Message(), r.Signature); e != nil {
		return e
	}
	if j.heads == nil {
		j.heads = map[wire.Key]*head{}
	}
	h := j.heads[r.Key]
	if h != nil && r.Sequence < h.records[0].Sequence {
		return wire.Err("STALE_SEQUENCE")
	}
	j.refusedKeys = slices.DeleteFunc(j.refusedKeys, func(k wire.Key) bool { return k == r.Key })
	if h == nil || r.Sequence > h.records[0].Sequence {
		h = &head{first: now}
		j.heads[r.Key] = h
	}
	retainSignature(a, h, r)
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
	h.needsReread = false
	if h.conflict {
		return wire.Err("CONFLICT")
	}
	if envelopeErr != nil {
		return envelopeErr
	}
	if _, e := wire.Parse(b); e != nil {
		return wire.Err("UNSUPPORTED_BODY")
	}
	return nil
}

// NotePredecessor records a predecessor's statement of incomplete handover state.
func (j *Journal) NotePredecessor(s Statement) {
	j.statement.RefusedKey = j.statement.RefusedKey || s.RefusedKey
	j.statement.DroppedSignature = j.statement.DroppedSignature || s.DroppedSignature
	j.statement.MissingRetiredFloor = j.statement.MissingRetiredFloor || s.MissingRetiredFloor
	j.statement.UnrecognizedRecord = j.statement.UnrecognizedRecord || s.UnrecognizedRecord
}

// SourcesRead clears refused-key and dropped-signature holds after sources are read again.
// A missing floor of a retired key or an unrecognized handed-over record remains incomplete.
func (j *Journal) SourcesRead() {
	j.statement.RefusedKey = false
	j.statement.DroppedSignature = false
	j.refusedKeys = nil
	for _, h := range j.heads {
		h.needsReread = false
	}
}

// Statement returns the handover statement this journal must pass to a successor.
func (j *Journal) Statement() Statement {
	s := j.statement
	if len(j.refusedKeys) > 0 {
		s.RefusedKey = true
	}
	for _, h := range j.heads {
		if h.dropped {
			s.DroppedSignature = true
			break
		}
	}
	return s
}

func (j *Journal) Save() ([]byte, error) {
	log := j.log
	if log == nil {
		log = []Event{}
	}
	return json.Marshal(state{
		Version:     StateVersion,
		Events:      log,
		Statement:   j.statement,
		RefusedKeys: slices.Clone(j.refusedKeys),
	})
}

func Restore(b []byte, a wire.Auth) (*Journal, error) {
	var s state
	if a == nil || wire.Exact(b, &s) != nil || s.Version != StateVersion {
		return nil, wire.Err("STATE_SCHEMA")
	}
	j := &Journal{statement: s.Statement}
	var lost []wire.Key
	for _, k := range s.RefusedKeys {
		if !k.Valid() {
			return nil, wire.Err("STATE_SCHEMA")
		}
		if !slices.Contains(lost, k) {
			lost = append(lost, k)
		}
	}
	for _, v := range s.Events {
		if v.Source == "" || v.Seen > wire.Max {
			return nil, wire.Err("STATE_REPLAY")
		}
		raw := []byte(v.Signed)
		r, envelopeErr := wire.Envelope(raw)
		if envelopeErr != nil && envelopeErr.Error() != "RECORD_SIZE" {
			return nil, wire.Err("STATE_REPLAY")
		}
		if a.Verify(r.Key, r.Message(), r.Signature) != nil {
			if !slices.Contains(lost, r.Key) {
				lost = append(lost, r.Key)
			}
			continue
		}
		_ = j.Add(a, v.Source, v.Seen, raw)
	}
	for _, k := range lost {
		if !slices.Contains(j.refusedKeys, k) {
			j.refusedKeys = append(j.refusedKeys, k)
		}
	}
	for k, h := range j.heads {
		if h.dropped || slices.Contains(lost, k) {
			h.needsReread = true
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
				if h.dropped {
					code = "INCOMPLETE"
				} else if last != nil {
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
		if h.needsReread {
			v.Issues = append(v.Issues, Issue{ref, "INCOMPLETE"})
		}
	}
	for _, k := range j.refusedKeys {
		if _, ok := j.heads[k]; !ok {
			raw, _ := wire.Canon(k)
			v.Issues = append(v.Issues, Issue{Ref: wire.Ref(raw), Reason: "INCOMPLETE"})
		}
	}
	if j.statement.Incomplete() {
		v.Issues = append(v.Issues, Issue{Ref: "predecessor", Reason: "INCOMPLETE"})
	}
	slices.SortFunc(v.Candidates, func(a, b Candidate) int { return cmp.Compare(a.Reference, b.Reference) })
	slices.SortFunc(v.Issues, func(a, b Issue) int { return cmp.Compare(a.Ref, b.Ref) })
	return v
}
