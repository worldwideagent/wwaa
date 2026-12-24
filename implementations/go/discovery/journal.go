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
	RefusedKey          bool       `json:"refused_key,omitempty"`
	DroppedSignature    bool       `json:"dropped_signature,omitempty"`
	RefusedKeys         []wire.Key `json:"refused_keys,omitempty"`
	DroppedKeys         []wire.Key `json:"dropped_keys,omitempty"`
	MissingRetiredFloor bool       `json:"missing_retired_floor,omitempty"`
	UnrecognizedRecord  bool       `json:"unrecognized_record,omitempty"`
}

func (s Statement) Incomplete() bool {
	return s.RefusedKey || s.DroppedSignature || len(s.RefusedKeys) > 0 || len(s.DroppedKeys) > 0 || s.MissingRetiredFloor || s.UnrecognizedRecord
}

func validStatement(s Statement) bool {
	for _, k := range s.RefusedKeys {
		if !k.Valid() {
			return false
		}
	}
	for _, k := range s.DroppedKeys {
		if !k.Valid() {
			return false
		}
	}
	return true
}

func compareKey(a, b wire.Key) int {
	if d := cmp.Compare(a.Issuer, b.Issuer); d != 0 {
		return d
	}
	if d := cmp.Compare(a.Role, b.Role); d != 0 {
		return d
	}
	if d := cmp.Compare(a.Capability, b.Capability); d != 0 {
		return d
	}
	return cmp.Compare(a.Audience, b.Audience)
}

type state struct {
	Version     string     `json:"version"`
	Events      []Event    `json:"events"`
	Statement   Statement  `json:"statement,omitzero"`
	RefusedKeys []wire.Key `json:"refused_keys,omitempty"`
}
type head struct {
	records  []wire.Record
	conflict bool
	sources  []string
	first    uint64
	dropped  bool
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
	if h == nil || r.Sequence > h.records[0].Sequence {
		if h != nil {
			named := len(j.statement.DroppedKeys) > 0
			j.statement.DroppedKeys = slices.DeleteFunc(j.statement.DroppedKeys, func(k wire.Key) bool { return k == r.Key })
			if named && len(j.statement.DroppedKeys) == 0 {
				j.statement.DroppedSignature = false
			}
		}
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
	if !h.conflict {
		j.refusedKeys = slices.DeleteFunc(j.refusedKeys, func(k wire.Key) bool { return k == r.Key })
	}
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
	unscopedRefusal := j.statement.RefusedKey && len(j.statement.RefusedKeys) == 0 || s.RefusedKey && len(s.RefusedKeys) == 0
	unscopedDrop := j.statement.DroppedSignature && len(j.statement.DroppedKeys) == 0 || s.DroppedSignature && len(s.DroppedKeys) == 0
	j.statement.RefusedKey = j.statement.RefusedKey || s.RefusedKey || len(s.RefusedKeys) > 0
	j.statement.DroppedSignature = j.statement.DroppedSignature || s.DroppedSignature || len(s.DroppedKeys) > 0
	if unscopedRefusal {
		j.statement.RefusedKeys = nil
	} else {
		for _, k := range s.RefusedKeys {
			if !slices.Contains(j.statement.RefusedKeys, k) {
				j.statement.RefusedKeys = append(j.statement.RefusedKeys, k)
			}
		}
	}
	if unscopedDrop {
		j.statement.DroppedKeys = nil
	} else {
		for _, k := range s.DroppedKeys {
			if !slices.Contains(j.statement.DroppedKeys, k) {
				j.statement.DroppedKeys = append(j.statement.DroppedKeys, k)
			}
		}
	}
	j.statement.MissingRetiredFloor = j.statement.MissingRetiredFloor || s.MissingRetiredFloor
	j.statement.UnrecognizedRecord = j.statement.UnrecognizedRecord || s.UnrecognizedRecord
}

// SourcesRead clears refused-key and dropped-signature holds after sources are read again.
// A missing floor of a retired key or an unrecognized handed-over record remains incomplete.
func (j *Journal) SourcesRead() {
	j.statement.RefusedKey = false
	j.statement.DroppedSignature = false
	j.statement.RefusedKeys = nil
	j.statement.DroppedKeys = nil
	j.refusedKeys = nil
	for _, h := range j.heads {
		h.dropped = false
	}
}

// Statement returns the handover statement this journal must pass to a successor.
func (j *Journal) Statement() Statement {
	s := j.statement
	s.RefusedKeys = slices.Clone(s.RefusedKeys)
	s.DroppedKeys = slices.Clone(s.DroppedKeys)
	unscopedRefusal := s.RefusedKey && len(s.RefusedKeys) == 0
	unscopedDrop := s.DroppedSignature && len(s.DroppedKeys) == 0
	for _, k := range j.refusedKeys {
		s.RefusedKey = true
		if !unscopedRefusal && !slices.Contains(s.RefusedKeys, k) {
			s.RefusedKeys = append(s.RefusedKeys, k)
		}
	}
	for k, h := range j.heads {
		if h.dropped {
			s.DroppedSignature = true
			if !unscopedDrop && !slices.Contains(s.DroppedKeys, k) {
				s.DroppedKeys = append(s.DroppedKeys, k)
			}
		}
	}
	slices.SortFunc(s.RefusedKeys, compareKey)
	slices.SortFunc(s.DroppedKeys, compareKey)
	return s
}

func (j *Journal) exportStatement(a wire.Auth) Statement {
	s := j.statement
	s.RefusedKeys = slices.Clone(s.RefusedKeys)
	s.DroppedKeys = slices.Clone(s.DroppedKeys)
	unscopedRefusal := s.RefusedKey && len(s.RefusedKeys) == 0
	unscopedDrop := s.DroppedSignature && len(s.DroppedKeys) == 0
	addRefused := func(k wire.Key) {
		s.RefusedKey = true
		if !unscopedRefusal && !slices.Contains(s.RefusedKeys, k) {
			s.RefusedKeys = append(s.RefusedKeys, k)
		}
	}
	addDropped := func(k wire.Key) {
		s.DroppedSignature = true
		if !unscopedDrop && !slices.Contains(s.DroppedKeys, k) {
			s.DroppedKeys = append(s.DroppedKeys, k)
		}
	}
	for _, k := range j.refusedKeys {
		if h := j.heads[k]; h != nil && h.conflict && len(acceptedSignatures(a, h)) > 0 {
			continue
		}
		addRefused(k)
	}
	for k, h := range j.heads {
		if len(acceptedSignatures(a, h)) == 0 {
			addRefused(k)
		}
		if h.dropped {
			addDropped(k)
		}
	}
	slices.SortFunc(s.RefusedKeys, compareKey)
	slices.SortFunc(s.DroppedKeys, compareKey)
	return s
}

// Export returns held signed records together with any handover statement a
// successor needs in order not to treat lost keys or dropped signatures as complete.
func (j *Journal) Export(a wire.Auth) PortableState {
	return PortableState{
		Records:   j.Portable(a),
		Statement: j.exportStatement(a),
	}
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

type lostRecord struct {
	source string
	seen   uint64
	record wire.Record
}

func (j *Journal) applyLost(lost map[wire.Key][]lostRecord) {
	for k, records := range lost {
		maxSeq := uint64(0)
		for _, lr := range records {
			if lr.record.Sequence > maxSeq {
				maxSeq = lr.record.Sequence
			}
		}
		h := j.heads[k]
		if h == nil {
			if !slices.Contains(j.refusedKeys, k) {
				j.refusedKeys = append(j.refusedKeys, k)
			}
			continue
		}
		headSeq := h.records[0].Sequence
		if headSeq > maxSeq {
			continue
		}
		if headSeq < maxSeq {
			delete(j.heads, k)
			j.log = slices.DeleteFunc(j.log, func(e Event) bool {
				r, err := wire.Envelope([]byte(e.Signed))
				return (err == nil || err.Error() == "RECORD_SIZE") && r.Key == k && r.Sequence < maxSeq
			})
			if !slices.Contains(j.refusedKeys, k) {
				j.refusedKeys = append(j.refusedKeys, k)
			}
			continue
		}
		hasBody := func(body wire.Raw) bool {
			for _, old := range h.records {
				if bytes.Equal(old.Body, body) {
					return true
				}
			}
			return false
		}
		unacceptedOther := false
		for _, lr := range records {
			if lr.record.Sequence == headSeq && !hasBody(lr.record.Body) {
				unacceptedOther = true
				break
			}
		}
		if !unacceptedOther {
			continue
		}
		h.conflict = true
		for _, lr := range records {
			if lr.record.Sequence != headSeq || hasBody(lr.record.Body) {
				continue
			}
			h.records = append(h.records, lr.record)
			j.log = append(j.log, Event{lr.source, lr.seen, string(lr.record.Original)})
		}
		if !slices.Contains(j.refusedKeys, k) {
			j.refusedKeys = append(j.refusedKeys, k)
		}
	}
}

func Restore(b []byte, a wire.Auth) (*Journal, error) {
	var s state
	if a == nil || wire.Exact(b, &s) != nil || s.Version != StateVersion || !validStatement(s.Statement) {
		return nil, wire.Err("STATE_SCHEMA")
	}
	j := new(Journal)
	lost := map[wire.Key][]lostRecord{}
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
			lost[r.Key] = append(lost[r.Key], lostRecord{v.Source, v.Seen, r})
			continue
		}
		_ = j.Add(a, v.Source, v.Seen, raw)
	}
	j.applyLost(lost)
	j.NotePredecessor(s.Statement)
	for _, k := range s.RefusedKeys {
		if !k.Valid() {
			return nil, wire.Err("STATE_SCHEMA")
		}
		if (j.heads[k] == nil || j.heads[k].conflict) && !slices.Contains(j.refusedKeys, k) {
			j.refusedKeys = append(j.refusedKeys, k)
		}
	}
	return j, nil
}

// Portable returns held records: for each key the latest record with its
// accepted signatures, the conflicting bodies of a conflict, or one held
// record per distinct body when none of the held signatures is accepted any
// more so a successor does not lose the key silently.
func (j *Journal) Portable(a wire.Auth) []string {
	out := []string{}
	if a == nil {
		return out
	}
	for _, h := range j.heads {
		accepted := acceptedSignatures(a, h)
		if !h.conflict && len(accepted) > 0 {
			for _, r := range accepted {
				out = append(out, string(r.Original))
			}
			continue
		}
		bodies := map[string]bool{}
		for _, r := range accepted {
			out = append(out, string(r.Original))
			bodies[string(r.Body)] = true
		}
		for _, r := range h.records {
			body := string(r.Body)
			if !bodies[body] {
				out = append(out, string(r.Original))
				bodies[body] = true
			}
		}
	}
	slices.Sort(out)
	return out
}

func (j *Journal) refused(k wire.Key) bool {
	return slices.Contains(j.refusedKeys, k) || slices.Contains(j.statement.RefusedKeys, k)
}

func (j *Journal) signatureDropped(k wire.Key) bool {
	h := j.heads[k]
	return h != nil && h.dropped || slices.Contains(j.statement.DroppedKeys, k)
}

func acceptedSignatures(a wire.Auth, h *head) []wire.Record {
	accepted := []wire.Record{}
	if a == nil {
		return accepted
	}
	for _, r := range h.records {
		if a.Verify(r.Key, r.Message(), r.Signature) == nil {
			accepted = append(accepted, r)
		}
	}
	return accepted
}

func (j *Journal) View(a wire.Auth, now uint64) Snapshot {
	var v Snapshot
	addIssue := func(issue Issue) {
		if !slices.Contains(v.Issues, issue) {
			v.Issues = append(v.Issues, issue)
		}
	}
	for k, h := range j.heads {
		ref := wire.Ref(h.records[0].Body)
		accepted := acceptedSignatures(a, h)
		code := ""
		switch {
		case len(accepted) == 0:
			if j.signatureDropped(k) || j.refused(k) {
				code = "INCOMPLETE"
			} else {
				code = "UNAUTHENTIC"
			}
		case h.conflict:
			code = "CONFLICT"
		default:
			signed := accepted[0]
			ref = wire.Ref(signed.Body)
			r, e := wire.Parse(signed.Original)
			switch {
			case e != nil:
				code = "UNSUPPORTED_BODY"
			case r.Offer == nil:
				code = "WITHDRAWN"
			case r.Offer.Expires <= now:
				code = "EXPIRED"
			default:
				if e = a.Current(*r.Offer, now); e != nil {
					code = e.Error()
					break
				}
				age := uint64(0)
				if now >= h.first {
					age = now - h.first
				}
				v.Candidates = append(v.Candidates, Candidate{*r.Offer, ref, slices.Clone(h.sources), age})
			}
		}
		if code != "" {
			addIssue(Issue{ref, code})
		}
	}
	for _, k := range j.refusedKeys {
		raw, _ := wire.Canon(k)
		addIssue(Issue{Ref: wire.Ref(raw), Reason: "INCOMPLETE"})
	}
	for _, k := range j.statement.RefusedKeys {
		raw, _ := wire.Canon(k)
		addIssue(Issue{Ref: wire.Ref(raw), Reason: "INCOMPLETE"})
	}
	for _, k := range j.statement.DroppedKeys {
		if h := j.heads[k]; h == nil || len(acceptedSignatures(a, h)) == 0 {
			raw, _ := wire.Canon(k)
			addIssue(Issue{Ref: wire.Ref(raw), Reason: "INCOMPLETE"})
		}
	}
	if j.statement.RefusedKey && len(j.statement.RefusedKeys) == 0 || j.statement.DroppedSignature && len(j.statement.DroppedKeys) == 0 || j.statement.MissingRetiredFloor || j.statement.UnrecognizedRecord {
		addIssue(Issue{Ref: "predecessor", Reason: "INCOMPLETE"})
	}
	slices.SortFunc(v.Candidates, func(a, b Candidate) int { return cmp.Compare(a.Reference, b.Reference) })
	slices.SortFunc(v.Issues, func(a, b Issue) int {
		if d := cmp.Compare(a.Ref, b.Ref); d != 0 {
			return d
		}
		return cmp.Compare(a.Reason, b.Reason)
	})
	return v
}
