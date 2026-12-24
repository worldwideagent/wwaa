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

type KeySequence struct {
	Key      wire.Key `json:"key"`
	Sequence uint64   `json:"sequence"`
}

// Statement reports incomplete predecessor state on a handover.
type Statement struct {
	RefusedKey          bool          `json:"refused_key,omitempty"`
	DroppedSignature    bool          `json:"dropped_signature,omitempty"`
	RefusedKeys         []wire.Key    `json:"refused_keys,omitempty"`
	DroppedKeys         []wire.Key    `json:"dropped_keys,omitempty"`
	Dropped             []KeySequence `json:"dropped,omitempty"`
	Floors              []KeySequence `json:"floors,omitempty"`
	MissingRetiredFloor bool          `json:"missing_retired_floor,omitempty"`
	UnrecognizedRecord  bool          `json:"unrecognized_record,omitempty"`
}

func (s Statement) Incomplete() bool {
	return s.RefusedKey || s.DroppedSignature || len(s.RefusedKeys) > 0 || len(s.DroppedKeys) > 0 || len(s.Dropped) > 0 || len(s.Floors) > 0 || s.MissingRetiredFloor || s.UnrecognizedRecord
}

func validKeySeqs(ks []KeySequence) bool {
	for _, x := range ks {
		if !x.Key.Valid() || x.Sequence == 0 || x.Sequence > wire.Max {
			return false
		}
	}
	return true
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
	return validKeySeqs(s.Dropped) && validKeySeqs(s.Floors)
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

func compareKeySeq(a, b KeySequence) int {
	if d := compareKey(a.Key, b.Key); d != 0 {
		return d
	}
	return cmp.Compare(a.Sequence, b.Sequence)
}

func upsertKeySeq(list []KeySequence, item KeySequence) []KeySequence {
	for i, existing := range list {
		if existing.Key == item.Key {
			if item.Sequence > existing.Sequence {
				list[i].Sequence = item.Sequence
			}
			return list
		}
	}
	return append(list, item)
}

type state struct {
	Version     string        `json:"version"`
	Events      []Event       `json:"events"`
	Statement   Statement     `json:"statement,omitzero"`
	RefusedKeys []wire.Key    `json:"refused_keys,omitempty"`
	Dropped     []KeySequence `json:"dropped,omitempty"`
	Floors      []KeySequence `json:"floors,omitempty"`
}
type head struct {
	records        []wire.Record
	conflict       bool
	sources        []string
	first          uint64
	dropped        bool
	unacceptedHold bool
}
type Journal struct {
	log         []Event
	heads       map[wire.Key]*head
	floors      map[wire.Key]uint64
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

func retainSignature(a wire.Auth, h *head, r wire.Record) (kept bool, replaced *wire.Record) {
	for _, old := range h.records {
		if sameRecord(old, r) {
			return false, nil
		}
	}
	count := 0
	for _, old := range h.records {
		if bytes.Equal(old.Body, r.Body) {
			count++
		}
	}
	if count < keptSignatures {
		h.records = append(h.records, r)
		return true, nil
	}
	for i, old := range h.records {
		if bytes.Equal(old.Body, r.Body) && a.Verify(old.Key, old.Message(), old.Signature) != nil {
			prev := h.records[i]
			h.records[i] = r
			return true, &prev
		}
	}
	h.dropped = true
	return false, nil
}

func (j *Journal) pruneKeyEvents(k wire.Key) {
	j.log = slices.DeleteFunc(j.log, func(e Event) bool {
		r, err := wire.Envelope([]byte(e.Signed))
		return (err == nil || err.Error() == "RECORD_SIZE") && r.Key == k
	})
}

func (j *Journal) replaceLogRecord(k wire.Key, old wire.Record, ev Event, first uint64) {
	removed := false
	j.log = slices.DeleteFunc(j.log, func(e Event) bool {
		r, err := wire.Envelope([]byte(e.Signed))
		if (err == nil || err.Error() == "RECORD_SIZE") && r.Key == k && sameRecord(r, old) {
			removed = true
			return true
		}
		return false
	})
	j.log = append(j.log, ev)
	if removed {
		hasEarlier := false
		for i := range j.log {
			r, err := wire.Envelope([]byte(j.log[i].Signed))
			if (err == nil || err.Error() == "RECORD_SIZE") && r.Key == k {
				if j.log[i].Seen <= first {
					hasEarlier = true
					break
				}
			}
		}
		if !hasEarlier {
			for i := range j.log {
				r, err := wire.Envelope([]byte(j.log[i].Signed))
				if (err == nil || err.Error() == "RECORD_SIZE") && r.Key == k {
					j.log[i].Seen = first
					break
				}
			}
		}
	}
}

func cleanStatement(s Statement) Statement {
	if len(s.RefusedKeys) == 0 {
		s.RefusedKeys = nil
	} else {
		s.RefusedKeys = slices.Clone(s.RefusedKeys)
		slices.SortFunc(s.RefusedKeys, compareKey)
	}
	if len(s.DroppedKeys) == 0 {
		s.DroppedKeys = nil
	} else {
		s.DroppedKeys = slices.Clone(s.DroppedKeys)
		slices.SortFunc(s.DroppedKeys, compareKey)
	}
	if len(s.Dropped) == 0 {
		s.Dropped = nil
	} else {
		s.Dropped = slices.Clone(s.Dropped)
		slices.SortFunc(s.Dropped, compareKeySeq)
	}
	if len(s.Floors) == 0 {
		s.Floors = nil
	} else {
		s.Floors = slices.Clone(s.Floors)
		slices.SortFunc(s.Floors, compareKeySeq)
	}
	return s
}

func (j *Journal) clearDroppedForKey(k wire.Key, seq uint64, hadHead bool) {
	hadNamed := len(j.statement.DroppedKeys) > 0 || len(j.statement.Dropped) > 0
	j.statement.Dropped = slices.DeleteFunc(j.statement.Dropped, func(ds KeySequence) bool {
		return ds.Key == k && seq > ds.Sequence
	})
	if len(j.statement.Dropped) == 0 {
		j.statement.Dropped = nil
	}
	stillDropped := slices.ContainsFunc(j.statement.Dropped, func(ds KeySequence) bool { return ds.Key == k })
	if hadHead || !stillDropped {
		j.statement.DroppedKeys = slices.DeleteFunc(j.statement.DroppedKeys, func(existing wire.Key) bool { return existing == k })
		if len(j.statement.DroppedKeys) == 0 {
			j.statement.DroppedKeys = nil
		}
	}
	if hadNamed && len(j.statement.DroppedKeys) == 0 && len(j.statement.Dropped) == 0 {
		j.statement.DroppedSignature = false
	}
}

func (j *Journal) setFloor(k wire.Key, seq uint64) {
	if h := j.heads[k]; h != nil {
		if h.records[0].Sequence >= seq {
			return
		}
		delete(j.heads, k)
		j.pruneKeyEvents(k)
	}
	if j.floors == nil {
		j.floors = map[wire.Key]uint64{}
	}
	if seq > j.floors[k] {
		j.floors[k] = seq
	}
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
	if floor := j.floors[r.Key]; floor > 0 && r.Sequence < floor {
		return wire.Err("STALE_SEQUENCE")
	}
	h := j.heads[r.Key]
	if h != nil && r.Sequence < h.records[0].Sequence {
		return wire.Err("STALE_SEQUENCE")
	}
	if h == nil || r.Sequence > h.records[0].Sequence {
		hadHead := h != nil
		if hadHead {
			j.pruneKeyEvents(r.Key)
		}
		j.clearDroppedForKey(r.Key, r.Sequence, hadHead)
		delete(j.floors, r.Key)
		h = &head{first: now}
		j.heads[r.Key] = h
	}
	kept, replaced := retainSignature(a, h, r)
	newSource := !slices.Contains(h.sources, source)
	if newSource {
		h.sources = append(h.sources, source)
	}
	if replaced != nil {
		j.replaceLogRecord(r.Key, *replaced, Event{source, now, string(b)}, h.first)
	} else if kept {
		j.log = append(j.log, Event{source, now, string(b)})
	} else if newSource {
		signed := string(b)
		if !slices.ContainsFunc(h.records, func(old wire.Record) bool { return sameRecord(old, r) }) {
			signed = string(h.records[0].Original)
		}
		j.log = append(j.log, Event{source, now, signed})
	}
	for _, old := range h.records {
		if !bytes.Equal(old.Body, r.Body) {
			h.conflict = true
			break
		}
	}
	if !h.conflict {
		h.unacceptedHold = false
		j.refusedKeys = slices.DeleteFunc(j.refusedKeys, func(k wire.Key) bool { return k == r.Key })
		if len(j.refusedKeys) == 0 {
			j.refusedKeys = nil
		}
		hadNamedRefused := len(j.statement.RefusedKeys) > 0
		j.statement.RefusedKeys = slices.DeleteFunc(j.statement.RefusedKeys, func(k wire.Key) bool { return k == r.Key })
		if len(j.statement.RefusedKeys) == 0 {
			j.statement.RefusedKeys = nil
		}
		if hadNamedRefused && len(j.statement.RefusedKeys) == 0 {
			j.statement.RefusedKey = false
		}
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
	unscopedDrop := j.statement.DroppedSignature && len(j.statement.DroppedKeys) == 0 && len(j.statement.Dropped) == 0 ||
		s.DroppedSignature && len(s.DroppedKeys) == 0 && len(s.Dropped) == 0
	j.statement.RefusedKey = j.statement.RefusedKey || s.RefusedKey || len(s.RefusedKeys) > 0
	j.statement.DroppedSignature = j.statement.DroppedSignature || s.DroppedSignature || len(s.DroppedKeys) > 0 || len(s.Dropped) > 0
	if unscopedRefusal {
		j.statement.RefusedKey = true
		j.statement.RefusedKeys = nil
	} else {
		for _, k := range s.RefusedKeys {
			if h := j.heads[k]; h != nil && !h.conflict && !h.unacceptedHold {
				continue
			}
			if !slices.Contains(j.statement.RefusedKeys, k) {
				j.statement.RefusedKeys = append(j.statement.RefusedKeys, k)
			}
		}
		j.statement.RefusedKey = len(j.statement.RefusedKeys) > 0
	}
	for _, fl := range s.Floors {
		if h := j.heads[fl.Key]; h == nil || h.records[0].Sequence < fl.Sequence {
			j.setFloor(fl.Key, fl.Sequence)
		}
	}
	if unscopedDrop {
		j.statement.DroppedKeys = nil
		j.statement.Dropped = nil
	} else {
		for _, k := range s.DroppedKeys {
			if slices.ContainsFunc(s.Dropped, func(ds KeySequence) bool { return ds.Key == k }) {
				continue
			}
			if !slices.Contains(j.statement.DroppedKeys, k) {
				j.statement.DroppedKeys = append(j.statement.DroppedKeys, k)
			}
		}
		for _, ds := range s.Dropped {
			if h := j.heads[ds.Key]; h != nil {
				if h.records[0].Sequence > ds.Sequence {
					continue
				}
				if h.records[0].Sequence == ds.Sequence {
					h.dropped = true
					continue
				}
			}
			j.setFloor(ds.Key, ds.Sequence)
			j.statement.Dropped = upsertKeySeq(j.statement.Dropped, ds)
			if !slices.Contains(j.statement.DroppedKeys, ds.Key) {
				j.statement.DroppedKeys = append(j.statement.DroppedKeys, ds.Key)
			}
		}
		j.statement.DroppedSignature = len(j.statement.DroppedKeys) > 0 || len(j.statement.Dropped) > 0
	}
	j.statement.MissingRetiredFloor = j.statement.MissingRetiredFloor || s.MissingRetiredFloor
	j.statement.UnrecognizedRecord = j.statement.UnrecognizedRecord || s.UnrecognizedRecord
}

// SourcesRead clears refused-key, dropped-signature, and unaccepted-record holds
// after sources are read again. Held records, floors whose records are missing
// (which stay gaps until a record at or above the floor arrives), conflicts, a
// missing retired-key floor, and an unrecognized handed-over record remain.
func (j *Journal) SourcesRead() {
	j.statement.RefusedKey = false
	j.statement.DroppedSignature = false
	j.statement.RefusedKeys = nil
	j.statement.DroppedKeys = nil
	j.statement.Dropped = nil
	j.refusedKeys = nil
	for _, h := range j.heads {
		h.dropped = false
		h.unacceptedHold = false
	}
}

// Statement returns the handover statement this journal must pass to a successor.
func (j *Journal) Statement() Statement {
	s := j.statement
	s.RefusedKeys = slices.Clone(s.RefusedKeys)
	s.DroppedKeys = slices.Clone(s.DroppedKeys)
	s.Dropped = slices.Clone(s.Dropped)
	s.Floors = slices.Clone(s.Floors)
	unscopedRefusal := s.RefusedKey && len(s.RefusedKeys) == 0
	unscopedDrop := s.DroppedSignature && len(s.DroppedKeys) == 0 && len(s.Dropped) == 0
	addRefused := func(k wire.Key) {
		s.RefusedKey = true
		if !unscopedRefusal && !slices.Contains(s.RefusedKeys, k) {
			s.RefusedKeys = append(s.RefusedKeys, k)
		}
	}
	addDropped := func(k wire.Key, seq uint64) {
		s.DroppedSignature = true
		if !unscopedDrop {
			if !slices.Contains(s.DroppedKeys, k) {
				s.DroppedKeys = append(s.DroppedKeys, k)
			}
			if seq > 0 {
				s.Dropped = upsertKeySeq(s.Dropped, KeySequence{Key: k, Sequence: seq})
			}
		}
	}
	for _, k := range j.refusedKeys {
		addRefused(k)
	}
	for k, h := range j.heads {
		if h.unacceptedHold {
			addRefused(k)
		}
		if h.dropped {
			addDropped(k, h.records[0].Sequence)
		}
	}
	for k, seq := range j.floors {
		if j.heads[k] == nil {
			s.Floors = upsertKeySeq(s.Floors, KeySequence{Key: k, Sequence: seq})
		}
	}
	return cleanStatement(s)
}

func (j *Journal) exportStatement(a wire.Auth) Statement {
	s := j.statement
	s.RefusedKeys = slices.Clone(s.RefusedKeys)
	s.DroppedKeys = slices.Clone(s.DroppedKeys)
	s.Dropped = slices.Clone(s.Dropped)
	s.Floors = slices.Clone(s.Floors)
	unscopedRefusal := s.RefusedKey && len(s.RefusedKeys) == 0
	unscopedDrop := s.DroppedSignature && len(s.DroppedKeys) == 0 && len(s.Dropped) == 0
	addRefused := func(k wire.Key) {
		s.RefusedKey = true
		if !unscopedRefusal && !slices.Contains(s.RefusedKeys, k) {
			s.RefusedKeys = append(s.RefusedKeys, k)
		}
	}
	addDropped := func(k wire.Key, seq uint64) {
		s.DroppedSignature = true
		if !unscopedDrop {
			if !slices.Contains(s.DroppedKeys, k) {
				s.DroppedKeys = append(s.DroppedKeys, k)
			}
			if seq > 0 {
				s.Dropped = upsertKeySeq(s.Dropped, KeySequence{Key: k, Sequence: seq})
			}
		}
	}
	if !unscopedRefusal && len(s.RefusedKeys) > 0 {
		s.RefusedKeys = slices.DeleteFunc(s.RefusedKeys, func(k wire.Key) bool {
			h := j.heads[k]
			return h != nil && !h.conflict && len(acceptedSignatures(a, h)) > 0
		})
		if len(s.RefusedKeys) == 0 {
			s.RefusedKey = false
		}
	}
	for _, k := range j.refusedKeys {
		if h := j.heads[k]; h != nil && !h.conflict && len(acceptedSignatures(a, h)) > 0 {
			continue
		}
		addRefused(k)
	}
	for k, h := range j.heads {
		if len(acceptedSignatures(a, h)) == 0 {
			addRefused(k)
		}
		if h.dropped {
			addDropped(k, h.records[0].Sequence)
		}
	}
	for k, seq := range j.floors {
		if j.heads[k] == nil {
			s.Floors = upsertKeySeq(s.Floors, KeySequence{Key: k, Sequence: seq})
		}
	}
	return cleanStatement(s)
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
	var dropped []KeySequence
	for k, h := range j.heads {
		if h.dropped {
			dropped = append(dropped, KeySequence{Key: k, Sequence: h.records[0].Sequence})
		}
	}
	slices.SortFunc(dropped, compareKeySeq)
	var floors []KeySequence
	for k, seq := range j.floors {
		if j.heads[k] == nil {
			floors = append(floors, KeySequence{Key: k, Sequence: seq})
		}
	}
	slices.SortFunc(floors, compareKeySeq)
	stmt := cleanStatement(j.statement)
	var refused []wire.Key
	if len(j.refusedKeys) > 0 {
		refused = slices.Clone(j.refusedKeys)
		slices.SortFunc(refused, compareKey)
	}
	return json.Marshal(state{
		Version:     StateVersion,
		Events:      log,
		Statement:   stmt,
		RefusedKeys: refused,
		Dropped:     dropped,
		Floors:      floors,
	})
}

type lostRecord struct {
	source string
	seen   uint64
	record wire.Record
}

func (j *Journal) replayPredecessor(a wire.Auth, entries []lostRecord) {
	if j.heads == nil {
		j.heads = map[wire.Key]*head{}
	}
	byKey := map[wire.Key][]lostRecord{}
	keyOrder := []wire.Key{}
	for _, lr := range entries {
		k := lr.record.Key
		if _, ok := byKey[k]; !ok {
			keyOrder = append(keyOrder, k)
		}
		byKey[k] = append(byKey[k], lr)
	}
	for _, k := range keyOrder {
		all := byKey[k]
		maxSeq := uint64(0)
		for _, lr := range all {
			if lr.record.Sequence > maxSeq {
				maxSeq = lr.record.Sequence
			}
		}
		if floor := j.floors[k]; floor > maxSeq {
			continue
		}
		delete(j.floors, k)
		atMax := []lostRecord{}
		for _, lr := range all {
			if lr.record.Sequence == maxSeq {
				atMax = append(atMax, lr)
			}
		}
		first := atMax[0].seen
		sources := []string{}
		bodyOrder := []string{}
		byBody := map[string][]lostRecord{}
		for _, lr := range atMax {
			if lr.seen < first {
				first = lr.seen
			}
			if !slices.Contains(sources, lr.source) {
				sources = append(sources, lr.source)
			}
			bk := string(lr.record.Body)
			if _, ok := byBody[bk]; !ok {
				bodyOrder = append(bodyOrder, bk)
			}
			byBody[bk] = append(byBody[bk], lr)
		}
		h := &head{
			conflict: len(bodyOrder) > 1,
			sources:  sources,
			first:    first,
		}
		loggedSources := map[string]bool{}
		loggedFirst := false
		for _, bk := range bodyOrder {
			group := byBody[bk]
			seenSig := map[string]bool{}
			accepted := []lostRecord{}
			unaccepted := []lostRecord{}
			for _, lr := range group {
				if seenSig[lr.record.Signature] {
					continue
				}
				seenSig[lr.record.Signature] = true
				if a.Verify(lr.record.Key, lr.record.Message(), lr.record.Signature) == nil {
					accepted = append(accepted, lr)
				} else {
					unaccepted = append(unaccepted, lr)
				}
			}
			ordered := append(accepted, unaccepted...)
			if len(ordered) > keptSignatures {
				h.dropped = true
				ordered = ordered[:keptSignatures]
			}
			for _, lr := range ordered {
				h.records = append(h.records, lr.record)
				seen := lr.seen
				if !loggedFirst {
					seen = first
					loggedFirst = true
				}
				j.log = append(j.log, Event{lr.source, seen, string(lr.record.Original)})
				loggedSources[lr.source] = true
			}
		}
		for _, src := range sources {
			if !loggedSources[src] {
				j.log = append(j.log, Event{src, first, string(h.records[0].Original)})
				loggedSources[src] = true
			}
		}
		if !h.conflict && len(acceptedSignatures(a, h)) == 0 {
			h.unacceptedHold = true
		}
		j.heads[k] = h
	}
}

func Restore(b []byte, a wire.Auth) (*Journal, error) {
	var s state
	if a == nil || wire.Exact(b, &s) != nil || s.Version != StateVersion || !validStatement(s.Statement) || !validKeySeqs(s.Dropped) || !validKeySeqs(s.Floors) {
		return nil, wire.Err("STATE_SCHEMA")
	}
	j := new(Journal)
	for _, fl := range s.Floors {
		j.setFloor(fl.Key, fl.Sequence)
	}
	entries := make([]lostRecord, 0, len(s.Events))
	for _, v := range s.Events {
		if v.Source == "" || v.Seen > wire.Max {
			return nil, wire.Err("STATE_REPLAY")
		}
		raw := []byte(v.Signed)
		r, envelopeErr := wire.Envelope(raw)
		if envelopeErr != nil && envelopeErr.Error() != "RECORD_SIZE" {
			return nil, wire.Err("STATE_REPLAY")
		}
		entries = append(entries, lostRecord{v.Source, v.Seen, r})
	}
	j.replayPredecessor(a, entries)
	for _, ds := range s.Dropped {
		if h := j.heads[ds.Key]; h != nil {
			if h.records[0].Sequence == ds.Sequence {
				h.dropped = true
			} else if h.records[0].Sequence < ds.Sequence {
				j.setFloor(ds.Key, ds.Sequence)
				j.NotePredecessor(Statement{DroppedSignature: true, Dropped: []KeySequence{ds}})
			}
		} else {
			j.setFloor(ds.Key, ds.Sequence)
			j.NotePredecessor(Statement{DroppedSignature: true, Dropped: []KeySequence{ds}})
		}
	}
	j.NotePredecessor(s.Statement)
	for _, k := range s.RefusedKeys {
		if !k.Valid() {
			return nil, wire.Err("STATE_SCHEMA")
		}
		if (j.heads[k] == nil || j.heads[k].conflict || j.heads[k].unacceptedHold) && !slices.Contains(j.refusedKeys, k) {
			j.refusedKeys = append(j.refusedKeys, k)
		}
	}
	return j, nil
}

// Portable returns all held signed records: for each key the latest record
// with every signature that the reader kept, including signatures that are no
// longer accepted, or all kept records of the conflicting bodies.
func (j *Journal) Portable(a wire.Auth) []string {
	out := []string{}
	if a == nil {
		return out
	}
	for _, h := range j.heads {
		for _, r := range h.records {
			out = append(out, string(r.Original))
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
	if h != nil && h.dropped {
		return true
	}
	if slices.Contains(j.statement.DroppedKeys, k) {
		return true
	}
	return slices.ContainsFunc(j.statement.Dropped, func(ds KeySequence) bool { return ds.Key == k })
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
		case h.conflict:
			code = "CONFLICT"
		case len(accepted) == 0:
			if h.unacceptedHold || j.signatureDropped(k) || j.refused(k) {
				code = "INCOMPLETE"
			} else {
				code = "UNAUTHENTIC"
			}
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
		if h := j.heads[k]; h != nil && !h.conflict && len(acceptedSignatures(a, h)) > 0 {
			continue
		}
		raw, _ := wire.Canon(k)
		addIssue(Issue{Ref: wire.Ref(raw), Reason: "INCOMPLETE"})
	}
	for _, k := range j.statement.RefusedKeys {
		if h := j.heads[k]; h != nil && !h.conflict && len(acceptedSignatures(a, h)) > 0 {
			continue
		}
		raw, _ := wire.Canon(k)
		addIssue(Issue{Ref: wire.Ref(raw), Reason: "INCOMPLETE"})
	}
	for _, k := range j.statement.DroppedKeys {
		if h := j.heads[k]; h == nil || len(acceptedSignatures(a, h)) == 0 {
			raw, _ := wire.Canon(k)
			addIssue(Issue{Ref: wire.Ref(raw), Reason: "INCOMPLETE"})
		}
	}
	for _, ds := range j.statement.Dropped {
		if h := j.heads[ds.Key]; h == nil || len(acceptedSignatures(a, h)) == 0 {
			raw, _ := wire.Canon(ds.Key)
			addIssue(Issue{Ref: wire.Ref(raw), Reason: "INCOMPLETE"})
		}
	}
	for k := range j.floors {
		if j.heads[k] == nil {
			raw, _ := wire.Canon(k)
			addIssue(Issue{Ref: wire.Ref(raw), Reason: "INCOMPLETE"})
		}
	}
	if j.statement.RefusedKey && len(j.statement.RefusedKeys) == 0 ||
		j.statement.DroppedSignature && len(j.statement.DroppedKeys) == 0 && len(j.statement.Dropped) == 0 ||
		j.statement.MissingRetiredFloor || j.statement.UnrecognizedRecord {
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
