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

// Statement reports what the held records alone do not show on a handover:
// a refused key or a signing key accepted later (RefusedKey), dropped
// signatures with their sequence, known sequences without their records
// (floors), and an unreadable handed-over record.
type Statement struct {
	RefusedKey         bool          `json:"refused_key,omitzero"`
	Dropped            []KeySequence `json:"dropped,omitzero"`
	Floors             []KeySequence `json:"floors,omitzero"`
	UnrecognizedRecord bool          `json:"unrecognized_record,omitzero"`
}

func (s Statement) Incomplete() bool {
	return s.RefusedKey || len(s.Dropped) > 0 || len(s.Floors) > 0 || s.UnrecognizedRecord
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

type state struct {
	Version   string    `json:"version"`
	Events    []Event   `json:"events"`
	Statement Statement `json:"statement,omitzero"`
}

// legacyStatement and savedState accept both current and older local-discovery/2
// saved journal files on Restore.
type legacyStatement struct {
	RefusedKey          bool          `json:"refused_key,omitempty"`
	DroppedSignature    bool          `json:"dropped_signature,omitempty"`
	RefusedKeys         []wire.Key    `json:"refused_keys,omitempty"`
	DroppedKeys         []wire.Key    `json:"dropped_keys,omitempty"`
	Dropped             []KeySequence `json:"dropped,omitempty"`
	Floors              []KeySequence `json:"floors,omitempty"`
	MissingRetiredFloor bool          `json:"missing_retired_floor,omitempty"`
	UnrecognizedRecord  bool          `json:"unrecognized_record,omitempty"`
}

type savedState struct {
	Version     string          `json:"version"`
	Events      []Event         `json:"events"`
	Statement   legacyStatement `json:"statement,omitzero"`
	RefusedKeys []wire.Key      `json:"refused_keys,omitempty"`
	Dropped     []KeySequence   `json:"dropped,omitempty"`
	Floors      []KeySequence   `json:"floors,omitempty"`
}

type head struct {
	records      []wire.Record
	conflict     bool
	sources      []string
	first        uint64
	droppedAt    uint64
	unacceptedAt uint64
}

type Journal struct {
	log        []Event
	heads      map[wire.Key]*head
	floors     map[wire.Key]uint64
	refusedAt  uint64
	unreadable bool
	epoch      uint64
	maxKeys    int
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

func (j *Journal) curEpoch() uint64 { return j.epoch + 1 }

// SetMaxKeys sets an optional cap on held keys (0 means unlimited).
// When space runs out during Add, new keys are refused and the journal marks a
// refused-key gap. When space runs out during Import, the key becomes a floor.
func (j *Journal) SetMaxKeys(n int) {
	if n < 0 {
		n = 0
	}
	j.maxKeys = n
}

func sameRecord(a, b wire.Record) bool {
	return bytes.Equal(a.Body, b.Body) && a.Signature == b.Signature
}

func retainSignature(a wire.Auth, h *head, r wire.Record, epoch uint64) (kept bool, replaced *wire.Record) {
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
			h.droppedAt = epoch
			return true, &prev
		}
	}
	h.droppedAt = epoch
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
	if h == nil {
		if j.maxKeys > 0 && len(j.heads) >= j.maxKeys {
			j.refusedAt = j.curEpoch()
			return wire.Err("STATE_CAPACITY")
		}
		delete(j.floors, r.Key)
		h = &head{first: now}
		j.heads[r.Key] = h
	} else if r.Sequence > h.records[0].Sequence {
		j.pruneKeyEvents(r.Key)
		delete(j.floors, r.Key)
		h = &head{first: now}
		j.heads[r.Key] = h
	}
	kept, replaced := retainSignature(a, h, r, j.curEpoch())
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
		h.unacceptedAt = 0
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

// NoteKeyAccepted records that the authentication profile now accepts a
// signature that it did not accept before (a new key, a key accepted again, or
// a key with a wider scope), including a change made while the reader was not
// running. This opens the first-row gap (all non-impossible answers are
// incomplete, and Statement().RefusedKey is true) until a complete SourcesRead
// that began after this call. A change that only takes acceptance away opens
// no gap.
func (j *Journal) NoteKeyAccepted() {
	j.refusedAt = j.curEpoch()
}

// NotePredecessor records a predecessor's statement of incomplete handover state.
func (j *Journal) NotePredecessor(s Statement) {
	if s.RefusedKey {
		j.refusedAt = j.curEpoch()
	}
	if s.UnrecognizedRecord {
		j.unreadable = true
	}
	for _, fl := range s.Floors {
		if h := j.heads[fl.Key]; h == nil || h.records[0].Sequence < fl.Sequence {
			j.setFloor(fl.Key, fl.Sequence)
		}
	}
	for _, ds := range s.Dropped {
		if h := j.heads[ds.Key]; h != nil {
			if h.records[0].Sequence > ds.Sequence {
				continue
			}
			if h.records[0].Sequence == ds.Sequence {
				h.droppedAt = j.curEpoch()
				continue
			}
		}
		j.setFloor(ds.Key, ds.Sequence)
	}
}

// SourcesRead runs read to ingest records from every approved source.
// Only when read returns true (meaning every source was read completely; a
// refused record counts as read) do gaps that existed before SourcesRead end
// (a refused key, a signing key accepted later, a dropped signature, or an
// unaccepted-record hold from a restart or handover). Any gap that arises
// during read stays. Floors without records, conflicts, and unreadable
// handed-over records never end by reading.
func (j *Journal) SourcesRead(read func() bool) {
	before := j.curEpoch()
	j.epoch++
	if read == nil || !read() {
		return
	}
	if j.refusedAt > 0 && j.refusedAt <= before {
		j.refusedAt = 0
	}
	for _, h := range j.heads {
		if h.droppedAt > 0 && h.droppedAt <= before {
			h.droppedAt = 0
		}
		if h.unacceptedAt > 0 && h.unacceptedAt <= before {
			h.unacceptedAt = 0
		}
	}
}

// Statement returns the handover statement this journal must pass to a successor.
func (j *Journal) Statement() Statement {
	var s Statement
	s.RefusedKey = j.refusedAt > 0
	s.UnrecognizedRecord = j.unreadable
	for k, h := range j.heads {
		if h.droppedAt > 0 {
			s.Dropped = append(s.Dropped, KeySequence{Key: k, Sequence: h.records[0].Sequence})
		}
	}
	if len(s.Dropped) > 0 {
		slices.SortFunc(s.Dropped, compareKeySeq)
	}
	for k, seq := range j.floors {
		if j.heads[k] == nil {
			s.Floors = append(s.Floors, KeySequence{Key: k, Sequence: seq})
		}
	}
	if len(s.Floors) > 0 {
		slices.SortFunc(s.Floors, compareKeySeq)
	}
	return s
}

// Export returns held signed records together with any handover statement a
// successor needs in order not to treat lost state as complete.
func (j *Journal) Export(a wire.Auth) PortableState {
	return PortableState{
		Records:   j.Portable(a),
		Statement: j.Statement(),
	}
}

func (j *Journal) Save() ([]byte, error) {
	log := j.log
	if log == nil {
		log = []Event{}
	}
	return json.Marshal(state{
		Version:   StateVersion,
		Events:    log,
		Statement: j.Statement(),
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
		if j.heads[k] == nil && j.maxKeys > 0 && len(j.heads) >= j.maxKeys {
			j.setFloor(k, maxSeq)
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
				h.droppedAt = j.curEpoch()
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
			h.unacceptedAt = j.curEpoch()
		}
		j.heads[k] = h
	}
}

func validKeys(ks []wire.Key) bool {
	for _, k := range ks {
		if !k.Valid() {
			return false
		}
	}
	return true
}

// Restore rebuilds a Journal from saved bytes under authentication profile a.
// If the authentication profile was changed while the reader was not running
// so that a accepts any signature the previous profile did not accept, the
// caller MUST call NoteKeyAccepted on the restored journal.
func Restore(b []byte, a wire.Auth) (*Journal, error) {
	var top map[string]wire.Raw
	if a == nil || wire.Decode(b, &top) != nil || top == nil {
		return nil, wire.Err("STATE_SCHEMA")
	}
	if _, ok := top["version"]; !ok {
		return nil, wire.Err("STATE_SCHEMA")
	}
	if _, ok := top["events"]; !ok {
		return nil, wire.Err("STATE_SCHEMA")
	}
	var s savedState
	if wire.Decode(b, &s) != nil || s.Version != StateVersion ||
		!validKeys(s.RefusedKeys) || !validKeys(s.Statement.RefusedKeys) || !validKeys(s.Statement.DroppedKeys) ||
		!validKeySeqs(s.Dropped) || !validKeySeqs(s.Floors) ||
		!validKeySeqs(s.Statement.Dropped) || !validKeySeqs(s.Statement.Floors) {
		return nil, wire.Err("STATE_SCHEMA")
	}
	j := new(Journal)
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
	floors := append(slices.Clone(s.Floors), s.Statement.Floors...)
	dropped := append(slices.Clone(s.Dropped), s.Statement.Dropped...)
	refused := s.Statement.RefusedKey && len(s.Statement.RefusedKeys) == 0
	j.NotePredecessor(Statement{
		RefusedKey:         refused,
		Dropped:            dropped,
		Floors:             floors,
		UnrecognizedRecord: s.Statement.UnrecognizedRecord || s.Statement.MissingRetiredFloor,
	})
	for _, k := range append(slices.Clone(s.RefusedKeys), s.Statement.RefusedKeys...) {
		if j.heads[k] == nil {
			j.refusedAt = j.curEpoch()
		}
	}
	for _, k := range s.Statement.DroppedKeys {
		if slices.ContainsFunc(dropped, func(ds KeySequence) bool { return ds.Key == k }) {
			continue
		}
		if h := j.heads[k]; h != nil {
			h.droppedAt = j.curEpoch()
		} else {
			j.refusedAt = j.curEpoch()
		}
	}
	if s.Statement.DroppedSignature && len(s.Statement.DroppedKeys) == 0 && len(dropped) == 0 {
		j.refusedAt = j.curEpoch()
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
	for _, h := range j.heads {
		ref := wire.Ref(h.records[0].Body)
		accepted := acceptedSignatures(a, h)
		code := ""
		switch {
		case h.conflict:
			code = "CONFLICT"
		case len(accepted) == 0:
			if h.unacceptedAt > 0 || h.droppedAt > 0 {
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
	for k := range j.floors {
		if j.heads[k] == nil {
			raw, _ := wire.Canon(k)
			addIssue(Issue{Ref: wire.Ref(raw), Reason: "INCOMPLETE"})
		}
	}
	if j.refusedAt > 0 || j.unreadable {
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
