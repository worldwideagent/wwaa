package discovery

import (
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"testing"
)

func TestReplacedSignatureCountsAsDropped(t *testing.T) {
	o := sample()
	oOther := sample()
	oOther.Capability = "other"

	seeds := make([]wire.Seed, 9)
	records := make([]wire.Raw, 9)
	for i := range seeds {
		seeds[i] = reviewSeed(byte(10 + i))
		records[i] = mustReviewSign(t, o, seeds[i])
	}
	otherSeed := reviewSeed(99)
	otherRec := mustReviewSign(t, oOther, otherSeed)

	all9 := append(reviewPublicKeys(seeds), publicKey(otherSeed))
	var j Journal
	for i := range 8 {
		if err := j.Add(all9, "origin", 1, records[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := j.Add(all9, "origin", 1, otherRec); err != nil {
		t.Fatal(err)
	}

	// Retire seeds[0] and ingest 9th accepted signature seeds[8], which replaces seeds[0].
	without0 := append(reviewPublicKeys(seeds[1:]), publicKey(otherSeed))
	if err := j.Add(without0, "origin", 2, records[8]); err != nil {
		t.Fatal(err)
	}

	// Replaced signature MUST count as dropped in statement/export.
	stmt := j.Statement()
	if len(stmt.Dropped) != 1 || stmt.Dropped[0] != (KeySequence{Key: o.Key, Sequence: 1}) {
		t.Fatalf("replaced signature not recorded in Statement.Dropped: %#v", stmt)
	}
	if stmt.RefusedKey {
		t.Fatalf("dropped signature must not set RefusedKey: %#v", stmt)
	}

	qOwn := rawQuery(t, basicQuery("service"))
	qOther := rawQuery(t, map[string]any{"role": "service", "capability": "other", "audience": "a"})

	// While a kept signature is still accepted, answer is usable and complete.
	got, err := ResolveJournal(&j, 3, qOwn, without0)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("usable kept signature after replacement: got %#v err=%v", got, err)
	}

	// When all keys for o are retired after that, answer for o MUST be incomplete,
	// while unrelated key stays complete.
	onlyOther := keyRing{publicKey(otherSeed)}
	got, err = ResolveJournal(&j, 3, qOwn, onlyOther)
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("all keys retired after signature replacement became complete: %#v %v", got, err)
	}
	gotOther, err := ResolveJournal(&j, 3, qOther, onlyOther)
	if err != nil || !gotOther.Complete || len(gotOther.Candidates) != 1 {
		t.Fatalf("unrelated key affected by replacement drop: %#v %v", gotOther, err)
	}

	// Replacement drop survives Save/Restore and Export/ImportState.
	saved, err := j.Save()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Restore(saved, without0)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(restored, 3, qOwn, onlyOther)
	if err != nil || got.Complete {
		t.Fatalf("replacement drop lost across Save/Restore: %#v %v", got, err)
	}
	imported, err := ImportState(roundTripPortable(t, j.Export(without0)), without0, 3)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(imported, 3, qOwn, onlyOther)
	if err != nil || got.Complete {
		t.Fatalf("replacement drop lost across Export/ImportState: %#v %v", got, err)
	}

	// Higher sequence ends the drop (retiring its key afterwards stays complete).
	o2 := o
	o2.Sequence = 2
	if err := imported.Add(without0, "origin", 4, mustReviewSign(t, o2, seeds[8])); err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(imported, 4, qOwn, onlyOther)
	if err != nil || !got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("higher sequence did not end replacement drop: %#v %v", got, err)
	}
}

func TestSourcesReadKeepsGapsArisingDuringReading(t *testing.T) {
	o := sample()
	oOther := sample()
	oOther.Capability = "other"
	oNew := sample()
	oNew.Capability = "cap-new"

	seeds := make([]wire.Seed, 10)
	recs := make([]wire.Raw, 10)
	for i := range seeds {
		seeds[i] = reviewSeed(byte(30 + i))
		recs[i] = mustReviewSign(t, o, seeds[i])
	}
	otherSeed := reviewSeed(95)
	otherRec := mustReviewSign(t, oOther, otherSeed)
	newRec := mustReviewSign(t, oNew, otherSeed)
	allRing := append(reviewPublicKeys(seeds), publicKey(otherSeed))
	onlyOther := keyRing{publicKey(otherSeed)}

	qOwn := rawQuery(t, basicQuery("service"))
	qOther := rawQuery(t, map[string]any{"role": "service", "capability": "other", "audience": "a"})

	t.Run("drop arising during SourcesRead stays while prior gaps end", func(t *testing.T) {
		var j Journal
		for i := range 8 {
			if err := j.Add(allRing, "origin", 1, recs[i]); err != nil {
				t.Fatal(err)
			}
		}
		if err := j.Add(allRing, "origin", 1, otherRec); err != nil {
			t.Fatal(err)
		}
		j.NotePredecessor(Statement{RefusedKey: true})

		// Prior refused key hides even unrelated key.
		if got, err := ResolveJournal(&j, 2, qOther, allRing); err != nil || got.Complete {
			t.Fatalf("prior refused key did not hide unrelated query: %#v %v", got, err)
		}

		// During complete SourcesRead, 9th signature drops for o.
		j.SourcesRead(func() bool {
			if err := j.Add(allRing, "origin", 3, recs[8]); err != nil {
				t.Fatal(err)
			}
			return true
		})

		// Prior refused key ended (unrelated key is now complete).
		if got, err := ResolveJournal(&j, 3, qOther, onlyOther); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("prior refused key did not end after SourcesRead: %#v %v", got, err)
		}
		// New drop on o arose during SourcesRead and MUST stay!
		if got, err := ResolveJournal(&j, 3, qOwn, onlyOther); err != nil || got.Complete {
			t.Fatalf("drop arising during SourcesRead was wrongly cleared: %#v %v", got, err)
		}

		// A subsequent complete SourcesRead with no new drop ends o's drop.
		j.SourcesRead(func() bool {
			_ = j.Add(allRing, "origin", 4, recs[0])
			return true
		})
		if got, err := ResolveJournal(&j, 4, qOwn, onlyOther); err != nil || !got.Complete {
			t.Fatalf("subsequent SourcesRead did not clear drop from earlier read: %#v %v", got, err)
		}
	})

	t.Run("replacement drop arising during SourcesRead stays", func(t *testing.T) {
		var j Journal
		for i := range 8 {
			if err := j.Add(allRing, "origin", 1, recs[i]); err != nil {
				t.Fatal(err)
			}
		}
		without0 := append(reviewPublicKeys(seeds[1:]), publicKey(otherSeed))
		j.SourcesRead(func() bool {
			if err := j.Add(without0, "origin", 2, recs[8]); err != nil {
				t.Fatal(err)
			}
			return true
		})
		if got, err := ResolveJournal(&j, 3, qOwn, onlyOther); err != nil || got.Complete {
			t.Fatalf("replacement drop during SourcesRead was wrongly cleared: %#v %v", got, err)
		}
	})

	t.Run("prior drop refreshed during SourcesRead stays", func(t *testing.T) {
		var j Journal
		for i := range 9 {
			if err := j.Add(allRing, "origin", 1, recs[i]); err != nil {
				t.Fatal(err)
			}
		}
		j.SourcesRead(func() bool {
			if err := j.Add(allRing, "origin", 2, recs[9]); err != nil {
				t.Fatal(err)
			}
			return true
		})
		if got, err := ResolveJournal(&j, 3, qOwn, onlyOther); err != nil || got.Complete {
			t.Fatalf("refreshed drop during SourcesRead was wrongly cleared: %#v %v", got, err)
		}
	})

	t.Run("refused key arising during SourcesRead stays", func(t *testing.T) {
		var j Journal
		j.SetMaxKeys(1)
		if err := j.Add(allRing, "origin", 1, otherRec); err != nil {
			t.Fatal(err)
		}
		j.SourcesRead(func() bool {
			if err := j.Add(allRing, "origin", 2, newRec); err == nil || err.Error() != "STATE_CAPACITY" {
				t.Fatalf("expected STATE_CAPACITY, got %v", err)
			}
			return true
		})
		if !j.Statement().RefusedKey {
			t.Fatalf("refused key during SourcesRead was cleared: %#v", j.Statement())
		}
		if got, err := ResolveJournal(&j, 3, qOther, allRing); err != nil || got.Complete {
			t.Fatalf("refused key during SourcesRead did not stay incomplete: %#v %v", got, err)
		}
	})

	t.Run("incomplete source read ends no prior gap", func(t *testing.T) {
		oHold := sample()
		oHold.Capability = "cap-hold"
		holdRec := mustReviewSign(t, oHold, seeds[0])
		qHold := rawQuery(t, map[string]any{"role": "service", "capability": "cap-hold", "audience": "a"})

		j, err := ImportState(PortableState{
			Records: []string{string(recs[0]), string(holdRec)},
			Statement: Statement{
				RefusedKey: true,
				Dropped:    []KeySequence{{Key: o.Key, Sequence: 1}},
			},
		}, onlyOther, 2)
		if err != nil {
			t.Fatal(err)
		}

		// One source could not be read -> callback returns false.
		j.SourcesRead(func() bool {
			_ = j.Add(onlyOther, "mirror-a", 3, otherRec)
			return false
		})
		if !j.Statement().RefusedKey || len(j.Statement().Dropped) != 1 {
			t.Fatalf("incomplete SourcesRead cleared prior statement gaps: %#v", j.Statement())
		}
		for label, q := range map[string][]byte{"other": qOther, "dropped": qOwn, "unaccepted": qHold} {
			if got, err := ResolveJournal(j, 3, q, onlyOther); err != nil || got.Complete {
				t.Fatalf("incomplete SourcesRead ended gap for %s: %#v %v", label, got, err)
			}
		}
	})

	t.Run("refused records count as read", func(t *testing.T) {
		oHold := sample()
		oHold.Capability = "cap-hold"
		holdRec := mustReviewSign(t, oHold, seeds[0])
		qHold := rawQuery(t, map[string]any{"role": "service", "capability": "cap-hold", "audience": "a"})

		j, err := ImportState(PortableState{
			Records: []string{string(recs[0]), string(holdRec)},
			Statement: Statement{
				RefusedKey: true,
				Dropped:    []KeySequence{{Key: o.Key, Sequence: 1}},
			},
		}, onlyOther, 2)
		if err != nil {
			t.Fatal(err)
		}

		j.SourcesRead(func() bool {
			// Malformed and unauthentic records are refused, and count as read.
			_ = j.Add(onlyOther, "mirror-a", 3, []byte("{not-json"))
			_ = j.Add(onlyOther, "mirror-a", 3, holdRec)
			return true
		})
		if j.Statement().Incomplete() {
			t.Fatalf("refused records prevented prior gaps from ending: %#v", j.Statement())
		}
		for label, q := range map[string][]byte{"other": qOther, "dropped": qOwn, "unaccepted": qHold} {
			if got, err := ResolveJournal(j, 3, q, onlyOther); err != nil || !got.Complete {
				t.Fatalf("refused records left %s incomplete: %#v %v", label, got, err)
			}
		}
	})
}

func TestFiveGapTable(t *testing.T) {
	s1 := reviewSeed(101)
	s2 := reviewSeed(102)
	k1Ring := keyRing{publicKey(s1)}
	k2Ring := keyRing{publicKey(s2)}
	noneRing := keyRing{}

	o1 := sample()
	o1.Capability = "cap-1"
	o1.Sequence = 5
	o2 := sample()
	o2.Capability = "cap-2"
	o2.Sequence = 1

	r1 := mustReviewSign(t, o1, s1)
	r2 := mustReviewSign(t, o2, s2)

	q1 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-1", "audience": "a"})
	q2 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-2", "audience": "a"})

	t.Run("row1_refused_key_reaches_all_and_only_ends_by_sources_read", func(t *testing.T) {
		j, err := ImportState(PortableState{
			Records:   []string{string(r2)},
			Statement: Statement{RefusedKey: true},
		}, k2Ring, 2)
		if err != nil {
			t.Fatal(err)
		}
		// Reaches all answers (both cap-1 and cap-2).
		if got, err := ResolveJournal(j, 2, q1, k2Ring); err != nil || got.Complete {
			t.Fatalf("row1 did not reach q1: %#v %v", got, err)
		}
		if got, err := ResolveJournal(j, 2, q2, k2Ring); err != nil || got.Complete {
			t.Fatalf("row1 did not reach q2: %#v %v", got, err)
		}
		// Receiving an authentic record for one key does NOT end refused key.
		if err := j.Add(k1Ring, "origin", 3, r1); err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(j, 3, q1, keyRing{publicKey(s1), publicKey(s2)}); err != nil || got.Complete {
			t.Fatalf("single-key Add wrongly ended row1 refused key: %#v %v", got, err)
		}
		// Reading sources again ends it.
		j.SourcesRead(func() bool { return true })
		if got, err := ResolveJournal(j, 4, q2, k2Ring); err != nil || !got.Complete {
			t.Fatalf("SourcesRead did not end row1 refused key: %#v %v", got, err)
		}
	})

	t.Run("row2_dropped_does_not_end_on_same_sequence_arrival", func(t *testing.T) {
		j, err := ImportState(PortableState{
			Records:   []string{string(r1)},
			Statement: Statement{Dropped: []KeySequence{{Key: o1.Key, Sequence: 5}}},
		}, k1Ring, 2)
		if err != nil {
			t.Fatal(err)
		}
		// Authentic same-sequence arrival does NOT end row 2 dropped signature.
		if err := j.Add(k1Ring, "origin", 3, r1); err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(j, 3, q1, noneRing); err != nil || got.Complete {
			t.Fatalf("same-sequence arrival wrongly ended row2 dropped gap: %#v %v", got, err)
		}
	})

	t.Run("row3_reaccepting_key_without_arrival_does_not_end_gap", func(t *testing.T) {
		r1By2 := mustReviewSign(t, o1, s2)
		for _, mode := range []string{"handover", "restart"} {
			t.Run(mode, func(t *testing.T) {
				var j *Journal
				var err error
				if mode == "handover" {
					j, err = ImportState(PortableState{Records: []string{string(r1)}}, k2Ring, 2)
				} else {
					var orig Journal
					if err := orig.Add(k1Ring, "origin", 1, r1); err != nil {
						t.Fatal(err)
					}
					saved, err := orig.Save()
					if err != nil {
						t.Fatal(err)
					}
					j, err = Restore(saved, k2Ring)
				}
				if err != nil {
					t.Fatal(err)
				}
				// Initially unaccepted -> incomplete (row 3).
				if got, err := ResolveJournal(j, 2, q1, k2Ring); err != nil || got.Complete {
					t.Fatalf("initial row3 state was complete: %#v %v", got, err)
				}
				// Accepting key s1 again while nothing arrives: makes record usable,
				// does NOT end row 3, and opens row 1 (incomplete until SourcesRead).
				j.NoteKeyAccepted()
				if got, err := ResolveJournal(j, 3, q1, k1Ring); err != nil || got.Complete || len(got.Candidates) != 1 {
					t.Fatalf("re-accepted key while nothing arrives: %#v %v", got, err)
				}
				if j.heads[o1.Key].unacceptedAt == 0 || !j.Statement().RefusedKey {
					t.Fatalf("expected both row3 and row1 open: unacceptedAt=%d stmt=%#v", j.heads[o1.Key].unacceptedAt, j.Statement())
				}
				// Retiring s1 again is still incomplete.
				if got, err := ResolveJournal(j, 4, q1, noneRing); err != nil || got.Complete || len(got.Candidates) != 0 {
					t.Fatalf("retiring re-accepted key became complete: %#v %v", got, err)
				}
				// Authentic arrival at the same sequence ends row 3, NOT row 1.
				if err := j.Add(k2Ring, "origin", 5, r1By2); err != nil {
					t.Fatal(err)
				}
				if j.heads[o1.Key].unacceptedAt != 0 {
					t.Fatalf("authentic arrival did not end row3 gap")
				}
				if got, err := ResolveJournal(j, 6, q1, noneRing); err != nil || got.Complete || len(got.Candidates) != 0 {
					t.Fatalf("authentic arrival wrongly ended row1 gap: %#v %v", got, err)
				}
				// SourcesRead ends row 1.
				j.SourcesRead(func() bool { return true })
				if got, err := ResolveJournal(j, 7, q1, noneRing); err != nil || !got.Complete || len(got.Candidates) != 0 {
					t.Fatalf("SourcesRead did not end row1 gap: %#v %v", got, err)
				}
			})
		}

		// Authentic arrival signed by an already-accepted key ends row 3 directly without opening row 1.
		jDirect, err := ImportState(PortableState{Records: []string{string(r1)}}, k2Ring, 2)
		if err != nil {
			t.Fatal(err)
		}
		if err := jDirect.Add(k2Ring, "origin", 3, r1By2); err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(jDirect, 4, q1, noneRing); err != nil || !got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("authentic arrival with already-accepted key did not end row3 gap: %#v %v", got, err)
		}
	})

	t.Run("row3_later_version_retired_before_vs_after_restart", func(t *testing.T) {
		v2 := o1
		v2.Profile = "WWAP-SERVICE/2.0"
		body, err := wire.Canon(v2)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := s1.Sign(v2.Key, append([]byte("WWAP-SERVICE/2.0\x00"), body...))
		if err != nil {
			t.Fatal(err)
		}
		var obj wire.Object
		_ = json.Unmarshal(body, &obj)
		obj["signature"], _ = wire.Canon(sig)
		recV2, err := wire.Canon(obj)
		if err != nil {
			t.Fatal(err)
		}

		var j Journal
		if err := j.Add(k1Ring, "origin", 1, recV2); err == nil || err.Error() != "UNSUPPORTED_BODY" {
			t.Fatalf("v2 Add: got %v, want UNSUPPORTED_BODY", err)
		}
		// While key is accepted -> incomplete (unsupported newer version).
		if got, err := ResolveJournal(&j, 2, q1, k1Ring); err != nil || got.Complete {
			t.Fatalf("accepted v2 became complete: %#v %v", got, err)
		}
		// Key retired BEFORE restart -> complete ("That holds for a record of a later version too").
		if got, err := ResolveJournal(&j, 2, q1, noneRing); err != nil || !got.Complete {
			t.Fatalf("retired v2 before restart became incomplete: %#v %v", got, err)
		}
		// Key retired AFTER restart -> incomplete (row 3).
		saved, err := j.Save()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := Restore(saved, noneRing)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(restored, 2, q1, noneRing); err != nil || got.Complete {
			t.Fatalf("retired v2 after restart became complete: %#v %v", got, err)
		}
	})

	t.Run("row4_no_space_on_handover_becomes_floor", func(t *testing.T) {
		var succ Journal
		succ.SetMaxKeys(1)
		if err := succ.Import(PortableState{
			Records: []string{string(r2), string(r1)},
		}, keyRing{publicKey(s1), publicKey(s2)}, 2); err != nil {
			t.Fatal(err)
		}

		// r2 fits; r1 has no space and becomes a floor at seq 5 (NOT refused_key).
		stmt := succ.Statement()
		if stmt.RefusedKey {
			t.Fatalf("handover key without space set RefusedKey instead of floor: %#v", stmt)
		}
		if len(stmt.Floors) != 1 || stmt.Floors[0] != (KeySequence{Key: o1.Key, Sequence: 5}) {
			t.Fatalf("handover key without space did not become floor 5: %#v", stmt)
		}

		// Unrelated key (cap-2) stays complete; floor key (cap-1) is incomplete.
		both := keyRing{publicKey(s1), publicKey(s2)}
		if got, err := ResolveJournal(&succ, 2, q2, both); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("cap-2 affected by cap-1 floor: %#v %v", got, err)
		}
		if got, err := ResolveJournal(&succ, 2, q1, both); err != nil || got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("cap-1 floor became complete: %#v %v", got, err)
		}

		// Lower sequence for cap-1 is STALE.
		o1Low := o1
		o1Low.Sequence = 4
		if err := succ.Add(both, "origin", 3, mustReviewSign(t, o1Low, s1)); err == nil || err.Error() != "STALE_SEQUENCE" {
			t.Fatalf("seq 4 below capacity floor 5: got %v, want STALE_SEQUENCE", err)
		}

		// SourcesRead does NOT end the floor.
		succ.SourcesRead(func() bool { return true })
		if got, err := ResolveJournal(&succ, 3, q1, both); err != nil || got.Complete {
			t.Fatalf("SourcesRead ended capacity floor: %#v %v", got, err)
		}

		// Handover to successor with space keeps the floor until seq >= 5 arrives.
		next, err := ImportState(roundTripPortable(t, succ.Export(both)), both, 4)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(next, 4, q1, both); err != nil || got.Complete {
			t.Fatalf("exported capacity floor lost on next handover: %#v %v", got, err)
		}
		if err := next.Add(both, "origin", 5, r1); err != nil {
			t.Fatalf("seq 5 arrival at floor failed: %v", err)
		}
		if got, err := ResolveJournal(next, 5, q1, both); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("seq 5 arrival did not end floor: %#v %v", got, err)
		}
	})

	t.Run("row5_unreadable_record_never_ends_by_reading", func(t *testing.T) {
		j, err := ImportState(PortableState{
			Records: []string{string(r2), "{not valid json"},
		}, k2Ring, 2)
		if err != nil {
			t.Fatal(err)
		}
		if !j.Statement().UnrecognizedRecord {
			t.Fatalf("unreadable record not reflected in Statement: %#v", j.Statement())
		}
		if got, err := ResolveJournal(j, 2, q2, k2Ring); err != nil || got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("unreadable record did not mark query incomplete: %#v %v", got, err)
		}
		// Reading all sources again NEVER ends row 5.
		j.SourcesRead(func() bool {
			_ = j.Add(k2Ring, "origin", 3, r2)
			return true
		})
		if !j.Statement().UnrecognizedRecord {
			t.Fatalf("SourcesRead cleared row5 unreadable mark: %#v", j.Statement())
		}
		if got, err := ResolveJournal(j, 3, q2, k2Ring); err != nil || got.Complete {
			t.Fatalf("SourcesRead ended row5 unreadable gap: %#v %v", got, err)
		}
		// Only a new clean handover ends it.
		clean, err := ImportState(PortableState{Records: []string{string(r2)}}, k2Ring, 4)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(clean, 4, q2, k2Ring); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("new clean handover did not end row5 gap: %#v %v", got, err)
		}
	})
}

func TestRestoreReadsOlderSavedState(t *testing.T) {
	s1 := reviewSeed(111)
	k1Ring := keyRing{publicKey(s1)}
	o := sample()
	o.Sequence = 2
	rec := mustReviewSign(t, o, s1)
	q := rawQuery(t, basicQuery("service"))

	// Simulate an older local-discovery/2 saved state using legacy fields
	// (dropped_signature, refused_keys, dropped_keys, missing_retired_floor,
	// top-level dropped/floors/refused_keys, explicit false bools).
	legacy := map[string]any{
		"version": StateVersion,
		"events": []map[string]any{
			{"source": "origin", "seen": 1, "signed": string(rec)},
		},
		"statement": map[string]any{
			"refused_key":           false,
			"dropped_signature":     true,
			"dropped_keys":          []wire.Key{o.Key},
			"dropped":               []KeySequence{{Key: o.Key, Sequence: 2}},
			"floors":                []KeySequence{{Key: wire.Key{Issuer: "other", Role: "service", Capability: "c", Audience: "a"}, Sequence: 5}},
			"missing_retired_floor": false,
			"unrecognized_record":   false,
		},
		"dropped": []KeySequence{{Key: o.Key, Sequence: 2}},
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	j, err := Restore(raw, k1Ring)
	if err != nil {
		t.Fatalf("Restore failed on older saved state: %v", err)
	}
	// Floor for issuer "other" also matches q (no issuer restriction) -> incomplete!
	if got, err := ResolveJournal(j, 3, q, k1Ring); err != nil || got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("older saved state floor lost: %#v %v", got, err)
	}
	qOnlyI := rawQuery(t, map[string]any{"role": "service", "capability": "c", "audience": "a", "issuers": []string{"i"}})
	// While s1 is accepted, dropped sig on o is complete; when s1 retires, it is incomplete.
	if got, err := ResolveJournal(j, 3, qOnlyI, k1Ring); err != nil || !got.Complete {
		t.Fatalf("older saved state with accepted sig: %#v %v", got, err)
	}
	if got, err := ResolveJournal(j, 3, qOnlyI, keyRing{}); err != nil || got.Complete {
		t.Fatalf("older saved state lost dropped signature: %#v %v", got, err)
	}

	// Verify PortableState JSON keeps the four JSON names:
	// refused_key, dropped, floors, unrecognized_record.
	exp := PortableState{
		Records: []string{string(rec)},
		Statement: Statement{
			RefusedKey:         true,
			Dropped:            []KeySequence{{Key: o.Key, Sequence: 2}},
			Floors:             []KeySequence{{Key: wire.Key{Issuer: "other", Role: "service", Capability: "c", Audience: "a"}, Sequence: 5}},
			UnrecognizedRecord: true,
		},
	}
	expJSON, err := json.Marshal(exp)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]wire.Raw
	if err := json.Unmarshal(expJSON, &obj); err != nil {
		t.Fatal(err)
	}
	var stmtObj map[string]wire.Raw
	if err := json.Unmarshal(obj["statement"], &stmtObj); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"refused_key", "dropped", "floors", "unrecognized_record"} {
		if _, ok := stmtObj[name]; !ok {
			t.Fatalf("PortableState.Statement JSON missing %q: %s", name, expJSON)
		}
	}
	if len(stmtObj) != 4 {
		t.Fatalf("PortableState.Statement JSON had unexpected extra members: %s", expJSON)
	}
}

func TestRow3EndedByRestartOrHandoverWhenAccepted(t *testing.T) {
	s1 := reviewSeed(105)
	k1Ring := keyRing{publicKey(s1)}
	noneRing := keyRing{}

	o1 := sample()
	o1.Capability = "cap-1"
	o1.Sequence = 5
	r1 := mustReviewSign(t, o1, s1)
	q1 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-1", "audience": "a"})

	for _, startMode := range []string{"restart", "handover"} {
		t.Run("from_"+startMode, func(t *testing.T) {
			var j *Journal
			var err error
			if startMode == "restart" {
				var orig Journal
				if err := orig.Add(k1Ring, "origin", 1, r1); err != nil {
					t.Fatal(err)
				}
				saved, err := orig.Save()
				if err != nil {
					t.Fatal(err)
				}
				j, err = Restore(saved, noneRing)
			} else {
				j, err = ImportState(PortableState{Records: []string{string(r1)}}, noneRing, 2)
			}
			if err != nil {
				t.Fatal(err)
			}

			// Restored or handed over while key is not accepted -> incomplete.
			if got, err := ResolveJournal(j, 2, q1, noneRing); err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("initial unaccepted state: got %#v err=%v, want incomplete", got, err)
			}

			// Key is accepted again -> usable, does not end row 3, opens row 1 (incomplete).
			j.NoteKeyAccepted()
			if got, err := ResolveJournal(j, 3, q1, k1Ring); err != nil || got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("re-accepted key: got %#v err=%v, want 1 candidate incomplete", got, err)
			}
			if j.heads[o1.Key].unacceptedAt == 0 || !j.Statement().RefusedKey {
				t.Fatalf("expected row 3 and row 1 both open: unacceptedAt=%d stmt=%#v", j.heads[o1.Key].unacceptedAt, j.Statement())
			}

			// Without a second restart or handover, retiring the key again is incomplete.
			if got, err := ResolveJournal(j, 4, q1, noneRing); err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("without second restart/handover, retiring key became complete: %#v %v", got, err)
			}

			// Second restart while the kept signature is accepted ends row 3,
			// and does NOT end row 1: answers stay incomplete until SourcesRead.
			saved2, err := j.Save()
			if err != nil {
				t.Fatal(err)
			}
			jAfterRestart, err := Restore(saved2, k1Ring)
			if err != nil {
				t.Fatal(err)
			}
			if jAfterRestart.heads[o1.Key].unacceptedAt != 0 || !jAfterRestart.Statement().RefusedKey {
				t.Fatalf("second restart while accepted must end row 3 and keep row 1: unacceptedAt=%d stmt=%#v", jAfterRestart.heads[o1.Key].unacceptedAt, jAfterRestart.Statement())
			}
			if got, err := ResolveJournal(jAfterRestart, 4, q1, k1Ring); err != nil || got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("after second restart while accepted, row 1 wrongly ended: %#v %v", got, err)
			}
			if got, err := ResolveJournal(jAfterRestart, 4, q1, noneRing); err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("after second restart then retire, row 1 wrongly ended: %#v %v", got, err)
			}
			jAfterRestart.SourcesRead(func() bool { return true })
			if got, err := ResolveJournal(jAfterRestart, 5, q1, noneRing); err != nil || !got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("after second restart and SourcesRead, retiring key stayed incomplete: %#v %v", got, err)
			}

			// Handover while the kept signature is accepted ends row 3 and NOT row 1 too.
			jAfterHandover, err := ImportState(roundTripPortable(t, j.Export(k1Ring)), k1Ring, 3)
			if err != nil {
				t.Fatal(err)
			}
			if jAfterHandover.heads[o1.Key].unacceptedAt != 0 || !jAfterHandover.Statement().RefusedKey {
				t.Fatalf("handover while accepted must end row 3 and keep row 1: unacceptedAt=%d stmt=%#v", jAfterHandover.heads[o1.Key].unacceptedAt, jAfterHandover.Statement())
			}
			if got, err := ResolveJournal(jAfterHandover, 4, q1, k1Ring); err != nil || got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("after handover while accepted, row 1 wrongly ended: %#v %v", got, err)
			}
			jAfterHandover.SourcesRead(func() bool { return true })
			if got, err := ResolveJournal(jAfterHandover, 5, q1, noneRing); err != nil || !got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("after handover and SourcesRead, retiring key stayed incomplete: %#v %v", got, err)
			}

			// Handover from a predecessor with row 3 only (no row 1) to a successor
			// that already accepts the kept signature ends row 3 with no row 1 gap.
			cleanSucc, err := ImportState(PortableState{Records: []string{string(r1)}}, k1Ring, 3)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := ResolveJournal(cleanSucc, 4, q1, noneRing); err != nil || !got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("clean handover where kept signature is accepted did not end row 3: %#v %v", got, err)
			}
		})
	}
}
