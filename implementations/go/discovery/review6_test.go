package discovery

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"slices"
	"strings"
	"testing"
)

func TestReceivedLimitDoesNotSuppressPredecessor(t *testing.T) {
	o := sample()
	pins := wire.Pins{pin(o)}
	rec1, err := wire.Sign(o, seed)
	if err != nil {
		t.Fatal(err)
	}
	var j Journal
	if err := j.Add(pins, "origin", 1, rec1); err != nil {
		t.Fatal(err)
	}

	o2 := o
	o2.Sequence = 2
	rec2, err := wire.Sign(o2, seed)
	if err != nil {
		t.Fatal(err)
	}

	// Negative: 1048577-byte authentic record at sequence 2 is refused without changing state.
	tooLong := append(bytes.Repeat([]byte{' '}, wire.MaxReceivedRecordBytes-len(rec2)+1), rec2...)
	if err := j.Add(pins, "origin", 2, tooLong); err == nil || err.Error() != "RECEIVED_SIZE" {
		t.Fatalf("1048577-byte Add: got %v, want RECEIVED_SIZE", err)
	}
	view := j.View(pins, 3)
	if len(view.Candidates) != 1 || view.Candidates[0].Offer.Sequence != 1 {
		t.Fatalf("1048577-byte record changed held state: %#v", view)
	}

	// Positive: exact 1048576-byte authentic record at sequence 2 replaces sequence 1.
	exact := append(bytes.Repeat([]byte{' '}, wire.MaxReceivedRecordBytes-len(rec2)), rec2...)
	if err := j.Add(pins, "origin", 3, exact); err != nil {
		t.Fatalf("exact 1048576-byte Add failed: %v", err)
	}
	view = j.View(pins, 3)
	if len(view.Candidates) != 1 || view.Candidates[0].Offer.Sequence != 2 {
		t.Fatalf("exact 1048576-byte record did not replace predecessor: %#v", view)
	}
}

func TestProfileVersion001FencesPredecessor(t *testing.T) {
	o := sample()
	pins := wire.Pins{pin(o)}
	rec1, err := wire.Sign(o, seed)
	if err != nil {
		t.Fatal(err)
	}

	makeSigned := func(prof string, seq uint64) []byte {
		t.Helper()
		v := o
		v.Profile = prof
		v.Sequence = seq
		body, err := wire.Canon(v)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := seed.Sign(v.Key, append([]byte(prof+"\x00"), body...))
		if err != nil {
			t.Fatal(err)
		}
		var m wire.Object
		_ = json.Unmarshal(body, &m)
		m["signature"], _ = wire.Canon(sig)
		out, err := wire.Canon(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Negative: non-version profile values do NOT suppress sequence 1.
	var j Journal
	if err := j.Add(pins, "origin", 1, rec1); err != nil {
		t.Fatal(err)
	}
	for _, prof := range []string{"WWAP-SERVICE/", "WWAP-SERVICE/1.", "WWAP-SERVICE/0.1-rc1"} {
		if err := j.Add(pins, "origin", 2, makeSigned(prof, 2)); err == nil || err.Error() != "UNSUPPORTED_PROFILE" {
			t.Errorf("%s: got %v, want UNSUPPORTED_PROFILE", prof, err)
		}
	}
	if view := j.View(pins, 2); len(view.Candidates) != 1 || view.Candidates[0].Offer.Sequence != 1 {
		t.Fatalf("non-version profile suppressed predecessor: %#v", view)
	}

	// Positive: WWAP-SERVICE/00.1 names another version and suppresses sequence 1.
	if err := j.Add(pins, "origin", 2, makeSigned("WWAP-SERVICE/00.1", 2)); err == nil || err.Error() != "UNSUPPORTED_BODY" {
		t.Fatalf("WWAP-SERVICE/00.1 Add: got %v, want UNSUPPORTED_BODY", err)
	}
	got, err := ResolveJournal(&j, 2, rawQuery(t, basicQuery("service")), pins)
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("WWAP-SERVICE/00.1 did not suppress predecessor: %#v %v", got, err)
	}
}

func TestQueryValidationAndNewOptions(t *testing.T) {
	tuple := wire.Tuple{RailID: "r", Asset: "KNC-GENESIS", Exponent: 6, ProofPolicy: "book-v1", Finality: "booked"}
	svc := sample()
	svc.Rails = []wire.Rail{{Tuple: tuple, Operations: []string{"status", "reconcile"}, Allowed: []string{"bank"}}}
	bank := settlementOffer("bank")
	bank.Rails = []wire.Rail{{Tuple: tuple, Operations: []string{"status", "reconcile"}}}
	pins := wire.Pins{pin(svc), pin(bank)}

	// Positive: exponent, proof_policy, finality match.
	q := basicQuery("service")
	q["exponent"] = 6
	q["proof_policy"] = "book-v1"
	q["finality"] = "booked"
	got := runSteps(t, 2, q, pins, ingest(t, svc), ingest(t, bank))
	if len(got.Candidates) != 1 || !got.Complete {
		t.Fatalf("matching rail options failed: %#v", got)
	}

	// Negative filtering for each new option.
	for field, bad := range map[string]any{
		"exponent":     2,
		"proof_policy": "other-policy",
		"finality":     "other-finality",
	} {
		q2 := basicQuery("service")
		q2[field] = bad
		got := runSteps(t, 2, q2, pins, ingest(t, svc), ingest(t, bank))
		if len(got.Candidates) != 0 || !got.Complete {
			t.Errorf("non-matching %s returned %#v", field, got)
		}
	}

	// Positive: exponent 0 is valid and matches exponent 0 rails (not treated as absent).
	zeroTuple := wire.Tuple{RailID: "r0", Asset: "USD", Exponent: 0, ProofPolicy: "p", Finality: "f"}
	bankZero := settlementOffer("bank")
	bankZero.Rails = []wire.Rail{{Tuple: zeroTuple, Operations: []string{"status", "reconcile"}}}
	qZero := basicQuery("settlement")
	qZero["exponent"] = 0
	if got := resolveForTest(t, bankZero, qZero); len(got.Candidates) != 1 {
		t.Fatalf("exponent 0 query did not match exponent 0 rail: %#v", got)
	}
	if got := resolveForTest(t, bank, qZero); len(got.Candidates) != 0 {
		t.Fatalf("exponent 0 query matched exponent 6 rail: %#v", got)
	}

	// Positive: operations: [] asks for nothing and accepts a free offer.
	freeSvc := sample()
	qFreeEmptyOps := basicQuery("service")
	qFreeEmptyOps["paid"] = "free"
	qFreeEmptyOps["operations"] = []string{}
	if got := resolveForTest(t, freeSvc, qFreeEmptyOps); len(got.Candidates) != 1 {
		t.Fatalf("empty operations list excluded free offer: %#v", got)
	}

	// Negative (MALFORMED): invalid Section 2 individual values and list limits.
	over32 := make([]string, 33)
	for i := range over32 {
		over32[i] = fmt.Sprintf("op-%d", i)
	}
	malformed := []map[string]any{
		{"role": "service", "capability": "c", "audience": "a", "effect": "bogus"},
		{"role": "service", "capability": "c", "audience": "a", "exponent": 19},
		{"role": "service", "capability": "c", "audience": "a", "proof_policy": ""},
		{"role": "service", "capability": "c", "audience": "a", "finality": "bad id"},
		{"role": "service", "capability": "c", "audience": "a", "operations": []string{"a", "a"}},
		{"role": "service", "capability": "c", "audience": "a", "operations": over32},
		{"role": "service", "capability": "c", "audience": "a", "issuers": []string{"x", "x"}},
		{"role": "service", "capability": "c", "audience": "a", "settlers": over32},
	}
	for _, mq := range malformed {
		if _, err := ParseQuery(rawQuery(t, mq)); err == nil || err.Error() == "UNSUPPORTED_REQUIREMENT" {
			t.Errorf("malformed query %#v: got %v, want malformed", mq, err)
		}
	}

	// Positive (valid form, finds nothing, incomplete on a known gap):
	// each value is valid on its own; cross-member impossibility is not malformed
	// and is outside the closed list of impossible needs.
	var roleConflictJ Journal
	svcOther := freeSvc
	svcOther.Terms = "other"
	_ = roleConflictJ.Add(wire.Pins{pin(freeSvc)}, "origin", 1, mustReviewSign(t, freeSvc, seed))
	_ = roleConflictJ.Add(wire.Pins{pin(freeSvc)}, "origin", 1, mustReviewSign(t, svcOther, seed))
	adapter := freeSvc
	adapter.Role = "adapter"
	adapterOther := adapter
	adapterOther.Terms = "other"
	_ = roleConflictJ.Add(wire.Pins{pin(adapter)}, "origin", 1, mustReviewSign(t, adapter, seed))
	_ = roleConflictJ.Add(wire.Pins{pin(adapter)}, "origin", 1, mustReviewSign(t, adapterOther, seed))
	bankOther := bank
	bankOther.Terms = "other"
	_ = roleConflictJ.Add(wire.Pins{pin(bank)}, "origin", 1, mustReviewSign(t, bank, seed))
	_ = roleConflictJ.Add(wire.Pins{pin(bank)}, "origin", 1, mustReviewSign(t, bankOther, seed))
	conflictPins := wire.Pins{pin(freeSvc), pin(adapter), pin(bank)}

	for _, crossValid := range []map[string]any{
		{"role": "service", "capability": "c", "audience": "a", "effect": "settle"},
		{"role": "adapter", "capability": "c", "audience": "a", "effect": "settle"},
		{"role": "settlement", "capability": "c", "audience": "a", "effect": "observe"},
		{"role": "settlement", "capability": "c", "audience": "a", "effect": "execute"},
		{"role": "service", "capability": "c", "audience": "a", "asset_id": "KNC-GENESIS", "exponent": 5},
		{"role": "service", "capability": "c", "audience": "a", "asset_id": "KNC-GENESIS", "exponent": 0},
		{"role": "settlement", "capability": "c", "audience": "a", "asset_id": "KNC-GENESIS", "exponent": 5},
	} {
		rawQ := rawQuery(t, crossValid)
		if _, err := ParseQuery(rawQ); err != nil {
			t.Errorf("valid cross-member query %#v refused: %v", crossValid, err)
			continue
		}
		gotClean := runSteps(t, 2, crossValid, pins, ingest(t, svc), ingest(t, bank))
		if len(gotClean.Candidates) != 0 || !gotClean.Complete {
			t.Errorf("clean cross-member query %#v: got %#v, want empty complete", crossValid, gotClean)
		}
		gotGap, err := ResolveJournal(&roleConflictJ, 2, rawQ, conflictPins)
		if err != nil || len(gotGap.Candidates) != 0 || gotGap.Complete {
			t.Errorf("cross-member query %#v under conflict: got %#v err=%v, want empty incomplete", crossValid, gotGap, err)
		}
	}

	// Closed list of needs no offer can meet (AMB-045):
	// free service/adapter with exponent, proof_policy, or finality -> complete even with conflict/loss.
	var conflictJ Journal
	other := freeSvc
	other.Terms = "other"
	_ = conflictJ.Add(wire.Pins{pin(freeSvc)}, "origin", 1, mustReviewSign(t, freeSvc, seed))
	_ = conflictJ.Add(wire.Pins{pin(freeSvc)}, "origin", 1, mustReviewSign(t, other, seed))
	conflictJ.NotePredecessor(Statement{RefusedKey: true})
	for _, impossible := range []map[string]any{
		{"role": "service", "capability": "c", "audience": "a", "paid": "free", "exponent": 6},
		{"role": "service", "capability": "c", "audience": "a", "paid": "free", "asset_id": "KNC-GENESIS", "exponent": 5},
		{"role": "service", "capability": "c", "audience": "a", "paid": "free", "proof_policy": "book-v1"},
		{"role": "service", "capability": "c", "audience": "a", "paid": "free", "finality": "booked"},
		{"role": "adapter", "capability": "c", "audience": "a", "paid": "free", "exponent": 0},
		{"role": "adapter", "capability": "c", "audience": "a", "paid": "free", "proof_policy": "book-v1"},
		{"role": "adapter", "capability": "c", "audience": "a", "paid": "free", "finality": "booked"},
	} {
		got, err := ResolveJournal(&conflictJ, 2, rawQuery(t, impossible), wire.Pins{pin(freeSvc)})
		if err != nil || !got.Complete || len(got.Candidates) != 0 {
			t.Errorf("impossible need %#v: got %#v err=%v", impossible, got, err)
		}
	}
	// Possible needs NOT in the closed list stay incomplete under conflict/loss:
	for _, possible := range []map[string]any{
		{"role": "service", "capability": "c", "audience": "a", "paid": "free", "operations": []string{}},
		{"role": "settlement", "capability": "c", "audience": "a", "issuers": []string{"a"}, "settlers": []string{"b"}},
	} {
		got, err := ResolveJournal(&conflictJ, 2, rawQuery(t, possible), wire.Pins{pin(freeSvc)})
		if err != nil || got.Complete {
			t.Errorf("non-closed need %#v became complete: %#v err=%v", possible, got, err)
		}
	}
}

func TestHeldConflictStaysConflictWhenAllKeysRetired(t *testing.T) {
	s1 := reviewSeed(201)
	s2 := reviewSeed(202)
	s3 := reviewSeed(203)
	both := keyRing{publicKey(s1), publicKey(s2)}
	none := keyRing{}
	third := keyRing{publicKey(s3)}

	a := sample()
	b := a
	b.Terms = "other"
	ra := string(mustReviewSign(t, a, s1))
	rb := string(mustReviewSign(t, b, s2))
	q := rawQuery(t, basicQuery("service"))

	// Before restart: trust step retires both keys -> still CONFLICT (complete=false).
	got, err := Resolve(2, []Step{
		{Ingest: &ra, Source: "origin"},
		{Ingest: &rb, Source: "origin"},
		ReplaceAuth(none, false),
	}, q, both)
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("retired conflict before restart became complete: %#v %v", got, err)
	}

	// After restart: trust step retires both keys then restart -> still CONFLICT (complete=false).
	got, err = Resolve(2, []Step{
		{Ingest: &ra, Source: "origin"},
		{Ingest: &rb, Source: "origin"},
		ReplaceAuth(none, false),
		{Restart: true},
	}, q, both)
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("retired conflict after restart became complete: %#v %v", got, err)
	}

	// Positive: authentic higher sequence signed by an already-trusted key ends
	// the conflict even after both original keys retired and restart.
	next := a
	next.Sequence = 2
	rNext := string(mustReviewSign(t, next, s3))
	allThree := keyRing{publicKey(s1), publicKey(s2), publicKey(s3)}
	got, err = Resolve(2, []Step{
		{Ingest: &ra, Source: "origin"},
		{Ingest: &rb, Source: "origin"},
		ReplaceAuth(third, false),
		{Restart: true},
		{Ingest: &rNext, Source: "origin"},
	}, q, allThree)
	if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 2 {
		t.Fatalf("higher sequence did not end retired conflict: %#v %v", got, err)
	}

	// When s3 is accepted later instead, the higher sequence ends the conflict
	// (making seq 2 usable), while the first-row gap keeps answers incomplete
	// until all sources are read again.
	empty := []string{}
	got, err = Resolve(2, []Step{
		{Ingest: &ra, Source: "origin"},
		{Ingest: &rb, Source: "origin"},
		ReplaceAuth(none, false),
		{Restart: true},
		ReplaceAuth(third, true),
		{Ingest: &rNext, Source: "origin"},
	}, q, both)
	if err != nil || got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 2 {
		t.Fatalf("higher sequence with later-accepted key: %#v %v", got, err)
	}
	got, err = Resolve(2, []Step{
		{Ingest: &ra, Source: "origin"},
		{Ingest: &rb, Source: "origin"},
		ReplaceAuth(none, false),
		{Restart: true},
		ReplaceAuth(third, true),
		{Ingest: &rNext, Source: "origin"},
		{AllSources: &empty},
	}, q, both)
	if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 2 {
		t.Fatalf("all_sources after later-accepted key: %#v %v", got, err)
	}
}

func TestHandoverHeldUnacceptedRecordAndFloor(t *testing.T) {
	s1 := reviewSeed(211)
	s2 := reviewSeed(212)
	k1Ring := keyRing{publicKey(s1)}
	k2Ring := keyRing{publicKey(s2)}
	q := rawQuery(t, basicQuery("service"))

	o5 := sample()
	o5.Sequence = 5
	r5Retired := mustReviewSign(t, o5, s1)

	// Predecessor holds seq 5 signed by s1, then retires s1 (no restart, no drop):
	// predecessor answer is complete, while record stays held for steps 2-4.
	var pred Journal
	if err := pred.Add(k1Ring, "origin", 1, r5Retired); err != nil {
		t.Fatal(err)
	}
	gotPred, err := ResolveJournal(&pred, 2, q, k2Ring)
	if err != nil || !gotPred.Complete || len(gotPred.Candidates) != 0 {
		t.Fatalf("predecessor retired single record: %#v %v", gotPred, err)
	}

	// After restart OR handover, held record without accepted signature stays held:
	// - offers nothing, answer is incomplete for its key
	// - lower sequence (seq 4) is STALE
	// - different body at seq 5 is CONFLICT
	// - same body at seq 5 with accepted sig becomes usable and complete
	// - SourcesRead clears incompleteness while keeping seq 5 held
	saved, err := pred.Save()
	if err != nil {
		t.Fatal(err)
	}
	for name, build := range map[string]func() *Journal{
		"restore": func() *Journal {
			j, err := Restore(saved, k2Ring)
			if err != nil {
				t.Fatal(err)
			}
			return j
		},
		"import": func() *Journal {
			j, err := ImportState(pred.Export(k2Ring), k2Ring, 2)
			if err != nil {
				t.Fatal(err)
			}
			return j
		},
	} {
		t.Run(name+" stale and conflict", func(t *testing.T) {
			j := build()
			got, err := ResolveJournal(j, 2, q, k2Ring)
			if err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("unaccepted held record became complete: %#v %v", got, err)
			}
			// Stale seq 4 must be rejected.
			o4 := o5
			o4.Sequence = 4
			if err := j.Add(k2Ring, "origin", 3, mustReviewSign(t, o4, s2)); err == nil || err.Error() != "STALE_SEQUENCE" {
				t.Fatalf("stale seq 4 was not rejected: %v", err)
			}
			// SourcesRead clears incompleteness, while seq 4 is STILL stale.
			j.SourcesRead(func() bool { return true })
			got, err = ResolveJournal(j, 3, q, k2Ring)
			if err != nil || !got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("SourcesRead did not clear unaccepted hold: %#v %v", got, err)
			}
			if err := j.Add(k2Ring, "origin", 4, mustReviewSign(t, o4, s2)); err == nil || err.Error() != "STALE_SEQUENCE" {
				t.Fatalf("stale seq 4 after SourcesRead was not rejected: %v", err)
			}
			// Different body at seq 5 causes CONFLICT.
			o5Other := o5
			o5Other.Terms = "other"
			if err := j.Add(k2Ring, "origin", 5, mustReviewSign(t, o5Other, s2)); err == nil || err.Error() != "CONFLICT" {
				t.Fatalf("different body at held seq 5 did not conflict: %v", err)
			}
			got, err = ResolveJournal(j, 5, q, k2Ring)
			if err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("conflict against held unaccepted record was not incomplete: %#v %v", got, err)
			}
		})

		t.Run(name+" same body accepted clears hold", func(t *testing.T) {
			j := build()
			if err := j.Add(k2Ring, "origin", 3, mustReviewSign(t, o5, s2)); err != nil {
				t.Fatalf("accepted sig over held body failed: %v", err)
			}
			got, err := ResolveJournal(j, 3, q, k2Ring)
			if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 5 {
				t.Fatalf("accepted sig over held body did not clear hold: %#v %v", got, err)
			}
		})

		t.Run(name+" higher sequence clears hold", func(t *testing.T) {
			j := build()
			o6 := o5
			o6.Sequence = 6
			if err := j.Add(k2Ring, "origin", 3, mustReviewSign(t, o6, s2)); err != nil {
				t.Fatalf("higher seq 6 failed: %v", err)
			}
			got, err := ResolveJournal(j, 3, q, k2Ring)
			if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 6 {
				t.Fatalf("higher seq 6 did not clear hold: %#v %v", got, err)
			}
		})
	}

	// Floor without its record: seq < floor is STALE (survives restart, handover, SourcesRead); seq == floor is accepted.
	jFloor, err := ImportState(PortableState{
		Statement: Statement{Floors: []KeySequence{{Key: o5.Key, Sequence: 5}}},
	}, k2Ring, 2)
	if err != nil {
		t.Fatal(err)
	}
	savedFloor, err := jFloor.Save()
	if err != nil {
		t.Fatal(err)
	}
	jFloor, err = Restore(savedFloor, k2Ring)
	if err != nil {
		t.Fatal(err)
	}
	jFloor.SourcesRead(func() bool { return true })
	o4 := o5
	o4.Sequence = 4
	if err := jFloor.Add(k2Ring, "origin", 3, mustReviewSign(t, o4, s2)); err == nil || err.Error() != "STALE_SEQUENCE" {
		t.Fatalf("seq 4 below floor 5 was not stale: %v", err)
	}
	if err := jFloor.Add(k2Ring, "origin", 3, mustReviewSign(t, o5, s2)); err != nil {
		t.Fatalf("seq 5 at floor 5 was rejected: %v", err)
	}

	// Dropped signature with sequence: superseded immediately when a higher sequence is imported.
	o6 := o5
	o6.Sequence = 6
	jSup, err := ImportState(PortableState{
		Records:   []string{string(mustReviewSign(t, o6, s2))},
		Statement: Statement{Dropped: []KeySequence{{Key: o5.Key, Sequence: 5}}},
	}, k2Ring, 2)
	if err != nil {
		t.Fatal(err)
	}
	gotSup, err := ResolveJournal(jSup, 2, q, keyRing{})
	if err != nil || !gotSup.Complete {
		t.Fatalf("higher imported sequence did not end older dropped signature: %#v %v", gotSup, err)
	}
}

func TestHeldRecordWithRetiredSignaturesBeforeAndAfterRestart(t *testing.T) {
	s1 := reviewSeed(213)
	s2 := reviewSeed(214)
	k1Ring := keyRing{publicKey(s1)}
	k2Ring := keyRing{publicKey(s2)}
	q := rawQuery(t, basicQuery("service"))
	qOther := rawQuery(t, map[string]any{"role": "service", "capability": "other", "audience": "a"})

	o5 := sample()
	o5.Sequence = 5
	o4 := o5
	o4.Sequence = 4
	o5Other := o5
	o5Other.Terms = "other"
	o6 := o5
	o6.Sequence = 6

	r5s1 := mustReviewSign(t, o5, s1)
	r4s2 := mustReviewSign(t, o4, s2)
	r5SameS2 := mustReviewSign(t, o5, s2)
	r5OtherS2 := mustReviewSign(t, o5Other, s2)
	r6s2 := mustReviewSign(t, o6, s2)

	for _, restart := range []bool{false, true} {
		label := "before_restart"
		if restart {
			label = "after_restart"
		}
		makeRetired := func(t *testing.T) *Journal {
			t.Helper()
			j := new(Journal)
			if err := j.Add(k1Ring, "origin", 1, r5s1); err != nil {
				t.Fatal(err)
			}
			if !restart {
				return j
			}
			saved, err := j.Save()
			if err != nil {
				t.Fatal(err)
			}
			restored, err := Restore(saved, k2Ring)
			if err != nil {
				t.Fatal(err)
			}
			return restored
		}

		t.Run(label+"/offers_nothing_and_completeness", func(t *testing.T) {
			j := makeRetired(t)
			got, err := ResolveJournal(j, 2, q, k2Ring)
			if err != nil || len(got.Candidates) != 0 || got.Complete == restart {
				t.Fatalf("got %#v err=%v, want empty and complete=%v", got, err, !restart)
			}
			gotOther, err := ResolveJournal(j, 2, qOther, k2Ring)
			if err != nil || len(gotOther.Candidates) != 0 || !gotOther.Complete {
				t.Fatalf("unrelated query got %#v err=%v, want empty complete", gotOther, err)
			}
		})

		t.Run(label+"/step2_lower_sequence_stale", func(t *testing.T) {
			j := makeRetired(t)
			if err := j.Add(k2Ring, "origin", 3, r4s2); err == nil || err.Error() != "STALE_SEQUENCE" {
				t.Fatalf("lower seq 4: got %v, want STALE_SEQUENCE", err)
			}
			got, err := ResolveJournal(j, 3, q, k2Ring)
			if err != nil || len(got.Candidates) != 0 || got.Complete == restart {
				t.Fatalf("after stale seq 4: got %#v err=%v, want empty and complete=%v", got, err, !restart)
			}
		})

		t.Run(label+"/step3_same_body_accepted_usable", func(t *testing.T) {
			j := makeRetired(t)
			if err := j.Add(k2Ring, "origin", 3, r5SameS2); err != nil {
				t.Fatalf("same body seq 5 with accepted sig failed: %v", err)
			}
			got, err := ResolveJournal(j, 3, q, k2Ring)
			if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 5 {
				t.Fatalf("after same body accepted: got %#v err=%v, want 1 candidate complete", got, err)
			}
		})

		t.Run(label+"/step4_different_body_conflict", func(t *testing.T) {
			j := makeRetired(t)
			if err := j.Add(k2Ring, "origin", 3, r5OtherS2); err == nil || err.Error() != "CONFLICT" {
				t.Fatalf("different body seq 5: got %v, want CONFLICT", err)
			}
			got, err := ResolveJournal(j, 3, q, k2Ring)
			if err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("after conflict: got %#v err=%v, want empty incomplete", got, err)
			}
			// Conflict stays a conflict across a subsequent restart.
			saved, err := j.Save()
			if err != nil {
				t.Fatal(err)
			}
			after, err := Restore(saved, k2Ring)
			if err != nil {
				t.Fatal(err)
			}
			gotAfter, err := ResolveJournal(after, 4, q, k2Ring)
			if err != nil || gotAfter.Complete || len(gotAfter.Candidates) != 0 {
				t.Fatalf("conflict after restart: got %#v err=%v, want empty incomplete", gotAfter, err)
			}
		})

		t.Run(label+"/step5_higher_sequence_replaces", func(t *testing.T) {
			j := makeRetired(t)
			if err := j.Add(k2Ring, "origin", 3, r6s2); err != nil {
				t.Fatalf("higher seq 6 failed: %v", err)
			}
			got, err := ResolveJournal(j, 3, q, k2Ring)
			if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 6 {
				t.Fatalf("after higher seq 6: got %#v err=%v, want seq 6 complete", got, err)
			}
		})
	}
}

func TestJournalDeduplicatesAndBoundsLog(t *testing.T) {
	o := sample()
	pins := wire.Pins{pin(o)}
	rec1, err := wire.Sign(o, seed)
	if err != nil {
		t.Fatal(err)
	}
	var j Journal
	// Same signed bytes from same source 3 times + padded whitespace copy -> 1 event, keeps first time.
	for _, ts := range []uint64{10, 20, 30} {
		if err := j.Add(pins, "mirror-a", ts, rec1); err != nil {
			t.Fatal(err)
		}
	}
	padded := []byte("  " + strings.Replace(string(rec1), ":", " : ", 1) + "  ")
	if err := j.Add(pins, "mirror-a", 40, padded); err != nil {
		t.Fatal(err)
	}
	saved, err := j.Save()
	if err != nil {
		t.Fatal(err)
	}
	var st state
	if err := json.Unmarshal(saved, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Events) != 1 || st.Events[0].Seen != 10 {
		t.Fatalf("exact copies grew journal or lost first time: %d events, seen=%d", len(st.Events), st.Events[0].Seen)
	}

	// Second distinct source is recorded once; repeating it adds nothing.
	if err := j.Add(pins, "mirror-b", 50, rec1); err != nil {
		t.Fatal(err)
	}
	if err := j.Add(pins, "mirror-b", 60, rec1); err != nil {
		t.Fatal(err)
	}
	saved, _ = j.Save()
	st = state{}
	_ = json.Unmarshal(saved, &st)
	if len(st.Events) != 2 {
		t.Fatalf("repeated second source grew journal: %d events", len(st.Events))
	}
	restored, err := Restore(saved, pins)
	if err != nil {
		t.Fatal(err)
	}
	v := restored.View(pins, 45)
	if len(v.Candidates) != 1 || len(v.Candidates[0].Sources) != 2 || v.Candidates[0].Age != 35 {
		t.Fatalf("restored sources or first time wrong: %#v", v)
	}

	// Alternating old offer (seq 1) and its withdrawal (seq 2) 20 times -> 1 event!
	w := wire.Withdrawal{Header: o.Header, Withdrawn: true}
	w.Sequence = 2
	recW, err := wire.Sign(w, seed)
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		_ = j.Add(pins, "mirror-a", 70, recW)
		_ = j.Add(pins, "mirror-a", 71, rec1)
	}
	saved, _ = j.Save()
	st = state{}
	_ = json.Unmarshal(saved, &st)
	if len(st.Events) != 1 {
		t.Fatalf("alternating offer and withdrawal grew journal: %d events", len(st.Events))
	}

	// Repeated dropped signatures (20 distinct keys from same source) stay bounded at 8 events and retain dropped flag.
	var jDrop Journal
	ring := keyRing{}
	for i := range 20 {
		s := reviewSeed(byte(220 + i))
		ring = append(ring, publicKey(s))
		if err := jDrop.Add(ring, "origin", uint64(1+i), mustReviewSign(t, o, s)); err != nil {
			t.Fatal(err)
		}
	}
	savedDrop, err := jDrop.Save()
	if err != nil {
		t.Fatal(err)
	}
	st = state{}
	_ = json.Unmarshal(savedDrop, &st)
	if len(st.Events) != 8 {
		t.Fatalf("dropped signatures grew journal to %d events, want 8", len(st.Events))
	}
	restoredDrop, err := Restore(savedDrop, ring)
	if err != nil {
		t.Fatal(err)
	}
	gotDrop, err := ResolveJournal(restoredDrop, 2, rawQuery(t, basicQuery("service")), keyRing{})
	if err != nil || gotDrop.Complete {
		t.Fatalf("restored dropped-signature hold was lost: %#v %v", gotDrop, err)
	}
}

func TestAllKeptSignaturesSurviveRestartAndHandover(t *testing.T) {
	q := rawQuery(t, basicQuery("service"))
	o := sample()

	t.Run("mixed accepted and retired signatures survive restart and export", func(t *testing.T) {
		s1 := reviewSeed(240)
		s2 := reviewSeed(241)
		both := keyRing{publicKey(s1), publicKey(s2)}
		only1 := keyRing{publicKey(s1)}
		only2 := keyRing{publicKey(s2)}

		r1 := mustReviewSign(t, o, s1)
		r2 := mustReviewSign(t, o, s2)

		var j Journal
		if err := j.Add(both, "origin", 1, r1); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(both, "origin", 2, r2); err != nil {
			t.Fatal(err)
		}

		// Restart while s1 is retired and s2 is accepted.
		saved, err := j.Save()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := Restore(saved, only2)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(restored.Portable(only2)); got != 2 {
			t.Fatalf("restart dropped kept retired signature: got %d, want 2", got)
		}
		// Later s2 is retired and s1 is accepted again: record is usable again,
		// and accepting s1 opens the first-row gap until sources are read again.
		restored.NoteKeyAccepted()
		got, err := ResolveJournal(restored, 3, q, only1)
		if err != nil || got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("re-accepted signature after restart: %#v %v", got, err)
		}
		restored.SourcesRead(func() bool { return true })
		got, err = ResolveJournal(restored, 4, q, only1)
		if err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("re-accepted signature after SourcesRead: %#v %v", got, err)
		}

		// Export while s1 is retired and s2 is accepted; import into successor.
		exp := j.Export(only2)
		if exp.Statement.Incomplete() || len(exp.Records) != 2 {
			t.Fatalf("export with mixed signatures: %#v", exp)
		}
		imp, err := ImportState(roundTripPortable(t, exp), only2, 3)
		if err != nil {
			t.Fatal(err)
		}
		imp.NoteKeyAccepted()
		got, err = ResolveJournal(imp, 3, q, only1)
		if err != nil || got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("re-accepted signature after import: %#v %v", got, err)
		}
		imp.SourcesRead(func() bool { return true })
		got, err = ResolveJournal(imp, 4, q, only1)
		if err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("re-accepted signature after import and SourcesRead: %#v %v", got, err)
		}
	})

	t.Run("all retired signatures survive restart and export and become usable when any returns", func(t *testing.T) {
		seeds := []wire.Seed{reviewSeed(242), reviewSeed(243), reviewSeed(244)}
		all := reviewPublicKeys(seeds)
		none := keyRing{}

		var j Journal
		for i, s := range seeds {
			if err := j.Add(all, "origin", uint64(i+1), mustReviewSign(t, o, s)); err != nil {
				t.Fatal(err)
			}
		}

		saved, err := j.Save()
		if err != nil {
			t.Fatal(err)
		}
		exp := j.Export(none)
		if len(exp.Records) != 3 || exp.Statement.RefusedKey {
			t.Fatalf("export with all retired signatures: got %d records, stmt=%#v (must not set refused_key)", len(exp.Records), exp.Statement)
		}

		for name, build := range map[string]func() *Journal{
			"restore": func() *Journal {
				r, err := Restore(saved, none)
				if err != nil {
					t.Fatal(err)
				}
				return r
			},
			"import": func() *Journal {
				r, err := ImportState(roundTripPortable(t, exp), none, 4)
				if err != nil {
					t.Fatal(err)
				}
				return r
			},
			"portable_only": func() *Journal {
				r, err := ImportState(PortableState{Records: j.Portable(none)}, none, 4)
				if err != nil {
					t.Fatal(err)
				}
				return r
			},
		} {
			t.Run(name, func(t *testing.T) {
				cur := build()
				if got := len(cur.Portable(none)); got != 3 {
					t.Fatalf("kept %d signatures, want 3", got)
				}
				// While none is accepted, answer is empty and incomplete.
				got, err := ResolveJournal(cur, 5, q, none)
				if err != nil || got.Complete || len(got.Candidates) != 0 {
					t.Fatalf("all retired became usable or complete: %#v %v", got, err)
				}
				// When any kept key (including the last) is accepted again, record is
				// usable and incomplete (row 1 gap) until sources are read again.
				for i, s := range seeds {
					fresh := build()
					fresh.NoteKeyAccepted()
					one := keyRing{publicKey(s)}
					got, err := ResolveJournal(fresh, 5, q, one)
					if err != nil || got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 1 {
						t.Fatalf("re-accepted key %d: %#v %v", i, got, err)
					}
					reExp := fresh.Export(one)
					if !reExp.Statement.RefusedKey || len(reExp.Records) != 3 {
						t.Fatalf("re-export with re-accepted key %d: len=%d stmt=%#v", i, len(reExp.Records), reExp.Statement)
					}
					fresh.SourcesRead(func() bool { return true })
					got, err = ResolveJournal(fresh, 6, q, one)
					if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 1 {
						t.Fatalf("re-accepted key %d after SourcesRead: %#v %v", i, got, err)
					}
				}
			})
		}
	})

	t.Run("conflict bodies keep all signatures across restart and export", func(t *testing.T) {
		sA1, sA2 := reviewSeed(245), reviewSeed(246)
		sB1, sB2 := reviewSeed(247), reviewSeed(248)
		all := keyRing{publicKey(sA1), publicKey(sA2), publicKey(sB1), publicKey(sB2)}
		onlySecond := keyRing{publicKey(sA2), publicKey(sB2)}
		onlyFirst := keyRing{publicKey(sA1), publicKey(sB1)}
		none := keyRing{}

		bodyA := o
		bodyB := o
		bodyB.Terms = "other"

		var j Journal
		if err := j.Add(all, "origin", 1, mustReviewSign(t, bodyA, sA1)); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(all, "origin", 2, mustReviewSign(t, bodyA, sA2)); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(all, "origin", 3, mustReviewSign(t, bodyB, sB1)); err == nil || err.Error() != "CONFLICT" {
			t.Fatalf("bodyB sig1: got %v, want CONFLICT", err)
		}
		if err := j.Add(all, "origin", 4, mustReviewSign(t, bodyB, sB2)); err == nil || err.Error() != "CONFLICT" {
			t.Fatalf("bodyB sig2: got %v, want CONFLICT", err)
		}

		saved, err := j.Save()
		if err != nil {
			t.Fatal(err)
		}
		for label, authAtTransfer := range map[string]keyRing{"mixed": onlySecond, "none": none} {
			exp := j.Export(authAtTransfer)
			if len(exp.Records) != 4 {
				t.Fatalf("%s conflict export: got %d records, want 4", label, len(exp.Records))
			}
			restored, err := Restore(saved, authAtTransfer)
			if err != nil {
				t.Fatal(err)
			}
			imported, err := ImportState(roundTripPortable(t, exp), authAtTransfer, 5)
			if err != nil {
				t.Fatal(err)
			}
			for path, cur := range map[string]*Journal{"restore": restored, "import": imported} {
				if got := len(cur.Portable(none)); got != 4 {
					t.Fatalf("%s/%s dropped conflict signatures: got %d, want 4", label, path, got)
				}
				// Re-accepting the previously retired conflict keys recognizes both signatures again.
				if got := len(acceptedSignatures(onlyFirst, cur.heads[o.Key])); got != 2 {
					t.Fatalf("%s/%s lost retired conflict signatures on re-acceptance: got %d, want 2", label, path, got)
				}
				res, err := ResolveJournal(cur, 5, q, onlyFirst)
				if err != nil || res.Complete || len(res.Candidates) != 0 {
					t.Fatalf("%s/%s conflict became usable or complete: %#v %v", label, path, res, err)
				}
			}
		}
	})

	t.Run("kept signature limit of 8 on save restore export and import", func(t *testing.T) {
		seeds := make([]wire.Seed, 10)
		records := make([]string, 10)
		for i := range seeds {
			seeds[i] = reviewSeed(byte(180 + i))
			records[i] = string(mustReviewSign(t, o, seeds[i]))
		}
		all8 := reviewPublicKeys(seeds[:8])
		none := keyRing{}

		// 8 retired signatures all survive Save/Restore and Export/Import; the 8th works when re-accepted.
		var j8 Journal
		for i := range 8 {
			if err := j8.Add(all8, "origin", uint64(i+1), []byte(records[i])); err != nil {
				t.Fatal(err)
			}
		}
		saved8, err := j8.Save()
		if err != nil {
			t.Fatal(err)
		}
		restored8, err := Restore(saved8, none)
		if err != nil {
			t.Fatal(err)
		}
		exp8 := j8.Export(none)
		if len(exp8.Records) != 8 {
			t.Fatalf("export of 8 retired signatures: got %d, want 8", len(exp8.Records))
		}
		imp8, err := ImportState(roundTripPortable(t, exp8), none, 9)
		if err != nil {
			t.Fatal(err)
		}
		for name, cur := range map[string]*Journal{"restore": restored8, "import": imp8} {
			if got := len(cur.Portable(none)); got != 8 {
				t.Fatalf("%s of 8 retired signatures: got %d, want 8", name, got)
			}
			// Check the 8th retired signature becomes usable on a copy when accepted again (row 1 gap open).
			savedCopy, err := cur.Save()
			if err != nil {
				t.Fatal(err)
			}
			copyJ, err := Restore(savedCopy, none)
			if err != nil {
				t.Fatal(err)
			}
			copyJ.NoteKeyAccepted()
			got, err := ResolveJournal(copyJ, 10, q, keyRing{publicKey(seeds[7])})
			if err != nil || got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("%s: 8th retired signature when accepted again: %#v %v", name, got, err)
			}
			copyJ.SourcesRead(func() bool { return true })
			got, err = ResolveJournal(copyJ, 11, q, keyRing{publicKey(seeds[7])})
			if err != nil || !got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("%s: 8th retired signature after SourcesRead: %#v %v", name, got, err)
			}
		}

		// After restarting with 8 retired signatures, a 9th accepted signature replaces one and stays at 8.
		only9th := keyRing{publicKey(seeds[8])}
		restored8.NoteKeyAccepted()
		if err := restored8.Add(only9th, "origin", 11, []byte(records[8])); err != nil {
			t.Fatal(err)
		}
		if got := len(restored8.Portable(only9th)); got != 8 {
			t.Fatalf("replacement after restart kept %d, want 8", got)
		}
		if got, err := ResolveJournal(restored8, 11, q, only9th); err != nil || got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("replacement after restart with later-accepted key: %#v %v", got, err)
		}
		restored8.SourcesRead(func() bool { return true })
		if got, err := ResolveJournal(restored8, 12, q, only9th); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("replacement after restart and SourcesRead: %#v %v", got, err)
		}

		// ImportState with 10 unaccepted signatures caps at 8 and marks dropped.
		imp10None, err := ImportState(PortableState{Records: records}, none, 10)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(imp10None.Portable(none)); got != 8 {
			t.Fatalf("import of 10 unaccepted signatures kept %d, want 8", got)
		}
		if len(imp10None.Statement().Dropped) != 1 {
			t.Fatal("import of 10 unaccepted signatures did not record drop")
		}
		imp10None.NoteKeyAccepted()
		if got, err := ResolveJournal(imp10None, 10, q, keyRing{publicKey(seeds[7])}); err != nil || got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("8th kept unaccepted signature when accepted again: %#v %v", got, err)
		}
		if got, err := ResolveJournal(imp10None, 10, q, keyRing{publicKey(seeds[9])}); err != nil || got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("dropped 10th signature was not incomplete: %#v %v", got, err)
		}

		// ImportState with 3 accepted (indices 7,8,9) + 7 unaccepted (indices 0..6):
		// keeps all 3 accepted + 5 unaccepted = 8, marks dropped.
		threeAccepted := reviewPublicKeys(seeds[7:10])
		impMixed, err := ImportState(PortableState{Records: records}, threeAccepted, 10)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(impMixed.Portable(none)); got != 8 {
			t.Fatalf("mixed import of 10 signatures kept %d, want 8", got)
		}
		if len(impMixed.Statement().Dropped) != 1 {
			t.Fatal("mixed import of 10 signatures did not record drop")
		}
		// All 3 accepted signatures must be kept (prioritized over unaccepted).
		for _, idx := range []int{7, 8, 9} {
			got, err := ResolveJournal(impMixed, 10, q, keyRing{publicKey(seeds[idx])})
			if err != nil || !got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("accepted signature %d was not prioritized on import: %#v %v", idx, got, err)
			}
		}
		// When none of the 8 kept signatures is accepted, dropped flag keeps answer incomplete.
		if got, err := ResolveJournal(impMixed, 10, q, none); err != nil || got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("mixed import with dropped signatures became complete when none accepted: %#v %v", got, err)
		}
		// Previously unaccepted kept signature (index 0) is usable when accepted again,
		// and incomplete until sources are read again.
		impMixed.NoteKeyAccepted()
		if got, err := ResolveJournal(impMixed, 10, q, keyRing{publicKey(seeds[0])}); err != nil || got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("kept unaccepted signature 0 when accepted again: %#v %v", got, err)
		}

		// Conflict with 9 signatures on Body A and 9 on Body B: caps at 8 per body (16 total).
		bodyB := o
		bodyB.Terms = "other"
		conflictRecs := make([]string, 0, 18)
		for i := range 9 {
			conflictRecs = append(conflictRecs, records[i], string(mustReviewSign(t, bodyB, seeds[i])))
		}
		impConf, err := ImportState(PortableState{Records: conflictRecs}, none, 10)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(impConf.Portable(none)); got != 16 {
			t.Fatalf("conflict import of 9+9 signatures kept %d, want 16", got)
		}
		if !impConf.heads[o.Key].conflict || len(impConf.Statement().Dropped) != 1 {
			t.Fatalf("conflict import lost conflict or dropped state: %#v", impConf.Statement())
		}
	})
}

func TestMalformedQueryWithUnsupportedRequirementIsMalformed(t *testing.T) {
	over32 := make([]string, 33)
	for i := range over32 {
		over32[i] = fmt.Sprintf("op-%d", i)
	}
	cases := map[string][]byte{
		"missing audience with scope":  []byte(`{"role":"service","capability":"c","scope":"private"}`),
		"bad role with scope":          []byte(`{"role":"bogus","capability":"c","audience":"a","scope":"private"}`),
		"bad effect with scope":        []byte(`{"role":"service","capability":"c","audience":"a","effect":"bogus","scope":"private"}`),
		"exponent 19 with scope":       []byte(`{"role":"service","capability":"c","audience":"a","exponent":19,"scope":"private"}`),
		"exponent string with scope":   []byte(`{"role":"service","capability":"c","audience":"a","exponent":"6","scope":"private"}`),
		"empty terms with authority":   []byte(`{"role":"service","capability":"c","audience":"a","terms":"","authority":"demo:a"}`),
		"bad finality with exposure":   []byte(`{"role":"service","capability":"c","audience":"a","finality":"bad id","exposure":10}`),
		"bad paid with scope":          []byte(`{"role":"service","capability":"c","audience":"a","paid":"both","scope":"private"}`),
		"bool string with scope":       []byte(`{"role":"service","capability":"c","audience":"a","include_sponsored":"true","scope":"private"}`),
		"dup operations with scope":    []byte(`{"role":"service","capability":"c","audience":"a","operations":["a","a"],"scope":"private"}`),
		"over32 settlers with scope":   rawQuery(t, map[string]any{"role": "service", "capability": "c", "audience": "a", "settlers": over32, "scope": "private"}),
		"null terms with scope":        []byte(`{"role":"service","capability":"c","audience":"a","terms":null,"scope":"private"}`),
		"negative exponent with scope": []byte(`{"role":"service","capability":"c","audience":"a","exponent":-1,"scope":"private"}`),
	}
	for name, raw := range cases {
		if _, err := ParseQuery(raw); err == nil || err.Error() == "UNSUPPORTED_REQUIREMENT" {
			t.Errorf("%s: ParseQuery got %v, want malformed error", name, err)
		}
		if _, err := Resolve(2, nil, raw, wire.Pins{}); err == nil || err.Error() == "UNSUPPORTED_REQUIREMENT" {
			t.Errorf("%s: Resolve got %v, want malformed error", name, err)
		}
	}

	// Positive control: valid known fields with unsupported requirement -> UNSUPPORTED_REQUIREMENT.
	validWithScope := []byte(`{"role":"service","capability":"c","audience":"a","exponent":6,"scope":"private"}`)
	if _, err := ParseQuery(validWithScope); err == nil || err.Error() != "UNSUPPORTED_REQUIREMENT" {
		t.Fatalf("valid query with scope: got %v, want UNSUPPORTED_REQUIREMENT", err)
	}
}

func TestMissingRecordFloorGapAcrossSourcesReadExportAndRestart(t *testing.T) {
	s1 := reviewSeed(250)
	s2 := reviewSeed(251)
	sBad := reviewSeed(252)
	k1Ring := keyRing{publicKey(s1)}
	k2Ring := keyRing{publicKey(s2)}
	bothRing := keyRing{publicKey(s1), publicKey(s2)}
	noneRing := keyRing{}

	oFloor := sample()
	oFloor.Capability = "cap-floor"
	oFloor.Sequence = 5
	oFloor4 := oFloor
	oFloor4.Sequence = 4
	oFloor6 := oFloor
	oFloor6.Sequence = 6
	wFloor5 := wire.Withdrawal{Header: oFloor.Header, Withdrawn: true}

	oOther := sample()
	oOther.Capability = "cap-other"
	oOther.Sequence = 1

	qFloor := rawQuery(t, map[string]any{"role": "service", "capability": "cap-floor", "audience": "a"})
	qOther := rawQuery(t, map[string]any{"role": "service", "capability": "cap-other", "audience": "a"})
	qImpossible := rawQuery(t, map[string]any{"role": "service", "capability": "cap-floor", "audience": "a", "issuers": []string{}})

	rOther := mustReviewSign(t, oOther, s2)
	rFloor4 := mustReviewSign(t, oFloor4, s2)
	rFloor5 := mustReviewSign(t, oFloor, s2)
	rFloor5Unauth := mustReviewSign(t, oFloor, sBad)
	rFloor6 := mustReviewSign(t, oFloor6, s2)
	rFloorW5, err := wire.Sign(wFloor5, s2)
	if err != nil {
		t.Fatal(err)
	}

	assertFloorGap := func(t *testing.T, label string, j *Journal) {
		t.Helper()
		if !j.Statement().Incomplete() || len(j.Statement().Floors) != 1 || j.Statement().Floors[0] != (KeySequence{Key: oFloor.Key, Sequence: 5}) {
			t.Fatalf("%s: Statement()=%#v, want incomplete with floor 5", label, j.Statement())
		}
		exp := j.Export(k2Ring)
		if !exp.Statement.Incomplete() || len(exp.Statement.Floors) != 1 || exp.Statement.Floors[0] != (KeySequence{Key: oFloor.Key, Sequence: 5}) {
			t.Fatalf("%s: Export().Statement=%#v, want incomplete with floor 5", label, exp.Statement)
		}
		rawKey, _ := wire.Canon(oFloor.Key)
		wantIssue := Issue{Ref: wire.Ref(rawKey), Reason: "INCOMPLETE"}
		view := j.View(k2Ring, 2)
		if !slices.Contains(view.Issues, wantIssue) {
			t.Fatalf("%s: View issues=%#v, missing %#v", label, view.Issues, wantIssue)
		}
		gotFloor, err := ResolveJournal(j, 2, qFloor, k2Ring)
		if err != nil || gotFloor.Complete || len(gotFloor.Candidates) != 0 {
			t.Fatalf("%s: floor key query got %#v err=%v, want empty incomplete", label, gotFloor, err)
		}
		gotOther, err := ResolveJournal(j, 2, qOther, k2Ring)
		if err != nil || !gotOther.Complete || len(gotOther.Candidates) != 1 {
			t.Fatalf("%s: unrelated key query got %#v err=%v, want 1 candidate complete", label, gotOther, err)
		}
		gotImp, err := ResolveJournal(j, 2, qImpossible, k2Ring)
		if err != nil || !gotImp.Complete || len(gotImp.Candidates) != 0 {
			t.Fatalf("%s: impossible need got %#v err=%v, want empty complete", label, gotImp, err)
		}
	}

	for name, build := range map[string]func(t *testing.T) *Journal{
		"statement_floors_import": func(t *testing.T) *Journal {
			t.Helper()
			j, err := ImportState(PortableState{
				Records:   []string{string(rOther)},
				Statement: Statement{Floors: []KeySequence{{Key: oFloor.Key, Sequence: 5}}},
			}, k2Ring, 2)
			if err != nil {
				t.Fatal(err)
			}
			return j
		},
		"statement_floors_note_predecessor": func(t *testing.T) *Journal {
			t.Helper()
			j := new(Journal)
			if err := j.Add(k2Ring, "origin", 1, rOther); err != nil {
				t.Fatal(err)
			}
			j.NotePredecessor(Statement{Floors: []KeySequence{{Key: oFloor.Key, Sequence: 5}}})
			return j
		},
		"statement_floors_superseding_lower_record": func(t *testing.T) *Journal {
			t.Helper()
			j, err := ImportState(PortableState{
				Records:   []string{string(rOther), string(rFloor4)},
				Statement: Statement{Floors: []KeySequence{{Key: oFloor.Key, Sequence: 5}}},
			}, k2Ring, 2)
			if err != nil {
				t.Fatal(err)
			}
			return j
		},
		"statement_dropped_missing_record": func(t *testing.T) *Journal {
			t.Helper()
			j, err := ImportState(PortableState{
				Records:   []string{string(rOther)},
				Statement: Statement{Dropped: []KeySequence{{Key: oFloor.Key, Sequence: 5}}},
			}, k2Ring, 2)
			if err != nil {
				t.Fatal(err)
			}
			return j
		},
	} {
		t.Run(name+"/persists_across_sources_read_export_import_restart", func(t *testing.T) {
			j := build(t)
			assertFloorGap(t, "initial", j)

			// SourcesRead does not end a floor whose record is missing.
			j.SourcesRead(func() bool { return true })
			assertFloorGap(t, "after SourcesRead", j)

			// Export and ImportState preserve the floor gap across SourcesRead.
			exp := roundTripPortable(t, j.Export(k2Ring))
			imp, err := ImportState(exp, k2Ring, 3)
			if err != nil {
				t.Fatal(err)
			}
			assertFloorGap(t, "after export+import", imp)
			imp.SourcesRead(func() bool { return true })
			assertFloorGap(t, "after export+import+SourcesRead", imp)

			// Save and Restore (restart) preserve the floor gap across SourcesRead.
			saved, err := imp.Save()
			if err != nil {
				t.Fatal(err)
			}
			restored, err := Restore(saved, k2Ring)
			if err != nil {
				t.Fatal(err)
			}
			assertFloorGap(t, "after restart", restored)
			restored.SourcesRead(func() bool { return true })
			assertFloorGap(t, "after restart+SourcesRead", restored)

			// Lower sequence is stale and does not end the gap.
			if err := restored.Add(k2Ring, "origin", 4, rFloor4); err == nil || err.Error() != "STALE_SEQUENCE" {
				t.Fatalf("seq 4 below floor 5: got %v, want STALE_SEQUENCE", err)
			}
			assertFloorGap(t, "after stale seq 4", restored)

			// Unauthentic record at floor sequence changes nothing.
			if err := restored.Add(k2Ring, "origin", 4, rFloor5Unauth); err == nil {
				t.Fatal("unauthentic seq 5 was accepted")
			}
			assertFloorGap(t, "after unauthentic seq 5", restored)
		})

		for _, endCase := range []struct {
			label     string
			rec       wire.Raw
			wantCand  int
			wantSeq   uint64
			readFirst bool
		}{
			{"ends_at_floor_sequence", rFloor5, 1, 5, true},
			{"ends_at_floor_sequence_without_sources_read", rFloor5, 1, 5, false},
			{"ends_at_higher_sequence", rFloor6, 1, 6, true},
			{"ends_at_higher_sequence_without_sources_read", rFloor6, 1, 6, false},
			{"ends_with_withdrawal_at_floor_sequence", rFloorW5, 0, 0, true},
		} {
			t.Run(name+"/"+endCase.label, func(t *testing.T) {
				j := build(t)
				if endCase.readFirst {
					j.SourcesRead(func() bool { return true })
				}
				if err := j.Add(k2Ring, "origin", 4, endCase.rec); err != nil {
					t.Fatalf("Add failed: %v", err)
				}
				got, err := ResolveJournal(j, 4, qFloor, k2Ring)
				if err != nil || !got.Complete || len(got.Candidates) != endCase.wantCand {
					t.Fatalf("after %s: got %#v err=%v, want complete with %d candidates", endCase.label, got, err, endCase.wantCand)
				}
				if endCase.wantCand == 1 && got.Candidates[0].Sequence != endCase.wantSeq {
					t.Fatalf("after %s: seq=%d want=%d", endCase.label, got.Candidates[0].Sequence, endCase.wantSeq)
				}
				exp := j.Export(k2Ring)
				if len(exp.Statement.Floors) != 0 {
					t.Fatalf("after %s: Export().Statement.Floors=%#v, want empty", endCase.label, exp.Statement.Floors)
				}
				if exp.Statement.Incomplete() {
					t.Fatalf("after %s: Export().Statement=%#v, want complete", endCase.label, exp.Statement)
				}
				saved, err := j.Save()
				if err != nil {
					t.Fatal(err)
				}
				restored, err := Restore(saved, k2Ring)
				if err != nil {
					t.Fatal(err)
				}
				gotAfter, err := ResolveJournal(restored, 4, qFloor, k2Ring)
				if err != nil || !gotAfter.Complete || len(gotAfter.Candidates) != endCase.wantCand {
					t.Fatalf("after %s+restart: got %#v err=%v, want complete", endCase.label, gotAfter, err)
				}
			})
		}
	}

	t.Run("sources_read_ends_refused_dropped_held_and_unaccepted_held_but_keeps_floor_gap", func(t *testing.T) {
		oDropHeld := sample()
		oDropHeld.Capability = "cap-drop-held"
		oUnaccHeld := sample()
		oUnaccHeld.Capability = "cap-unacc-held"

		qDropHeld := rawQuery(t, map[string]any{"role": "service", "capability": "cap-drop-held", "audience": "a"})
		qUnaccHeld := rawQuery(t, map[string]any{"role": "service", "capability": "cap-unacc-held", "audience": "a"})

		// Build predecessor with:
		// 1) dropped signature over held record oDropHeld (9 distinct keys)
		// 2) held record oUnaccHeld signed by retired s1
		// 3) missing-record floor for oFloor.Key at seq 5
		// 4) active record oOther signed by s2
		var pred Journal
		dropRing := keyRing{}
		for i := range 9 {
			sd := reviewSeed(byte(130 + i))
			dropRing = append(dropRing, publicKey(sd))
			if err := pred.Add(dropRing, "origin", 1, mustReviewSign(t, oDropHeld, sd)); err != nil {
				t.Fatal(err)
			}
		}
		if err := pred.Add(k1Ring, "origin", 1, mustReviewSign(t, oUnaccHeld, s1)); err != nil {
			t.Fatal(err)
		}
		if err := pred.Add(k2Ring, "origin", 1, rOther); err != nil {
			t.Fatal(err)
		}
		pred.NotePredecessor(Statement{
			Floors: []KeySequence{{Key: oFloor.Key, Sequence: 5}},
		})

		// Hand over to successor where only s2 is accepted (dropRing and s1 are retired).
		exp := roundTripPortable(t, pred.Export(k2Ring))
		succ, err := ImportState(exp, k2Ring, 2)
		if err != nil {
			t.Fatal(err)
		}

		// Before SourcesRead: all three key-scoped gaps are incomplete; unrelated oOther is complete.
		for label, q := range map[string][]byte{
			"dropped_held":  qDropHeld,
			"unacc_held":    qUnaccHeld,
			"missing_floor": qFloor,
		} {
			got, err := ResolveJournal(succ, 2, q, k2Ring)
			if err != nil || got.Complete {
				t.Fatalf("before SourcesRead %s: got %#v err=%v, want incomplete", label, got, err)
			}
		}
		if got, err := ResolveJournal(succ, 2, qOther, k2Ring); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("before SourcesRead unrelated: got %#v err=%v, want complete", got, err)
		}

		// After SourcesRead: dropped-over-held and unaccepted-held end; missing-record floor stays a gap.
		succ.SourcesRead(func() bool { return true })
		for label, q := range map[string][]byte{
			"dropped_held": qDropHeld,
			"unacc_held":   qUnaccHeld,
			"unrelated":    qOther,
		} {
			got, err := ResolveJournal(succ, 3, q, k2Ring)
			if err != nil || !got.Complete {
				t.Fatalf("after SourcesRead %s: got %#v err=%v, want complete", label, got, err)
			}
		}
		if got, err := ResolveJournal(succ, 3, qFloor, k2Ring); err != nil || got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("after SourcesRead missing_floor: got %#v err=%v, want incomplete", got, err)
		}

		// Also verify RefusedKey (reaches all answers) ends on SourcesRead while missing-record floor stays incomplete.
		jUnscoped, err := ImportState(PortableState{
			Records:   []string{string(rOther)},
			Statement: Statement{RefusedKey: true, Floors: []KeySequence{{Key: oFloor.Key, Sequence: 5}}},
		}, k2Ring, 2)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(jUnscoped, 2, qOther, k2Ring); err != nil || got.Complete {
			t.Fatalf("RefusedKey before SourcesRead: got %#v err=%v, want incomplete", got, err)
		}
		jUnscoped.SourcesRead(func() bool { return true })
		if got, err := ResolveJournal(jUnscoped, 3, qOther, k2Ring); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("RefusedKey after SourcesRead: got %#v err=%v, want complete", got, err)
		}
		if got, err := ResolveJournal(jUnscoped, 3, qFloor, k2Ring); err != nil || got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("floor after RefusedKey+SourcesRead: got %#v err=%v, want incomplete", got, err)
		}
	})

	t.Run("settlement_floor_without_record_scopes_completeness_and_survives_sources_read", func(t *testing.T) {
		svc := serviceOffer("bank")
		bank := settlementOffer("bank")
		bank.Sequence = 5
		rSvc := mustReviewSign(t, svc, s2)
		rBank5 := mustReviewSign(t, bank, s2)

		j, err := ImportState(PortableState{
			Records:   []string{string(rSvc)},
			Statement: Statement{Floors: []KeySequence{{Key: bank.Key, Sequence: 5}}},
		}, k2Ring, 2)
		if err != nil {
			t.Fatal(err)
		}
		j.SourcesRead(func() bool { return true })

		qPaid := rawQuery(t, fittingQuery("service"))
		qBank := rawQuery(t, basicQuery("settlement"))
		qFree := rawQuery(t, map[string]any{"role": "service", "capability": "c", "audience": "a", "paid": "free"})
		qOtherSettler := rawQuery(t, map[string]any{"role": "service", "capability": "c", "audience": "a", "paid": "paid", "settlers": []string{"other-bank"}})

		if got, err := ResolveJournal(j, 3, qPaid, k2Ring); err != nil || got.Complete {
			t.Fatalf("paid service with missing settlement floor: got %#v err=%v, want incomplete", got, err)
		}
		if got, err := ResolveJournal(j, 3, qBank, k2Ring); err != nil || got.Complete {
			t.Fatalf("settlement query with missing settlement floor: got %#v err=%v, want incomplete", got, err)
		}
		if got, err := ResolveJournal(j, 3, qFree, k2Ring); err != nil || !got.Complete {
			t.Fatalf("free query affected by settlement floor: got %#v err=%v, want complete", got, err)
		}
		if got, err := ResolveJournal(j, 3, qOtherSettler, k2Ring); err != nil || !got.Complete {
			t.Fatalf("other-settler query affected by settlement floor: got %#v err=%v, want complete", got, err)
		}

		// Arrival of settlement record at seq 5 ends the gap.
		if err := j.Add(k2Ring, "origin", 4, rBank5); err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(j, 4, qPaid, k2Ring); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("paid service after bank seq 5: got %#v err=%v, want 1 candidate complete", got, err)
		}
		if got, err := ResolveJournal(j, 4, qBank, k2Ring); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("settlement query after bank seq 5: got %#v err=%v, want 1 candidate complete", got, err)
		}
	})

	t.Run("floor_and_dropped_with_held_record_at_or_above_sequence", func(t *testing.T) {
		// Floor at 5 with accepted record at 5 is not a missing-record floor.
		jAt, err := ImportState(PortableState{
			Records:   []string{string(rFloor5)},
			Statement: Statement{Floors: []KeySequence{{Key: oFloor.Key, Sequence: 5}}},
		}, k2Ring, 2)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(jAt, 2, qFloor, k2Ring); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("floor with matching accepted record became incomplete: %#v %v", got, err)
		}
		if exp := jAt.Export(k2Ring); exp.Statement.Incomplete() {
			t.Fatalf("floor with matching accepted record exported incomplete statement: %#v", exp.Statement)
		}

		// Exported Dropped at seq 5 is superseded by imported seq 6 (also if seq 6 key retires later).
		jSup, err := ImportState(PortableState{
			Records: []string{string(rFloor6)},
			Statement: Statement{
				Dropped: []KeySequence{{Key: oFloor.Key, Sequence: 5}},
			},
		}, k2Ring, 2)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(jSup, 2, qFloor, noneRing); err != nil || !got.Complete {
			t.Fatalf("superseded Dropped kept seq 6 incomplete: %#v %v", got, err)
		}

		// Dropped over held record at seq 5 stays scoped (does not leak to unrelated key).
		jScopedDrop, err := ImportState(PortableState{
			Records: []string{string(rFloor5), string(rOther)},
			Statement: Statement{
				Dropped: []KeySequence{{Key: oFloor.Key, Sequence: 5}},
			},
		}, bothRing, 2)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(jScopedDrop, 2, qOther, k1Ring); err != nil || !got.Complete {
			t.Fatalf("scoped dropped signature over held record leaked to unrelated key: %#v %v", got, err)
		}
		if got, err := ResolveJournal(jScopedDrop, 2, qFloor, noneRing); err != nil || got.Complete {
			t.Fatalf("scoped dropped signature over held record failed to hold own key: %#v %v", got, err)
		}
		jScopedDrop.SourcesRead(func() bool { return true })
		if got, err := ResolveJournal(jScopedDrop, 3, qFloor, noneRing); err != nil || !got.Complete {
			t.Fatalf("SourcesRead did not end dropped signature over held record: %#v %v", got, err)
		}
	})
}
