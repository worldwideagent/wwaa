package discovery

import (
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/evidence"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"testing"
)

func TestContestedSettlementContentsDoNotCount(t *testing.T) {
	service := serviceOffer("bank")
	otherRail := wire.Tuple{RailID: "other-rail", Asset: "EUR", Exponent: 2, ProofPolicy: "book", Finality: "final"}
	bank := settlementOffer("bank")
	bank.Rails = []wire.Rail{{Tuple: otherRail, Operations: []string{"status", "reconcile"}}}
	other := bank
	other.Terms = "other"

	query := fittingQuery("service")
	query["operations"] = []string{"reserve"}
	pins := wire.Pins{pin(service), pin(bank)}

	// Contested settlement whose held bodies have another asset, another rail,
	// and lack the requested operation still hides a fitting service rail.
	got := runSteps(t, 2, query, pins, ingest(t, service), ingest(t, bank), ingest(t, other))
	if got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("contested settlement contents were trusted: %#v", got)
	}

	// Same rule for an adapter with a fitting rail.
	adapter := serviceOffer("bank")
	adapter.Role = "adapter"
	adapterQuery := fittingQuery("adapter")
	adapterQuery["operations"] = []string{"reserve"}
	got = runSteps(t, 2, adapterQuery, wire.Pins{pin(adapter), pin(bank)}, ingest(t, adapter), ingest(t, bank), ingest(t, other))
	if got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("contested settlement contents hid adapter incompleteness: %#v", got)
	}

	// Dropped-signature settlement whose held body has non-matching rail and
	// lacks the requested operation still makes the fitting service incomplete.
	seeds := make([]wire.Seed, 9)
	ring := keyRing{}
	var journal Journal
	if err := journal.Add(keyRing{publicKey(seed)}, "origin", 1, mustReviewSign(t, service, seed)); err != nil {
		t.Fatal(err)
	}
	for i := range seeds {
		seeds[i] = reviewSeed(byte(130 + i))
		ring = append(ring, publicKey(seeds[i]))
		if err := journal.Add(ring, "origin", 1, mustReviewSign(t, bank, seeds[i])); err != nil {
			t.Fatal(err)
		}
	}
	onlyService := keyRing{publicKey(seed)}
	gotDropped, err := ResolveJournal(&journal, 2, rawQuery(t, query), onlyService)
	if err != nil || gotDropped.Complete || len(gotDropped.Candidates) != 0 {
		t.Fatalf("dropped settlement contents were trusted: %#v %v", gotDropped, err)
	}

	// Positive controls: when no usable offer fits the need and allows the
	// settlement issuer, the contested settlement cannot hide a candidate.
	wrongBankService := serviceOffer("other-bank")
	got = runSteps(t, 2, query, wire.Pins{pin(wrongBankService), pin(bank)}, ingest(t, wrongBankService), ingest(t, bank), ingest(t, other))
	if !got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("unrelated settlement hid the answer: %#v", got)
	}
	wrongAssetQuery := fittingQuery("service")
	wrongAssetQuery["asset_id"] = "EUR"
	got = runSteps(t, 2, wrongAssetQuery, pins, ingest(t, service), ingest(t, bank), ingest(t, other))
	if !got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("unfitting service rail let settlement hide the answer: %#v", got)
	}
}

func TestContestedSearchedRoleContentsDoNotCount(t *testing.T) {
	first := sample()
	first.Release = "other-release"
	first.Terms = "other-terms"
	first.Proof = "other-proof"
	first.Effect = "execute"
	first.Sponsored = true
	first.Rails = []wire.Rail{}
	second := first
	second.Terms = "third-terms"

	pins := wire.Pins{pin(first)}
	query := map[string]any{
		"role":              "service",
		"capability":        "c",
		"audience":          "a",
		"release":           "v1",
		"terms":             "t",
		"proof":             "p",
		"effect":            "observe",
		"paid":              "paid",
		"asset_id":          "USD",
		"rail_id":           "r",
		"operations":        []string{"reserve"},
		"include_sponsored": false,
	}
	got := runSteps(t, 2, query, pins, ingest(t, first), ingest(t, second))
	if got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("contested service fields hid incompleteness: %#v", got)
	}

	// Positive control: excluding the issuer by list makes the answer complete.
	query["issuers"] = []string{"other-issuer"}
	got = runSteps(t, 2, query, pins, ingest(t, first), ingest(t, second))
	if !got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("excluded issuer still hid the answer: %#v", got)
	}

	// Same rule for a contested settlement record on a settlement query.
	bank1 := settlementOffer("bank")
	bank1.Release = "other-release"
	bank1.Rails = []wire.Rail{{Tuple: wire.Tuple{RailID: "other-rail", Asset: "EUR", Exponent: 2, ProofPolicy: "book", Finality: "final"}, Operations: []string{"status", "reconcile"}}}
	bank2 := bank1
	bank2.Terms = "other-terms"
	settlementQuery := map[string]any{
		"role":       "settlement",
		"capability": "c",
		"audience":   "a",
		"release":    "v1",
		"asset_id":   "USD",
		"rail_id":    "r",
		"operations": []string{"reserve"},
	}
	got = runSteps(t, 2, settlementQuery, wire.Pins{pin(bank1)}, ingest(t, bank1), ingest(t, bank2))
	if got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("contested settlement fields hid incompleteness on settlement query: %#v", got)
	}
	settlementQuery["settlers"] = []string{"other-bank"}
	got = runSteps(t, 2, settlementQuery, wire.Pins{pin(bank1)}, ingest(t, bank1), ingest(t, bank2))
	if !got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("excluded settler still hid settlement query: %#v", got)
	}
}

func TestImpossibleNeedsAreCompleteDespiteLoss(t *testing.T) {
	service := sample()
	other := service
	other.Terms = "other"
	var journal Journal
	pins := wire.Pins{pin(service)}
	for i, offer := range []wire.Offer{service, other} {
		err := journal.Add(pins, "origin", 1, mustReviewSign(t, offer, seed))
		if i == 0 && err != nil || i == 1 && err == nil {
			t.Fatalf("conflict setup %d: %v", i, err)
		}
	}
	journal.NotePredecessor(Statement{RefusedKey: true, Dropped: []KeySequence{{Key: service.Key, Sequence: 1}}})
	tests := []map[string]any{
		{"role": "settlement", "capability": "c", "audience": "a", "paid": "free"},
		{"role": "service", "capability": "c", "audience": "a", "paid": "free", "asset_id": "USD"},
		{"role": "service", "capability": "c", "audience": "a", "paid": "free", "rail_id": "r"},
		{"role": "service", "capability": "c", "audience": "a", "paid": "free", "operations": []string{"reserve"}},
		{"role": "service", "capability": "c", "audience": "a", "paid": "free", "settlers": []string{"bank"}},
		{"role": "service", "capability": "c", "audience": "a", "issuers": []string{}},
		{"role": "service", "capability": "c", "audience": "a", "settlers": []string{}},
	}
	for _, query := range tests {
		got, err := ResolveJournal(&journal, 2, rawQuery(t, query), pins)
		if err != nil || !got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("impossible need %#v: %#v %v", query, got, err)
		}
	}
	got, err := ResolveJournal(&journal, 2, rawQuery(t, basicQuery("service")), pins)
	if err != nil || got.Complete {
		t.Fatalf("possible need ignored conflict and loss: %#v %v", got, err)
	}
}

func TestAcceptedRecordPreventsInferredLoss(t *testing.T) {
	firstSeed := reviewSeed(101)
	secondSeed := reviewSeed(102)
	both := keyRing{publicKey(firstSeed), publicKey(secondSeed)}
	remaining := keyRing{publicKey(secondSeed)}
	firstOffer := sample()
	first := mustReviewSign(t, firstOffer, firstSeed)
	secondOffer := firstOffer
	secondOffer.Sequence = 2
	second := mustReviewSign(t, secondOffer, secondSeed)

	var journal Journal
	if err := journal.Add(both, "origin", 1, first); err != nil {
		t.Fatal(err)
	}
	if err := journal.Add(both, "origin", 1, second); err != nil {
		t.Fatal(err)
	}
	saved, err := journal.Save()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Restore(saved, remaining)
	if err != nil {
		t.Fatal(err)
	}
	query := rawQuery(t, basicQuery("service"))
	got, err := ResolveJournal(restored, 2, query, remaining)
	if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 2 {
		t.Fatalf("accepted higher sequence became a lost key: %#v %v", got, err)
	}
	portable := journal.Portable(remaining)
	if len(portable) != 1 || portable[0] != string(second) {
		t.Fatalf("export included a refused signature: %#v", portable)
	}

	imported, err := ImportState(PortableState{Records: []string{string(first), string(second)}}, remaining, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(imported, 2, query, remaining)
	if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 2 {
		t.Fatalf("accepted imported higher sequence became a lost key: %#v %v", got, err)
	}

	second = mustReviewSign(t, firstOffer, secondSeed)
	var sameBody Journal
	if err := sameBody.Add(both, "origin", 1, first); err != nil {
		t.Fatal(err)
	}
	if err := sameBody.Add(both, "origin", 1, second); err != nil {
		t.Fatal(err)
	}
	portable = sameBody.Portable(remaining)
	if len(portable) != 2 {
		t.Fatalf("same-body export dropped a kept unaccepted signature: %#v", portable)
	}
	imported, err = ImportState(PortableState{Records: portable}, remaining, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(imported, 2, query, remaining)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("accepted signature over the same body became a lost key: %#v %v", got, err)
	}
	// When the previously retired key is accepted again later, the record is
	// usable again, and telling the journal opens the first-row gap until sources are read.
	imported.NoteKeyAccepted()
	got, err = ResolveJournal(imported, 2, query, keyRing{publicKey(firstSeed)})
	if err != nil || got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("re-accepted signature was lost or stayed complete across export/import: %#v %v", got, err)
	}
	imported.SourcesRead(func() bool { return true })
	got, err = ResolveJournal(imported, 3, query, keyRing{publicKey(firstSeed)})
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("source read did not end gap after re-accepted signature: %#v %v", got, err)
	}
}

func TestConflictStaysConflictWhileAnyBodyAccepted(t *testing.T) {
	firstSeed := reviewSeed(111)
	secondSeed := reviewSeed(112)
	thirdSeed := reviewSeed(113)
	ring := keyRing{publicKey(firstSeed), publicKey(secondSeed)}
	first := sample()
	second := first
	second.Terms = "other"
	var journal Journal
	if err := journal.Add(ring, "origin", 1, mustReviewSign(t, first, firstSeed)); err != nil {
		t.Fatal(err)
	}
	if err := journal.Add(ring, "origin", 1, mustReviewSign(t, second, secondSeed)); err == nil {
		t.Fatal("expected conflict")
	}

	// Both bodies accepted: conflict.
	view := journal.View(ring, 2)
	if len(view.Candidates) != 0 || len(view.Issues) != 1 || view.Issues[0].Reason != "CONFLICT" {
		t.Fatalf("accepted conflict was not reported: %#v", view)
	}

	// One body withdrawn, the other still accepted: MUST stay CONFLICT, not usable.
	remaining := keyRing{publicKey(secondSeed)}
	view = journal.View(remaining, 2)
	if len(view.Candidates) != 0 || len(view.Issues) != 1 || view.Issues[0].Reason != "CONFLICT" {
		t.Fatalf("withdrawn body made the other conflict body usable: %#v", view)
	}
	query := rawQuery(t, basicQuery("service"))
	got, err := ResolveJournal(&journal, 2, query, remaining)
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("conflict with one accepted body became usable or complete: %#v %v", got, err)
	}

	// Neither body accepted: a held conflict stays a conflict when all keys are retired.
	view = journal.View(keyRing{}, 2)
	if len(view.Candidates) != 0 || len(view.Issues) != 1 || view.Issues[0].Reason != "CONFLICT" {
		t.Fatalf("retired conflict did not stay a conflict: %#v", view)
	}
	got, err = ResolveJournal(&journal, 2, query, keyRing{})
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("retired conflict became complete: %#v %v", got, err)
	}

	// A third different body is kept: while only the third body is accepted, conflict stays.
	third := first
	third.Terms = "third"
	allThree := keyRing{publicKey(firstSeed), publicKey(secondSeed), publicKey(thirdSeed)}
	if err := journal.Add(allThree, "origin", 1, mustReviewSign(t, third, thirdSeed)); err == nil {
		t.Fatal("expected conflict for third body")
	}
	onlyThird := keyRing{publicKey(thirdSeed)}
	view = journal.View(onlyThird, 2)
	if len(view.Candidates) != 0 || len(view.Issues) != 1 || view.Issues[0].Reason != "CONFLICT" {
		t.Fatalf("third body alone did not keep conflict: %#v", view)
	}
	view = journal.View(keyRing{}, 2)
	if len(view.Candidates) != 0 || len(view.Issues) != 1 || view.Issues[0].Reason != "CONFLICT" {
		t.Fatalf("three retired conflict bodies did not stay conflict: %#v", view)
	}

	// Positive check: an authentic higher sequence ends the conflict.
	next := first
	next.Sequence = 2
	if err := journal.Add(remaining, "origin", 3, mustReviewSign(t, next, secondSeed)); err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(&journal, 3, query, remaining)
	if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 2 {
		t.Fatalf("authentic higher sequence did not end conflict: %#v %v", got, err)
	}

	// A conflict with a dropped signature and no accepted body still stays CONFLICT and incomplete.
	var droppedConflict Journal
	seeds := make([]wire.Seed, 9)
	dropRing := keyRing{}
	for i := range seeds {
		seeds[i] = reviewSeed(byte(140 + i))
		dropRing = append(dropRing, publicKey(seeds[i]))
		if err := droppedConflict.Add(dropRing, "origin", 1, mustReviewSign(t, first, seeds[i])); err != nil {
			t.Fatal(err)
		}
	}
	dropRing = append(dropRing, publicKey(secondSeed))
	if err := droppedConflict.Add(dropRing, "origin", 1, mustReviewSign(t, second, secondSeed)); err == nil {
		t.Fatal("expected conflict")
	}
	view = droppedConflict.View(remaining, 2)
	if len(view.Candidates) != 0 || len(view.Issues) != 1 || view.Issues[0].Reason != "CONFLICT" {
		t.Fatalf("conflict with dropped signature and one accepted body: %#v", view)
	}
	view = droppedConflict.View(keyRing{}, 2)
	if len(view.Candidates) != 0 || len(view.Issues) != 1 || view.Issues[0].Reason != "CONFLICT" {
		t.Fatalf("conflict with dropped signature and no accepted body did not stay conflict: %#v", view)
	}
	got, err = ResolveJournal(&droppedConflict, 2, query, keyRing{})
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("conflict with dropped signature and no accepted body became complete: %#v %v", got, err)
	}
}

func TestConflictWithdrawnSignatureAcrossPortableRestoreImport(t *testing.T) {
	firstSeed := reviewSeed(151)
	secondSeed := reviewSeed(152)
	both := keyRing{publicKey(firstSeed), publicKey(secondSeed)}
	onlySecond := keyRing{publicKey(secondSeed)}

	first := sample()
	second := first
	second.Terms = "other"
	r1 := mustReviewSign(t, first, firstSeed)
	r2 := mustReviewSign(t, second, secondSeed)

	var journal Journal
	if err := journal.Add(both, "origin", 1, r1); err != nil {
		t.Fatal(err)
	}
	if err := journal.Add(both, "origin", 1, r2); err == nil {
		t.Fatal("expected conflict")
	}

	ownQuery := rawQuery(t, basicQuery("service"))
	otherQuery := rawQuery(t, map[string]any{"role": "service", "capability": "other", "audience": "a"})

	// Portable must not export only the remaining accepted body of a conflict.
	portable := journal.Portable(onlySecond)
	if len(portable) != 2 {
		t.Fatalf("portable export dropped the unaccepted conflicting body: %#v", portable)
	}
	// When no body of the conflict has an accepted signature, Portable still
	// carries the held conflicting bodies and Export names the refused key so a
	// successor does not lose the key silently.
	unaccepted := journal.Portable(keyRing{})
	if len(unaccepted) != 2 {
		t.Fatalf("portable export lost unauthenticated conflict: %#v", unaccepted)
	}
	unacceptedExport := journal.Export(keyRing{})
	if len(unacceptedExport.Records) != 2 || unacceptedExport.Statement.RefusedKey {
		t.Fatalf("export unauthenticated conflict must keep records without setting refused_key: %#v", unacceptedExport)
	}
	for name, state := range map[string]PortableState{
		"portable records only": {Records: unaccepted},
		"full export":           unacceptedExport,
	} {
		t.Run("unauthenticated conflict "+name, func(t *testing.T) {
			imp, err := ImportState(state, keyRing{}, 2)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ResolveJournal(imp, 2, ownQuery, keyRing{})
			if err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("imported unauthenticated conflict became complete: %#v %v", got, err)
			}
			gotOther, err := ResolveJournal(imp, 2, otherQuery, keyRing{})
			if err != nil || !gotOther.Complete {
				t.Fatalf("imported unauthenticated conflict held unrelated query: %#v %v", gotOther, err)
			}
			imp2, err := ImportState(imp.Export(keyRing{}), keyRing{}, 2)
			if err != nil {
				t.Fatal(err)
			}
			got, err = ResolveJournal(imp2, 2, ownQuery, keyRing{})
			if err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("second handover lost unauthenticated conflict: %#v %v", got, err)
			}
			gotOther, err = ResolveJournal(imp2, 2, otherQuery, keyRing{})
			if err != nil || !gotOther.Complete {
				t.Fatalf("second handover held unrelated query: %#v %v", gotOther, err)
			}
		})
	}

	// Restore with one conflicting body no longer accepted must not yield a
	// usable offer and must mark the key incomplete across restarts.
	saved, err := journal.Save()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Restore(saved, onlySecond)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ResolveJournal(restored, 2, ownQuery, onlySecond)
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("restored conflict became usable or complete: %#v %v", got, err)
	}
	gotOther, err := ResolveJournal(restored, 2, otherQuery, onlySecond)
	if err != nil || !gotOther.Complete {
		t.Fatalf("restored conflict held an unrelated query: %#v %v", gotOther, err)
	}
	// Surviving a second restart and a re-arrival of the same-sequence body.
	saved2, err := restored.Save()
	if err != nil {
		t.Fatal(err)
	}
	restored2, err := Restore(saved2, onlySecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored2.Add(onlySecond, "origin", 3, r2); err == nil {
		t.Fatal("same-sequence arrival cleared restored conflict")
	}
	got, err = ResolveJournal(restored2, 3, ownQuery, onlySecond)
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("second restart made conflict usable or complete: %#v %v", got, err)
	}
	// Positive check: an authentic higher sequence ends the restored conflict.
	next := second
	next.Sequence = 2
	if err := restored2.Add(onlySecond, "origin", 4, mustReviewSign(t, next, secondSeed)); err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(restored2, 4, ownQuery, onlySecond)
	if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 2 {
		t.Fatalf("higher sequence did not end restored conflict: %#v %v", got, err)
	}

	// ImportState in both record orders must not yield a usable offer and must
	// mark the key incomplete.
	for name, records := range map[string][]string{
		"from portable":    portable,
		"unaccepted first": {string(r1), string(r2)},
		"accepted first":   {string(r2), string(r1)},
	} {
		t.Run(name, func(t *testing.T) {
			imported, err := ImportState(PortableState{Records: records}, onlySecond, 2)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ResolveJournal(imported, 2, ownQuery, onlySecond)
			if err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("imported conflict became usable or complete: %#v %v", got, err)
			}
			gotOther, err := ResolveJournal(imported, 2, otherQuery, onlySecond)
			if err != nil || !gotOther.Complete {
				t.Fatalf("imported conflict held an unrelated query: %#v %v", gotOther, err)
			}
			savedImp, err := imported.Save()
			if err != nil {
				t.Fatal(err)
			}
			restoredImp, err := Restore(savedImp, onlySecond)
			if err != nil {
				t.Fatal(err)
			}
			got, err = ResolveJournal(restoredImp, 2, ownQuery, onlySecond)
			if err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("restarted imported conflict became usable or complete: %#v %v", got, err)
			}
			if err := restoredImp.Add(onlySecond, "origin", 3, mustReviewSign(t, next, secondSeed)); err != nil {
				t.Fatal(err)
			}
			got, err = ResolveJournal(restoredImp, 3, ownQuery, onlySecond)
			if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 2 {
				t.Fatalf("higher sequence did not end imported conflict: %#v %v", got, err)
			}
		})
	}

	// A lost higher sequence on restart must not resurrect a superseded lower sequence.
	var seqJournal Journal
	if err := seqJournal.Add(both, "origin", 1, mustReviewSign(t, first, secondSeed)); err != nil {
		t.Fatal(err)
	}
	higher := first
	higher.Sequence = 2
	if err := seqJournal.Add(both, "origin", 2, mustReviewSign(t, higher, firstSeed)); err != nil {
		t.Fatal(err)
	}
	savedSeq, err := seqJournal.Save()
	if err != nil {
		t.Fatal(err)
	}
	restoredSeq, err := Restore(savedSeq, onlySecond)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(restoredSeq, 3, ownQuery, onlySecond)
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("lost higher sequence resurrected lower sequence: %#v %v", got, err)
	}

	// Settlement conflict with one withdrawn signature through Portable,
	// Restore, and ImportState: fitting service query stays incomplete and
	// does not join the remaining settlement body; unrelated query stays complete.
	service := serviceOffer("bank")
	serviceRec := mustReviewSign(t, service, secondSeed)
	bank1 := settlementOffer("bank")
	bank2 := bank1
	bank2.Terms = "other-bank-terms"
	b1 := mustReviewSign(t, bank1, firstSeed)
	b2 := mustReviewSign(t, bank2, secondSeed)
	var bankJournal Journal
	if err := bankJournal.Add(both, "origin", 1, serviceRec); err != nil {
		t.Fatal(err)
	}
	if err := bankJournal.Add(both, "origin", 1, b1); err != nil {
		t.Fatal(err)
	}
	if err := bankJournal.Add(both, "origin", 1, b2); err == nil {
		t.Fatal("expected settlement conflict")
	}
	fitQ := rawQuery(t, fittingQuery("service"))
	freeQ := rawQuery(t, map[string]any{"role": "service", "capability": "c", "audience": "a", "paid": "free"})
	savedBank, err := bankJournal.Save()
	if err != nil {
		t.Fatal(err)
	}
	restoredBank, err := Restore(savedBank, onlySecond)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(restoredBank, 2, fitQ, onlySecond)
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("restored settlement conflict became usable or complete: %#v %v", got, err)
	}
	got, err = ResolveJournal(restoredBank, 2, freeQ, onlySecond)
	if err != nil || !got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("restored settlement conflict hid free query: %#v %v", got, err)
	}
	importedBank, err := ImportState(PortableState{Records: bankJournal.Portable(onlySecond)}, onlySecond, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(importedBank, 2, fitQ, onlySecond)
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("imported settlement conflict became usable or complete: %#v %v", got, err)
	}
}

func TestDroppedSignatureIsScopedAndEndsAtHigherSequence(t *testing.T) {
	o := sample()
	seeds := make([]wire.Seed, 9)
	ring := keyRing{}
	var journal Journal
	for i := range seeds {
		seeds[i] = reviewSeed(byte(120 + i))
		ring = append(ring, publicKey(seeds[i]))
		if err := journal.Add(ring, "origin", 1, mustReviewSign(t, o, seeds[i])); err != nil {
			t.Fatal(err)
		}
	}
	statement := journal.Statement()
	imported, err := ImportState(PortableState{Records: journal.Portable(ring)}, ring, 2, statement)
	if err != nil {
		t.Fatal(err)
	}
	own := rawQuery(t, basicQuery("service"))
	other := rawQuery(t, map[string]any{"role": "service", "capability": "other", "audience": "a"})
	got, err := ResolveJournal(imported, 2, own, ring)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("accepted retained signature did not end dropped-signature loss: %#v %v", got, err)
	}
	got, err = ResolveJournal(imported, 2, own, keyRing{})
	if err != nil || got.Complete {
		t.Fatalf("dropped signature did not hold its own key: %#v %v", got, err)
	}
	got, err = ResolveJournal(imported, 2, other, keyRing{})
	if err != nil || !got.Complete {
		t.Fatalf("dropped signature held another key: %#v %v", got, err)
	}
	o.Sequence = 2
	if err := imported.Add(ring, "origin", 3, mustReviewSign(t, o, seeds[0])); err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(imported, 3, own, keyRing{})
	if err != nil || !got.Complete {
		t.Fatalf("higher sequence did not end dropped-signature loss: %#v %v", got, err)
	}
}

func TestSponsoredPathsUseSeparateList(t *testing.T) {
	q, _ := setup(t, false)
	o := sample()
	o.Sponsored = true
	subject, err := evidence.Bind(o, wire.Tuple{}, "owner")
	if err != nil {
		t.Fatal(err)
	}
	q.Approvals[0].Subject = subject
	var journal Journal
	if err := journal.Add(q.Pins, "origin", 1, mustReviewSign(t, o, seed)); err != nil {
		t.Fatal(err)
	}
	got, err := q.Search(&journal, 2, Illustrative{})
	if err != nil || len(got.Alternatives) != 0 || len(got.Sponsored) != 1 || !got.Sponsored[0].Sponsored || got.Status != "ALTERNATIVES" {
		t.Fatalf("sponsored path was not separately labelled: %#v %v", got, err)
	}
}

type retireAfter struct {
	before wire.Auth
	after  wire.Auth
	left   int
}

func (r *retireAfter) Verify(k wire.Key, m []byte, sig string) error {
	if r.left > 0 {
		r.left--
		return r.before.Verify(k, m, sig)
	}
	return r.after.Verify(k, m, sig)
}

func (r *retireAfter) Current(o wire.Offer, now uint64) error {
	return r.after.Current(o, now)
}

func roundTripPortable(t *testing.T, state PortableState) PortableState {
	t.Helper()
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var decoded PortableState
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func TestJournalExportDoesNotLoseRetiredKeySilently(t *testing.T) {
	retiredSeed := reviewSeed(161)
	activeSeed := reviewSeed(162)
	both := keyRing{publicKey(retiredSeed), publicKey(activeSeed)}
	active := keyRing{publicKey(activeSeed)}

	k1 := sample()
	k1.Capability = "cap-lost"
	k2 := sample()
	k2.Capability = "cap-kept"

	k1Retired := mustReviewSign(t, k1, retiredSeed)
	k2Active := mustReviewSign(t, k2, activeSeed)

	q1 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-lost", "audience": "a"})
	q2 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-kept", "audience": "a"})
	impossibleQ := rawQuery(t, map[string]any{"role": "service", "capability": "cap-lost", "audience": "a", "issuers": []string{}})

	t.Run("retired single-body offer", func(t *testing.T) {
		var j Journal
		if err := j.Add(both, "origin", 1, k1Retired); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(both, "origin", 1, k2Active); err != nil {
			t.Fatal(err)
		}

		// Both Journal.Portable and Journal.Export keep the lost key from becoming complete.
		for name, state := range map[string]PortableState{
			"portable records": {Records: j.Portable(active)},
			"journal export":   roundTripPortable(t, j.Export(active)),
		} {
			t.Run(name, func(t *testing.T) {
				imp1, err := ImportState(state, active, 2)
				if err != nil {
					t.Fatal(err)
				}
				got1, err := ResolveJournal(imp1, 2, q1, active)
				if err != nil || got1.Complete || len(got1.Candidates) != 0 {
					t.Fatalf("lost key became complete: %#v %v", got1, err)
				}
				got2, err := ResolveJournal(imp1, 2, q2, active)
				if err != nil || !got2.Complete || len(got2.Candidates) != 1 {
					t.Fatalf("unrelated key became incomplete: %#v %v", got2, err)
				}
				gotImp, err := ResolveJournal(imp1, 2, impossibleQ, active)
				if err != nil || !gotImp.Complete || len(gotImp.Candidates) != 0 {
					t.Fatalf("impossible need became incomplete: %#v %v", gotImp, err)
				}

				// Second handover must still report the lost key and leave unrelated keys complete.
				imp2, err := ImportState(roundTripPortable(t, imp1.Export(active)), active, 2)
				if err != nil {
					t.Fatal(err)
				}
				got1, err = ResolveJournal(imp2, 2, q1, active)
				if err != nil || got1.Complete || len(got1.Candidates) != 0 {
					t.Fatalf("second handover lost key incompleteness: %#v %v", got1, err)
				}
				got2, err = ResolveJournal(imp2, 2, q2, active)
				if err != nil || !got2.Complete || len(got2.Candidates) != 1 {
					t.Fatalf("second handover broke unrelated key: %#v %v", got2, err)
				}

				// Positive: reading sources again ends the hold.
				imp2.SourcesRead(func() bool { return true })
				got1, err = ResolveJournal(imp2, 3, q1, active)
				if err != nil || !got1.Complete {
					t.Fatalf("source read did not end hold: %#v %v", got1, err)
				}
			})
		}
	})

	t.Run("retired withdrawal does not resurrect stale offer", func(t *testing.T) {
		staleOffer := mustReviewSign(t, k1, activeSeed)
		w := wire.Withdrawal{Header: k1.Header, Withdrawn: true}
		w.Sequence = 2
		wRetired, err := wire.Sign(w, retiredSeed)
		if err != nil {
			t.Fatal(err)
		}
		var j Journal
		if err := j.Add(both, "origin", 1, staleOffer); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(both, "origin", 2, wRetired); err != nil {
			t.Fatal(err)
		}
		state := j.Export(active)
		// Even if the stale sequence-1 offer also reaches the successor, the
		// exported sequence-2 withdrawal prevents resurrecting sequence 1.
		state.Records = append(state.Records, string(staleOffer))
		imp, err := ImportState(state, active, 3)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ResolveJournal(imp, 3, q1, active)
		if err != nil || got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("retired withdrawal resurrected stale offer: %#v %v", got, err)
		}
	})

	t.Run("retired settlement key scopes completeness across handovers", func(t *testing.T) {
		svc := serviceOffer("bank")
		bank := settlementOffer("bank")
		var j Journal
		if err := j.Add(both, "origin", 1, mustReviewSign(t, svc, activeSeed)); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(both, "origin", 1, mustReviewSign(t, bank, retiredSeed)); err != nil {
			t.Fatal(err)
		}
		fitQ := rawQuery(t, fittingQuery("service"))
		freeQ := rawQuery(t, map[string]any{"role": "service", "capability": "c", "audience": "a", "paid": "free"})
		otherSettlerQ := rawQuery(t, map[string]any{"role": "service", "capability": "c", "audience": "a", "paid": "paid", "settlers": []string{"other-bank"}})
		bankQ := rawQuery(t, basicQuery("settlement"))

		imp1, err := ImportState(roundTripPortable(t, j.Export(active)), active, 2)
		if err != nil {
			t.Fatal(err)
		}
		imp2, err := ImportState(roundTripPortable(t, imp1.Export(active)), active, 2)
		if err != nil {
			t.Fatal(err)
		}
		for label, cur := range map[string]*Journal{"first": imp1, "second": imp2} {
			got, err := ResolveJournal(cur, 2, fitQ, active)
			if err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("%s handover: retired fitting settlement became complete: %#v %v", label, got, err)
			}
			got, err = ResolveJournal(cur, 2, bankQ, active)
			if err != nil || got.Complete || len(got.Candidates) != 0 {
				t.Fatalf("%s handover: retired settlement query became complete: %#v %v", label, got, err)
			}
			got, err = ResolveJournal(cur, 2, freeQ, active)
			if err != nil || !got.Complete {
				t.Fatalf("%s handover: retired settlement hid free query: %#v %v", label, got, err)
			}
			got, err = ResolveJournal(cur, 2, otherSettlerQ, active)
			if err != nil || !got.Complete {
				t.Fatalf("%s handover: retired settlement hid other settler: %#v %v", label, got, err)
			}
		}
	})

	t.Run("conflict with one retired body survives two handovers and ends at higher sequence", func(t *testing.T) {
		other := k1
		other.Terms = "other"
		var j Journal
		if err := j.Add(both, "origin", 1, k1Retired); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(both, "origin", 1, mustReviewSign(t, other, activeSeed)); err == nil {
			t.Fatal("expected conflict")
		}
		imp1, err := ImportState(roundTripPortable(t, j.Export(active)), active, 2)
		if err != nil {
			t.Fatal(err)
		}
		imp2, err := ImportState(roundTripPortable(t, imp1.Export(active)), active, 2)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ResolveJournal(imp2, 2, q1, active)
		if err != nil || got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("second handover broke conflict with retired body: %#v %v", got, err)
		}
		gotOther, err := ResolveJournal(imp2, 2, q2, active)
		if err != nil || !gotOther.Complete {
			t.Fatalf("conflict held unrelated query: %#v %v", gotOther, err)
		}
		next := other
		next.Sequence = 2
		if err := imp2.Add(active, "origin", 3, mustReviewSign(t, next, activeSeed)); err != nil {
			t.Fatal(err)
		}
		got, err = ResolveJournal(imp2, 3, q1, active)
		if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 2 {
			t.Fatalf("higher sequence did not end conflict after second handover: %#v %v", got, err)
		}
	})

	t.Run("exporter refused key and predecessor statements survive two handovers", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			stmt            Statement
			otherStaysClean bool
			clearsOnRead    bool
		}{
			{"refused key", Statement{RefusedKey: true}, false, true},
			{"missing-record floor", Statement{Floors: []KeySequence{{Key: k1.Key, Sequence: 1}}}, true, false},
			{"unrecognized record", Statement{UnrecognizedRecord: true}, false, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var j Journal
				if err := j.Add(active, "origin", 1, k2Active); err != nil {
					t.Fatal(err)
				}
				j.NotePredecessor(tc.stmt)
				imp1, err := ImportState(roundTripPortable(t, j.Export(active)), active, 2)
				if err != nil {
					t.Fatal(err)
				}
				imp2, err := ImportState(roundTripPortable(t, imp1.Export(active)), active, 2)
				if err != nil {
					t.Fatal(err)
				}
				got1, err := ResolveJournal(imp2, 2, q1, active)
				if err != nil || got1.Complete {
					t.Fatalf("statement %s was lost on second handover: %#v %v", tc.name, got1, err)
				}
				got2, err := ResolveJournal(imp2, 2, q2, active)
				if err != nil || got2.Complete != tc.otherStaysClean {
					t.Fatalf("statement %s unrelated key complete=%v want=%v (%#v %v)", tc.name, got2.Complete, tc.otherStaysClean, got2, err)
				}
				imp2.SourcesRead(func() bool { return true })
				got1, err = ResolveJournal(imp2, 3, q1, active)
				if err != nil || got1.Complete != tc.clearsOnRead {
					t.Fatalf("statement %s after SourcesRead complete=%v want=%v (%#v %v)", tc.name, got1.Complete, tc.clearsOnRead, got1, err)
				}
			})
		}
	})
}

func TestExportStateAndImportStatePassLossAcrossHandovers(t *testing.T) {
	t.Run("dropped signature passed automatically across two handovers", func(t *testing.T) {
		oDrop := sample()
		oDrop.Capability = "cap-drop"
		oKeep := sample()
		oKeep.Capability = "cap-keep"

		seeds := make([]wire.Seed, 9)
		ring := keyRing{}
		steps := []Step{}
		for i := range seeds {
			seeds[i] = reviewSeed(byte(170 + i))
			ring = append(ring, publicKey(seeds[i]))
			text := string(mustReviewSign(t, oDrop, seeds[i]))
			steps = append(steps, Step{Ingest: &text, Source: "origin"})
		}
		keepSeed := reviewSeed(185)
		ring = append(ring, publicKey(keepSeed))
		keepText := string(mustReviewSign(t, oKeep, keepSeed))
		steps = append(steps, Step{Ingest: &keepText, Source: "origin"})

		// Caller uses ExportState and ImportState without any separate Statement argument.
		state1, err := ExportState(2, steps, ring)
		if err != nil {
			t.Fatal(err)
		}
		if len(state1.Records) != 9 || len(state1.Statement.Dropped) != 1 {
			t.Fatalf("ExportState omitted dropped-signature statement: %#v", state1)
		}
		imp1, err := ImportState(roundTripPortable(t, state1), ring, 2)
		if err != nil {
			t.Fatal(err)
		}

		qDrop := rawQuery(t, map[string]any{"role": "service", "capability": "cap-drop", "audience": "a"})
		qKeep := rawQuery(t, map[string]any{"role": "service", "capability": "cap-keep", "audience": "a"})
		onlyKeep := keyRing{publicKey(keepSeed)}

		// Positive: while a retained signature is accepted, both answers are complete.
		got, err := ResolveJournal(imp1, 2, qDrop, ring)
		if err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("accepted retained signature stayed incomplete: %#v %v", got, err)
		}
		// Negative: when retained signatures are no longer accepted, cap-drop is incomplete.
		got, err = ResolveJournal(imp1, 2, qDrop, onlyKeep)
		if err != nil || got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("ExportState/ImportState lost dropped-signature hold: %#v %v", got, err)
		}
		gotKeep, err := ResolveJournal(imp1, 2, qKeep, onlyKeep)
		if err != nil || !gotKeep.Complete || len(gotKeep.Candidates) != 1 {
			t.Fatalf("dropped signature held unrelated key: %#v %v", gotKeep, err)
		}

		// Second handover while retained signatures are still accepted must preserve the hold.
		state2 := imp1.Export(ring)
		imp2, err := ImportState(roundTripPortable(t, state2), ring, 2)
		if err != nil {
			t.Fatal(err)
		}
		got, err = ResolveJournal(imp2, 2, qDrop, ring)
		if err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("second handover broke accepted retained signature: %#v %v", got, err)
		}
		got, err = ResolveJournal(imp2, 2, qDrop, onlyKeep)
		if err != nil || got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("second handover lost dropped-signature hold: %#v %v", got, err)
		}
		gotKeep, err = ResolveJournal(imp2, 2, qKeep, onlyKeep)
		if err != nil || !gotKeep.Complete || len(gotKeep.Candidates) != 1 {
			t.Fatalf("second handover held unrelated key: %#v %v", gotKeep, err)
		}

		// Positive: a higher sequence ends the dropped-signature hold on the second successor.
		oDrop.Sequence = 2
		if err := imp2.Add(ring, "origin", 3, mustReviewSign(t, oDrop, seeds[0])); err != nil {
			t.Fatal(err)
		}
		got, err = ResolveJournal(imp2, 3, qDrop, onlyKeep)
		if err != nil || !got.Complete {
			t.Fatalf("higher sequence did not end dropped-signature hold: %#v %v", got, err)
		}
	})

	t.Run("retired key during ExportState passed automatically across two handovers", func(t *testing.T) {
		retiredSeed := reviewSeed(190)
		activeSeed := reviewSeed(191)
		both := keyRing{publicKey(retiredSeed), publicKey(activeSeed)}
		active := keyRing{publicKey(activeSeed)}

		k1 := sample()
		k1.Capability = "cap-retired"
		k2 := sample()
		k2.Capability = "cap-active"

		rec1 := string(mustReviewSign(t, k1, retiredSeed))
		rec2 := string(mustReviewSign(t, k2, activeSeed))

		// Key is accepted when ingested, then retired before restart and export.
		auth := &retireAfter{before: both, after: active, left: 2}
		state1, err := ExportState(2, []Step{
			{Ingest: &rec1, Source: "origin"},
			{Ingest: &rec2, Source: "origin"},
			{Restart: true},
		}, auth)
		if err != nil {
			t.Fatal(err)
		}

		imp1, err := ImportState(roundTripPortable(t, state1), active, 2)
		if err != nil {
			t.Fatal(err)
		}
		q1 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-retired", "audience": "a"})
		q2 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-active", "audience": "a"})

		got1, err := ResolveJournal(imp1, 2, q1, active)
		if err != nil || got1.Complete || len(got1.Candidates) != 0 {
			t.Fatalf("first handover lost retired key from ExportState: %#v %v", got1, err)
		}
		got2, err := ResolveJournal(imp1, 2, q2, active)
		if err != nil || !got2.Complete || len(got2.Candidates) != 1 {
			t.Fatalf("first handover broke active key: %#v %v", got2, err)
		}

		// Second handover still reports the lost key.
		imp2, err := ImportState(roundTripPortable(t, imp1.Export(active)), active, 2)
		if err != nil {
			t.Fatal(err)
		}
		got1, err = ResolveJournal(imp2, 2, q1, active)
		if err != nil || got1.Complete || len(got1.Candidates) != 0 {
			t.Fatalf("second handover lost retired key: %#v %v", got1, err)
		}
		got2, err = ResolveJournal(imp2, 2, q2, active)
		if err != nil || !got2.Complete || len(got2.Candidates) != 1 {
			t.Fatalf("second handover broke active key: %#v %v", got2, err)
		}
	})
}

func TestCompleteHandoverHasNoStatementAndStaysComplete(t *testing.T) {
	firstSeed := reviewSeed(195)
	secondSeed := reviewSeed(196)
	both := keyRing{publicKey(firstSeed), publicKey(secondSeed)}
	onlySecond := keyRing{publicKey(secondSeed)}

	o := sample()
	r1 := mustReviewSign(t, o, firstSeed)
	r2 := mustReviewSign(t, o, secondSeed)

	// Clean ExportState -> ImportState -> second handover stays complete and omits statement in JSON.
	text2 := string(r2)
	state1, err := ExportState(2, []Step{{Ingest: &text2, Source: "origin"}}, onlySecond)
	if err != nil {
		t.Fatal(err)
	}
	if state1.Statement.Incomplete() {
		t.Fatalf("clean ExportState carried an incomplete statement: %#v", state1.Statement)
	}
	raw, err := json.Marshal(state1)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]wire.Raw
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	if len(obj) != 1 || len(obj["records"]) == 0 {
		t.Fatalf("clean PortableState JSON had unexpected members: %s", raw)
	}

	imp1, err := ImportState(roundTripPortable(t, state1), onlySecond, 2)
	if err != nil {
		t.Fatal(err)
	}
	imp2, err := ImportState(roundTripPortable(t, imp1.Export(onlySecond)), onlySecond, 2)
	if err != nil {
		t.Fatal(err)
	}
	q := rawQuery(t, basicQuery("service"))
	for label, cur := range map[string]*Journal{"first": imp1, "second": imp2} {
		got, err := ResolveJournal(cur, 2, q, onlySecond)
		if err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("%s clean handover became incomplete: %#v %v", label, got, err)
		}
	}

	// Same body with one retired signature and one accepted signature has no loss.
	var j Journal
	if err := j.Add(both, "origin", 1, r1); err != nil {
		t.Fatal(err)
	}
	if err := j.Add(both, "origin", 1, r2); err != nil {
		t.Fatal(err)
	}
	exported := j.Export(onlySecond)
	if exported.Statement.Incomplete() || len(exported.Records) != 2 {
		t.Fatalf("accepted same-body signature reported loss or dropped kept signature: %#v", exported)
	}
	imp, err := ImportState(roundTripPortable(t, exported), onlySecond, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ResolveJournal(imp, 2, q, onlySecond)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("accepted same-body handover became incomplete: %#v %v", got, err)
	}
}
