package discovery

import (
	"bytes"
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"strings"
	"testing"
)

func reviewSeed(n byte) wire.Seed {
	s := wire.Seed(make([]byte, 32))
	for i := range s {
		s[i] = n
	}
	return s
}

func reviewPublicKeys(seeds []wire.Seed) keyRing {
	ring := keyRing{}
	for _, s := range seeds {
		ring = append(ring, publicKey(s))
	}
	return ring
}

func TestOversizedAuthenticRecordStillOrdersArrival(t *testing.T) {
	first := sample()
	good, err := wire.Sign(first, seed)
	if err != nil {
		t.Fatal(err)
	}
	var journal Journal
	pins := wire.Pins{pin(first)}
	if err := journal.Add(pins, "origin", 1, good); err != nil {
		t.Fatal(err)
	}

	second := first
	second.Sequence = 2
	body, err := wire.Canon(second)
	if err != nil {
		t.Fatal(err)
	}
	var object wire.Object
	if json.Unmarshal(body, &object) != nil {
		t.Fatal("body")
	}
	padding, _ := wire.Canon(strings.Repeat("x", wire.MaxRecordBytes))
	object["padding"] = padding
	oversizedBody, _ := wire.Canon(object)
	oversized := signedRecord(t, oversizedBody)
	if len(oversized) <= wire.MaxRecordBytes {
		t.Fatal("test record is not oversized")
	}
	if err := journal.Add(pins, "origin", 2, []byte(oversized)); err == nil || err.Error() != "RECORD_SIZE" {
		t.Fatalf("oversized authentic record: %v", err)
	}
	if view := journal.View(pins, 3); len(view.Candidates) != 0 || len(view.Issues) != 1 {
		t.Fatalf("oversized successor offered a candidate: %#v", view)
	}
	saved, err := journal.Save()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Restore(saved, pins)
	if err != nil {
		t.Fatalf("oversized head did not survive restart: %v", err)
	}
	journal = *restored

	third := second
	third.Sequence = 3
	thirdRecord, err := wire.Sign(third, seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Add(pins, "origin", 3, thirdRecord); err != nil {
		t.Fatal(err)
	}
	view := journal.View(pins, 3)
	if len(view.Candidates) != 1 || view.Candidates[0].Offer.Sequence != 3 {
		t.Fatalf("later record did not replace oversized head: %#v", view)
	}
}

func TestUnauthenticOversizedRecordDoesNotSuppress(t *testing.T) {
	o := sample()
	good, err := wire.Sign(o, seed)
	if err != nil {
		t.Fatal(err)
	}
	var journal Journal
	pins := wire.Pins{pin(o)}
	if err := journal.Add(pins, "origin", 1, good); err != nil {
		t.Fatal(err)
	}
	o.Sequence = 2
	body, _ := wire.Canon(o)
	var object wire.Object
	_ = json.Unmarshal(body, &object)
	object["padding"], _ = wire.Canon(strings.Repeat("x", wire.MaxRecordBytes))
	body, _ = wire.Canon(object)
	record := signedRecord(t, body)
	other := reviewSeed(9)
	object = wire.Object{}
	_ = json.Unmarshal([]byte(record), &object)
	signature, _ := other.Sign(o.Key, append([]byte(wire.Profile+"\x00"), body...))
	object["signature"], _ = wire.Canon(signature)
	recordBytes, _ := wire.Canon(object)
	if err := journal.Add(pins, "origin", 2, recordBytes); err == nil || err.Error() == "RECORD_SIZE" {
		t.Fatalf("unauthentic oversized record: %v", err)
	}
	view := journal.View(pins, 2)
	if len(view.Candidates) != 1 || view.Candidates[0].Offer.Sequence != 1 {
		t.Fatalf("unauthentic record suppressed predecessor: %#v", view)
	}
}

func TestSignatureRetentionLimit(t *testing.T) {
	o := sample()
	seeds := make([]wire.Seed, 9)
	ring := keyRing{}
	var journal Journal
	for i := range seeds {
		seeds[i] = reviewSeed(byte(i + 1))
		ring = append(ring, publicKey(seeds[i]))
		record, err := wire.Sign(o, seeds[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.Add(ring, "origin", 1, record); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(journal.Portable(ring)); got != 8 {
		t.Fatalf("kept %d signatures, want 8", got)
	}
	view := journal.View(ring, 2)
	if len(view.Candidates) != 1 || len(view.Issues) != 0 {
		t.Fatalf("one body did not count once: %#v", view)
	}
}

func TestAcceptedSignatureReplacesRefusedOne(t *testing.T) {
	o := sample()
	seeds := make([]wire.Seed, 9)
	records := make([]wire.Raw, 9)
	for i := range seeds {
		seeds[i] = reviewSeed(byte(i + 10))
		record, err := wire.Sign(o, seeds[i])
		if err != nil {
			t.Fatal(err)
		}
		records[i] = record
	}
	var journal Journal
	if err := func() error {
		for i := 0; i < 8; i++ {
			if err := journal.Add(reviewPublicKeys(seeds), "origin", 1, records[i]); err != nil {
				return err
			}
		}
		return nil
	}(); err != nil {
		t.Fatal(err)
	}
	withoutFirst := reviewPublicKeys(seeds[1:])
	if err := journal.Add(withoutFirst, "origin", 2, records[8]); err != nil {
		t.Fatal(err)
	}
	h := journal.heads[o.Key]
	if len(h.records) != 8 || h.droppedAt == 0 {
		t.Fatalf("replacement state: %#v", h)
	}
	for _, record := range h.records {
		if bytes.Equal(record.Original, records[0]) {
			t.Fatal("refused signature was not replaced")
		}
	}
	view := journal.View(keyRing{publicKey(seeds[8])}, 2)
	if len(view.Candidates) != 1 {
		t.Fatalf("accepted replacement was not usable: %#v", view)
	}
	saved, err := journal.Save()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Restore(saved, withoutFirst)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(restored.Portable(withoutFirst)); got != 8 {
		t.Fatalf("restart changed retained signature count to %d", got)
	}
	foundReplacement := false
	for _, record := range restored.heads[o.Key].records {
		if bytes.Equal(record.Original, records[0]) {
			t.Fatal("restart restored the refused signature")
		}
		if bytes.Equal(record.Original, records[8]) {
			foundReplacement = true
		}
	}
	if !foundReplacement {
		t.Fatal("restart lost the replacement signature")
	}
	view = restored.View(keyRing{publicKey(seeds[8])}, 2)
	if len(view.Candidates) != 1 {
		t.Fatalf("restart lost accepted replacement: %#v", view)
	}
}

func TestDroppedSignatureAfterRestartNeedsAcceptedSignature(t *testing.T) {
	o := sample()
	seeds := make([]wire.Seed, 9)
	records := make([]wire.Raw, 9)
	for i := range seeds {
		seeds[i] = reviewSeed(byte(i + 20))
		record, err := wire.Sign(o, seeds[i])
		if err != nil {
			t.Fatal(err)
		}
		records[i] = record
	}
	ring := reviewPublicKeys(seeds)
	var journal Journal
	for _, record := range records {
		if err := journal.Add(ring, "origin", 1, record); err != nil {
			t.Fatal(err)
		}
	}
	query := rawQuery(t, basicQuery("service"))
	before, err := ResolveJournal(&journal, 2, query, ring)
	if err != nil || !before.Complete || len(before.Candidates) != 1 {
		t.Fatalf("before restart: %#v %v", before, err)
	}
	saved, err := journal.Save()
	if err != nil {
		t.Fatal(err)
	}
	journal = *func() *Journal {
		restored, err := Restore(saved, ring)
		if err != nil {
			t.Fatal(err)
		}
		return restored
	}()
	after, err := ResolveJournal(&journal, 2, query, ring)
	if err != nil || !after.Complete || len(after.Candidates) != 1 {
		t.Fatalf("accepted signatures did not clear signature loss: %#v %v", after, err)
	}
	after, err = ResolveJournal(&journal, 2, query, keyRing{})
	if err != nil || after.Complete || len(after.Candidates) != 0 {
		t.Fatalf("restart hid total signature loss: %#v %v", after, err)
	}
	if err := journal.Add(ring, "origin", 3, records[0]); err != nil {
		t.Fatal(err)
	}
	reread, err := ResolveJournal(&journal, 3, query, ring)
	if err != nil || !reread.Complete || len(reread.Candidates) != 1 {
		t.Fatalf("source read did not repair restart status: %#v %v", reread, err)
	}
}

func TestDroppedSignatureAfterHandoverNeedsSourceRead(t *testing.T) {
	o := sample()
	seeds := make([]wire.Seed, 9)
	ring := keyRing{}
	var predecessor Journal
	for i := range seeds {
		seeds[i] = reviewSeed(byte(i + 30))
		ring = append(ring, publicKey(seeds[i]))
		record := mustReviewSign(t, o, seeds[i])
		if err := predecessor.Add(ring, "origin", 1, record); err != nil {
			t.Fatal(err)
		}
	}
	records := predecessor.Portable(ring)
	stmt := predecessor.Statement()
	if len(records) != 8 || len(stmt.Dropped) != 1 {
		t.Fatalf("export: len=%d stmt=%#v", len(records), stmt)
	}
	successor, err := ImportState(PortableState{Records: records}, ring, 2, stmt)
	if err != nil {
		t.Fatal(err)
	}
	query := rawQuery(t, basicQuery("service"))
	got, err := ResolveJournal(successor, 2, query, ring)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("accepted handover signatures did not clear signature loss: %#v %v", got, err)
	}
	lost, err := ResolveJournal(successor, 2, query, keyRing{})
	if err != nil || lost.Complete || len(lost.Candidates) != 0 {
		t.Fatalf("handover hid total signature loss: %#v %v", lost, err)
	}
	saved, err := successor.Save()
	if err != nil {
		t.Fatal(err)
	}
	successor, err = Restore(saved, ring)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(successor, 2, query, ring)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("accepted statement signatures were lost on restart: %#v %v", got, err)
	}
	got, err = ResolveJournal(successor, 2, query, keyRing{})
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("statement loss was forgotten on restart: %#v %v", got, err)
	}
	successor.SourcesRead(func() bool {
		if err := successor.Add(ring, "origin", 3, mustReviewSign(t, o, seeds[0])); err != nil {
			t.Fatal(err)
		}
		return true
	})
	got, err = ResolveJournal(successor, 3, query, ring)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("source read after handover: %#v %v", got, err)
	}
}

func mustReviewSign(t *testing.T, o wire.Offer, s wire.Seed) wire.Raw {
	t.Helper()
	record, err := wire.Sign(o, s)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestNoAcceptedKeptSignatureIsIncomplete(t *testing.T) {
	o := sample()
	seeds := make([]wire.Seed, 9)
	var journal Journal
	ring := keyRing{}
	for i := range seeds {
		seeds[i] = reviewSeed(byte(i + 40))
		ring = append(ring, publicKey(seeds[i]))
		record, err := wire.Sign(o, seeds[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.Add(ring, "origin", 1, record); err != nil {
			t.Fatal(err)
		}
	}
	remaining := keyRing{publicKey(seeds[8])}
	view := journal.View(remaining, 2)
	if len(view.Candidates) != 0 || len(view.Issues) != 1 || view.Issues[0].Reason != "INCOMPLETE" {
		t.Fatalf("dropped only accepted signature: %#v", view)
	}
	got, err := ResolveJournal(&journal, 2, rawQuery(t, basicQuery("service")), remaining)
	if err != nil || got.Complete {
		t.Fatalf("loss of every accepted signature stayed complete: %#v %v", got, err)
	}
}

func TestEmptyIssuerAndSettlerListsAcceptNobody(t *testing.T) {
	service := sample()
	for _, test := range []struct {
		name  string
		offer wire.Offer
		query map[string]any
	}{
		{"issuers", service, map[string]any{"role": "service", "capability": "c", "audience": "a", "issuers": []string{}}},
		{"settlers on free offer", service, map[string]any{"role": "service", "capability": "c", "audience": "a", "settlers": []string{}}},
		{"settlers on settlement offer", settlementOffer("bank"), map[string]any{"role": "settlement", "capability": "c", "audience": "a", "settlers": []string{}}},
		{"issuers on settlement offer", settlementOffer("bank"), map[string]any{"role": "settlement", "capability": "c", "audience": "a", "issuers": []string{}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := resolveForTest(t, test.offer, test.query)
			if len(got.Candidates) != 0 || !got.Complete {
				t.Fatalf("empty list accepted or hid an offer: %#v", got)
			}
		})
	}
	got := resolveForTest(t, settlementOffer("bank"), basicQuery("settlement"))
	if len(got.Candidates) != 1 {
		t.Fatalf("omitted settler list restricted the query: %#v", got)
	}
}

func TestEmptySettlerListAlsoScopesCompleteness(t *testing.T) {
	bank := settlementOffer("bank")
	other := bank
	other.Terms = "other"
	query := basicQuery("settlement")
	query["settlers"] = []string{}
	got := runSteps(t, 2, query, wire.Pins{pin(bank)}, ingest(t, bank), ingest(t, other))
	if len(got.Candidates) != 0 || !got.Complete {
		t.Fatalf("unacceptable conflict made answer incomplete: %#v", got)
	}
}

func TestIdenticalLookingSettlementJoinsAreBothListed(t *testing.T) {
	service := serviceOffer("bank")
	left := settlementOffer("bank")
	left.Capability = "left-settlement"
	right := settlementOffer("bank")
	right.Capability = "right-settlement"
	query := fittingQuery("service")
	got := runSteps(t, 2, query, wire.Pins{pin(service), pin(left), pin(right)}, ingest(t, service), ingest(t, left), ingest(t, right))
	if len(got.Candidates) != 2 {
		t.Fatalf("one exact record was lost: %#v", got)
	}
	a, _ := wire.Canon(got.Candidates[0])
	b, _ := wire.Canon(got.Candidates[1])
	if !bytes.Equal(a, b) {
		t.Fatalf("test candidates do not look alike: %#v", got.Candidates)
	}
}

func TestRefusedKeyAfterRestartNeedsSourceRead(t *testing.T) {
	o := sample()
	firstSeed := reviewSeed(51)
	secondSeed := reviewSeed(52)
	first := mustReviewSign(t, o, firstSeed)
	second := mustReviewSign(t, o, secondSeed)
	both := keyRing{publicKey(firstSeed), publicKey(secondSeed)}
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
	remaining := keyRing{publicKey(secondSeed)}
	restored, err := Restore(saved, remaining)
	if err != nil {
		t.Fatal(err)
	}
	query := rawQuery(t, basicQuery("service"))
	got, err := ResolveJournal(restored, 2, query, remaining)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("accepted signature did not clear inferred key loss: %#v %v", got, err)
	}
	emptyRestored, err := Restore(saved, keyRing{})
	if err != nil {
		t.Fatal(err)
	}
	withoutAccepted, err := ResolveJournal(emptyRestored, 2, query, keyRing{})
	if err != nil || withoutAccepted.Complete || len(withoutAccepted.Candidates) != 0 {
		t.Fatalf("total key loss stayed complete: %#v %v", withoutAccepted, err)
	}
	saved2, err := restored.Save()
	if err != nil {
		t.Fatal(err)
	}
	restored, err = Restore(saved2, remaining)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(restored, 2, query, remaining)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("accepted signature was forgotten on second restart: %#v %v", got, err)
	}
	if err := restored.Add(remaining, "origin", 3, second); err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(restored, 3, query, remaining)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("current source did not clear key loss: %#v %v", got, err)
	}
}

func TestRefusedKeyAfterHandoverIsIncomplete(t *testing.T) {
	o := sample()
	firstSeed := reviewSeed(61)
	secondSeed := reviewSeed(62)
	first := mustReviewSign(t, o, firstSeed)
	second := mustReviewSign(t, o, secondSeed)
	both := keyRing{publicKey(firstSeed), publicKey(secondSeed)}
	var predecessor Journal
	if err := predecessor.Add(both, "origin", 1, first); err != nil {
		t.Fatal(err)
	}
	if err := predecessor.Add(both, "origin", 1, second); err != nil {
		t.Fatal(err)
	}
	saved, err := predecessor.Save()
	if err != nil {
		t.Fatal(err)
	}
	restoredPred, err := Restore(saved, keyRing{})
	if err != nil {
		t.Fatal(err)
	}
	stmt := restoredPred.Statement()
	if stmt.RefusedKey {
		t.Fatalf("held retired record must not set refused_key: %#v", stmt)
	}
	query := rawQuery(t, basicQuery("service"))
	successor, err := ImportState(PortableState{Records: restoredPred.Portable(keyRing{})}, keyRing{}, 2, Statement{RefusedKey: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ResolveJournal(successor, 2, query, keyRing{})
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("refused-key handover statement stayed complete: %#v %v", got, err)
	}
	remaining := keyRing{publicKey(secondSeed)}
	successor.SourcesRead(func() bool {
		if err := successor.Add(remaining, "origin", 3, second); err != nil {
			t.Fatal(err)
		}
		return true
	})
	got, err = ResolveJournal(successor, 3, query, remaining)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("source read did not clear refused-key handover statement: %#v %v", got, err)
	}
}

func TestCompleteHandoverStaysComplete(t *testing.T) {
	o := sample()
	pins := wire.Pins{pin(o)}
	state, err := ExportState(2, []Step{ingest(t, o)}, pins)
	if err != nil || len(state.Records) != 1 {
		t.Fatalf("export: %#v %v", state, err)
	}
	query := rawQuery(t, basicQuery("service"))

	for _, source := range []string{"handover:previous", "portable"} {
		rec := state.Records[0]
		got, err := Resolve(2, []Step{{Ingest: &rec, Source: source}}, query, pins)
		if err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("source %q made complete handover incomplete: %#v %v", source, got, err)
		}
	}

	imported, err := ImportState(state, pins, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ResolveJournal(imported, 2, query, pins)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("complete import became incomplete: %#v %v", got, err)
	}
	saved, err := imported.Save()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Restore(saved, pins)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(restored, 2, query, pins)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("restored complete handover became incomplete: %#v %v", got, err)
	}

	// An unauthentic record from a handover source changes nothing.
	badRec := state.Records[0]
	got, err = Resolve(2, []Step{{Ingest: &badRec, Source: "handover:previous"}}, query, keyRing{})
	if err != nil || !got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("unauthentic handover record changed state: %#v %v", got, err)
	}
	other := o
	other.Sequence = 2
	other.Terms = "unauthentic"
	badSuccessor := string(mustReviewSign(t, other, reviewSeed(77)))
	if err := imported.Add(pins, "handover:previous", 3, []byte(badSuccessor)); err == nil {
		t.Fatal("accepted unauthentic handover record")
	}
	got, err = ResolveJournal(imported, 3, query, pins)
	if err != nil || !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Sequence != 1 {
		t.Fatalf("unauthentic handover record altered held state: %#v %v", got, err)
	}
}

func TestHandoverWithStatementIncompleteUntilSourcesRead(t *testing.T) {
	o := sample()
	pins := wire.Pins{pin(o)}
	record, err := wire.Sign(o, seed)
	if err != nil {
		t.Fatal(err)
	}
	query := rawQuery(t, basicQuery("service"))

	for _, tc := range []struct {
		name               string
		stmt               Statement
		clearsOnSourceRead bool
	}{
		{"refused key", Statement{RefusedKey: true}, true},
		{"unreadable record", Statement{UnrecognizedRecord: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var j Journal
			if err := j.Add(pins, "mirror-a", 2, record); err != nil {
				t.Fatal(err)
			}
			j.NotePredecessor(tc.stmt)

			got, err := ResolveJournal(&j, 2, query, pins)
			if err != nil || got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("statement did not make handover incomplete: %#v %v", got, err)
			}

			saved, err := j.Save()
			if err != nil {
				t.Fatal(err)
			}
			restored, err := Restore(saved, pins)
			if err != nil {
				t.Fatal(err)
			}
			got, err = ResolveJournal(restored, 2, query, pins)
			if err != nil || got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("statement did not survive save and restore: %#v %v", got, err)
			}

			restored.SourcesRead(func() bool {
				if err := restored.Add(pins, "origin", 3, record); err != nil {
					t.Fatal(err)
				}
				return true
			})
			got, err = ResolveJournal(restored, 3, query, pins)
			if err != nil || len(got.Candidates) != 1 || got.Complete != tc.clearsOnSourceRead {
				t.Fatalf("after reading sources: got.Complete=%v want=%v (%#v %v)", got.Complete, tc.clearsOnSourceRead, got, err)
			}

			saved2, err := restored.Save()
			if err != nil {
				t.Fatal(err)
			}
			restored2, err := Restore(saved2, pins)
			if err != nil {
				t.Fatal(err)
			}
			got, err = ResolveJournal(restored2, 3, query, pins)
			if err != nil || len(got.Candidates) != 1 || got.Complete != tc.clearsOnSourceRead {
				t.Fatalf("after second restart: got.Complete=%v want=%v (%#v %v)", got.Complete, tc.clearsOnSourceRead, got, err)
			}
		})
	}
}

func TestEmptyIssuerListAlsoScopesCompleteness(t *testing.T) {
	for _, role := range []string{"service", "settlement"} {
		offer := sample()
		if role == "settlement" {
			offer = settlementOffer("bank")
		}
		other := offer
		other.Terms = "other"
		query := basicQuery(role)
		query["issuers"] = []string{}
		got := runSteps(t, 2, query, wire.Pins{pin(offer)}, ingest(t, offer), ingest(t, other))
		if len(got.Candidates) != 0 || !got.Complete {
			t.Fatalf("%s conflict with empty issuer list: %#v", role, got)
		}
	}
}

func TestSettlementSettlerFilter(t *testing.T) {
	bank := settlementOffer("bank")
	query := basicQuery("settlement")
	query["settlers"] = []string{"bank"}
	if got := resolveForTest(t, bank, query); len(got.Candidates) != 1 {
		t.Fatalf("named settlement issuer was excluded: %#v", got)
	}
	query["settlers"] = []string{"other"}
	if got := resolveForTest(t, bank, query); len(got.Candidates) != 0 {
		t.Fatalf("other settlement issuer was accepted: %#v", got)
	}
}

func TestImportStateUnauthenticRecordMarksKeyIncomplete(t *testing.T) {
	retiredSeed := reviewSeed(81)
	activeSeed := reviewSeed(82)
	active := keyRing{publicKey(activeSeed)}

	k1 := sample()
	k1.Capability = "cap-retired"
	k2 := sample()
	k2.Capability = "cap-active"

	k1Retired := string(mustReviewSign(t, k1, retiredSeed))
	k1Active := string(mustReviewSign(t, k1, activeSeed))
	k2Active := string(mustReviewSign(t, k2, activeSeed))

	q1 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-retired", "audience": "a"})
	q2 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-active", "audience": "a"})

	t.Run("retired key only alongside authentic key", func(t *testing.T) {
		j, err := ImportState(PortableState{Records: []string{k1Retired, k2Active}}, active, 2)
		if err != nil {
			t.Fatal(err)
		}
		got1, err := ResolveJournal(j, 2, q1, active)
		if err != nil || got1.Complete || len(got1.Candidates) != 0 {
			t.Fatalf("retired handover key stayed complete: %#v %v", got1, err)
		}
		got2, err := ResolveJournal(j, 2, q2, active)
		if err != nil || !got2.Complete || len(got2.Candidates) != 1 {
			t.Fatalf("unrelated key became incomplete: %#v %v", got2, err)
		}

		saved, err := j.Save()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := Restore(saved, active)
		if err != nil {
			t.Fatal(err)
		}
		got1, err = ResolveJournal(restored, 2, q1, active)
		if err != nil || got1.Complete || len(got1.Candidates) != 0 {
			t.Fatalf("retired handover key was forgotten after restart: %#v %v", got1, err)
		}
		got2, err = ResolveJournal(restored, 2, q2, active)
		if err != nil || !got2.Complete || len(got2.Candidates) != 1 {
			t.Fatalf("unrelated key became incomplete after restart: %#v %v", got2, err)
		}

		// An unauthentic record from a source does not clear the hold.
		if err := restored.Add(active, "origin", 3, []byte(k1Retired)); err == nil {
			t.Fatal("accepted unauthentic record")
		}
		got1, err = ResolveJournal(restored, 3, q1, active)
		if err != nil || got1.Complete {
			t.Fatalf("unauthentic source record cleared hold: %#v %v", got1, err)
		}

		// A later authentic record for that key from a source ends the hold.
		if err := restored.Add(active, "origin", 3, []byte(k1Active)); err != nil {
			t.Fatal(err)
		}
		got1, err = ResolveJournal(restored, 3, q1, active)
		if err != nil || !got1.Complete || len(got1.Candidates) != 1 {
			t.Fatalf("authentic source record did not clear hold: %#v %v", got1, err)
		}

		saved2, err := restored.Save()
		if err != nil {
			t.Fatal(err)
		}
		restored2, err := Restore(saved2, active)
		if err != nil {
			t.Fatal(err)
		}
		got1, err = ResolveJournal(restored2, 3, q1, active)
		if err != nil || !got1.Complete || len(got1.Candidates) != 1 {
			t.Fatalf("cleared key became incomplete after restart: %#v %v", got1, err)
		}
	})

	t.Run("mixed authentic and retired records for same key in either order", func(t *testing.T) {
		for name, recs := range map[string][]string{
			"retired first":   {k1Retired, k1Active},
			"authentic first": {k1Active, k1Retired},
		} {
			t.Run(name, func(t *testing.T) {
				j, err := ImportState(PortableState{Records: recs}, active, 2)
				if err != nil {
					t.Fatal(err)
				}
				got1, err := ResolveJournal(j, 2, q1, active)
				if err != nil || !got1.Complete || len(got1.Candidates) != 1 {
					t.Fatalf("accepted handover record did not clear inferred loss: %#v %v", got1, err)
				}
				saved, err := j.Save()
				if err != nil {
					t.Fatal(err)
				}
				restored, err := Restore(saved, active)
				if err != nil {
					t.Fatal(err)
				}
				got1, err = ResolveJournal(restored, 2, q1, active)
				if err != nil || !got1.Complete || len(got1.Candidates) != 1 {
					t.Fatalf("accepted handover record was lost on restart: %#v %v", got1, err)
				}
				if err := restored.Add(active, "origin", 3, []byte(k1Active)); err != nil {
					t.Fatal(err)
				}
				got1, err = ResolveJournal(restored, 3, q1, active)
				if err != nil || !got1.Complete || len(got1.Candidates) != 1 {
					t.Fatalf("authentic source arrival did not clear hold: %#v %v", got1, err)
				}
			})
		}
	})

	t.Run("retired settlement key scopes completeness", func(t *testing.T) {
		bank := settlementOffer("bank")
		bankRetired := string(mustReviewSign(t, bank, retiredSeed))
		fittingSvc := serviceOffer("bank")
		fittingSvcRec := string(mustReviewSign(t, fittingSvc, activeSeed))

		j, err := ImportState(PortableState{Records: []string{fittingSvcRec, bankRetired}}, active, 2)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ResolveJournal(j, 2, rawQuery(t, fittingQuery("service")), active)
		if err != nil || got.Complete {
			t.Fatalf("retired fitting settlement stayed complete: %#v %v", got, err)
		}
		freeQ := basicQuery("service")
		freeQ["paid"] = "free"
		got, err = ResolveJournal(j, 2, rawQuery(t, freeQ), active)
		if err != nil || !got.Complete {
			t.Fatalf("retired settlement hid free query: %#v %v", got, err)
		}
		got, err = ResolveJournal(j, 2, rawQuery(t, basicQuery("settlement")), active)
		if err != nil || got.Complete {
			t.Fatalf("retired settlement query stayed complete: %#v %v", got, err)
		}
	})

	t.Run("oversized unauthentic record marks its key incomplete", func(t *testing.T) {
		body, err := wire.Canon(k1)
		if err != nil {
			t.Fatal(err)
		}
		var obj wire.Object
		if json.Unmarshal(body, &obj) != nil {
			t.Fatal("body")
		}
		obj["padding"], _ = wire.Canon(strings.Repeat("x", wire.MaxRecordBytes))
		oversizedBody, _ := wire.Canon(obj)
		sig, err := retiredSeed.Sign(k1.Key, append([]byte(wire.Profile+"\x00"), oversizedBody...))
		if err != nil {
			t.Fatal(err)
		}
		obj["signature"], _ = wire.Canon(sig)
		oversizedRec, err := wire.Canon(obj)
		if err != nil {
			t.Fatal(err)
		}

		j, err := ImportState(PortableState{Records: []string{string(oversizedRec), k2Active}}, active, 2)
		if err != nil {
			t.Fatal(err)
		}
		got1, err := ResolveJournal(j, 2, q1, active)
		if err != nil || got1.Complete {
			t.Fatalf("oversized retired key stayed complete: %#v %v", got1, err)
		}
		got2, err := ResolveJournal(j, 2, q2, active)
		if err != nil || !got2.Complete || len(got2.Candidates) != 1 {
			t.Fatalf("unrelated key became incomplete: %#v %v", got2, err)
		}
	})
}

func TestImportStateUnrecognizedRecordMakesHandoverIncomplete(t *testing.T) {
	activeSeed := reviewSeed(83)
	active := keyRing{publicKey(activeSeed)}
	good := sample()
	goodRec := string(mustReviewSign(t, good, activeSeed))
	query := rawQuery(t, basicQuery("service"))

	unknownProfile := strings.Replace(goodRec, wire.Profile, "OTHER/1", 1)
	if unknownProfile == goodRec {
		t.Fatal("profile was not replaced")
	}

	for name, bad := range map[string]string{
		"malformed json":  "{not-json",
		"missing headers": `{"issuer":"i"}`,
		"unknown profile": unknownProfile,
	} {
		t.Run(name, func(t *testing.T) {
			j, err := ImportState(PortableState{Records: []string{goodRec, bad}}, active, 2)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ResolveJournal(j, 2, query, active)
			if err != nil || got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("unrecognized record in handover stayed complete: %#v %v", got, err)
			}
			saved, err := j.Save()
			if err != nil {
				t.Fatal(err)
			}
			restored, err := Restore(saved, active)
			if err != nil {
				t.Fatal(err)
			}
			got, err = ResolveJournal(restored, 2, query, active)
			if err != nil || got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("unrecognized record hold was lost on restart: %#v %v", got, err)
			}
			if err := restored.Add(active, "origin", 3, []byte(goodRec)); err != nil {
				t.Fatal(err)
			}
			got, err = ResolveJournal(restored, 3, query, active)
			if err != nil || got.Complete || len(got.Candidates) != 1 {
				t.Fatalf("single key update cleared unrecognized handover record: %#v %v", got, err)
			}
		})
	}
}

func TestCompleteHandoverEveryRecordAuthenticStaysComplete(t *testing.T) {
	seedA := reviewSeed(84)
	seedB := reviewSeed(85)
	ring := keyRing{publicKey(seedA), publicKey(seedB)}

	o1Seq1 := sample()
	o1Seq1.Capability = "cap-one"
	o1Seq2 := o1Seq1
	o1Seq2.Sequence = 2
	o1Seq2.Terms = "terms-v2"

	o2 := sample()
	o2.Capability = "cap-two"

	w3 := wire.Withdrawal{
		Header: wire.Header{
			Key:      wire.Key{Issuer: "i", Role: "service", Capability: "cap-three", Audience: "a"},
			Profile:  wire.Profile,
			Sequence: 1,
		},
		Withdrawn: true,
	}
	w3Rec, err := wire.Sign(w3, seedA)
	if err != nil {
		t.Fatal(err)
	}

	// Include multiple accepted signatures, out-of-order sequences (stale after newer), and a withdrawal.
	records := []string{
		string(mustReviewSign(t, o1Seq2, seedA)),
		string(mustReviewSign(t, o1Seq2, seedB)),
		string(mustReviewSign(t, o1Seq1, seedA)),
		string(mustReviewSign(t, o2, seedB)),
		string(w3Rec),
	}

	j, err := ImportState(PortableState{Records: records}, ring, 2)
	if err != nil {
		t.Fatal(err)
	}

	checkAll := func(label string, j *Journal) {
		t.Helper()
		q1 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-one", "audience": "a"})
		got1, err := ResolveJournal(j, 2, q1, ring)
		if err != nil || !got1.Complete || len(got1.Candidates) != 1 || got1.Candidates[0].Sequence != 2 {
			t.Fatalf("%s cap-one: %#v %v", label, got1, err)
		}
		q2 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-two", "audience": "a"})
		got2, err := ResolveJournal(j, 2, q2, ring)
		if err != nil || !got2.Complete || len(got2.Candidates) != 1 {
			t.Fatalf("%s cap-two: %#v %v", label, got2, err)
		}
		q3 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-three", "audience": "a"})
		got3, err := ResolveJournal(j, 2, q3, ring)
		if err != nil || !got3.Complete || len(got3.Candidates) != 0 {
			t.Fatalf("%s cap-three: %#v %v", label, got3, err)
		}
	}

	checkAll("import", j)

	saved, err := j.Save()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Restore(saved, ring)
	if err != nil {
		t.Fatal(err)
	}
	checkAll("restored", restored)
}

func TestRestartPreservesSavedRefusedKeyUntilAuthenticArrival(t *testing.T) {
	seed1 := reviewSeed(86)
	seed2 := reviewSeed(87)
	both := keyRing{publicKey(seed1), publicKey(seed2)}
	only2 := keyRing{publicKey(seed2)}

	k1 := sample()
	k1.Capability = "cap-refused"
	k2 := sample()
	k2.Capability = "cap-other"

	k1By1 := mustReviewSign(t, k1, seed1)
	k1By2 := mustReviewSign(t, k1, seed2)
	k2By2 := mustReviewSign(t, k2, seed2)

	q1 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-refused", "audience": "a"})
	q2 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-other", "audience": "a"})

	t.Run("without saved event for refused key", func(t *testing.T) {
		var j Journal
		if err := j.Add(both, "origin", 1, k1By1); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(both, "origin", 1, k2By2); err != nil {
			t.Fatal(err)
		}
		saved1, err := j.Save()
		if err != nil {
			t.Fatal(err)
		}
		restored1, err := Restore(saved1, only2)
		if err != nil {
			t.Fatal(err)
		}
		saved2, err := restored1.Save()
		if err != nil {
			t.Fatal(err)
		}
		// Restart again; the saved refused-key mark must stay even without a saved event for k1.
		restored2, err := Restore(saved2, only2)
		if err != nil {
			t.Fatal(err)
		}
		got1, err := ResolveJournal(restored2, 2, q1, only2)
		if err != nil || got1.Complete || len(got1.Candidates) != 0 {
			t.Fatalf("saved refused-key mark was lost on restart: %#v %v", got1, err)
		}
		got2, err := ResolveJournal(restored2, 2, q2, only2)
		if err != nil || !got2.Complete || len(got2.Candidates) != 1 {
			t.Fatalf("unrelated key became incomplete: %#v %v", got2, err)
		}
		// Neither an unauthentic record for k1 nor an authentic record for k2 clears k1.
		if err := restored2.Add(only2, "origin", 3, k1By1); err == nil {
			t.Fatal("accepted unauthentic record")
		}
		if err := restored2.Add(only2, "origin", 3, k2By2); err != nil {
			t.Fatal(err)
		}
		got1, err = ResolveJournal(restored2, 3, q1, only2)
		if err != nil || got1.Complete {
			t.Fatalf("unrelated or unauthentic arrival cleared refused key: %#v %v", got1, err)
		}
		// An authentic record for k1 from a source clears the mark.
		if err := restored2.Add(only2, "origin", 4, k1By2); err != nil {
			t.Fatal(err)
		}
		got1, err = ResolveJournal(restored2, 4, q1, only2)
		if err != nil || !got1.Complete || len(got1.Candidates) != 1 {
			t.Fatalf("authentic arrival for refused key did not clear hold: %#v %v", got1, err)
		}
		saved3, err := restored2.Save()
		if err != nil {
			t.Fatal(err)
		}
		restored3, err := Restore(saved3, only2)
		if err != nil {
			t.Fatal(err)
		}
		got1, err = ResolveJournal(restored3, 4, q1, only2)
		if err != nil || !got1.Complete || len(got1.Candidates) != 1 {
			t.Fatalf("cleared key reverted after restart: %#v %v", got1, err)
		}
	})

	t.Run("with saved authentic event for refused key", func(t *testing.T) {
		var j Journal
		if err := j.Add(both, "origin", 1, k1By1); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(both, "origin", 1, k1By2); err != nil {
			t.Fatal(err)
		}
		saved1, err := j.Save()
		if err != nil {
			t.Fatal(err)
		}
		restored1, err := Restore(saved1, only2)
		if err != nil {
			t.Fatal(err)
		}
		saved2, err := restored1.Save()
		if err != nil {
			t.Fatal(err)
		}
		// An accepted record at the refused sequence is the floor of its own key.
		restored2, err := Restore(saved2, only2)
		if err != nil {
			t.Fatal(err)
		}
		got1, err := ResolveJournal(restored2, 2, q1, only2)
		if err != nil || !got1.Complete || len(got1.Candidates) != 1 {
			t.Fatalf("accepted replayed record did not clear inferred loss: %#v %v", got1, err)
		}
		// An authentic record arriving from a source clears the mark.
		if err := restored2.Add(only2, "origin", 3, k1By2); err != nil {
			t.Fatal(err)
		}
		got1, err = ResolveJournal(restored2, 3, q1, only2)
		if err != nil || !got1.Complete || len(got1.Candidates) != 1 {
			t.Fatalf("authentic arrival did not clear refused-key mark: %#v %v", got1, err)
		}
	})
}
