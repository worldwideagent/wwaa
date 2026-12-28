package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/worldwideagent/wwaa/implementations/go/discovery"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
)

func examTrustEntry(o wire.Offer, seed []byte) map[string]any {
	pub := hex.EncodeToString(ed25519.NewKeyFromSeed(seed)[32:])
	return map[string]any{
		"issuer":     o.Issuer,
		"public_key": pub,
		"roles":      []string{o.Role},
		"audiences":  []string{o.Audience},
	}
}

func mustSignExam(t *testing.T, o wire.Offer, seed []byte) string {
	t.Helper()
	rec, err := wire.Sign(o, hexSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	return string(rec)
}

func mustCallOK(t *testing.T, op string, input any) answer {
	t.Helper()
	req, err := json.Marshal(map[string]any{"id": "req-1", "op": op, "input": input})
	if err != nil {
		t.Fatal(err)
	}
	ans := handle(req)
	if ans.Status != "ok" {
		t.Fatalf("%s failed: %#v", op, ans)
	}
	return ans
}

func TestDirectoryExportFiveMembersAndRefusedRule(t *testing.T) {
	o := examOffer()
	o.Sequence = 3
	seeds := make([][]byte, 9)
	recs := make([]string, 9)
	trAll := make([]map[string]any, 0, 9)
	for i := range seeds {
		seeds[i] = examSeed(byte(100 + i))
		recs[i] = mustSignExam(t, o, seeds[i])
		trAll = append(trAll, examTrustEntry(o, seeds[i]))
	}

	// Held record with all keys retired -> refused MUST be false (successor sees by itself).
	ans := mustCallOK(t, "directory.export", map[string]any{
		"now":   1999999000,
		"trust": trAll[:1],
		"steps": []map[string]any{
			{"ingest": recs[0], "source": "a"},
			{"trust": []any{}},
		},
	})
	st := ans.Value.(examState)
	if len(st.Records) != 1 || st.Refused || len(st.Dropped) != 0 || len(st.Floors) != 0 || st.Unreadable {
		t.Fatalf("retired held record export: got %#v, want 1 record and refused=false", st)
	}

	// Replaced 9th signature counts as dropped in directory.export (and refused=false).
	stepsReplace := make([]map[string]any, 0, 10)
	for i := range 8 {
		stepsReplace = append(stepsReplace, map[string]any{"ingest": recs[i], "source": "a"})
	}
	stepsReplace = append(stepsReplace,
		map[string]any{"trust": trAll[1:]},
		map[string]any{"ingest": recs[8], "source": "a"},
	)
	ansRep := mustCallOK(t, "directory.export", map[string]any{
		"now":   1999999000,
		"trust": trAll,
		"steps": stepsReplace,
	})
	stRep := ansRep.Value.(examState)
	wantKS := examKeySeq{Issuer: o.Issuer, Role: o.Role, Capability: o.Capability, Audience: o.Audience, Sequence: 3}
	if len(stRep.Records) != 8 || stRep.Refused || len(stRep.Dropped) != 1 || stRep.Dropped[0] != wantKS || len(stRep.Floors) != 0 || stRep.Unreadable {
		t.Fatalf("replacement drop export: got %#v", stRep)
	}

	// Handover with refused=true, floor, and unreadable record -> all preserved in directory.export.
	floorKS := examKeySeq{Issuer: "demo:missing", Role: "service", Capability: "cap-x", Audience: "demo", Sequence: 7}
	ansHo := mustCallOK(t, "directory.export", map[string]any{
		"now":   1999999000,
		"trust": trAll[:1],
		"steps": []map[string]any{
			{
				"handover": map[string]any{
					"records":    []string{recs[0], "{unreadable"},
					"refused":    true,
					"dropped":    []any{},
					"floors":     []examKeySeq{floorKS},
					"unreadable": false,
				},
			},
		},
	})
	stHo := ansHo.Value.(examState)
	if len(stHo.Records) != 1 || !stHo.Refused || len(stHo.Dropped) != 0 || len(stHo.Floors) != 1 || stHo.Floors[0] != floorKS || !stHo.Unreadable {
		t.Fatalf("handover re-export: got %#v", stHo)
	}
}

func TestDirectoryHandoverAndAllSourcesSteps(t *testing.T) {
	o := examOffer()
	o.Sequence = 5
	oOther := examOffer()
	oOther.Capability = "cap-other"
	oOther.Sequence = 1

	seeds := make([][]byte, 9)
	recs := make([]string, 9)
	trAll := make([]map[string]any, 0, 10)
	for i := range seeds {
		seeds[i] = examSeed(byte(120 + i))
		recs[i] = mustSignExam(t, o, seeds[i])
		trAll = append(trAll, examTrustEntry(o, seeds[i]))
	}
	otherSeed := examSeed(150)
	otherRec := mustSignExam(t, oOther, otherSeed)
	trOther := []map[string]any{examTrustEntry(oOther, otherSeed)}
	trAll = append(trAll, examTrustEntry(oOther, otherSeed))

	qOwn := map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"}
	qOther := map[string]any{"role": "service", "capability": "cap-other", "audience": "demo"}

	t.Run("handover must be first step", func(t *testing.T) {
		emptyHo := map[string]any{"records": []any{}, "refused": false, "dropped": []any{}, "floors": []any{}, "unreadable": false}
		for _, op := range []string{"directory.run", "directory.export"} {
			inp := map[string]any{
				"now":   1999999000,
				"trust": []any{},
				"steps": []map[string]any{
					{"now": 1999999001},
					{"handover": emptyHo},
				},
			}
			if op == "directory.run" {
				inp["query"] = qOwn
			}
			req, _ := json.Marshal(map[string]any{"id": "ho-2nd", "op": op, "input": inp})
			ans := handle(req)
			if ans.Status != "refused" || ans.Class != "MALFORMED" {
				t.Errorf("%s handover at index 1: got %#v, want refused MALFORMED", op, ans)
			}
		}
	})

	t.Run("row3 reaccepting key without arrival does not end gap", func(t *testing.T) {
		ho := map[string]any{
			"records":    []string{recs[0]},
			"refused":    false,
			"dropped":    []any{},
			"floors":     []any{},
			"unreadable": false,
		}
		// Handover while key 0 is NOT trusted -> trust key 0 (nothing arrives) -> usable and incomplete (row 1 + row 3).
		ansUsable := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": []any{},
			"steps": []map[string]any{
				{"handover": ho},
				{"trust": trAll[:1]},
			},
			"query": qOwn,
		})
		mUsable := ansUsable.Value.(discovery.Matches)
		if mUsable.Complete || len(mUsable.Candidates) != 1 {
			t.Fatalf("reaccepting key after handover: got %#v, want 1 candidate incomplete", mUsable)
		}

		// Retiring key 0 again is still incomplete.
		ans := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": []any{},
			"steps": []map[string]any{
				{"handover": ho},
				{"trust": trAll[:1]},
				{"trust": []any{}},
			},
			"query": qOwn,
		})
		m := ans.Value.(discovery.Matches)
		if m.Complete || len(m.Candidates) != 0 {
			t.Fatalf("reaccepting key without arrival ended gap: %#v", m)
		}

		// Accepting key 0 later opens row 1, so ingesting recs[0] ends row 3
		// but NOT row 1 -> still incomplete until all_sources.
		ansRow1Stays := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": []any{},
			"steps": []map[string]any{
				{"handover": ho},
				{"trust": trAll[:1]},
				{"ingest": recs[0], "source": "a"},
				{"trust": []any{}},
			},
			"query": qOwn,
		})
		if m1 := ansRow1Stays.Value.(discovery.Matches); m1.Complete || len(m1.Candidates) != 0 {
			t.Fatalf("ingest wrongly ended row1 gap from later-accepted key: %#v", m1)
		}

		// With key 1 already trusted from the start, an authentic ingest signed
		// by key 1 ends row 3 without opening row 1 -> retiring key 1 IS complete.
		ansEnd := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": trAll[1:2],
			"steps": []map[string]any{
				{"handover": ho},
				{"ingest": recs[1], "source": "a"},
				{"trust": []any{}},
			},
			"query": qOwn,
		})
		mEnd := ansEnd.Value.(discovery.Matches)
		if !mEnd.Complete || len(mEnd.Candidates) != 0 {
			t.Fatalf("authentic arrival with already-trusted key did not end row3 gap: %#v", mEnd)
		}
	})

	t.Run("all_sources ends prior gaps and keeps gaps arising during reading", func(t *testing.T) {
		// Predecessor has refused=true and 8 kept signatures on o.
		ho := map[string]any{
			"records":    append([]string{otherRec}, recs[:8]...),
			"refused":    true,
			"dropped":    []any{},
			"floors":     []any{},
			"unreadable": false,
		}
		// all_sources receives a refused record (unreadable/malformed) AND a 9th signature for o (drops!).
		// Then all keys for o are retired.
		// Prior refused=true MUST end (qOther is complete), while new drop on o MUST stay (qOwn is incomplete)!
		steps := []map[string]any{
			{"handover": ho},
			{"all_sources": []string{"{not-json", recs[8]}},
			{"trust": trOther},
		}
		ansOther := mustCallOK(t, "directory.run", map[string]any{
			"now": 1999999000, "trust": trAll, "steps": steps, "query": qOther,
		})
		if m := ansOther.Value.(discovery.Matches); !m.Complete || len(m.Candidates) != 1 {
			t.Fatalf("all_sources did not clear prior refused=true: %#v", m)
		}
		ansOwn := mustCallOK(t, "directory.run", map[string]any{
			"now": 1999999000, "trust": trAll, "steps": steps, "query": qOwn,
		})
		if m := ansOwn.Value.(discovery.Matches); m.Complete || len(m.Candidates) != 0 {
			t.Fatalf("drop arising during all_sources was wrongly cleared: %#v", m)
		}
		// Export also reflects refused=false and dropped=[o@5].
		ansExp := mustCallOK(t, "directory.export", map[string]any{
			"now": 1999999000, "trust": trAll, "steps": steps,
		})
		st := ansExp.Value.(examState)
		if st.Refused || len(st.Dropped) != 1 || st.Dropped[0].Sequence != 5 {
			t.Fatalf("export after all_sources: %#v", st)
		}
	})

	t.Run("handover dropped/floors normalization and unreadable never ends", func(t *testing.T) {
		ksBelow := examKeySeq{Issuer: o.Issuer, Role: o.Role, Capability: o.Capability, Audience: o.Audience, Sequence: 4}
		ksSame := examKeySeq{Issuer: o.Issuer, Role: o.Role, Capability: o.Capability, Audience: o.Audience, Sequence: 5}
		ksAbove := examKeySeq{Issuer: o.Issuer, Role: o.Role, Capability: o.Capability, Audience: o.Audience, Sequence: 6}

		// Dropped below seq 5 + floor at seq 5 -> say nothing!
		ansClean := mustCallOK(t, "directory.export", map[string]any{
			"now":   1999999000,
			"trust": trAll[:1],
			"steps": []map[string]any{{
				"handover": map[string]any{
					"records":    []string{recs[0]},
					"refused":    false,
					"dropped":    []examKeySeq{ksBelow},
					"floors":     []examKeySeq{ksSame},
					"unreadable": false,
				},
			}},
		})
		stClean := ansClean.Value.(examState)
		if len(stClean.Dropped) != 0 || len(stClean.Floors) != 0 {
			t.Fatalf("below-seq dropped or same-seq floor should say nothing: %#v", stClean)
		}

		// Dropped above seq 5 becomes a floor at seq 6 (survives all_sources, blocks seq 5).
		ansFloor := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": trAll[:1],
			"steps": []map[string]any{
				{
					"handover": map[string]any{
						"records":    []string{recs[0]},
						"refused":    false,
						"dropped":    []examKeySeq{ksAbove},
						"floors":     []any{},
						"unreadable": false,
					},
				},
				{"all_sources": []string{recs[0]}},
			},
			"query": qOwn,
		})
		if m := ansFloor.Value.(discovery.Matches); m.Complete || len(m.Candidates) != 0 {
			t.Fatalf("dropped above held seq did not become floor surviving all_sources: %#v", m)
		}

		// Unreadable record in handover does not refuse step and never ends by all_sources.
		ansUnr := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": trAll[:1],
			"steps": []map[string]any{
				{
					"handover": map[string]any{
						"records":    []string{recs[0], "not-json"},
						"refused":    false,
						"dropped":    []any{},
						"floors":     []any{},
						"unreadable": false,
					},
				},
				{"all_sources": []string{recs[0]}},
			},
			"query": qOwn,
		})
		if m := ansUnr.Value.(discovery.Matches); m.Complete || len(m.Candidates) != 1 {
			t.Fatalf("unreadable handover record ended on all_sources or lost valid record: %#v", m)
		}
	})
}

func TestStrictRequestValidationEveryOperation(t *testing.T) {
	o := examOffer()
	seed := examSeed(160)
	rec := mustSignExam(t, o, seed)
	trEntry := examTrustEntry(o, seed)
	trJSON, _ := json.Marshal([]any{trEntry})
	rawOffer, _ := wire.Canon(o)
	rawOfferJSON, _ := json.Marshal(string(rawOffer))
	recJSON, _ := json.Marshal(rec)
	seedHex := hex.EncodeToString(seed)
	pubHex := hex.EncodeToString(ed25519.NewKeyFromSeed(seed)[32:])

	// 1. Non-text or missing id -> MALFORMED with empty id after checking op and case slug.
	for name, line := range map[string]string{
		"capabilities missing id":  `{"op":"capabilities"}`,
		"capabilities null id":     `{"id":null,"op":"capabilities"}`,
		"capabilities int id":      `{"id":42,"op":"capabilities"}`,
		"capabilities bool id":     `{"id":true,"op":"capabilities"}`,
		"capabilities array id":    `{"id":[],"op":"capabilities"}`,
		"capabilities object id":   `{"id":{},"op":"capabilities"}`,
		"canonical missing id":     `{"op":"canonical","input":{"raw":"{}"}}`,
		"canonical int id":         `{"id":1,"op":"canonical","input":{"raw":"{}"}}`,
		"offer.check null id":      `{"id":null,"op":"offer.check","input":{"raw":"{}"}}`,
		"directory.export int id":  `{"id":9,"op":"directory.export","input":{"now":1,"trust":[],"steps":[]}}`,
		"case.evaluate known slug": `{"id":5,"op":"case.evaluate","input":{"slug":"standing","facts":{}}}`,
	} {
		ans := handle([]byte(line))
		if ans.Status != "refused" || ans.Class != "MALFORMED" || ans.ID != "" {
			t.Errorf("%s: got %#v, want refused MALFORMED id=\"\"", name, ans)
		}
	}

	// Names checked BEFORE id: unknown op and unknown case slug with bad/missing id.
	for name, tc := range map[string]struct {
		line       string
		wantStatus string
		wantClass  string
	}{
		"unknown op missing id":   {`{"op":"no.such"}`, "unsupported", ""},
		"unknown op int id":       {`{"id":1,"op":"no.such"}`, "unsupported", ""},
		"unknown slug missing id": {`{"op":"case.evaluate","input":{"slug":"no-such"}}`, "refused", "UNSUPPORTED"},
		"unknown slug array id":   {`{"id":[],"op":"case.evaluate","input":{"slug":"no-such"}}`, "refused", "UNSUPPORTED"},
	} {
		ans := handle([]byte(tc.line))
		if ans.Status != tc.wantStatus || ans.Class != tc.wantClass || ans.ID != "" {
			t.Errorf("%s: got %#v, want status=%s class=%s id=\"\"", name, ans, tc.wantStatus, tc.wantClass)
		}
	}

	// 2. capabilities does not look at its input.
	for name, line := range map[string]string{
		"absent input":  `{"id":"c1","op":"capabilities"}`,
		"null input":    `{"id":"c2","op":"capabilities","input":null}`,
		"int input":     `{"id":"c3","op":"capabilities","input":123}`,
		"array input":   `{"id":"c4","op":"capabilities","input":[1,2]}`,
		"string input":  `{"id":"c5","op":"capabilities","input":"anything"}`,
		"unknown field": `{"id":"c6","op":"capabilities","input":{"unknown":true}}`,
	} {
		ans := handle([]byte(line))
		if ans.Status != "ok" || ans.ID == "" {
			t.Errorf("capabilities %s: got %#v, want ok", name, ans)
		}
	}

	// 3. Missing member, wrong type, and unknown member -> MALFORMED for every operation.
	malformed := map[string]string{
		// Top-level extra member
		"extra top-level member": `{"id":"m","op":"canonical","input":{"raw":"{}"},"extra":1}`,
		// canonical
		"canonical empty":      `{"id":"m","op":"canonical","input":{}}`,
		"canonical wrong type": `{"id":"m","op":"canonical","input":{"raw":123}}`,
		"canonical unknown":    `{"id":"m","op":"canonical","input":{"raw":"{}","trust":[]}}`,
		// offer.check
		"offer.check empty":      `{"id":"m","op":"offer.check","input":{}}`,
		"offer.check wrong type": `{"id":"m","op":"offer.check","input":{"raw":{}}}`,
		"offer.check unknown":    `{"id":"m","op":"offer.check","input":{"raw":` + string(rawOfferJSON) + `,"secret_key":"00"}}`,
		// offer.signing_input
		"offer.signing_input empty":      `{"id":"m","op":"offer.signing_input","input":{}}`,
		"offer.signing_input wrong type": `{"id":"m","op":"offer.signing_input","input":{"raw":true}}`,
		"offer.signing_input unknown":    `{"id":"m","op":"offer.signing_input","input":{"raw":` + string(rawOfferJSON) + `,"record":"x"}}`,
		// offer.sign
		"offer.sign empty":                   `{"id":"m","op":"offer.sign","input":{}}`,
		"offer.sign missing secret_key":      `{"id":"m","op":"offer.sign","input":{"raw":` + string(rawOfferJSON) + `}}`,
		"offer.sign missing secret_key unkP": `{"id":"m","op":"offer.sign","input":{"raw":"{\"profile\":\"OTHER/1\"}"}}`,
		"offer.sign missing raw":             `{"id":"m","op":"offer.sign","input":{"secret_key":"` + seedHex + `"}}`,
		"offer.sign wrong secret_key type":   `{"id":"m","op":"offer.sign","input":{"raw":` + string(rawOfferJSON) + `,"secret_key":123}}`,
		"offer.sign unknown":                 `{"id":"m","op":"offer.sign","input":{"raw":` + string(rawOfferJSON) + `,"secret_key":"` + seedHex + `","extra":1}}`,
		// offer.verify
		"offer.verify empty":              `{"id":"m","op":"offer.verify","input":{}}`,
		"offer.verify without trust":      `{"id":"m","op":"offer.verify","input":{"record":` + string(recJSON) + `}}`,
		"offer.verify without record":     `{"id":"m","op":"offer.verify","input":{"trust":` + string(trJSON) + `}}`,
		"offer.verify wrong trust type":   `{"id":"m","op":"offer.verify","input":{"record":` + string(recJSON) + `,"trust":{}}}`,
		"offer.verify unknown member":     `{"id":"m","op":"offer.verify","input":{"record":` + string(recJSON) + `,"trust":` + string(trJSON) + `,"raw":"{}"}}`,
		"offer.verify trust missing role": `{"id":"m","op":"offer.verify","input":{"record":` + string(recJSON) + `,"trust":[{"issuer":"a","public_key":"` + pubHex + `","audiences":["d"]}]}}`,
		"offer.verify trust extra field":  `{"id":"m","op":"offer.verify","input":{"record":` + string(recJSON) + `,"trust":[{"issuer":"a","public_key":"` + pubHex + `","roles":["service"],"audiences":["d"],"extra":1}]}}`,
		"offer.verify trust bad caps":     `{"id":"m","op":"offer.verify","input":{"record":` + string(recJSON) + `,"trust":[{"issuer":"a","public_key":"` + pubHex + `","roles":["service"],"audiences":["d"],"capabilities":"c"}]}}`,
		// directory.export
		"directory.export empty":            `{"id":"m","op":"directory.export","input":{}}`,
		"directory.export missing now":      `{"id":"m","op":"directory.export","input":{"trust":[],"steps":[]}}`,
		"directory.export missing trust":    `{"id":"m","op":"directory.export","input":{"now":1,"steps":[]}}`,
		"directory.export missing steps":    `{"id":"m","op":"directory.export","input":{"now":1,"trust":[]}}`,
		"directory.export extra query":      `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[],"query":{"role":"service","capability":"c","audience":"a"}}}`,
		"directory.export now string":       `{"id":"m","op":"directory.export","input":{"now":"1","trust":[],"steps":[]}}`,
		"directory.export step empty":       `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[{}]}}`,
		"directory.export ingest no source": `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[{"ingest":"{}"}]}}`,
		"directory.export step unknown":     `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[{"restart":true,"extra":1}]}}`,
		"directory.export restart int":      `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[{"restart":1}]}}`,
		"directory.export all_sources str":  `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[{"all_sources":"{}"}]}}`,
		"directory.export all_sources int":  `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[{"all_sources":[1]}]}}`,
		"directory.export ho missing field": `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[{"handover":{"records":[],"refused":false,"dropped":[],"floors":[]}}]}}`,
		"directory.export ho extra field":   `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[{"handover":{"records":[],"refused":false,"dropped":[],"floors":[],"unreadable":false,"extra":1}}]}}`,
		"directory.export ho bad records":   `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[{"handover":{"records":[1],"refused":false,"dropped":[],"floors":[],"unreadable":false}}]}}`,
		"directory.export ho bad floor seq": `{"id":"m","op":"directory.export","input":{"now":1,"trust":[],"steps":[{"handover":{"records":[],"refused":false,"dropped":[],"floors":[{"issuer":"i","role":"service","capability":"c","audience":"a","sequence":0}],"unreadable":false}}]}}`,
		// directory.run
		"directory.run empty":         `{"id":"m","op":"directory.run","input":{}}`,
		"directory.run missing now":   `{"id":"m","op":"directory.run","input":{"trust":[],"steps":[],"query":{"role":"service","capability":"c","audience":"a"}}}`,
		"directory.run missing trust": `{"id":"m","op":"directory.run","input":{"now":1,"steps":[],"query":{"role":"service","capability":"c","audience":"a"}}}`,
		"directory.run missing steps": `{"id":"m","op":"directory.run","input":{"now":1,"trust":[],"query":{"role":"service","capability":"c","audience":"a"}}}`,
		"directory.run missing query": `{"id":"m","op":"directory.run","input":{"now":1,"trust":[],"steps":[]}}`,
		"directory.run extra member":  `{"id":"m","op":"directory.run","input":{"now":1,"trust":[],"steps":[],"query":{"role":"service","capability":"c","audience":"a"},"extra":1}}`,
		// evidence.assess
		"evidence.assess empty":        `{"id":"m","op":"evidence.assess","input":{}}`,
		"evidence.assess missing now":  `{"id":"m","op":"evidence.assess","input":{"observer":"o","scope":"s","rows":[]}}`,
		"evidence.assess wrong now":    `{"id":"m","op":"evidence.assess","input":{"observer":"o","scope":"s","now":"1","rows":[]}}`,
		"evidence.assess unknown":      `{"id":"m","op":"evidence.assess","input":{"observer":"o","scope":"s","now":1,"rows":[],"extra":1}}`,
		"evidence.assess both rowsraw": `{"id":"m","op":"evidence.assess","input":{"observer":"o","scope":"s","now":1,"rows":[],"raw":"[]"}}`,
		// case.evaluate
		"case.evaluate empty":         `{"id":"m","op":"case.evaluate","input":{}}`,
		"case.evaluate missing facts": `{"id":"m","op":"case.evaluate","input":{"slug":"standing"}}`,
		"case.evaluate wrong raw":     `{"id":"m","op":"case.evaluate","input":{"slug":"standing","raw":123}}`,
		"case.evaluate unknown":       `{"id":"m","op":"case.evaluate","input":{"slug":"standing","facts":{},"extra":1}}`,
	}
	for name, line := range malformed {
		ans := handle([]byte(line))
		if ans.Status != "refused" || ans.Class != "MALFORMED" {
			t.Errorf("%s: got %#v, want refused MALFORMED", name, ans)
		}
	}
}

func TestDirectoryStepAndTrustFormValidation(t *testing.T) {
	o := examOffer()
	seed := examSeed(170)
	rec := mustSignExam(t, o, seed)
	pub := hex.EncodeToString(ed25519.NewKeyFromSeed(seed)[32:])
	validTrust := []map[string]any{examTrustEntry(o, seed)}
	q := map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"}

	// Baseline valid input succeeds in both directory.run and directory.export.
	for _, op := range []string{"directory.run", "directory.export"} {
		inp := map[string]any{
			"now":   1999999000,
			"trust": validTrust,
			"steps": []map[string]any{
				{"ingest": rec, "source": "mirror-a"},
				{"restart": true},
				{"trust": validTrust},
			},
		}
		if op == "directory.run" {
			inp["query"] = q
		}
		mustCallOK(t, op, inp)
	}

	badTrusts := []struct {
		name  string
		entry map[string]any
	}{
		{
			name: "trust empty issuer",
			entry: map[string]any{
				"issuer":     "",
				"public_key": pub,
				"roles":      []string{"service"},
				"audiences":  []string{"demo"},
			},
		},
		{
			name: "trust unknown role",
			entry: map[string]any{
				"issuer":     o.Issuer,
				"public_key": pub,
				"roles":      []string{"broker"},
				"audiences":  []string{"demo"},
			},
		},
		{
			name: "trust non-key public_key",
			entry: map[string]any{
				"issuer":     o.Issuer,
				"public_key": "not-a-key",
				"roles":      []string{"service"},
				"audiences":  []string{"demo"},
			},
		},
		{
			name: "trust short public_key",
			entry: map[string]any{
				"issuer":     o.Issuer,
				"public_key": "00",
				"roles":      []string{"service"},
				"audiences":  []string{"demo"},
			},
		},
		{
			name: "trust uppercase public_key",
			entry: map[string]any{
				"issuer":     o.Issuer,
				"public_key": strings.ToUpper(pub),
				"roles":      []string{"service"},
				"audiences":  []string{"demo"},
			},
		},
	}

	cases := []struct {
		name  string
		trust any
		steps []map[string]any
	}{
		{
			name:  "restart false",
			trust: validTrust,
			steps: []map[string]any{{"restart": false}},
		},
		{
			name:  "empty source",
			trust: validTrust,
			steps: []map[string]any{{"ingest": rec, "source": ""}},
		},
		{
			name:  "source with space",
			trust: validTrust,
			steps: []map[string]any{{"ingest": rec, "source": "mirror a"}},
		},
	}
	for _, bt := range badTrusts {
		cases = append(cases,
			struct {
				name  string
				trust any
				steps []map[string]any
			}{
				name:  bt.name + " top-level",
				trust: []map[string]any{bt.entry},
				steps: []map[string]any{},
			},
			struct {
				name  string
				trust any
				steps []map[string]any
			}{
				name:  bt.name + " step",
				trust: validTrust,
				steps: []map[string]any{{"trust": []map[string]any{bt.entry}}},
			},
		)
	}

	for _, op := range []string{"directory.run", "directory.export"} {
		for _, tc := range cases {
			t.Run(op+"/"+tc.name, func(t *testing.T) {
				inp := map[string]any{
					"now":   1999999000,
					"trust": tc.trust,
					"steps": tc.steps,
				}
				if op == "directory.run" {
					inp["query"] = q
				}
				req, err := json.Marshal(map[string]any{"id": "form-1", "op": op, "input": inp})
				if err != nil {
					t.Fatal(err)
				}
				ans := handle(req)
				if ans.Status != "refused" || ans.Class != "MALFORMED" || ans.ID != "form-1" {
					t.Fatalf("%s %s: got %#v, want refused MALFORMED id=\"form-1\"", op, tc.name, ans)
				}
			})
		}
	}
}
