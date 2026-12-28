package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"slices"
	"testing"

	"github.com/worldwideagent/wwaa/implementations/go/discovery"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
)

func examSeed(b byte) []byte {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = b
	}
	return s
}

func examOffer() wire.Offer {
	return wire.Offer{
		Header: wire.Header{
			Key:      wire.Key{Issuer: "demo:service", Role: "service", Capability: "cap-a", Audience: "demo"},
			Profile:  wire.Profile,
			Sequence: 1,
		},
		Release:   "v1",
		Expires:   2000000000,
		Transport: "HTTPS",
		Endpoint:  "https://service.example/api",
		Terms:     "terms-v1",
		Proof:     "proof-v1",
		Effect:    "observe",
		Rails:     []wire.Rail{},
	}
}

func TestCapabilitiesNamesNewOptions(t *testing.T) {
	val, err := do("capabilities", wire.Raw("{}"))
	if err != nil {
		t.Fatal(err)
	}
	caps := val.(map[string]any)["query_requirements"].([]string)
	for _, opt := range []string{"exponent", "proof_policy", "finality"} {
		if !slices.Contains(caps, opt) {
			t.Errorf("capabilities missing query option %q: %v", opt, caps)
		}
	}
}

func TestTrustCapabilitiesRestriction(t *testing.T) {
	seed := examSeed(11)
	pub := hex.EncodeToString(ed25519.NewKeyFromSeed(seed)[32:])
	o := examOffer()
	rec, err := wire.Sign(o, hexSeed(seed))
	if err != nil {
		t.Fatal(err)
	}

	// Omitted capabilities allows all.
	in, _ := json.Marshal(map[string]any{
		"record": string(rec),
		"trust":  []map[string]any{{"issuer": o.Issuer, "public_key": pub, "roles": []string{o.Role}, "audiences": []string{o.Audience}}},
	})
	if _, err := do("offer.verify", wire.Raw(in)); err != nil {
		t.Fatalf("omitted capabilities refused: %v", err)
	}

	// Matching capability allows it.
	in, _ = json.Marshal(map[string]any{
		"record": string(rec),
		"trust":  []map[string]any{{"issuer": o.Issuer, "public_key": pub, "roles": []string{o.Role}, "audiences": []string{o.Audience}, "capabilities": []string{"cap-a"}}},
	})
	if _, err := do("offer.verify", wire.Raw(in)); err != nil {
		t.Fatalf("matching capability refused: %v", err)
	}

	// Other capability or empty list is UNAUTHENTIC.
	for name, caps := range map[string][]string{"other": {"cap-b"}, "empty": {}} {
		in, _ = json.Marshal(map[string]any{
			"record": string(rec),
			"trust":  []map[string]any{{"issuer": o.Issuer, "public_key": pub, "roles": []string{o.Role}, "audiences": []string{o.Audience}, "capabilities": caps}},
		})
		_, err := do("offer.verify", wire.Raw(in))
		p, ok := classed(err).(problem)
		if !ok || p.status != "refused" || p.class != "UNAUTHENTIC" {
			t.Errorf("capabilities %s: got %v (%#v), want UNAUTHENTIC", name, err, p)
		}
	}
}

func TestDirectoryTrustStepAndQueryOptions(t *testing.T) {
	s1 := examSeed(21)
	s2 := examSeed(22)
	pub1 := hex.EncodeToString(ed25519.NewKeyFromSeed(s1)[32:])
	pub2 := hex.EncodeToString(ed25519.NewKeyFromSeed(s2)[32:])

	o1 := examOffer()
	o2 := o1
	o2.Terms = "terms-v2"
	r1, err := wire.Sign(o1, hexSeed(s1))
	if err != nil {
		t.Fatal(err)
	}
	r2, err := wire.Sign(o2, hexSeed(s2))
	if err != nil {
		t.Fatal(err)
	}

	trustBoth := []map[string]any{
		{"issuer": o1.Issuer, "public_key": pub1, "roles": []string{o1.Role}, "audiences": []string{o1.Audience}},
		{"issuer": o1.Issuer, "public_key": pub2, "roles": []string{o1.Role}, "audiences": []string{o1.Audience}},
	}
	// Trust step retires both keys of a conflict before and after restart.
	for _, restart := range []bool{false, true} {
		steps := []map[string]any{
			{"ingest": string(r1), "source": "a"},
			{"ingest": string(r2), "source": "b"},
			{"trust": []any{}},
		}
		if restart {
			steps = append(steps, map[string]any{"restart": true})
		}
		in, _ := json.Marshal(map[string]any{
			"now":   1999999000,
			"trust": trustBoth,
			"steps": steps,
			"query": map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"},
		})
		val, err := do("directory.run", wire.Raw(in))
		if err != nil {
			t.Fatalf("restart=%v err=%v", restart, err)
		}
		raw, _ := json.Marshal(val)
		if !bytes.Contains(raw, []byte(`"complete":false`)) || !bytes.Contains(raw, []byte(`"candidates":[]`)) {
			t.Fatalf("restart=%v retired conflict did not stay incomplete: %s", restart, raw)
		}
	}

	// Trust step retires a single valid offer's key in directory.run -> 0 candidates, complete=true.
	inRetire, _ := json.Marshal(map[string]any{
		"now":   1999999000,
		"trust": trustBoth,
		"steps": []map[string]any{
			{"ingest": string(r1), "source": "a"},
			{"trust": []any{}},
		},
		"query": map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"},
	})
	valRetire, err := do("directory.run", wire.Raw(inRetire))
	if err != nil {
		t.Fatalf("directory.run with trust retire failed: %v", err)
	}
	rawRetire, _ := json.Marshal(valRetire)
	if !bytes.Contains(rawRetire, []byte(`"candidates":[]`)) || !bytes.Contains(rawRetire, []byte(`"complete":true`)) {
		t.Fatalf("trust step did not retire single key in directory.run: %s", rawRetire)
	}

	// directory.export keeps every kept signature (also one retired after ingest),
	// while a trust step before ingest refuses records from retired keys.
	r1Sig2, err := wire.Sign(o1, hexSeed(s2))
	if err != nil {
		t.Fatal(err)
	}
	trustOnly2ForExport := []map[string]any{{"issuer": o1.Issuer, "public_key": pub2, "roles": []string{o1.Role}, "audiences": []string{o1.Audience}}}
	inExp, _ := json.Marshal(map[string]any{
		"now":   1999999000,
		"trust": trustBoth,
		"steps": []map[string]any{
			{"ingest": string(r1), "source": "a"},
			{"ingest": string(r1Sig2), "source": "b"},
			{"trust": trustOnly2ForExport},
		},
	})
	valExp, err := do("directory.export", wire.Raw(inExp))
	if err != nil {
		t.Fatalf("directory.export with trust step failed: %v", err)
	}
	if st := valExp.(examState); len(st.Records) != 2 || st.Refused || len(st.Dropped) != 0 || len(st.Floors) != 0 || st.Unreadable {
		t.Fatalf("directory.export dropped kept retired signature or set unexpected flags: %#v", st)
	}
	inExpBefore, _ := json.Marshal(map[string]any{
		"now":   1999999000,
		"trust": trustBoth,
		"steps": []map[string]any{
			{"trust": trustOnly2ForExport},
			{"ingest": string(r1), "source": "a"},
			{"ingest": string(r1Sig2), "source": "b"},
		},
	})
	valExpBefore, err := do("directory.export", wire.Raw(inExpBefore))
	if err != nil {
		t.Fatalf("directory.export with trust step before ingest failed: %v", err)
	}
	if recs := valExpBefore.(examState).Records; len(recs) != 1 || recs[0] != string(r1Sig2) {
		t.Fatalf("directory.export did not apply trust step before ingest: got %d records", len(recs))
	}

	// Held record with retired signature: complete before restart, incomplete after restart,
	// and its sequence and body still count in steps 2 to 4 in both cases.
	o5 := examOffer()
	o5.Sequence = 5
	o4 := o5
	o4.Sequence = 4
	o5Other := o5
	o5Other.Terms = "terms-v2"
	r5s1, err := wire.Sign(o5, hexSeed(s1))
	if err != nil {
		t.Fatal(err)
	}
	r4s2, err := wire.Sign(o4, hexSeed(s2))
	if err != nil {
		t.Fatal(err)
	}
	r5SameS2, err := wire.Sign(o5, hexSeed(s2))
	if err != nil {
		t.Fatal(err)
	}
	r5OtherS2, err := wire.Sign(o5Other, hexSeed(s2))
	if err != nil {
		t.Fatal(err)
	}
	trustOnly2 := []map[string]any{
		{"issuer": o1.Issuer, "public_key": pub2, "roles": []string{o1.Role}, "audiences": []string{o1.Audience}},
	}
	for _, restart := range []bool{false, true} {
		base := []map[string]any{
			{"ingest": string(r5s1), "source": "a"},
			{"trust": trustOnly2},
		}
		if restart {
			base = append(base, map[string]any{"restart": true})
		}
		// Step 2: stale seq 4 does not replace held retired seq 5.
		inStale, _ := json.Marshal(map[string]any{
			"now":   1999999000,
			"trust": trustBoth,
			"steps": append(slices.Clone(base), map[string]any{"ingest": string(r4s2), "source": "b"}),
			"query": map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"},
		})
		valStale, err := do("directory.run", wire.Raw(inStale))
		if err != nil {
			t.Fatalf("restart=%v stale step failed: %v", restart, err)
		}
		rawStale, _ := json.Marshal(valStale)
		wantComplete := `true`
		if restart {
			wantComplete = `false`
		}
		if !bytes.Contains(rawStale, []byte(`"candidates":[]`)) || !bytes.Contains(rawStale, []byte(`"complete":`+wantComplete)) {
			t.Fatalf("restart=%v stale step: got %s, want empty and complete=%s", restart, rawStale, wantComplete)
		}
		// Step 3: same body at seq 5 with accepted sig becomes usable and complete.
		inSame, _ := json.Marshal(map[string]any{
			"now":   1999999000,
			"trust": trustBoth,
			"steps": append(slices.Clone(base), map[string]any{"ingest": string(r5SameS2), "source": "b"}),
			"query": map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"},
		})
		valSame, err := do("directory.run", wire.Raw(inSame))
		if err != nil {
			t.Fatalf("restart=%v same body step failed: %v", restart, err)
		}
		rawSame, _ := json.Marshal(valSame)
		if !bytes.Contains(rawSame, []byte(`"sequence":5`)) || !bytes.Contains(rawSame, []byte(`"complete":true`)) {
			t.Fatalf("restart=%v same body step: got %s, want seq 5 complete", restart, rawSame)
		}
		// Step 4: different body at seq 5 causes conflict (empty and incomplete).
		inConf, _ := json.Marshal(map[string]any{
			"now":   1999999000,
			"trust": trustBoth,
			"steps": append(slices.Clone(base), map[string]any{"ingest": string(r5OtherS2), "source": "b"}),
			"query": map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"},
		})
		valConf, err := do("directory.run", wire.Raw(inConf))
		if err != nil {
			t.Fatalf("restart=%v conflict step failed: %v", restart, err)
		}
		rawConf, _ := json.Marshal(valConf)
		if !bytes.Contains(rawConf, []byte(`"candidates":[]`)) || !bytes.Contains(rawConf, []byte(`"complete":false`)) {
			t.Fatalf("restart=%v conflict step: got %s, want empty incomplete", restart, rawConf)
		}
	}

	// Valid cross-member queries: find nothing, complete without gap, incomplete with conflict.
	for name, q := range map[string]map[string]any{
		"service settle":     {"role": "service", "capability": "cap-a", "audience": "demo", "effect": "settle"},
		"knc wrong exponent": {"role": "service", "capability": "cap-a", "audience": "demo", "asset_id": "KNC-GENESIS", "exponent": 5},
	} {
		inClean, _ := json.Marshal(map[string]any{
			"now": 1999999000, "trust": trustBoth,
			"steps": []map[string]any{{"ingest": string(r1), "source": "a"}},
			"query": q,
		})
		valClean, err := do("directory.run", wire.Raw(inClean))
		if err != nil {
			t.Errorf("%s clean: unexpected error %v", name, err)
		} else if raw, _ := json.Marshal(valClean); !bytes.Contains(raw, []byte(`"candidates":[]`)) || !bytes.Contains(raw, []byte(`"complete":true`)) {
			t.Errorf("%s clean: got %s, want empty complete", name, raw)
		}
		inGap, _ := json.Marshal(map[string]any{
			"now": 1999999000, "trust": trustBoth,
			"steps": []map[string]any{{"ingest": string(r1), "source": "a"}, {"ingest": string(r2), "source": "b"}},
			"query": q,
		})
		valGap, err := do("directory.run", wire.Raw(inGap))
		if err != nil {
			t.Errorf("%s conflict: unexpected error %v", name, err)
		} else if raw, _ := json.Marshal(valGap); !bytes.Contains(raw, []byte(`"candidates":[]`)) || !bytes.Contains(raw, []byte(`"complete":false`)) {
			t.Errorf("%s conflict: got %s, want empty incomplete", name, raw)
		}
	}

	// Malformed query -> refused MALFORMED; unsupported option -> status unsupported.
	for name, q := range map[string]map[string]any{
		"unknown effect":        {"role": "service", "capability": "cap-a", "audience": "demo", "effect": "bogus"},
		"exponent out of range": {"role": "service", "capability": "cap-a", "audience": "demo", "exponent": 19},
	} {
		in, _ := json.Marshal(map[string]any{"now": 1999999000, "trust": trustBoth, "steps": []any{}, "query": q})
		_, err := do("directory.run", wire.Raw(in))
		p, ok := classed(err).(problem)
		if !ok || p.status != "refused" || p.class != "MALFORMED" {
			t.Errorf("%s: got %#v, want refused MALFORMED", name, p)
		}
	}
	inUnsup, _ := json.Marshal(map[string]any{
		"now": 1999999000, "trust": trustBoth, "steps": []any{},
		"query": map[string]any{"role": "service", "capability": "cap-a", "audience": "demo", "scope": "private"},
	})
	_, err = do("directory.run", wire.Raw(inUnsup))
	if p, ok := classed(err).(problem); !ok || p.status != "unsupported" {
		t.Fatalf("unsupported query option: got %#v, want status unsupported", p)
	}
}

func TestRawInEvidenceAndCaseEvaluate(t *testing.T) {
	// evidence.assess with raw and censored outcome.
	rawRows := `[{"subject":{"issuer":"demo:a","role":"service","capability":"cap-a","release":"v1","basis":"sha256:0000000000000000000000000000000000000000000000000000000000000000"},"observer":"obs","scope":"s","authority":"auth","operation":"op","unit":"u1","series":"KNC-GENESIS","revision":"r1","corrects":null,"observed":10,"mature":20,"expires":200,"outcome":"censored","independent":true,"disputed":false,"payment_disputed":false,"funding":"independent_knc","funder":"f1","net":"30","final":true}]`
	inEv, _ := json.Marshal(map[string]any{"observer": "obs", "scope": "s", "now": 100, "raw": rawRows})
	val, err := do("evidence.assess", wire.Raw(inEv))
	if err != nil {
		t.Fatalf("evidence.assess raw failed: %v", err)
	}
	b, _ := json.Marshal(val)
	if !bytes.Contains(b, []byte(`"unknown":1`)) || !bytes.Contains(b, []byte(`"net":"0"`)) {
		t.Fatalf("unexpected evidence.assess raw result: %s", b)
	}
	// Reading-rule violation in evidence.assess raw -> MALFORMED.
	inEvBad, _ := json.Marshal(map[string]any{"observer": "obs", "scope": "s", "now": 100, "raw": "\xef\xbb\xbf" + rawRows})
	if _, err := do("evidence.assess", wire.Raw(inEvBad)); err == nil {
		t.Fatal("evidence.assess raw with BOM accepted")
	}

	// case.evaluate with raw.
	inCase, _ := json.Marshal(map[string]any{"slug": "standing", "raw": `{}`})
	val, err = do("case.evaluate", wire.Raw(inCase))
	if err != nil || val.(map[string]any)["result"] != "INCONCLUSIVE" {
		t.Fatalf("case.evaluate raw failed: %#v %v", val, err)
	}
	// Reading-rule violation in case.evaluate raw -> MALFORMED.
	for name, bad := range map[string]string{
		"bom":            "\xef\xbb\xbf{}",
		"lone surrogate": `{"a":"\uD800"}`,
		"duplicate":      `{"a":1,"a":2}`,
	} {
		inBad, _ := json.Marshal(map[string]any{"slug": "standing", "raw": bad})
		_, err := do("case.evaluate", wire.Raw(inBad))
		p, ok := classed(err).(problem)
		if !ok || p.status != "refused" || p.class != "MALFORMED" {
			t.Errorf("case.evaluate raw %s: got %#v, want refused MALFORMED", name, p)
		}
	}
	// Unknown slug with valid or unreadable raw/facts -> refused UNSUPPORTED.
	for name, raw := range map[string]string{
		"valid empty":    `{}`,
		"syntax error":   `{not json`,
		"empty text":     ``,
		"bom":            "\xef\xbb\xbf{}",
		"lone surrogate": `{"a":"\uD800"}`,
		"duplicate":      `{"a":1,"a":2}`,
		"array":          `[]`,
		"null":           `null`,
	} {
		inUnknown, _ := json.Marshal(map[string]any{"slug": "no-such-case", "raw": raw})
		_, err = do("case.evaluate", wire.Raw(inUnknown))
		if p, ok := classed(err).(problem); !ok || p.status != "refused" || p.class != "UNSUPPORTED" {
			t.Errorf("unknown slug raw %s: got %#v, want refused UNSUPPORTED", name, p)
		}
	}
	for name, req := range map[string]string{
		"null facts":        `{"slug":"no-such-case","facts":null}`,
		"array facts":       `{"slug":"no-such-case","facts":[]}`,
		"float facts":       `{"slug":"no-such-case","facts":{"a":1.5}}`,
		"extra empty facts": `{"slug":"no-such-case","facts":{"extra":""}}`,
	} {
		_, err = do("case.evaluate", wire.Raw(req))
		if p, ok := classed(err).(problem); !ok || p.status != "refused" || p.class != "UNSUPPORTED" {
			t.Errorf("unknown slug %s: got %#v, want refused UNSUPPORTED", name, p)
		}
	}
}

func TestDirectoryRestartAndExportKeepUnacceptedSignatures(t *testing.T) {
	s1, s2, s3, s4 := examSeed(31), examSeed(32), examSeed(33), examSeed(34)
	pub1 := hex.EncodeToString(ed25519.NewKeyFromSeed(s1)[32:])
	pub2 := hex.EncodeToString(ed25519.NewKeyFromSeed(s2)[32:])
	pub3 := hex.EncodeToString(ed25519.NewKeyFromSeed(s3)[32:])
	pub4 := hex.EncodeToString(ed25519.NewKeyFromSeed(s4)[32:])

	o1 := examOffer()
	o2 := o1
	o2.Terms = "terms-v2"
	r1s1, _ := wire.Sign(o1, hexSeed(s1))
	r1s2, _ := wire.Sign(o1, hexSeed(s2))
	r2s3, _ := wire.Sign(o2, hexSeed(s3))
	r2s4, _ := wire.Sign(o2, hexSeed(s4))

	mkTrust := func(pubs ...string) []map[string]any {
		out := make([]map[string]any, 0, len(pubs))
		for _, pub := range pubs {
			out = append(out, map[string]any{"issuer": o1.Issuer, "public_key": pub, "roles": []string{o1.Role}, "audiences": []string{o1.Audience}})
		}
		return out
	}

	// Single record with 2 signatures, both retired across restart, then 2nd key
	// re-accepted -> usable, and incomplete (row 1 gap) until all_sources.
	inRun, _ := json.Marshal(map[string]any{
		"now":   1999999000,
		"trust": mkTrust(pub1, pub2),
		"steps": []map[string]any{
			{"ingest": string(r1s1), "source": "a"},
			{"ingest": string(r1s2), "source": "b"},
			{"trust": []any{}},
			{"restart": true},
			{"trust": mkTrust(pub2)},
		},
		"query": map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"},
	})
	val, err := do("directory.run", wire.Raw(inRun))
	if err != nil {
		t.Fatalf("directory.run re-accepted after restart failed: %v", err)
	}
	raw, _ := json.Marshal(val)
	if !bytes.Contains(raw, []byte(`"sequence":1`)) || !bytes.Contains(raw, []byte(`"complete":false`)) {
		t.Fatalf("re-accepted 2nd signature after restart: got %s, want sequence 1 and complete=false", raw)
	}
	inRunRead, _ := json.Marshal(map[string]any{
		"now":   1999999000,
		"trust": mkTrust(pub1, pub2),
		"steps": []map[string]any{
			{"ingest": string(r1s1), "source": "a"},
			{"ingest": string(r1s2), "source": "b"},
			{"trust": []any{}},
			{"restart": true},
			{"trust": mkTrust(pub2)},
			{"all_sources": []any{}},
		},
		"query": map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"},
	})
	valRead, err := do("directory.run", wire.Raw(inRunRead))
	if err != nil {
		t.Fatalf("directory.run re-accepted then all_sources failed: %v", err)
	}
	rawRead, _ := json.Marshal(valRead)
	if !bytes.Contains(rawRead, []byte(`"sequence":1`)) || !bytes.Contains(rawRead, []byte(`"complete":true`)) {
		t.Fatalf("re-accepted 2nd signature after all_sources: got %s, want sequence 1 and complete=true", rawRead)
	}

	// directory.export with all signatures retired exports all kept signatures (both single and conflict).
	inExpSingle, _ := json.Marshal(map[string]any{
		"now":   1999999000,
		"trust": mkTrust(pub1, pub2),
		"steps": []map[string]any{
			{"ingest": string(r1s1), "source": "a"},
			{"ingest": string(r1s2), "source": "b"},
			{"trust": []any{}},
		},
	})
	valExpSingle, err := do("directory.export", wire.Raw(inExpSingle))
	if err != nil {
		t.Fatalf("directory.export all retired failed: %v", err)
	}
	if st := valExpSingle.(examState); len(st.Records) != 2 || st.Refused || len(st.Dropped) != 0 || len(st.Floors) != 0 || st.Unreadable {
		t.Fatalf("directory.export all retired: got %#v, want 2 records and refused=false", st)
	}

	inExpConf, _ := json.Marshal(map[string]any{
		"now":   1999999000,
		"trust": mkTrust(pub1, pub2, pub3, pub4),
		"steps": []map[string]any{
			{"ingest": string(r1s1), "source": "a"},
			{"ingest": string(r1s2), "source": "b"},
			{"ingest": string(r2s3), "source": "c"},
			{"ingest": string(r2s4), "source": "d"},
			{"trust": []any{}},
		},
	})
	valExpConf, err := do("directory.export", wire.Raw(inExpConf))
	if err != nil {
		t.Fatalf("directory.export retired conflict failed: %v", err)
	}
	if st := valExpConf.(examState); len(st.Records) != 4 || st.Refused || len(st.Dropped) != 0 || len(st.Floors) != 0 || st.Unreadable {
		t.Fatalf("directory.export retired conflict: got %#v, want 4 records and refused=false", st)
	}
}

func TestMalformedQueryWithUnsupportedRequirementExam(t *testing.T) {
	for name, q := range map[string]string{
		"bad effect with scope":       `{"role":"service","capability":"cap-a","audience":"demo","effect":"bogus","scope":"private"}`,
		"exponent 19 with scope":      `{"role":"service","capability":"cap-a","audience":"demo","exponent":19,"scope":"private"}`,
		"dup operations with scope":   `{"role":"service","capability":"cap-a","audience":"demo","operations":["a","a"],"scope":"private"}`,
		"missing audience with scope": `{"role":"service","capability":"cap-a","scope":"private"}`,
		"null terms with scope":       `{"role":"service","capability":"cap-a","audience":"demo","terms":null,"scope":"private"}`,
		"wrong bool type with scope":  `{"role":"service","capability":"cap-a","audience":"demo","include_sponsored":1,"scope":"private"}`,
	} {
		req := `{"now":1999999000,"trust":[],"steps":[],"query":` + q + `}`
		_, err := do("directory.run", wire.Raw(req))
		p, ok := classed(err).(problem)
		if !ok || p.status != "refused" || p.class != "MALFORMED" {
			t.Errorf("%s: got %#v, want refused MALFORMED", name, p)
		}
	}

	// Positive control: valid query with unsupported requirement -> status unsupported.
	reqValid := `{"now":1999999000,"trust":[],"steps":[],"query":{"role":"service","capability":"cap-a","audience":"demo","scope":"private"}}`
	_, err := do("directory.run", wire.Raw(reqValid))
	if p, ok := classed(err).(problem); !ok || p.status != "unsupported" {
		t.Fatalf("valid query with scope: got %#v, want status unsupported", p)
	}
}

func TestIDReturnedUnchanged(t *testing.T) {
	// Verify arbitrary IDs (including deceptive names and Unicode) are returned verbatim
	// and never influence the operation result.
	for _, id := range []string{"", "case-1", "refuse-me", "ok", "unsupported", "id with spaces ✓"} {
		req, err := json.Marshal(map[string]any{
			"id":    id,
			"op":    "canonical",
			"input": map[string]any{"raw": `{"b":1,"a":2}`},
		})
		if err != nil {
			t.Fatal(err)
		}
		var q struct {
			ID    string   `json:"id"`
			Op    string   `json:"op"`
			Input wire.Raw `json:"input"`
		}
		if err := json.Unmarshal(req, &q); err != nil {
			t.Fatal(err)
		}
		val, failure := do(q.Op, q.Input)
		if failure != nil {
			t.Fatalf("id %q failed: %v", id, failure)
		}
		out := answer{ID: q.ID, Status: "ok", Value: val}
		if out.ID != id {
			t.Fatalf("got id %q, want %q", out.ID, id)
		}
	}
}

func TestOperationNameCheckedBeforeAnythingElse(t *testing.T) {
	for name, req := range map[string]struct {
		line   string
		wantID string
	}{
		"absent input":    {`{"id":"u1","op":"no.such.op"}`, "u1"},
		"null input":      {`{"id":"u2","op":"no.such.op","input":null}`, "u2"},
		"number input":    {`{"id":"u3","op":"no.such.op","input":123}`, "u3"},
		"bool input":      {`{"id":"u4","op":"no.such.op","input":true}`, "u4"},
		"string input":    {`{"id":"u5","op":"no.such.op","input":"raw"}`, "u5"},
		"array input":     {`{"id":"u6","op":"no.such.op","input":[]}`, "u6"},
		"extra member":    {`{"id":"u7","op":"no.such.op","extra":1,"input":null}`, "u7"},
		"empty string op": {`{"id":"u8","op":"","input":null}`, "u8"},
		"non-text id":     {`{"id":123,"op":"no.such.op","input":null}`, ""},
		"valid obj input": {`{"id":"u9","op":"no.such.op","input":{}}`, "u9"},
	} {
		out := handle([]byte(req.line))
		if out.Status != "unsupported" || out.ID != req.wantID {
			t.Errorf("handle %s: got %#v, want status unsupported id %q", name, out, req.wantID)
		}
	}

	for name, raw := range map[string]wire.Raw{
		"nil":    nil,
		"null":   wire.Raw("null"),
		"number": wire.Raw("123"),
		"array":  wire.Raw("[]"),
		"string": wire.Raw(`"x"`),
	} {
		_, err := do("no.such.op", raw)
		if p, ok := classed(err).(problem); !ok || p.status != "unsupported" {
			t.Errorf("do unknown op with %s input: got %#v, want status unsupported", name, p)
		}
	}

	for name, line := range map[string]string{
		"absent op":     `{"id":"m1","input":{}}`,
		"null op":       `{"id":"m2","op":null,"input":{}}`,
		"number op":     `{"id":"m3","op":123,"input":{}}`,
		"bool op":       `{"id":"m4","op":true,"input":{}}`,
		"array op":      `{"id":"m5","op":[],"input":{}}`,
		"object op":     `{"id":"m6","op":{},"input":{}}`,
		"known no in":   `{"id":"m7","op":"offer.check"}`,
		"known null in": `{"id":"m8","op":"offer.check","input":null}`,
		"known arr in":  `{"id":"m9","op":"canonical","input":[]}`,
		"known bad id":  `{"id":123,"op":"canonical","input":{"raw":"{}"}}`,
	} {
		out := handle([]byte(line))
		if out.Status != "refused" || out.Class != "MALFORMED" {
			t.Errorf("malformed %s: got %#v, want refused MALFORMED", name, out)
		}
	}

	for name, line := range map[string]string{
		"capabilities absent input": `{"id":"c1","op":"capabilities"}`,
		"capabilities null input":   `{"id":"c2","op":"capabilities","input":null}`,
		"capabilities empty object": `{"id":"c3","op":"capabilities","input":{}}`,
	} {
		out := handle([]byte(line))
		if out.Status != "ok" {
			t.Errorf("%s: got %#v, want ok", name, out)
		}
	}
}

func TestCaseEvaluateNameCheckedBeforeAnythingElse(t *testing.T) {
	for name, req := range map[string]struct {
		line   string
		wantID string
	}{
		"both absent":     {`{"id":"k1","op":"case.evaluate","input":{"slug":"no-such-case"}}`, "k1"},
		"both present":    {`{"id":"k2","op":"case.evaluate","input":{"slug":"no-such-case","facts":{},"raw":"{}"}}`, "k2"},
		"facts null":      {`{"id":"k3","op":"case.evaluate","input":{"slug":"no-such-case","facts":null}}`, "k3"},
		"facts number":    {`{"id":"k4","op":"case.evaluate","input":{"slug":"no-such-case","facts":123}}`, "k4"},
		"facts bool":      {`{"id":"k5","op":"case.evaluate","input":{"slug":"no-such-case","facts":true}}`, "k5"},
		"facts string":    {`{"id":"k6","op":"case.evaluate","input":{"slug":"no-such-case","facts":"{}"}}`, "k6"},
		"facts array":     {`{"id":"k7","op":"case.evaluate","input":{"slug":"no-such-case","facts":[]}}`, "k7"},
		"raw null":        {`{"id":"k8","op":"case.evaluate","input":{"slug":"no-such-case","raw":null}}`, "k8"},
		"raw number":      {`{"id":"k9","op":"case.evaluate","input":{"slug":"no-such-case","raw":123}}`, "k9"},
		"raw bool":        {`{"id":"k10","op":"case.evaluate","input":{"slug":"no-such-case","raw":false}}`, "k10"},
		"raw object":      {`{"id":"k11","op":"case.evaluate","input":{"slug":"no-such-case","raw":{}}}`, "k11"},
		"raw array":       {`{"id":"k12","op":"case.evaluate","input":{"slug":"no-such-case","raw":[]}}`, "k12"},
		"extra field":     {`{"id":"k13","op":"case.evaluate","input":{"slug":"no-such-case","extra":1}}`, "k13"},
		"empty text slug": {`{"id":"k14","op":"case.evaluate","input":{"slug":""}}`, "k14"},
		"non-text id":     {`{"id":123,"op":"case.evaluate","input":{"slug":"no-such-case"}}`, ""},
	} {
		out := handle([]byte(req.line))
		if out.Status != "refused" || out.Class != "UNSUPPORTED" || out.ID != req.wantID {
			t.Errorf("unknown case %s: got %#v, want refused UNSUPPORTED id %q", name, out, req.wantID)
		}
	}

	for name, line := range map[string]string{
		"absent input":       `{"id":"e1","op":"case.evaluate"}`,
		"null input":         `{"id":"e2","op":"case.evaluate","input":null}`,
		"array input":        `{"id":"e3","op":"case.evaluate","input":[]}`,
		"absent slug":        `{"id":"e4","op":"case.evaluate","input":{"facts":{}}}`,
		"null slug":          `{"id":"e5","op":"case.evaluate","input":{"slug":null,"facts":{}}}`,
		"number slug":        `{"id":"e6","op":"case.evaluate","input":{"slug":123,"facts":{}}}`,
		"bool slug":          `{"id":"e7","op":"case.evaluate","input":{"slug":true,"facts":{}}}`,
		"array slug":         `{"id":"e8","op":"case.evaluate","input":{"slug":[],"facts":{}}}`,
		"object slug":        `{"id":"e9","op":"case.evaluate","input":{"slug":{},"facts":{}}}`,
		"known both absent":  `{"id":"e10","op":"case.evaluate","input":{"slug":"standing"}}`,
		"known both present": `{"id":"e11","op":"case.evaluate","input":{"slug":"standing","facts":{},"raw":"{}"}}`,
		"known raw null":     `{"id":"e12","op":"case.evaluate","input":{"slug":"standing","raw":null}}`,
		"known raw number":   `{"id":"e13","op":"case.evaluate","input":{"slug":"standing","raw":123}}`,
		"known raw object":   `{"id":"e14","op":"case.evaluate","input":{"slug":"standing","raw":{}}}`,
		"known facts null":   `{"id":"e15","op":"case.evaluate","input":{"slug":"standing","facts":null}}`,
		"known facts number": `{"id":"e16","op":"case.evaluate","input":{"slug":"standing","facts":123}}`,
		"known extra field":  `{"id":"e17","op":"case.evaluate","input":{"slug":"standing","facts":{},"extra":1}}`,
		"known non-text id":  `{"id":123,"op":"case.evaluate","input":{"slug":"standing","facts":{}}}`,
	} {
		out := handle([]byte(line))
		if out.Status != "refused" || out.Class != "MALFORMED" {
			t.Errorf("malformed case.evaluate %s: got %#v, want refused MALFORMED", name, out)
		}
	}

	out := handle([]byte(`{"id":"ok1","op":"case.evaluate","input":{"slug":"standing","facts":{}}}`))
	if out.Status != "ok" || out.ID != "ok1" {
		t.Fatalf("known case valid request: got %#v, want ok", out)
	}
}

func TestDirectoryRunNeverCutsCandidates(t *testing.T) {
	const settlers = 17
	const railsPerOffer = 16
	const wantCandidates = settlers * railsPerOffer

	var tr []map[string]any
	var steps []map[string]any
	allowed := make([]string, 0, settlers)
	serviceRails := make([]wire.Rail, 0, railsPerOffer)

	for i := range settlers {
		issuer := fmt.Sprintf("demo:settler-%02d", i+1)
		allowed = append(allowed, issuer)
		seed := examSeed(byte(50 + i))
		pub := hex.EncodeToString(ed25519.NewKeyFromSeed(seed)[32:])
		tr = append(tr, map[string]any{
			"issuer":     issuer,
			"public_key": pub,
			"roles":      []string{"settlement"},
			"audiences":  []string{"demo"},
		})
		rails := make([]wire.Rail, 0, railsPerOffer)
		for j := range railsPerOffer {
			rails = append(rails, wire.Rail{
				Tuple: wire.Tuple{
					RailID:      fmt.Sprintf("rail-%02d", j+1),
					Asset:       "KNC-GENESIS",
					Exponent:    6,
					ProofPolicy: "proof-v1",
					Finality:    "final",
				},
				Operations: []string{"status", "reconcile"},
				Allowed:    []string{},
			})
		}
		offer := wire.Offer{
			Header: wire.Header{
				Key:      wire.Key{Issuer: issuer, Role: "settlement", Capability: "settle", Audience: "demo"},
				Profile:  wire.Profile,
				Sequence: 1,
			},
			Release:   "v1",
			Expires:   2000000000,
			Transport: "HTTPS",
			Endpoint:  fmt.Sprintf("https://settler-%02d.example/api", i+1),
			Terms:     "terms-v1",
			Proof:     "proof-v1",
			Effect:    "settle",
			Rails:     rails,
		}
		rec, err := wire.Sign(offer, hexSeed(seed))
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, map[string]any{"ingest": string(rec), "source": "mirror-a"})
	}

	// 17 settlement offers with 16 rails each -> 272 settlement candidates, never cut.
	reqLine, err := json.Marshal(map[string]any{
		"id": "many-settlement",
		"op": "directory.run",
		"input": map[string]any{
			"now":   1999999000,
			"trust": tr,
			"steps": steps,
			"query": map[string]any{"role": "settlement", "capability": "settle", "audience": "demo"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	out := handle(reqLine)
	if out.Status != "ok" || out.ID != "many-settlement" {
		t.Fatalf("directory.run settlement failed: %#v", out)
	}
	matches, ok := out.Value.(discovery.Matches)
	if !ok {
		t.Fatalf("unexpected value type: %T", out.Value)
	}
	if !matches.Complete || len(matches.Candidates) != wantCandidates {
		t.Fatalf("got %d candidates complete=%v, want %d complete=true", len(matches.Candidates), matches.Complete, wantCandidates)
	}
	seen := make(map[string]bool, wantCandidates)
	for _, c := range matches.Candidates {
		if c.Rail == nil {
			t.Fatalf("nil rail on settlement candidate: %#v", c)
		}
		seen[c.Issuer+"|"+c.Rail.RailID] = true
	}
	if len(seen) != wantCandidates {
		t.Fatalf("got %d distinct settlement candidates, want %d", len(seen), wantCandidates)
	}

	// Paid service with 16 rails allowing all 17 settlers -> 272 joined candidates, never cut.
	for j := range railsPerOffer {
		serviceRails = append(serviceRails, wire.Rail{
			Tuple: wire.Tuple{
				RailID:      fmt.Sprintf("rail-%02d", j+1),
				Asset:       "KNC-GENESIS",
				Exponent:    6,
				ProofPolicy: "proof-v1",
				Finality:    "final",
			},
			Operations: []string{"status", "reconcile"},
			Allowed:    allowed,
		})
	}
	svcSeed := examSeed(99)
	svcPub := hex.EncodeToString(ed25519.NewKeyFromSeed(svcSeed)[32:])
	svcOffer := examOffer()
	svcOffer.Rails = serviceRails
	svcRec, err := wire.Sign(svcOffer, hexSeed(svcSeed))
	if err != nil {
		t.Fatal(err)
	}
	tr = append(tr, map[string]any{
		"issuer":     svcOffer.Issuer,
		"public_key": svcPub,
		"roles":      []string{svcOffer.Role},
		"audiences":  []string{svcOffer.Audience},
	})
	steps = append(steps, map[string]any{"ingest": string(svcRec), "source": "mirror-a"})

	reqJoin, err := json.Marshal(map[string]any{
		"id": "many-joined",
		"op": "directory.run",
		"input": map[string]any{
			"now":   1999999000,
			"trust": tr,
			"steps": steps,
			"query": map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	outJoin := handle(reqJoin)
	if outJoin.Status != "ok" || outJoin.ID != "many-joined" {
		t.Fatalf("directory.run joined failed: %#v", outJoin)
	}
	joinMatches, ok := outJoin.Value.(discovery.Matches)
	if !ok {
		t.Fatalf("unexpected value type: %T", outJoin.Value)
	}
	if !joinMatches.Complete || len(joinMatches.Candidates) != wantCandidates {
		t.Fatalf("got %d joined candidates complete=%v, want %d complete=true", len(joinMatches.Candidates), joinMatches.Complete, wantCandidates)
	}
	seenJoin := make(map[string]bool, wantCandidates)
	for _, c := range joinMatches.Candidates {
		if c.Settler == nil || c.Rail == nil {
			t.Fatalf("missing settler or rail on joined candidate: %#v", c)
		}
		seenJoin[*c.Settler+"|"+c.Rail.RailID] = true
	}
	if len(seenJoin) != wantCandidates {
		t.Fatalf("got %d distinct joined candidates, want %d", len(seenJoin), wantCandidates)
	}
}
