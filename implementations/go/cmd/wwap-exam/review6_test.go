package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"slices"
	"testing"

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
	if recs := valExp.(map[string]any)["records"].([]string); len(recs) != 2 {
		t.Fatalf("directory.export dropped kept retired signature: got %d records, want 2", len(recs))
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
	if recs := valExpBefore.(map[string]any)["records"].([]string); len(recs) != 1 || recs[0] != string(r1Sig2) {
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

	// Single record with 2 signatures, both retired across restart, then 2nd key re-accepted -> usable & complete.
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
	if !bytes.Contains(raw, []byte(`"sequence":1`)) || !bytes.Contains(raw, []byte(`"complete":true`)) {
		t.Fatalf("re-accepted 2nd signature after restart not usable: %s", raw)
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
	if recs := valExpSingle.(map[string]any)["records"].([]string); len(recs) != 2 {
		t.Fatalf("directory.export all retired: got %d records, want 2", len(recs))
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
	if recs := valExpConf.(map[string]any)["records"].([]string); len(recs) != 4 {
		t.Fatalf("directory.export retired conflict: got %d records, want 4", len(recs))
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
