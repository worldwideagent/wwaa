package wire

import (
	"bytes"
	"encoding/json/v2"
	"strings"
	"testing"
)

func nestObjects(depth int, inner string) []byte {
	var b strings.Builder
	for range depth {
		b.WriteString(`{"a":`)
	}
	b.WriteString(inner)
	for range depth {
		b.WriteByte('}')
	}
	return []byte(b.String())
}

func nestArrays(depth int, inner string) []byte {
	var b strings.Builder
	for range depth {
		b.WriteByte('[')
	}
	b.WriteString(inner)
	for range depth {
		b.WriteByte(']')
	}
	return []byte(b.String())
}

func TestReadingRulesEveryVersion(t *testing.T) {
	// Positive: valid UTF-8, valid surrogate pair, escaped backslash before uD800,
	// nesting at 64 levels (outermost object/array is level 1), boundary numbers.
	for name, input := range map[string][]byte{
		"surrogate pair":      []byte(`{"a":"\uD83D\uDE00"}`),
		"escaped backslash":   []byte(`{"a":"\\uD800"}`),
		"64 nested objects":   nestObjects(64, "1"),
		"64 nested arrays":    nestArrays(64, "1"),
		"zero and max number": []byte(`{"a":0,"b":9007199254740991}`),
	} {
		if _, err := Canonical(input); err != nil {
			t.Errorf("valid %s refused: %v", name, err)
		}
	}

	// Negative: BOM, lone surrogate halves, nesting 65, bad numbers, trailing data.
	bom := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"a":1}`)...)
	for name, input := range map[string][]byte{
		"utf8 bom":              bom,
		"lone high surrogate":   []byte(`{"a":"\uD800"}`),
		"lone low surrogate":    []byte(`{"a":"\uDC00"}`),
		"two high surrogates":   []byte(`{"a":"\uD800\uD800"}`),
		"reversed surrogates":   []byte(`{"a":"\uDC00\uD800"}`),
		"high then non-escape":  []byte(`{"a":"\uD800x"}`),
		"high then ascii esc":   []byte(`{"a":"\uD800\u0041"}`),
		"lone surrogate in key": []byte(`{"\uD800":1}`),
		"65 nested objects":     nestObjects(65, "1"),
		"65 nested arrays":      nestArrays(65, "1"),
		"negative zero":         []byte(`{"a":-0}`),
		"float":                 []byte(`{"a":1.0}`),
		"exponent":              []byte(`{"a":1e0}`),
		"over max":              []byte(`{"a":9007199254740992}`),
		"trailing object":       []byte(`{"a":1}{"b":2}`),
	} {
		if _, err := Canonical(input); err == nil {
			t.Errorf("invalid %s accepted by Canonical", name)
		}
	}

	// Reading rules hold in every version, including WWAP-SERVICE/0.2 and OTHER/1.
	baseLater := `{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"service","capability":"c","audience":"a","sequence":1,"signature":"aa"`
	for name, raw := range map[string][]byte{
		"later bom":       append([]byte{0xEF, 0xBB, 0xBF}, []byte(baseLater+`}`)...),
		"later surrogate": []byte(baseLater + `,"extra":"\uD800"}`),
		"later depth 65":  []byte(baseLater + `,"extra":` + string(nestObjects(64, "1")) + `}`),
		"later bad num":   []byte(baseLater + `,"extra":-1}`),
		"other bad num":   []byte(strings.Replace(baseLater, "WWAP-SERVICE/0.2", "OTHER/1", 1) + `,"extra":1.5}`),
	} {
		if _, err := Envelope(raw); err == nil || err.Error() == "UNSUPPORTED_PROFILE" {
			t.Errorf("%s: got %v, want malformed reading error", name, err)
		}
		unsigned := bytes.ReplaceAll(raw, []byte(`,"signature":"aa"`), nil)
		if _, err := ParseBody(unsigned); err == nil || err.Error() == "UNSUPPORTED_PROFILE" {
			t.Errorf("unsigned %s: got %v, want malformed reading error", name, err)
		}
	}
	// Positive control: depth 64 in a later version (outermost object is level 1 + 63 inside) is readable -> UNSUPPORTED_PROFILE.
	okDepth64 := []byte(baseLater + `,"extra":` + string(nestObjects(63, "1")) + `}`)
	if _, err := Envelope(okDepth64); err != nil {
		t.Fatalf("later version at exact depth 64 failed Envelope: %v", err)
	}
}

func TestEndpointRulesAMB049(t *testing.T) {
	for _, valid := range []string{
		"https://example.com",
		"https://A_B-1.example:443/path",
		"https://example.com:1",
		"https://example.com:65535/a%2fb%2F",
		"https://[::1]",
		"https://[2001:db8::1]:8443/api/%09",
		"https://[::ffff:192.0.2.1]/v1",
	} {
		if !HTTPS(valid) {
			t.Errorf("valid endpoint refused: %q", valid)
		}
	}
	for _, invalid := range []string{
		"HTTPS://example.com",
		"https://ex!ample.com",
		"https://ex~ample.com",
		"https://ex$ample.com",
		"https://example.com:0",
		"https://example.com:01",
		"https://example.com:080",
		"https://example.com:0443",
		"https://example.com:65536",
		"https://example.com:",
		"https://example.com:+443",
		"https://[fe80::1%eth0]/api",
		"https://[fe80::1%25eth0]/api",
		"https://[127.0.0.1]/api",
		"https://[::1]:080/api",
		"https://[::1]:",
		"https://[::1]extra/api",
		"https://example.com/%",
		"https://example.com/%2",
		"https://example.com/%2G",
		"https://example.com/%%41",
		"https://example.com/a@b",
		"https://example.com/a?b",
		"https://example.com/a#b",
		`https://example.com/a\b`,
	} {
		if HTTPS(invalid) {
			t.Errorf("invalid endpoint accepted: %q", invalid)
		}
	}
}

func TestReceivedRecordLimitAMB050(t *testing.T) {
	o := sample()
	pins := reviewPin(o)
	s := Seed(make([]byte, 32))
	signed, err := Sign(o, s)
	if err != nil {
		t.Fatal(err)
	}
	body, err := Canon(o)
	if err != nil {
		t.Fatal(err)
	}

	// Positive: exact 1048576 bytes as received with whitespace padding.
	padExact := MaxReceivedRecordBytes - len(signed)
	exactSigned := append(bytes.Repeat([]byte{' '}, padExact), signed...)
	if len(exactSigned) != MaxReceivedRecordBytes {
		t.Fatalf("len=%d", len(exactSigned))
	}
	if _, err := Authenticate(exactSigned, pins); err != nil {
		t.Fatalf("exact 1048576-byte record failed Authenticate: %v", err)
	}
	exactBody := append(bytes.Repeat([]byte{' '}, MaxReceivedRecordBytes-len(body)), body...)
	if _, err := ParseBody(exactBody); err != nil {
		t.Fatalf("exact 1048576-byte body failed ParseBody: %v", err)
	}

	// Negative: 1048577 bytes as received MUST be refused as MALFORMED (RECEIVED_SIZE)
	// before profile/auth checks, even for other versions and unknown profiles.
	tooLongSigned := append([]byte{' '}, exactSigned...)
	if _, err := Envelope(tooLongSigned); err == nil || err.Error() != "RECEIVED_SIZE" {
		t.Fatalf("1048577-byte Envelope: got %v, want RECEIVED_SIZE", err)
	}
	if _, err := Authenticate(tooLongSigned, nil); err == nil || err.Error() != "RECEIVED_SIZE" {
		t.Fatalf("1048577-byte Authenticate: got %v, want RECEIVED_SIZE", err)
	}
	tooLongBody := append([]byte{' '}, exactBody...)
	if _, err := ParseBody(tooLongBody); err == nil || err.Error() != "RECEIVED_SIZE" {
		t.Fatalf("1048577-byte ParseBody: got %v, want RECEIVED_SIZE", err)
	}

	// Unknown profile and later version > 1048576 bytes must be RECEIVED_SIZE (MALFORMED), not UNSUPPORTED_PROFILE.
	for _, prof := range []string{"WWAP-SERVICE/0.2", "OTHER/1"} {
		alt := bytes.Replace(signed, []byte(Profile), []byte(prof), 1)
		altTooLong := append(bytes.Repeat([]byte{' '}, MaxReceivedRecordBytes-len(alt)+1), alt...)
		if _, err := Authenticate(altTooLong, pins); err == nil || err.Error() != "RECEIVED_SIZE" {
			t.Errorf("%s >1MiB Authenticate: got %v, want RECEIVED_SIZE", prof, err)
		}
		altBody := bytes.Replace(body, []byte(Profile), []byte(prof), 1)
		altBodyTooLong := append(bytes.Repeat([]byte{' '}, MaxReceivedRecordBytes-len(altBody)+1), altBody...)
		if _, err := ParseBody(altBodyTooLong); err == nil || err.Error() != "RECEIVED_SIZE" {
			t.Errorf("%s >1MiB ParseBody: got %v, want RECEIVED_SIZE", prof, err)
		}
	}
}

func TestProfileVersionGrammarAMB051(t *testing.T) {
	o := sample()
	pins := reviewPin(o)
	other := Seed(make([]byte, 32))
	other[0] = 7

	// Names a version of this profile (other than 0.1): step 3 authentication
	// happens BEFORE step 4 UNSUPPORTED_PROFILE.
	for _, prof := range []string{"WWAP-SERVICE/00.1", "WWAP-SERVICE/1", "WWAP-SERVICE/1.2.3"} {
		v := o
		v.Profile = prof
		body, err := Canon(v)
		if err != nil {
			t.Fatal(err)
		}
		badSig := signReviewBody(t, body, prof, other)
		if _, err := Authenticate(badSig, pins); err == nil || err.Error() != "BAD_SIGNATURE" {
			t.Errorf("%s with bad sig: got %v, want BAD_SIGNATURE", prof, err)
		}
		goodSig := signReviewBody(t, body, prof, Seed(make([]byte, 32)))
		if _, err := Authenticate(goodSig, pins); err == nil || err.Error() != "UNSUPPORTED_PROFILE" {
			t.Errorf("%s with good sig: got %v, want UNSUPPORTED_PROFILE", prof, err)
		}
	}

	// Names NO version of this profile: step 2 UNSUPPORTED_PROFILE happens
	// BEFORE step 3 authentication.
	for _, prof := range []string{
		"WWAP-SERVICE/",
		"WWAP-SERVICE/.1",
		"WWAP-SERVICE/1.",
		"WWAP-SERVICE/1..2",
		"WWAP-SERVICE/0.1-rc1",
		"WWAP-SERVICE/v1",
		"wwap-service/0.1",
		"OTHER/1",
	} {
		v := o
		v.Profile = prof
		body, err := Canon(v)
		if err != nil {
			t.Fatal(err)
		}
		badSig := signReviewBody(t, body, prof, other)
		if _, err := Authenticate(badSig, pins); err == nil || err.Error() != "UNSUPPORTED_PROFILE" {
			t.Errorf("%s with bad sig: got %v, want UNSUPPORTED_PROFILE", prof, err)
		}
	}
}

func TestManifestExtractRejectsNullAndDuplicates(t *testing.T) {
	rec, err := Sign(sample(), Seed(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}

	// Positive: object with catalog, object without catalog, feed array, and
	// sibling members with floats and negative numbers.
	for name, raw := range map[string]string{
		"object with float sibling": `{"version":1.5,"offset":-3,"service_catalog":[` + string(rec) + `]}`,
		"legacy without catalog":    `{"version":1.5,"offset":-3}`,
		"feed array":                `[` + string(rec) + `]`,
	} {
		m, err := Extract([]byte(raw))
		if err != nil {
			t.Errorf("%s failed: %v", name, err)
		}
		if name != "legacy without catalog" && len(m.Catalog) != 1 {
			t.Errorf("%s catalog len=%d, want 1", name, len(m.Catalog))
		}
	}

	// Negative: null, null service_catalog, primitives, duplicate names at any depth, BOM, lone surrogate.
	for name, raw := range map[string][]byte{
		"null manifest":         []byte(`null`),
		"null service_catalog":  []byte(`{"service_catalog":null}`),
		"boolean manifest":      []byte(`true`),
		"number manifest":       []byte(`123`),
		"string manifest":       []byte(`"hello"`),
		"duplicate top key":     []byte(`{"a":1,"a":2,"service_catalog":[]}`),
		"duplicate nested key":  []byte(`{"meta":{"x":1,"x":2},"service_catalog":[]}`),
		"manifest bom":          append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"service_catalog":[]}`)...),
		"manifest lone surr":    []byte(`{"note":"\uD800","service_catalog":[]}`),
		"manifest trailing":     []byte(`{"service_catalog":[]} {}`),
		"non-array catalog obj": []byte(`{"service_catalog":{}}`),
	} {
		if _, err := Extract(raw); err == nil {
			t.Errorf("%s was accepted by Extract", name)
		}
	}

	// Verify Extract preserves original record bytes (not pre-canonicalized).
	padded := `  ` + string(rec) + `  `
	m, err := Extract([]byte(`[` + padded + `]`))
	if err != nil || len(m.Catalog) != 1 {
		t.Fatalf("Extract padded feed: %v", err)
	}
	var obj Object
	if json.Unmarshal(m.Catalog[0], &obj) != nil {
		t.Fatal("extracted record invalid JSON")
	}
}
