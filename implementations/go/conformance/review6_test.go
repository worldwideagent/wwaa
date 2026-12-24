package conformance

import (
	"encoding/json/v2"
	"strings"
	"testing"
)

func TestEvaluateJSONReadingRules(t *testing.T) {
	var cases map[string]Case
	if err := json.Unmarshal(Published(), &cases); err != nil {
		t.Fatal(err)
	}
	c := cases["standing"]

	matchRaw, err := json.Marshal(c.Examples["MATCH"])
	if err != nil {
		t.Fatal(err)
	}
	got, err := EvaluateJSON(c, matchRaw)
	if err != nil || got.Result != "MATCH" {
		t.Fatalf("valid EvaluateJSON failed: %#v %v", got, err)
	}
	got, err = EvaluateJSON(c, []byte(`{}`))
	if err != nil || got.Result != "INCONCLUSIVE" {
		t.Fatalf("empty object EvaluateJSON failed: %#v %v", got, err)
	}

	// Negative: BOM, lone surrogate, duplicate key, depth 65, float, trailing, null, array.
	deep65 := strings.Repeat(`{"a":`, 65) + `1` + strings.Repeat(`}`, 65)
	for name, raw := range map[string][]byte{
		"bom":            append([]byte{0xEF, 0xBB, 0xBF}, matchRaw...),
		"lone surrogate": []byte(`{"` + c.Required[0].Field + `":"\uD800"}`),
		"duplicate key":  []byte(`{"` + c.Required[0].Field + `":null,"` + c.Required[0].Field + `":null}`),
		"depth 65":       []byte(deep65),
		"float":          []byte(`{"` + c.Required[0].Field + `":1.0}`),
		"trailing":       append(append([]byte{}, matchRaw...), []byte(` {}`)...),
		"null":           []byte(`null`),
		"array":          []byte(`[]`),
	} {
		if _, err := EvaluateJSON(c, raw); err == nil {
			t.Errorf("%s was accepted by EvaluateJSON", name)
		}
	}
}

func TestEvaluateCaseJSONUnknownNameIgnoresObject(t *testing.T) {
	deep65 := strings.Repeat(`{"a":`, 65) + `1` + strings.Repeat(`}`, 65)
	unreadable := map[string][]byte{
		"valid empty":    []byte(`{}`),
		"syntax error":   []byte(`{not json`),
		"empty text":     []byte(``),
		"bom":            []byte("\xef\xbb\xbf{}"),
		"lone surrogate": []byte(`{"a":"\uD800"}`),
		"duplicate key":  []byte(`{"a":1,"a":2}`),
		"depth 65":       []byte(deep65),
		"float":          []byte(`{"a":1.0}`),
		"negative":       []byte(`{"a":-1}`),
		"trailing":       []byte(`{} {}`),
		"null":           []byte(`null`),
		"array":          []byte(`[]`),
		"invalid utf8":   []byte{0xff, 0xfe},
	}
	for _, slug := range []string{"no-such-case", ""} {
		for name, raw := range unreadable {
			if _, err := EvaluateCaseJSON(slug, raw); err == nil || err.Error() != "UNSUPPORTED_CASE" {
				t.Errorf("slug=%q %s: got %v, want UNSUPPORTED_CASE", slug, name, err)
			}
		}
	}

	// Positive control: known case evaluates valid JSON and refuses unreadable text as malformed.
	got, err := EvaluateCaseJSON("standing", []byte(`{}`))
	if err != nil || got.Result != "INCONCLUSIVE" {
		t.Fatalf("known case empty object: got %#v %v", got, err)
	}
	for name, raw := range unreadable {
		if name == "valid empty" {
			continue
		}
		if _, err := EvaluateCaseJSON("standing", raw); err == nil || err.Error() == "UNSUPPORTED_CASE" {
			t.Errorf("known case %s: got %v, want malformed", name, err)
		}
	}
}
