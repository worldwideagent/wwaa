package wire

import (
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"
)

func TestStrictJSON(t *testing.T) {
	if _, err := Canonical([]byte(`{"a":[0,9007199254740991]}`)); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		`{"a":1,"a":1}`, `{"a":{"b":1,"b":2}}`, `{"a":1} false`, `{"a":01}`,
		`{"a":-1}`, `{"a":1.0}`, `{"a":1e0}`, `{"a":9007199254740992}`,
	} {
		if _, err := Canonical([]byte(input)); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
	if _, err := Canonical([]byte{'{', '"', 'a', '"', ':', '"', 0xff, '"', '}'}); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
	var value any
	if err := Decode([]byte(`{"a":null}`), &value); err == nil {
		t.Fatal("accepted null in a record decoder")
	}
}

func TestProfileClassification(t *testing.T) {
	body, err := json.Marshal(sample())
	if err != nil {
		t.Fatal(err)
	}
	other := []byte(strings.Replace(string(body), Profile, "WWAP-SERVICE/0.2", 1))
	if _, err := ParseBody(other); err == nil || err.Error() != "UNSUPPORTED_PROFILE" {
		t.Fatalf("later version: %v", err)
	}
	for _, input := range []string{
		strings.Replace(string(body), Profile, "WWAP-SERVICE/other", 1),
		strings.Replace(string(body), Profile, " ", 1),
		strings.Replace(string(body), `"profile":"`+Profile+`",`, "", 1),
		strings.Replace(string(body), `"profile":"`+Profile+`"`, `"profile":null`, 1),
	} {
		if _, err := ParseBody([]byte(input)); err == nil || err.Error() == "UNSUPPORTED_PROFILE" {
			t.Errorf("malformed profile classified as %v", err)
		}
	}
}

func TestEndpointRule(t *testing.T) {
	for _, endpoint := range []string{"https://example.com", "https://example.com:65535/path", "https://example.com/%41", "https://[::1]/api"} {
		if !HTTPS(endpoint) {
			t.Errorf("refused %q", endpoint)
		}
	}
	for _, endpoint := range []string{"http://example.com", "https://", "https://user@example.com", "https://example.com?x=1", "https://example.com#x", `https://example.com\api`, "https://%65xample.com", "https://example.com:0", "https://example.com:65536", "https://example.com:port"} {
		if HTTPS(endpoint) {
			t.Errorf("accepted %q", endpoint)
		}
	}
}

func TestRecordSizeLimit(t *testing.T) {
	o := sample()
	for i := range 16 {
		allowed := make([]string, 32)
		for j := range allowed {
			allowed[j] = fmt.Sprintf("%03d%s", j, strings.Repeat("x", 253))
		}
		o.Rails = append(o.Rails, Rail{Tuple: Tuple{RailID: fmt.Sprintf("rail-%d", i), Asset: "USD", ProofPolicy: "book", Finality: "final"}, Operations: []string{"status", "reconcile"}, Allowed: allowed})
	}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	body, err := Canon(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) <= MaxRecordBytes {
		t.Fatalf("test body has only %d bytes", len(body))
	}
	if _, err := ParseBody(body); err == nil || err.Error() != "RECORD_SIZE" {
		t.Fatalf("oversize record: %v", err)
	}
}
