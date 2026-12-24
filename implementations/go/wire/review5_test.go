package wire

import (
	"crypto/ed25519"
	"encoding/json/v2"
	"strings"
	"testing"
)

func reviewPin(o Offer) Pins {
	return Pins{{Key: o.Key, Public: encoding.EncodeToString(ed25519.NewKeyFromSeed(Seed(make([]byte, 32)))[32:]), First: 1, Last: 99, Start: 1, End: 100, Active: true, Endpoint: o.Endpoint, Control: "owner"}}
}

func signReviewBody(t *testing.T, body []byte, profile string, signer Seed) Raw {
	t.Helper()
	canonical, err := Canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	var object Object
	if json.Unmarshal(canonical, &object) != nil {
		t.Fatal("body object")
	}
	signature, err := signer.Sign(Key{}, append([]byte(profile+"\x00"), canonical...))
	if err != nil {
		t.Fatal(err)
	}
	object["signature"], _ = Canon(signature)
	record, err := Canon(object)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestAuthenticateRefusalPrecedence(t *testing.T) {
	o := sample()
	pins := reviewPin(o)
	body, err := Canon(o)
	if err != nil {
		t.Fatal(err)
	}
	var object Object
	_ = json.Unmarshal(body, &object)
	object["extra"] = Raw("true")
	malformedBody, _ := Canon(object)
	other := Seed(make([]byte, 32))
	for i := range other {
		other[i] = 1
	}
	unauthentic := signReviewBody(t, malformedBody, Profile, other)
	if _, err := Authenticate(unauthentic, pins); err == nil || err.Error() != "BAD_SIGNATURE" {
		t.Fatalf("version-rule malformed record beat authentication: %v", err)
	}
	authentic := signReviewBody(t, malformedBody, Profile, Seed(make([]byte, 32)))
	if _, err := Authenticate(authentic, pins); err == nil || err.Error() == "BAD_SIGNATURE" {
		t.Fatalf("authentic malformed record was not parsed: %v", err)
	}

	object["profile"], _ = Canon("OTHER/1")
	unknownBody, _ := Canon(object)
	unknown := signReviewBody(t, unknownBody, "OTHER/1", other)
	if _, err := Authenticate(unknown, pins); err == nil || err.Error() != "UNSUPPORTED_PROFILE" {
		t.Fatalf("unknown profile did not precede authentication: %v", err)
	}
	object["sequence"] = Raw("0")
	commonMalformed, _ := Canon(object)
	if _, err := Envelope(signReviewBody(t, commonMalformed, "OTHER/1", other)); err == nil || err.Error() == "UNSUPPORTED_PROFILE" {
		t.Fatalf("malformed common member did not decide first: %v", err)
	}
}

func TestAuthenticateOversizedRefusalPrecedence(t *testing.T) {
	o := sample()
	pins := reviewPin(o)
	body, _ := Canon(o)
	var object Object
	_ = json.Unmarshal(body, &object)
	object["padding"], _ = Canon(strings.Repeat("x", MaxRecordBytes))
	oversizedBody, _ := Canon(object)
	other := Seed(make([]byte, 32))
	for i := range other {
		other[i] = 2
	}
	if _, err := Authenticate(signReviewBody(t, oversizedBody, Profile, other), pins); err == nil || err.Error() != "BAD_SIGNATURE" {
		t.Fatalf("unauthentic oversized record: %v", err)
	}
	if _, err := Authenticate(signReviewBody(t, oversizedBody, Profile, Seed(make([]byte, 32))), pins); err == nil || err.Error() != "RECORD_SIZE" {
		t.Fatalf("authentic oversized record: %v", err)
	}

	object["profile"], _ = Canon("WWAP-SERVICE/0.2")
	laterBody, _ := Canon(object)
	if _, err := Authenticate(signReviewBody(t, laterBody, "WWAP-SERVICE/0.2", Seed(make([]byte, 32))), pins); err == nil || err.Error() != "UNSUPPORTED_PROFILE" {
		t.Fatalf("later version did not precede its size refusal: %v", err)
	}
	if _, err := ParseBody(laterBody); err == nil || err.Error() != "UNSUPPORTED_PROFILE" {
		t.Fatalf("unsigned later version did not precede its size refusal: %v", err)
	}
}

func TestPinsAuthenticateLaterProfileValue(t *testing.T) {
	o := sample()
	o.Profile = "WWAP-SERVICE/0.2"
	body, err := Canon(o)
	if err != nil {
		t.Fatal(err)
	}
	record := signReviewBody(t, body, o.Profile, Seed(make([]byte, 32)))
	envelope, err := Envelope(record)
	if err != nil {
		t.Fatal(err)
	}
	pins := reviewPin(o)
	if err := pins.Verify(envelope.Key, envelope.Message(), envelope.Signature); err != nil {
		t.Fatalf("later profile was not authenticated with its own value: %v", err)
	}
	if _, err := Authenticate(record, pins); err == nil || err.Error() != "UNSUPPORTED_PROFILE" {
		t.Fatalf("authenticated later profile was not unsupported: %v", err)
	}
}

func TestManifestIgnoresIssuerAndProfiles(t *testing.T) {
	record, err := Sign(sample(), Seed(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"issuer":{"unexpected":true},"profiles":"unexpected","service_catalog":[` + string(record) + `]}`)
	manifest, err := Extract(raw)
	if err != nil || len(manifest.Catalog) != 1 {
		t.Fatalf("other manifest members refused the catalog: %#v %v", manifest, err)
	}
	if _, err := ReadManifest(raw); err != nil {
		t.Fatalf("catalog record was not read: %v", err)
	}
}

func TestUnsignedBodyRefusalOrder(t *testing.T) {
	// Positive check: a valid current-version body parses, yields its signing
	// input, and signs.
	good := sample()
	goodRaw, err := Canon(good)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := ParseBody(goodRaw)
	if err != nil || rec.Offer == nil {
		t.Fatalf("valid unsigned body failed: %v", err)
	}
	if !strings.HasPrefix(string(rec.Message()), Profile+"\x00") {
		t.Fatalf("unexpected signing input: %q", rec.Message())
	}
	if _, err := Sign(good, Seed(make([]byte, 32))); err != nil {
		t.Fatalf("valid sign failed: %v", err)
	}

	// Another version with good kept members is UNSUPPORTED even when
	// non-kept members are null, missing, extra, or oversized.
	for name, body := range map[string]string{
		"later version with null non-kept member": `{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"service","capability":"c","audience":"a","sequence":1,"terms":null}`,
		"later version with minimal kept members": `{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"service","capability":"c","audience":"a","sequence":1}`,
		"later version with extra wrong types":    `{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"service","capability":"c","audience":"a","sequence":1,"expires":"never","extra":true}`,
		"unknown profile with null non-kept":      `{"profile":"OTHER/1","issuer":"i","role":"service","capability":"c","audience":"a","sequence":1,"extra":null}`,
	} {
		if _, err := ParseBody([]byte(body)); err == nil || err.Error() != "UNSUPPORTED_PROFILE" {
			t.Errorf("%s: got %v, want UNSUPPORTED_PROFILE", name, err)
		}
	}

	// Signing an Offer of another version with good kept members (even with
	// nil Rails marshalling as null) must refuse as UNSUPPORTED.
	laterOffer := Offer{Header: Header{Key: Key{Issuer: "i", Role: "service", Capability: "c", Audience: "a"}, Profile: "WWAP-SERVICE/0.2", Sequence: 1}}
	if _, err := Sign(laterOffer, Seed(make([]byte, 32))); err == nil || err.Error() != "UNSUPPORTED_PROFILE" {
		t.Fatalf("Sign later version with good kept members: got %v, want UNSUPPORTED_PROFILE", err)
	}

	// Another version or unknown profile with a missing or malformed kept
	// member is MALFORMED, not UNSUPPORTED.
	for name, body := range map[string]string{
		"later version missing issuer":     `{"profile":"WWAP-SERVICE/0.2","role":"service","capability":"c","audience":"a","sequence":1}`,
		"later version missing sequence":   `{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"service","capability":"c","audience":"a"}`,
		"later version zero sequence":      `{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"service","capability":"c","audience":"a","sequence":0}`,
		"later version bad role":           `{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"bogus","capability":"c","audience":"a","sequence":1}`,
		"later version null issuer":        `{"profile":"WWAP-SERVICE/0.2","issuer":null,"role":"service","capability":"c","audience":"a","sequence":1}`,
		"later version string sequence":    `{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"service","capability":"c","audience":"a","sequence":"1"}`,
		"later version bad audience":       `{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"service","capability":"c","audience":"bad id","sequence":1}`,
		"unknown profile zero sequence":    `{"profile":"OTHER/1","issuer":"i","role":"service","capability":"c","audience":"a","sequence":0}`,
		"unknown profile missing audience": `{"profile":"OTHER/1","issuer":"i","role":"service","capability":"c","sequence":1}`,
		"later version with signature":     `{"profile":"WWAP-SERVICE/0.2","issuer":"i","role":"service","capability":"c","audience":"a","sequence":1,"signature":"aa"}`,
	} {
		if _, err := ParseBody([]byte(body)); err == nil || err.Error() == "UNSUPPORTED_PROFILE" {
			t.Errorf("%s: got %v, want malformed error", name, err)
		}
	}

	// Signing an Offer of another version with a malformed kept member is MALFORMED.
	badLaterOffer := laterOffer
	badLaterOffer.Sequence = 0
	if _, err := Sign(badLaterOffer, Seed(make([]byte, 32))); err == nil || err.Error() == "UNSUPPORTED_PROFILE" {
		t.Fatalf("Sign later version with zero sequence: got %v, want malformed", err)
	}

	// Current version with null non-kept member or invalid JSON stays MALFORMED.
	if _, err := ParseBody([]byte(strings.Replace(string(goodRaw), `"terms":"t"`, `"terms":null`, 1))); err == nil || err.Error() != "NULL" {
		t.Fatalf("current version with null member: got %v, want NULL", err)
	}
	if _, err := ParseBody([]byte("{bad-json")); err == nil || err.Error() != "JSON" {
		t.Fatalf("malformed JSON in ParseBody: got %v, want JSON", err)
	}
}
