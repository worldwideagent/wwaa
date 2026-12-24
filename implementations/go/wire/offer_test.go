package wire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json/v2"
	"strings"
	"testing"
)

func sample() Offer {
	return Offer{Header{Key{"i", "service", "c", "a"}, Profile, 1}, "v1", 50, "HTTPS", "https://x.example", "t", "p", "observe", false, []Rail{}}
}
func TestWire(t *testing.T) {
	s := Seed(make([]byte, 32))
	o := sample()
	b, e := Sign(o, s)
	if e != nil {
		t.Fatal(e)
	}
	p := Pins{{o.Key, encoding.EncodeToString(ed25519.NewKeyFromSeed(s)[32:]), 1, 9, 1, 99, 0, o.Endpoint, "g", true}}
	r, e := Verify(b, p, 2)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.HasPrefix(r.Message(), []byte(Profile+"\x00{")) || bytes.Contains(r.Message(), []byte("signature")) {
		t.Fatal("domain")
	}
	for _, pair := range [][2]string{{"false", "null"}, {`"sponsored":false,`, ""}, {`"terms"`, `"Terms"`}, {`"terms"`, `"terms":"x","terms"`}, {"https://", "http://"}, {"https://", "https://u@"}, {"v1", "v 1"}, {"v1", strings.Repeat("x", 257)}, {"observe", "settle"}, {"HTTPS", "TLS"}, {"0.1", "0.2"}, {"50", "5e1"}, {"50", "50.0"}, {"50", "9007199254740992"}, {`"sequence":1`, `"sequence":0`}, {`"sequence":1`, `"sequence":1,"extra":true`}} {
		x := strings.Replace(string(b), pair[0], pair[1], 1)
		if _, e := Parse([]byte(x)); e == nil {
			t.Error(pair)
		}
	}
	for _, x := range []Raw{bytes.Replace(b, []byte("v1"), []byte("v2"), 1), bytes.Replace(b, []byte(`"a"`), []byte(`"b"`), 1)} {
		if _, e := Verify(x, p, 2); e == nil {
			t.Error("tamper")
		}
	}
	if _, e := Verify(b, p, 50); e == nil {
		t.Error("expiry")
	}
	if _, e := Verify(b, nil, 2); e == nil {
		t.Error("untrusted")
	}
	w, e := Sign(Withdrawal{o.Header, true}, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Verify(w, p, 2); e != nil {
		t.Fatal(e)
	}
	if _, e = Parse(bytes.Replace(w, []byte("true"), []byte("false"), 1)); e == nil {
		t.Error("false withdrawal")
	}
	m, _ := json.Marshal(Manifest{"relay", []string{Profile}, Catalog{b, w}})
	if _, e := ReadManifest(m); e != nil {
		t.Fatal(e)
	}
	legacy, e := ReadManifest([]byte(`{"wwaa_architecture":"5.2-draft-0.1","wire_profile":"wwap-reference-0.2-proposed"}`))
	if e != nil || len(legacy.Catalog) != 0 {
		t.Fatal("legacy", e, legacy)
	}
	withExtra := []byte(`{"endpoints":{"quote":"https://publisher.example/wwap/v1/quotes"},"service_catalog":[` + string(b) + `]}`)
	if got, e := ReadManifest(withExtra); e != nil || len(got.Catalog) != 1 {
		t.Fatal("added catalog", e, got)
	}
	if _, e := ReadCatalog([]byte(`[{}]`)); e == nil {
		t.Fatal("empty body")
	}
	if _, e := Negotiate([]string{Profile}, []string{Profile}, []string{"future"}); e == nil {
		t.Fatal("downgrade")
	}
}
func TestRails(t *testing.T) {
	o := sample()
	r := Rail{Tuple{"r", "KNC-GENESIS", 6, "p", "f"}, []string{"status", "reconcile"}, []string{"bank"}}
	o.Rails = []Rail{r}
	if o.Validate() != nil {
		t.Fatal()
	}
	for i := range 7 {
		x := r
		switch i {
		case 0:
			x.Exponent = 5
		case 1:
			x.Allowed = nil
		case 2:
			x.Operations = x.Operations[:1]
		case 3:
			x.Allowed = []string{"a", "a"}
		case 4:
			x.Asset = "USD"
			x.Exponent = 19
		case 5:
			x.Allowed = []string{"bad id"}
		case 6:
			x.Operations = append(x.Operations, "status")
		}
		if x.Validate(false) == nil {
			t.Error(i)
		}
	}
	o.Rails = append(o.Rails, r)
	if o.Validate() == nil {
		t.Fatal()
	}
}
