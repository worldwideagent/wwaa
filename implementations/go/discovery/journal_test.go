package discovery

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"testing"
)

var seed = wire.Seed(make([]byte, 32))

func sample() wire.Offer {
	return wire.Offer{Header: wire.Header{Key: wire.Key{Issuer: "i", Role: "service", Capability: "c", Audience: "a"}, Profile: wire.Profile, Sequence: 1}, Release: "v1", Expires: 50, Transport: "HTTPS", Endpoint: "https://x.example", Terms: "t", Proof: "p", Effect: "observe"}
}
func pin(o wire.Offer) wire.Pin {
	return wire.Pin{Key: o.Key, Public: base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed)[32:]), First: 1, Last: 99, Start: 1, End: 100, Active: true, Endpoint: o.Endpoint, Control: "owner"}
}
func TestJournal(t *testing.T) {
	o := sample()
	p := wire.Pins{pin(o)}
	b, e := wire.Sign(o, seed)
	if e != nil {
		t.Fatal(e)
	}
	var j Journal
	if j.Add(p, "mirror", 2, b) != nil || j.Add(p, "origin", 3, b) != nil {
		t.Fatal()
	}
	v := j.View(p, 4)
	if len(v.Candidates) != 1 || len(v.Candidates[0].Sources) != 2 || v.Candidates[0].Age != 2 {
		t.Fatal(v)
	}
	o.Terms = "other"
	c, _ := wire.Sign(o, seed)
	if j.Add(p, "x", 4, c) == nil {
		t.Fatal("conflict")
	}
	check := func() {
		data, e := j.Save()
		if e != nil {
			t.Fatal(e)
		}
		j2, e := Restore(data, p)
		if e != nil {
			t.Fatal(e)
		}
		j = *j2
		if len(j.View(p, 5).Candidates) > 0 {
			t.Fatal("restored old head")
		}
	}
	check()
	o.Sequence = 2
	c, _ = wire.Sign(o, seed)
	if j.Add(p, "x", 4, c) != nil || len(j.View(p, 4).Candidates) != 1 {
		t.Error("correction")
	}
	o.Sequence = 3
	o.Expires = 5
	c, _ = wire.Sign(o, seed)
	if j.Add(p, "x", 4, c) != nil {
		t.Fatal()
	}
	check()
	o.Sequence = 4
	w, _ := wire.Sign(wire.Withdrawal{Header: o.Header, Withdrawn: true}, seed)
	if j.Add(p, "x", 4, w) != nil || j.Add(p, "x", 4, b) == nil {
		t.Fatal("withdrawal")
	}
	check()
	o.Sequence = 5
	o.Expires = 99
	c, _ = wire.Sign(o, seed)
	if j.Add(p, "x", 4, c) != nil {
		t.Fatal()
	}
	var m wire.Object
	json.Unmarshal(c, &m)
	delete(m, "signature")
	m["future"] = wire.Raw("true")
	m["sequence"] = wire.Raw("6")
	body, _ := wire.Canon(m)
	sig, _ := seed.Sign(o.Key, append([]byte(wire.Profile+"\x00"), body...))
	m["signature"], _ = wire.Canon(sig)
	c, _ = wire.Canon(m)
	if j.Add(p, "x", 4, c) == nil {
		t.Fatal("unsupported")
	}
	check()
	data, _ := j.Save()
	restored, e := Restore(data, wire.Pins{})
	got, resolveErr := ResolveJournal(restored, 4, rawQuery(t, basicQuery("service")), wire.Pins{})
	if e != nil || resolveErr != nil || got.Complete {
		t.Fatal("lost key status was not retained as incomplete")
	}
}
