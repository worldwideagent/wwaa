// Run from the module root. This public synthetic seed is never a trust anchor.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/discovery"
	"github.com/worldwideagent/wwaa/implementations/go/evidence"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"log"
	"os"
)

func check(e error) {
	if e != nil {
		log.Fatal(e)
	}
}
func write(name string, v any) {
	b, e := json.Marshal(v, jsontext.WithIndent("  "))
	check(e)
	check(os.WriteFile("examples/"+name+".json", append(b, '\n'), 0600))
}
func main() {
	seed := wire.Seed(make([]byte, 32))
	o := wire.Offer{Header: wire.Header{Key: wire.Key{Issuer: "demo:service", Role: "service", Capability: "temporal-standing.examine", Audience: "demo"}, Profile: wire.Profile, Sequence: 1}, Release: "v1", Expires: 2000000000, Transport: "HTTPS", Endpoint: "https://service.example/api", Terms: "terms-v1", Proof: "proof-v1", Effect: "observe"}
	b, e := wire.Sign(o, seed)
	check(e)
	m := wire.Manifest{Issuer: o.Issuer, Profiles: []string{wire.Profile}, Catalog: wire.Catalog{b}}
	write("manifest", m)
	h := o.Header
	h.Sequence++
	w, e := wire.Sign(wire.Withdrawal{Header: h, Withdrawn: true}, seed)
	check(e)
	m.Catalog = wire.Catalog{w}
	write("withdrawal", m)
	pins := wire.Pins{{Key: o.Key, Public: base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed)[32:]), First: 1, Last: 99, Start: 1700000000, End: o.Expires, Skew: 1, Endpoint: o.Endpoint, Control: "demo:control", Active: true}}
	write("pins", pins)
	write("versions", map[string][]string{"local": m.Profiles, "remote": m.Profiles, "required": m.Profiles})
	s, e := evidence.Bind(o, wire.Tuple{}, pins[0].Control)
	check(e)
	scope := evidence.Scope{Observer: "demo:observer", Domain: "refunds", Policy: "private-1", Cohort: "demo-1", Use: "review", Audience: o.Audience}
	work := evidence.Work{Subject: s, Attribution: "demo:author", Grant: "grant-1", Release: o.Release, Source: "demo:reader", Predicate: "refusal-and-preservation", Outcome: "CORRECT_REFUSAL", Used: true, Independent: true, Preserving: true, Complete: true}
	r := evidence.Revision{Unit: evidence.Unit{Series: "review", Authority: "demo:owner", Operation: "op1", Delivered: "report1"}, Number: 1, From: 1700000000, Until: o.Expires, BasisSource: "demo:observer", Challenge: "demo:appeal", Work: []evidence.Work{work}}
	history := evidence.History{Version: evidence.Version, Scope: scope, AsOf: r.From, ValidUntil: r.Until, Complete: true, Revisions: []evidence.Revision{r}}
	write("history", history)
	n := discovery.Need{Scope: scope, Principal: "demo:buyer", Authority: "grant-1", Service: discovery.Criteria{Capability: o.Capability, Release: o.Release, Terms: o.Terms, Proof: o.Proof, Effect: o.Effect, Transport: o.Transport}, AllowFree: true}
	a := discovery.Approval{Subject: s, Scope: scope, Principal: n.Principal, Authority: n.Authority, Mapping: "demo:verified-contract-v1", Until: o.Expires}
	q := discovery.Request{Need: n, Pins: pins, Approvals: []discovery.Approval{a}, Histories: []evidence.History{history}}
	write("request", q)
	q.Need.Trial = true
	q.Histories = []evidence.History{}
	write("trial", q)
}
