package discovery

import (
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"strings"
	"testing"
)

func ingest(t *testing.T, o wire.Offer) Step {
	t.Helper()
	record, err := wire.Sign(o, seed)
	if err != nil {
		t.Fatal(err)
	}
	text := string(record)
	return Step{Ingest: &text, Source: "origin"}
}

func rawQuery(t *testing.T, value map[string]any) []byte {
	t.Helper()
	raw, err := wire.Canon(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func basicQuery(role string) map[string]any {
	return map[string]any{"role": role, "capability": "c", "audience": "a"}
}

func resolveForTest(t *testing.T, offer wire.Offer, query map[string]any) Matches {
	t.Helper()
	got, err := Resolve(2, []Step{ingest(t, offer)}, rawQuery(t, query), wire.Pins{pin(offer)})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestResolveRolesAndSponsorship(t *testing.T) {
	o := sample()
	o.Sponsored = true
	query := basicQuery("service")
	if got := resolveForTest(t, o, query); len(got.Candidates) != 0 || !got.Complete {
		t.Fatalf("sponsored candidate was not excluded: %#v", got)
	}
	query["include_sponsored"] = true
	if got := resolveForTest(t, o, query); len(got.Candidates) != 1 || !got.Candidates[0].Sponsored {
		t.Fatalf("free sponsorship was lost: %#v", got)
	}
	o.Role = "adapter"
	if got := resolveForTest(t, o, basicQuery("service")); len(got.Candidates) != 0 {
		t.Fatalf("adapter appeared in a service query: %#v", got)
	}
	query = basicQuery("adapter")
	query["include_sponsored"] = true
	if got := resolveForTest(t, o, query); len(got.Candidates) != 1 {
		t.Fatalf("adapter query: %#v", got)
	}
}

func TestResolveSettlement(t *testing.T) {
	bank := sample()
	bank.Issuer = "bank"
	bank.Role = "settlement"
	bank.Effect = "settle"
	bank.Rails = []wire.Rail{{Tuple: wire.Tuple{RailID: "r", Asset: "USD", Exponent: 2, ProofPolicy: "book", Finality: "final"}, Operations: []string{"status", "reconcile"}}}
	got := resolveForTest(t, bank, basicQuery("settlement"))
	if len(got.Candidates) != 1 || got.Candidates[0].Rail == nil || got.Candidates[0].Settler != nil {
		t.Fatalf("settlement query: %#v", got)
	}
}

func TestResolvePaidJoin(t *testing.T) {
	tuple := wire.Tuple{RailID: "r", Asset: "USD", Exponent: 2, ProofPolicy: "book", Finality: "final"}
	service := sample()
	service.Rails = []wire.Rail{{Tuple: tuple, Operations: []string{"status", "reconcile"}, Allowed: []string{"bank"}}}
	bank := sample()
	bank.Issuer = "bank"
	bank.Role = "settlement"
	bank.Effect = "settle"
	bank.Sponsored = true
	bank.Rails = []wire.Rail{{Tuple: tuple, Operations: []string{"status", "reconcile", "refund"}}}
	query := basicQuery("service")
	query["paid"] = "paid"
	query["operations"] = []string{"refund"}
	query["issuers"] = []string{"i"}
	query["settlers"] = []string{"bank"}
	query["include_sponsored"] = true
	query["asset_id"] = "USD"
	query["rail_id"] = "r"
	got, err := Resolve(2, []Step{ingest(t, service), ingest(t, bank)}, rawQuery(t, query), wire.Pins{pin(service), pin(bank)})
	if err != nil || len(got.Candidates) != 1 {
		t.Fatal(got, err)
	}
	candidate := got.Candidates[0]
	if candidate.Settler == nil || *candidate.Settler != "bank" || !candidate.Sponsored {
		t.Fatalf("joined sponsorship or settler: %#v", candidate)
	}
	query["operations"] = []string{"reserve"}
	got, err = Resolve(2, []Step{ingest(t, service), ingest(t, bank)}, rawQuery(t, query), wire.Pins{pin(service), pin(bank)})
	if err != nil || len(got.Candidates) != 0 {
		t.Fatalf("missing operation was ignored: %#v, %v", got, err)
	}
}

func TestResolveQueryValidation(t *testing.T) {
	for _, query := range []map[string]any{
		{"role": "service", "capability": "c", "audience": "a", "scope": "private"},
		{"role": "service", "capability": "c", "audience": "a", "effect": ""},
		{"role": "service", "capability": "c", "audience": "a", "terms": nil},
	} {
		_, err := Resolve(2, nil, rawQuery(t, query), wire.Pins{})
		if err == nil {
			t.Errorf("accepted query %#v", query)
		}
	}
}

func TestResolveCompleteness(t *testing.T) {
	o := sample()
	other := o
	other.Terms = "different"
	steps := []Step{ingest(t, o), ingest(t, other)}
	got, err := Resolve(2, steps, rawQuery(t, basicQuery("service")), wire.Pins{pin(o)})
	if err != nil || got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("conflict did not hold the answer: %#v, %v", got, err)
	}
	other.Sequence = 2
	other.Expires = 2
	got, err = Resolve(2, []Step{ingest(t, o), ingest(t, other)}, rawQuery(t, basicQuery("service")), wire.Pins{pin(o)})
	if err != nil || !got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("expired successor made the answer incomplete: %#v, %v", got, err)
	}
}

func TestPortableImport(t *testing.T) {
	o := sample()
	pins := wire.Pins{pin(o)}
	state, err := ExportState(2, []Step{ingest(t, o)}, pins)
	if err != nil || len(state.Records) != 1 {
		t.Fatal(state, err)
	}
	j, err := ImportState(state, pins, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ResolveJournal(j, 2, rawQuery(t, basicQuery("service")), pins)
	if err != nil || len(got.Candidates) != 1 || !got.Complete {
		t.Fatalf("complete import became incomplete: %#v, %v", got, err)
	}
	saved, err := j.Save()
	if err != nil {
		t.Fatal(err)
	}
	j, err = Restore(saved, pins)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(j, 2, rawQuery(t, basicQuery("service")), pins)
	if err != nil || len(got.Candidates) != 1 || !got.Complete {
		t.Fatalf("restored complete import became incomplete: %#v, %v", got, err)
	}

	j, err = ImportState(state, pins, 2, Statement{UnrecognizedRecord: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(j, 2, rawQuery(t, basicQuery("service")), pins)
	if err != nil || len(got.Candidates) != 1 || got.Complete {
		t.Fatalf("import with unreadable record stayed complete: %#v, %v", got, err)
	}
	saved, err = j.Save()
	if err != nil {
		t.Fatal(err)
	}
	j, err = Restore(saved, pins)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(j, 2, rawQuery(t, basicQuery("service")), pins)
	if err != nil || len(got.Candidates) != 1 || got.Complete {
		t.Fatalf("restored import with unreadable record stayed complete: %#v, %v", got, err)
	}
	j.SourcesRead(func() bool { return true })
	got, err = ResolveJournal(j, 3, rawQuery(t, basicQuery("service")), pins)
	if err != nil || len(got.Candidates) != 1 || got.Complete {
		t.Fatalf("source read cleared unreadable record: %#v, %v", got, err)
	}

	var decoded PortableState
	raw, _ := json.Marshal(state)
	if err := json.Unmarshal(raw, &decoded); err != nil || len(decoded.Records) != 1 {
		t.Fatal(decoded, err)
	}
}

func at(n uint64) *uint64 { return &n }

func railTuple() wire.Tuple {
	return wire.Tuple{RailID: "r", Asset: "USD", Exponent: 2, ProofPolicy: "book", Finality: "final"}
}

func serviceOffer(allowed ...string) wire.Offer {
	o := sample()
	o.Rails = []wire.Rail{{Tuple: railTuple(), Operations: []string{"status", "reconcile"}, Allowed: allowed}}
	return o
}

func settlementOffer(issuer string) wire.Offer {
	o := sample()
	o.Issuer = issuer
	o.Role = "settlement"
	o.Effect = "settle"
	o.Rails = []wire.Rail{{Tuple: railTuple(), Operations: []string{"status", "reconcile"}}}
	return o
}

func fittingQuery(role string) map[string]any {
	q := basicQuery(role)
	q["paid"] = "paid"
	q["asset_id"] = "USD"
	q["rail_id"] = "r"
	return q
}

func signedRecord(t *testing.T, body []byte) string {
	t.Helper()
	canon, err := wire.Canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := seed.Sign(wire.Key{}, append([]byte(wire.Profile+"\x00"), canon...))
	if err != nil {
		t.Fatal(err)
	}
	sigJSON, err := wire.Canon(sig)
	if err != nil {
		t.Fatal(err)
	}
	var object wire.Object
	if json.Unmarshal(canon, &object) != nil {
		t.Fatal("body")
	}
	object["signature"] = sigJSON
	signed, err := wire.Canon(object)
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

func quicSettlement(t *testing.T, issuer string) string {
	t.Helper()
	raw, err := wire.Canon(settlementOffer(issuer))
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw), `"transport":"HTTPS"`, `"transport":"QUIC"`, 1)
	if changed == string(raw) {
		t.Fatal("transport was not replaced")
	}
	text := signedRecord(t, []byte(changed))
	if _, err := wire.Envelope([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if _, err := wire.Parse([]byte(text)); err == nil {
		t.Fatal("unusable settlement was accepted")
	}
	return text
}

func runSteps(t *testing.T, now uint64, query map[string]any, pins wire.Pins, steps ...Step) Matches {
	t.Helper()
	got, err := Resolve(now, steps, rawQuery(t, query), pins)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestSearchUsesTheGivenTime(t *testing.T) {
	o := sample()
	p := wire.Pins{pin(o)}
	body, err := wire.Sign(o, seed)
	if err != nil {
		t.Fatal(err)
	}
	var journal Journal
	if err := journal.Add(p, "origin", 40, body); err != nil {
		t.Fatal(err)
	}
	view := journal.View(p, 10)
	if len(view.Candidates) != 1 || view.Candidates[0].Age != 0 || len(view.Issues) != 0 {
		t.Fatalf("earlier search time held the record: %#v", view)
	}
	got, err := ResolveJournal(&journal, 10, rawQuery(t, basicQuery("service")), p)
	if err != nil || len(got.Candidates) != 1 || !got.Complete {
		t.Fatalf("search: %#v %v", got, err)
	}

	o.Expires = 20
	got = runSteps(t, 1, basicQuery("service"), p, Step{Now: at(5)}, ingest(t, o), Step{Now: at(20)})
	if len(got.Candidates) != 0 || !got.Complete {
		t.Fatalf("search time did not expire the record: %#v", got)
	}
}

func TestSettlementConflictHidesOnlyAFittingOffer(t *testing.T) {
	bank := settlementOffer("bank")
	other := bank
	other.Terms = "other-terms"
	conflict := []Step{ingest(t, bank), ingest(t, other)}

	t.Run("fitting service", func(t *testing.T) {
		service := serviceOffer("bank")
		got := runSteps(t, 2, fittingQuery("service"), wire.Pins{pin(service), pin(bank)}, append([]Step{ingest(t, service)}, conflict...)...)
		if got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("fitting conflict stayed usable: %#v", got)
		}
	})
	t.Run("fitting adapter", func(t *testing.T) {
		adapter := serviceOffer("bank")
		adapter.Role = "adapter"
		got := runSteps(t, 2, fittingQuery("adapter"), wire.Pins{pin(adapter), pin(bank)}, append([]Step{ingest(t, adapter)}, conflict...)...)
		if got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("adapter conflict stayed usable: %#v", got)
		}
	})
	t.Run("rail allows another issuer", func(t *testing.T) {
		service := serviceOffer("other-bank")
		got := runSteps(t, 2, fittingQuery("service"), wire.Pins{pin(service), pin(bank)}, append([]Step{ingest(t, service)}, conflict...)...)
		if !got.Complete {
			t.Fatalf("unrelated settlement hid the answer: %#v", got)
		}
	})
	t.Run("no usable offer", func(t *testing.T) {
		got := runSteps(t, 2, fittingQuery("service"), wire.Pins{pin(bank)}, conflict...)
		if !got.Complete {
			t.Fatalf("settlement alone hid the answer: %#v", got)
		}
	})
	t.Run("free need", func(t *testing.T) {
		service := serviceOffer("bank")
		query := basicQuery("service")
		query["paid"] = "free"
		got := runSteps(t, 2, query, wire.Pins{pin(service), pin(bank)}, append([]Step{ingest(t, service)}, conflict...)...)
		if !got.Complete {
			t.Fatalf("free need was hidden: %#v", got)
		}
	})
	t.Run("payment not specified", func(t *testing.T) {
		service := serviceOffer("bank")
		got := runSteps(t, 2, basicQuery("service"), wire.Pins{pin(service), pin(bank)}, append([]Step{ingest(t, service)}, conflict...)...)
		if got.Complete {
			t.Fatalf("unspecified payment ignored a fitting conflict: %#v", got)
		}
	})
	t.Run("asset does not fit", func(t *testing.T) {
		service := serviceOffer("bank")
		query := fittingQuery("service")
		query["asset_id"] = "EUR"
		got := runSteps(t, 2, query, wire.Pins{pin(service), pin(bank)}, append([]Step{ingest(t, service)}, conflict...)...)
		if !got.Complete {
			t.Fatalf("unfitting asset hid the answer: %#v", got)
		}
	})
	t.Run("operation on contested settlement does not count", func(t *testing.T) {
		service := serviceOffer("bank")
		query := fittingQuery("service")
		query["operations"] = []string{"refund"}
		got := runSteps(t, 2, query, wire.Pins{pin(service), pin(bank)}, append([]Step{ingest(t, service)}, conflict...)...)
		if got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("contested settlement operations were trusted: %#v", got)
		}
	})
	t.Run("expired offer", func(t *testing.T) {
		service := serviceOffer("bank")
		service.Expires = 2
		got := runSteps(t, 2, fittingQuery("service"), wire.Pins{pin(service), pin(bank)}, append([]Step{ingest(t, service)}, conflict...)...)
		if !got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("expired offer let the settlement hide the answer: %#v", got)
		}
	})
	t.Run("sponsored offer excluded", func(t *testing.T) {
		service := serviceOffer("bank")
		service.Sponsored = true
		got := runSteps(t, 2, fittingQuery("service"), wire.Pins{pin(service), pin(bank)}, append([]Step{ingest(t, service)}, conflict...)...)
		if !got.Complete {
			t.Fatalf("excluded sponsored offer hid the answer: %#v", got)
		}
	})
	t.Run("sponsored offer included", func(t *testing.T) {
		service := serviceOffer("bank")
		service.Sponsored = true
		query := fittingQuery("service")
		query["include_sponsored"] = true
		got := runSteps(t, 2, query, wire.Pins{pin(service), pin(bank)}, append([]Step{ingest(t, service)}, conflict...)...)
		if got.Complete {
			t.Fatalf("included sponsored offer ignored the conflict: %#v", got)
		}
	})
	t.Run("issuer is outside the need", func(t *testing.T) {
		service := serviceOffer("bank")
		query := fittingQuery("service")
		query["issuers"] = []string{"other-service"}
		got := runSteps(t, 2, query, wire.Pins{pin(service), pin(bank)}, append([]Step{ingest(t, service)}, conflict...)...)
		if !got.Complete {
			t.Fatalf("unwanted service issuer hid the answer: %#v", got)
		}
	})
	t.Run("settlement query stays incomplete", func(t *testing.T) {
		got := runSteps(t, 2, basicQuery("settlement"), wire.Pins{pin(bank)}, conflict...)
		if got.Complete {
			t.Fatalf("settlement conflict became complete: %#v", got)
		}
	})
}

func TestUnusableSettlementHidesOnlyAFittingOffer(t *testing.T) {
	t.Run("rail allows the issuer", func(t *testing.T) {
		service := serviceOffer("bank")
		text := quicSettlement(t, "bank")
		got := runSteps(t, 2, fittingQuery("service"), wire.Pins{pin(service), pin(settlementOffer("bank"))}, ingest(t, service), Step{Ingest: &text, Source: "origin"})
		if got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("unusable settlement stayed complete: %#v", got)
		}
	})
	t.Run("rail allows another issuer", func(t *testing.T) {
		service := serviceOffer("good-bank")
		good := settlementOffer("good-bank")
		text := quicSettlement(t, "other-bank")
		got := runSteps(t, 2, fittingQuery("service"), wire.Pins{pin(service), pin(good), pin(settlementOffer("other-bank"))}, ingest(t, service), ingest(t, good), Step{Ingest: &text, Source: "origin"})
		if !got.Complete || len(got.Candidates) != 1 || got.Candidates[0].Settler == nil || *got.Candidates[0].Settler != "good-bank" {
			t.Fatalf("unrelated unusable settlement hid a join: %#v", got)
		}
	})
}
