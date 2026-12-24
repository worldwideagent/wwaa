package discovery

import (
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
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
	state, err := ExportState(2, []Step{ingest(t, o)}, wire.Pins{pin(o)})
	if err != nil || len(state.Records) != 1 {
		t.Fatal(state, err)
	}
	j, err := ImportState(state, wire.Pins{pin(o)}, 2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ResolveJournal(j, 2, rawQuery(t, basicQuery("service")), wire.Pins{pin(o)})
	if err != nil || len(got.Candidates) != 1 || got.Complete {
		t.Fatalf("import without checkpoint: %#v, %v", got, err)
	}
	saved, err := j.Save()
	if err != nil {
		t.Fatal(err)
	}
	j, err = Restore(saved, wire.Pins{pin(o)})
	if err != nil {
		t.Fatal(err)
	}
	got, err = ResolveJournal(j, 2, rawQuery(t, basicQuery("service")), wire.Pins{pin(o)})
	if err != nil || len(got.Candidates) != 1 || got.Complete {
		t.Fatalf("restored import without checkpoint: %#v, %v", got, err)
	}
	var decoded PortableState
	raw, _ := json.Marshal(state)
	if err := json.Unmarshal(raw, &decoded); err != nil || len(decoded.Records) != 1 {
		t.Fatal(decoded, err)
	}
}
