package evidence

import (
	"encoding/json/v2"
	"testing"
)

func review6Row() Observation {
	funder := "funder-1"
	return Observation{
		Subject: FindingSubject{
			Issuer:     "demo:service",
			Role:       "service",
			Capability: "cap-a",
			Release:    "v1",
			Basis:      "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		},
		Observer:    "obs",
		Scope:       "scope",
		Authority:   "auth",
		Operation:   "op",
		Unit:        "u1",
		Series:      "KNC-GENESIS",
		Revision:    "r1",
		Observed:    10,
		Mature:      20,
		Expires:     200,
		Outcome:     "useful",
		Independent: true,
		Funding:     "independent_knc",
		Funder:      &funder,
		Net:         "30",
		Final:       true,
	}
}

func TestAssessCensoredOutcome(t *testing.T) {
	row := review6Row()
	row.Outcome = "censored"
	raw, err := json.Marshal(assessmentInput{Observer: "obs", Scope: "scope", Now: 100, Rows: []Observation{row}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Assess(raw)
	if err != nil {
		t.Fatalf("censored outcome refused: %v", err)
	}
	if len(got) != 1 || got[0].Unknown != 1 || got[0].Useful != 0 || got[0].Adverse != 0 || got[0].Funders != 0 || got[0].Net != "0" {
		t.Fatalf("censored outcome did not count as unknown without paid support: %#v", got)
	}

	// Expired censored row counts as expired.
	row.Expires = 100
	raw, _ = json.Marshal(assessmentInput{Observer: "obs", Scope: "scope", Now: 100, Rows: []Observation{row}})
	got, err = Assess(raw)
	if err != nil || len(got) != 1 || got[0].Expired != 1 || got[0].Unknown != 0 {
		t.Fatalf("expired censored outcome: %#v %v", got, err)
	}

	// Unknown outcome value is still malformed.
	row.Expires = 200
	row.Outcome = "partial"
	raw, _ = json.Marshal(assessmentInput{Observer: "obs", Scope: "scope", Now: 100, Rows: []Observation{row}})
	if _, err := Assess(raw); err == nil {
		t.Fatal("unknown outcome value accepted")
	}
}

func TestAssessRawRowsAndReadingRules(t *testing.T) {
	row := review6Row()
	rowsJSON, err := json.Marshal([]Observation{row})
	if err != nil {
		t.Fatal(err)
	}

	// Positive: raw JSON text of rows produces identical assessment.
	inRaw, err := json.Marshal(map[string]any{
		"observer": "obs",
		"scope":    "scope",
		"now":      100,
		"raw":      string(rowsJSON),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Assess(inRaw)
	if err != nil || len(got) != 1 || got[0].Useful != 1 || got[0].Funders != 1 || got[0].Net != "30" {
		t.Fatalf("raw rows assessment failed: %#v %v", got, err)
	}

	// Negative: reading-rule violations inside raw and bad shapes.
	badInputs := map[string]any{
		"raw with bom":            map[string]any{"observer": "obs", "scope": "scope", "now": 100, "raw": "\xef\xbb\xbf" + string(rowsJSON)},
		"raw with lone surrogate": map[string]any{"observer": "obs", "scope": "scope", "now": 100, "raw": `[{"note":"\uD800"}]`},
		"raw with duplicate key":  map[string]any{"observer": "obs", "scope": "scope", "now": 100, "raw": `[{"a":1,"a":2}]`},
		"raw with float number":   map[string]any{"observer": "obs", "scope": "scope", "now": 100, "raw": `[{"observed":1.0}]`},
		"raw with trailing":       map[string]any{"observer": "obs", "scope": "scope", "now": 100, "raw": string(rowsJSON) + " []"},
		"raw object not array":    map[string]any{"observer": "obs", "scope": "scope", "now": 100, "raw": `{}`},
		"raw null":                map[string]any{"observer": "obs", "scope": "scope", "now": 100, "raw": nil},
		"both rows and raw":       map[string]any{"observer": "obs", "scope": "scope", "now": 100, "rows": []Observation{row}, "raw": string(rowsJSON)},
		"neither rows nor raw":    map[string]any{"observer": "obs", "scope": "scope", "now": 100},
	}
	for name, payload := range badInputs {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Assess(b); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
