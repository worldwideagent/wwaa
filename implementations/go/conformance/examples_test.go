package conformance

import (
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"testing"
)

func TestPublished(t *testing.T) {
	v, err := Run(Published())
	if err != nil || len(v) != 30 {
		t.Fatal(err, v)
	}
	for _, x := range v {
		if len(x.Missing)+len(x.Contradictions) != map[string]int{"MATCH": 0, "CONTRADICTION": 1, "INCONCLUSIVE": 1}[x.Example] {
			t.Error(x)
		}
	}
}

func TestNumberKind(t *testing.T) {
	c := Case{Required: []Predicate{{Field: "n", Authority: "owner", Expected: wire.Raw("1")}}}
	for _, test := range []struct {
		facts  wire.Object
		result string
		bad    bool
	}{
		{wire.Object{"n": wire.Raw("1")}, "MATCH", false},
		{wire.Object{"n": wire.Raw("1.0")}, "", true},
		{wire.Object{"n": wire.Raw("2")}, "CONTRADICTION", false},
		{wire.Object{"n": wire.Raw("1"), "note": wire.Raw(`"x"`)}, "", true},
	} {
		got, err := Evaluate(c, test.facts)
		if (err != nil) != test.bad || got.Result != test.result {
			t.Errorf("Evaluate(%s) = %#v, %v", test.facts, got, err)
		}
	}
}

func TestMixed(t *testing.T) {
	c := Case{Required: []Predicate{{"a", "owner", wire.Raw("true")}, {"b", "reader", wire.Raw("0")}}}
	v, err := Evaluate(c, wire.Object{"a": wire.Raw("false")})
	if err != nil || v.Result != "CONTRADICTION" || len(v.Missing) != 1 {
		t.Fatal(v, err)
	}
	v, err = Evaluate(c, nil)
	if err != nil || v.Result != "INCONCLUSIVE" {
		t.Fatal(v, err)
	}
}

func TestMalformedObservations(t *testing.T) {
	c := Case{Required: []Predicate{{"a", "owner", wire.Raw("true")}, {"b", "reader", wire.Raw("0")}, {"s", "reader", wire.Raw(`"x"`)}}}
	for _, raw := range []wire.Raw{wire.Raw("true"), wire.Raw(`"0"`), wire.Raw("9007199254740992")} {
		if _, err := Evaluate(c, wire.Object{"b": raw}); err == nil {
			t.Errorf("accepted malformed number %s", raw)
		}
	}
	if _, err := Evaluate(c, wire.Object{"a": wire.Raw("1")}); err == nil {
		t.Fatal("accepted number for Boolean")
	}
	if _, err := Evaluate(c, wire.Object{"s": wire.Raw(`""`)}); err == nil {
		t.Fatal("accepted empty text")
	}
}

func TestHistoricalPackAndInference(t *testing.T) {
	var cases map[string]Case
	if err := json.Unmarshal(Published(), &cases); err != nil {
		t.Fatal(err)
	}
	scenario := cases["inference"]
	facts := scenario.Examples["MATCH"]
	if scenario.Capability != "inference.text.generate" || string(facts["debited_microcredits"]) != "29500" {
		t.Fatal("unexpected inference fixture")
	}
	facts["debited_microcredits"] = wire.Raw("null")
	facts["executions_through_retry"] = wire.Raw("2")
	got, err := Evaluate(scenario, facts)
	if err != nil || got.Result != "CONTRADICTION" || len(got.Missing) != 1 || len(got.Contradictions) != 1 {
		t.Fatal(got, err)
	}
	delete(cases, "inference")
	raw, err := json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	if old, err := Run(raw); err != nil || len(old) != 27 {
		t.Fatal(old, err)
	}
	cases["unknown"] = scenario
	raw, err = json.Marshal(cases)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Run(raw); err == nil {
		t.Fatal("ignored an unknown tenth case")
	}
}
