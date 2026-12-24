package conformance

import (
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"testing"
)

func TestPublished(t *testing.T) {
	v, err := Run(Published())
	if err != nil || len(v) != 27 {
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
