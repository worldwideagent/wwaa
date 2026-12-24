package conformance

import (
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"os"
	"testing"
)

func TestPublished(t *testing.T) {
	b, e := os.ReadFile("../../specification/docs/proposals/service-discovery/vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	v, e := Run(b)
	if e != nil || len(v) != 27 {
		t.Fatal(e, v)
	}
	for _, x := range v {
		if len(x.Missing)+len(x.Contradictions) != map[string]int{"MATCH": 0, "CONTRADICTION": 1, "INCONCLUSIVE": 1}[x.Example] {
			t.Error(x)
		}
	}
}
func TestNumberKind(t *testing.T) {
	c := Case{Required: []Predicate{{Field: "n", Authority: "owner", Expected: wire.Raw("1")}}}
	if Evaluate(c, wire.Object{"n": wire.Raw("1")}).Result != "MATCH" {
		t.Fatal("integer")
	}
	if Evaluate(c, wire.Object{"n": wire.Raw("1.0")}).Result != "INCONCLUSIVE" {
		t.Fatal("float")
	}
	if Evaluate(c, wire.Object{"n": wire.Raw("2")}).Result != "CONTRADICTION" {
		t.Fatal("other")
	}
	if Evaluate(c, wire.Object{"n": wire.Raw("1"), "note": wire.Raw(`"x"`)}).Result != "MATCH" {
		t.Fatal("extra")
	}
}
func TestMixed(t *testing.T) {
	c := Case{Required: []Predicate{{"a", "owner", wire.Raw("true")}, {"b", "reader", wire.Raw("0")}}}
	v := Evaluate(c, wire.Object{"a": wire.Raw("false")})
	if v.Result != "CONTRADICTION" || len(v.Missing) != 1 {
		t.Fatal(v)
	}
	if Evaluate(c, nil).Result != "INCONCLUSIVE" {
		t.Fatal("missing")
	}
}
