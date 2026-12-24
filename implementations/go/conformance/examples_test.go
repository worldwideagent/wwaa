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
