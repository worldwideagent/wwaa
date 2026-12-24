package conformance

import (
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"testing"
)

func TestSpaceOnlyTextIsEstablished(t *testing.T) {
	c := Case{Required: []Predicate{{Field: "text", Authority: "owner", Expected: wire.Raw(`"expected"`)}}}
	got, err := Evaluate(c, wire.Object{"text": wire.Raw(`" "`)})
	if err != nil || got.Result != "CONTRADICTION" {
		t.Fatalf("space-only text was not compared: %#v %v", got, err)
	}
	c.Required[0].Expected = wire.Raw(`" "`)
	got, err = Evaluate(c, wire.Object{"text": wire.Raw(`" "`)})
	if err != nil || got.Result != "MATCH" {
		t.Fatalf("space-only text did not match: %#v %v", got, err)
	}
	got, err = Evaluate(c, wire.Object{"text": wire.Raw(`""`)})
	if err == nil {
		t.Fatalf("empty text was accepted: %#v", got)
	}
}
