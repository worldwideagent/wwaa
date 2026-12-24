// Package conformance compares synthetic observations only.
package conformance

import (
	"bytes"
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"reflect"
	"slices"
)

type Predicate struct {
	Field     string   `json:"field"`
	Authority string   `json:"authority"`
	Expected  wire.Raw `json:"expected"`
}
type Case struct {
	Schema     string                 `json:"schema"`
	Slug       string                 `json:"slug"`
	Mode       string                 `json:"mode"`
	Capability string                 `json:"capability"`
	Required   []Predicate            `json:"required"`
	Examples   map[string]wire.Object `json:"examples"`
}
type Comparison struct {
	Slug           string   `json:"slug"`
	Example        string   `json:"example"`
	Result         string   `json:"result"`
	Missing        []string `json:"missing"`
	Contradictions []string `json:"contradictions"`
}

func Evaluate(c Case, facts wire.Object) Comparison {
	v := Comparison{Slug: c.Slug, Result: "INCONCLUSIVE"}
	if len(c.Required) == 0 {
		return v
	}
	for _, p := range c.Required {
		x := bytes.TrimSpace(facts[p.Field])
		if len(x) == 0 || bytes.Equal(x, []byte("null")) {
			v.Missing = append(v.Missing, p.Field)
			continue
		}
		var observed, expected any
		if !wire.IDs(p.Authority, p.Field) || wire.Decode(x, &observed) != nil || wire.Decode(p.Expected, &expected) != nil {
			v.Missing = append(v.Missing, p.Field)
			continue
		}
		if !reflect.DeepEqual(observed, expected) {
			v.Contradictions = append(v.Contradictions, p.Field)
		}
	}
	if len(v.Contradictions) > 0 {
		v.Result = "CONTRADICTION"
	} else if len(v.Missing) == 0 {
		v.Result = "MATCH"
	}
	return v
}
func Run(b []byte) ([]Comparison, error) {
	var cases map[string]Case
	if json.Unmarshal(b, &cases) != nil || len(cases) != 9 {
		return nil, wire.Err("VECTORS")
	}
	var out []Comparison
	for _, slug := range []string{"standing", "memory", "discovery", "interop", "payment", "commerce", "science", "enterprise", "economics"} {
		c := cases[slug]
		if c.Schema != "WWAA-VERTICAL-EXAMPLE/0.1" || c.Slug != slug || c.Mode != "synthetic_only" || len(c.Examples) != 3 || len(c.Required) == 0 {
			return nil, wire.Err("CASE")
		}
		for _, name := range []string{"MATCH", "CONTRADICTION", "INCONCLUSIVE"} {
			x, ok := c.Examples[name]
			if !ok {
				return nil, wire.Err("EXAMPLE")
			}
			v := Evaluate(c, x)
			v.Example = name
			out = append(out, v)
		}
	}
	if slices.ContainsFunc(out, func(v Comparison) bool { return v.Result != v.Example }) {
		return out, wire.Err("DISAGREEMENT")
	}
	return out, nil
}
