// Package conformance compares synthetic observations only.
package conformance

import (
	"bytes"
	_ "embed"
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"slices"
)

//go:embed vectors.json
var vectors []byte

// Published returns the embedded cases, including the optional inference examination.
func Published() []byte { return slices.Clone(vectors) }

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

func kind(raw wire.Raw) byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return 0
	}
	switch c := raw[0]; {
	case c == '"':
		return '"'
	case c == 't' || c == 'f':
		return 'b'
	case c >= '0' && c <= '9':
		return 'n'
	default:
		return c
	}
}

func compatible(observed, expected wire.Raw) bool {
	a := kind(observed)
	return a == kind(expected) && (a == '"' || a == 'b' || a == 'n')
}

// EvaluateCaseJSON resolves a published case by name before reading the
// observations object under the profile's rules for reading.
func EvaluateCaseJSON(slug string, raw []byte) (Comparison, error) {
	var cases map[string]Case
	if json.Unmarshal(vectors, &cases) != nil {
		return Comparison{}, wire.Err("VECTORS")
	}
	c, ok := cases[slug]
	if !ok {
		return Comparison{}, wire.Err("UNSUPPORTED_CASE")
	}
	return EvaluateJSON(c, raw)
}

// EvaluateJSON reads observations under the profile's rules for reading and evaluates the case.
func EvaluateJSON(c Case, raw []byte) (Comparison, error) {
	canon, err := wire.Canonical(raw)
	if err != nil {
		return Comparison{}, err
	}
	if len(canon) == 0 || canon[0] != '{' {
		return Comparison{}, wire.Err("OBSERVATION_OBJECT")
	}
	var facts wire.Object
	if json.Unmarshal(raw, &facts) != nil || facts == nil {
		return Comparison{}, wire.Err("OBSERVATION_OBJECT")
	}
	return Evaluate(c, facts)
}

// Evaluate applies the comparison rule. Malformed observations return an error;
// absent and null observations remain inconclusive.
func Evaluate(c Case, facts wire.Object) (Comparison, error) {
	v := Comparison{Slug: c.Slug, Result: "INCONCLUSIVE"}
	if len(c.Required) == 0 {
		return v, nil
	}
	required := map[string]bool{}
	for _, p := range c.Required {
		required[p.Field] = true
	}
	for name := range facts {
		if !required[name] {
			return Comparison{}, wire.Err("EXTRA_OBSERVATION")
		}
	}
	for _, p := range c.Required {
		x := bytes.TrimSpace(facts[p.Field])
		if len(x) == 0 || bytes.Equal(x, []byte("null")) {
			v.Missing = append(v.Missing, p.Field)
			continue
		}
		if !wire.IDs(p.Authority, p.Field) {
			return Comparison{}, wire.Err("PREDICATE")
		}
		observed, err := wire.Canonical(x)
		if err != nil {
			return Comparison{}, err
		}
		expected, err := wire.Canonical(p.Expected)
		if err != nil || !compatible(observed, expected) || kind(observed) == '"' && len(x) == 2 {
			return Comparison{}, wire.Err("OBSERVATION_TYPE")
		}
		if !bytes.Equal(observed, expected) {
			v.Contradictions = append(v.Contradictions, p.Field)
		}
	}
	if len(v.Contradictions) > 0 {
		v.Result = "CONTRADICTION"
	} else if len(v.Missing) == 0 {
		v.Result = "MATCH"
	}
	return v, nil
}

func Run(b []byte) ([]Comparison, error) {
	var cases map[string]Case
	if json.Unmarshal(b, &cases) != nil {
		return nil, wire.Err("VECTORS")
	}
	var out []Comparison
	// Keep accepting the exact nine-case historical pack. An unknown tenth
	// case must not be skipped or silently treated as inference.
	slugs := []string{"standing", "memory", "discovery", "interop", "payment", "commerce", "science", "enterprise", "economics"}
	if _, extended := cases["inference"]; extended {
		slugs = append(slugs, "inference")
	}
	if len(cases) != len(slugs) {
		return nil, wire.Err("VECTORS")
	}
	for _, slug := range slugs {
		c := cases[slug]
		if c.Schema != "WWAA-VERTICAL-EXAMPLE/0.1" || c.Slug != slug || c.Mode != "synthetic_only" || len(c.Examples) != 3 || len(c.Required) == 0 {
			return nil, wire.Err("CASE")
		}
		for _, name := range []string{"MATCH", "CONTRADICTION", "INCONCLUSIVE"} {
			x, ok := c.Examples[name]
			if !ok {
				return nil, wire.Err("EXAMPLE")
			}
			v, err := Evaluate(c, x)
			if err != nil {
				return nil, err
			}
			v.Example = name
			out = append(out, v)
		}
	}
	if slices.ContainsFunc(out, func(v Comparison) bool { return v.Result != v.Example }) {
		return out, wire.Err("DISAGREEMENT")
	}
	return out, nil
}
