// Command wwap-exam translates between WWAA-IMPL-EXAM/0.1 and the library.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/worldwideagent/wwaa/implementations/go/conformance"
	"github.com/worldwideagent/wwaa/implementations/go/discovery"
	"github.com/worldwideagent/wwaa/implementations/go/evidence"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
)

type answer struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Value  any    `json:"value,omitzero"`
	Class  string `json:"class,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type problem struct{ status, class, reason string }

func (p problem) Error() string { return p.reason }

func unsupported(reason string) error { return problem{"unsupported", "", reason} }

func classed(err error) error {
	if err == nil {
		return nil
	}
	if p, ok := err.(problem); ok {
		return p
	}
	code := err.Error()
	switch code {
	case "UNSUPPORTED_REQUIREMENT":
		return problem{"unsupported", "", code}
	case "UNSUPPORTED_PROFILE", "UNSUPPORTED_CASE":
		return problem{"refused", "UNSUPPORTED", code}
	case "NO_AUTHORITY", "BAD_SIGNATURE", "AMBIGUOUS_AUTHORITY":
		return problem{"refused", "UNAUTHENTIC", code}
	case "STALE_SEQUENCE":
		return problem{"refused", "STALE", code}
	case "WITHDRAWN", "EXPIRED", "CONFLICT", "INCOMPATIBLE":
		return problem{"refused", code, code}
	case "HISTORY_UNRESOLVED":
		return problem{"unresolved", "INCOMPLETE", code}
	case "REVISION_CONFLICT":
		return problem{"unresolved", "CONFLICT", code}
	}
	return problem{"refused", "MALFORMED", code}
}

type trusted struct {
	Issuer       string    `json:"issuer"`
	PublicKey    string    `json:"public_key"`
	Roles        []string  `json:"roles"`
	Audiences    []string  `json:"audiences"`
	Capabilities *[]string `json:"capabilities,omitempty"`
}
type trust []trusted

// Verify implements the examination authentication profile. Signature text is
// decoded here, never by the wire library.
func (t trust) Verify(k wire.Key, message []byte, signature string) error {
	sig, err := hex.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize || signature != strings.ToLower(signature) {
		return wire.Err("BAD_SIGNATURE")
	}
	for _, x := range t {
		pub, err := hex.DecodeString(x.PublicKey)
		if err == nil && len(pub) == ed25519.PublicKeySize && x.Issuer == k.Issuer && slices.Contains(x.Roles, k.Role) &&
			slices.Contains(x.Audiences, k.Audience) && (x.Capabilities == nil || slices.Contains(*x.Capabilities, k.Capability)) &&
			ed25519.Verify(pub, message, sig) {
			return nil
		}
	}
	return wire.Err("BAD_SIGNATURE")
}
func (t trust) Current(wire.Offer, uint64) error { return nil }

type hexSeed []byte

func (s hexSeed) Sign(_ wire.Key, b []byte) (string, error) {
	return hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(s), b)), nil
}

func body(r wire.Record) map[string]any {
	kind := "withdrawal"
	if r.Offer != nil {
		kind = "offer"
	}
	return map[string]any{"kind": kind, "body": r.Body}
}

type examStep struct {
	Ingest  *string `json:"ingest"`
	Source  string  `json:"source"`
	Restart bool    `json:"restart"`
	Now     *uint64 `json:"now"`
	Trust   *trust  `json:"trust"`
}

type run struct {
	Now   uint64     `json:"now"`
	Trust trust      `json:"trust"`
	Steps []examStep `json:"steps"`
	Query wire.Raw   `json:"query"`
}

func toSteps(in []examStep) []discovery.Step {
	out := make([]discovery.Step, 0, len(in))
	for _, s := range in {
		step := discovery.Step{
			Ingest:  s.Ingest,
			Source:  s.Source,
			Restart: s.Restart,
			Now:     s.Now,
		}
		if s.Trust != nil {
			t := *s.Trust
			if t == nil {
				t = trust{}
			}
			step.Auth = t
		}
		out = append(out, step)
	}
	return out
}

func capabilities() any {
	return map[string]any{"schema": "WWAA-IMPL-CAPABILITIES/0.1",
		"implementation": map[string]any{"name": "wwap-go", "version": "corrected", "vendor": "WWAA", "language": "Go", "runtime": runtime.Version(),
			"source_available": true, "source_reference": "https://github.com/worldwideagent/wwaa"},
		"interface": "WWAA-IMPL-EXAM/0.1", "profiles": []string{wire.Profile}, "auth_profiles": []string{"EXAM-ED25519/0.1"},
		"operations":         []string{"canonical", "capabilities", "case.evaluate", "directory.export", "directory.run", "evidence.assess", "offer.check", "offer.sign", "offer.signing_input", "offer.verify"},
		"roles":              []string{"service", "adapter", "settlement"},
		"query_requirements": []string{"role", "capability", "audience", "effect", "terms", "proof", "release", "asset_id", "rail_id", "exponent", "proof_policy", "finality", "operations", "issuers", "settlers", "include_sponsored", "paid"},
		"limits":             []string{}}
}

var publishedCases = func() map[string]bool {
	var cases map[string]conformance.Case
	if json.Unmarshal(conformance.Published(), &cases) != nil {
		return nil
	}
	names := make(map[string]bool, len(cases))
	for slug := range cases {
		names[slug] = true
	}
	return names
}()

func knownOp(op string) bool {
	switch op {
	case "capabilities", "canonical", "offer.check", "offer.signing_input", "offer.sign", "offer.verify",
		"directory.run", "directory.export", "evidence.assess", "case.evaluate":
		return true
	}
	return false
}

func knownCase(slug string) bool {
	return publishedCases[slug]
}

func decodeJSONString(raw wire.Raw) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(trimmed, &s) != nil {
		return "", false
	}
	return s, true
}

func isJSONObject(raw wire.Raw) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func caseSlug(raw wire.Raw) (string, bool) {
	if !isJSONObject(raw) {
		return "", false
	}
	var top map[string]wire.Raw
	if json.Unmarshal(raw, &top) != nil || top == nil {
		return "", false
	}
	slugRaw, ok := top["slug"]
	if !ok {
		return "", false
	}
	return decodeJSONString(slugRaw)
}

func do(op string, raw wire.Raw) (any, error) {
	if !knownOp(op) {
		return nil, unsupported("unknown operation")
	}
	if op == "capabilities" {
		return capabilities(), nil
	}
	if !isJSONObject(raw) {
		return nil, wire.Err("SCHEMA")
	}
	if op == "directory.run" || op == "directory.export" {
		var r run
		if wire.Decode(raw, &r) != nil {
			if op == "directory.run" {
				var obj map[string]wire.Raw
				if json.Unmarshal(raw, &obj) == nil {
					if q, ok := obj["query"]; ok {
						if _, err := discovery.ParseQuery(q); err != nil {
							return nil, err
						}
					}
				}
			}
			return nil, wire.Err("SCHEMA")
		}
		steps := toSteps(r.Steps)
		if op == "directory.export" {
			state, err := discovery.ExportState(r.Now, steps, r.Trust)
			return map[string]any{"records": state.Records}, err
		}
		if len(r.Query) == 0 {
			return nil, wire.Err("QUERY")
		}
		return discovery.Resolve(r.Now, steps, r.Query, r.Trust)
	}
	if op == "evidence.assess" {
		return evidence.Assess(raw)
	}
	if op == "case.evaluate" {
		var top map[string]wire.Raw
		if json.Unmarshal(raw, &top) != nil || top == nil {
			return nil, wire.Err("SCHEMA")
		}
		slugRaw, okSlug := top["slug"]
		if !okSlug {
			return nil, wire.Err("SCHEMA")
		}
		slug, okSlug := decodeJSONString(slugRaw)
		if !okSlug {
			return nil, wire.Err("SCHEMA")
		}
		if !knownCase(slug) {
			return nil, wire.Err("UNSUPPORTED_CASE")
		}
		for name := range top {
			if name != "slug" && name != "facts" && name != "raw" {
				return nil, wire.Err("SCHEMA")
			}
		}
		factsRawField, hasFacts := top["facts"]
		rawTextField, hasRaw := top["raw"]
		if hasFacts == hasRaw {
			return nil, wire.Err("SCHEMA")
		}
		var factsBytes []byte
		if hasRaw {
			rawText, ok := decodeJSONString(rawTextField)
			if !ok {
				return nil, wire.Err("SCHEMA")
			}
			factsBytes = []byte(rawText)
		} else {
			factsBytes = factsRawField
		}
		comparison, err := conformance.EvaluateCaseJSON(slug, factsBytes)
		if err != nil {
			return nil, err
		}
		return map[string]any{"result": comparison.Result}, nil
	}
	var in struct {
		Raw       *string `json:"raw"`
		SecretKey *string `json:"secret_key"`
		Record    *string `json:"record"`
		Trust     trust   `json:"trust"`
	}
	if wire.Decode(raw, &in) != nil {
		return nil, wire.Err("SCHEMA")
	}
	switch op {
	case "canonical":
		if in.Raw == nil {
			return nil, wire.Err("SCHEMA")
		}
		b, err := wire.Canonical([]byte(*in.Raw))
		return map[string]any{"bytes": hex.EncodeToString(b)}, err
	case "offer.check", "offer.signing_input", "offer.sign":
		if in.Raw == nil {
			return nil, wire.Err("SCHEMA")
		}
		r, err := wire.ParseBody([]byte(*in.Raw))
		if err != nil {
			return nil, err
		}
		switch op {
		case "offer.check":
			return body(r), nil
		case "offer.signing_input":
			return map[string]any{"bytes": hex.EncodeToString(r.Message())}, nil
		default:
			if in.SecretKey == nil {
				return nil, wire.Err("SEED")
			}
			seed, err := hex.DecodeString(*in.SecretKey)
			if err != nil || len(seed) != ed25519.SeedSize {
				return nil, wire.Err("SEED")
			}
			var b any = wire.Withdrawal{Header: r.Header, Withdrawn: true}
			if r.Offer != nil {
				b = *r.Offer
			}
			signed, err := wire.Sign(b, hexSeed(seed))
			return map[string]any{"record": string(signed)}, err
		}
	case "offer.verify":
		if in.Record == nil {
			return nil, wire.Err("SCHEMA")
		}
		r, err := wire.Authenticate([]byte(*in.Record), in.Trust)
		if err != nil {
			return nil, err
		}
		return body(r), nil
	}
	return nil, unsupported("unknown operation")
}

func handle(line []byte) answer {
	var top map[string]wire.Raw
	if json.Unmarshal(line, &top) != nil || top == nil {
		return answer{Status: "refused", Class: "MALFORMED", Reason: "request"}
	}
	var id string
	badID := false
	if idRaw, ok := top["id"]; ok {
		if s, ok := decodeJSONString(idRaw); ok {
			id = s
		} else {
			badID = true
		}
	}
	opRaw, ok := top["op"]
	if !ok {
		return answer{ID: id, Status: "refused", Class: "MALFORMED", Reason: "request"}
	}
	op, ok := decodeJSONString(opRaw)
	if !ok {
		return answer{ID: id, Status: "refused", Class: "MALFORMED", Reason: "request"}
	}
	if !knownOp(op) {
		return answer{ID: id, Status: "unsupported", Reason: "unknown operation"}
	}
	if badID {
		if op == "case.evaluate" {
			if slug, ok := caseSlug(top["input"]); ok && !knownCase(slug) {
				return answer{ID: id, Status: "refused", Class: "UNSUPPORTED", Reason: "UNSUPPORTED_CASE"}
			}
		}
		return answer{ID: id, Status: "refused", Class: "MALFORMED", Reason: "request"}
	}
	value, failure := do(op, top["input"])
	if p, bad := classed(failure).(problem); bad {
		return answer{ID: id, Status: p.status, Class: p.class, Reason: p.reason}
	}
	return answer{ID: id, Status: "ok", Value: value}
}

func main() {
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadBytes('\n')
		if len(line) > 0 {
			out := handle(line)
			b, _ := json.Marshal(out, json.Deterministic(true))
			fmt.Println(string(b))
		}
		if err != nil {
			return
		}
	}
}
