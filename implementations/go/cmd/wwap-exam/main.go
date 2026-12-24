// Command wwap-exam translates between WWAA-IMPL-EXAM/0.1 and the library.
package main

import (
	"bufio"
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
	case "UNSUPPORTED_PROFILE":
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
	Issuer    string   `json:"issuer"`
	PublicKey string   `json:"public_key"`
	Roles     []string `json:"roles"`
	Audiences []string `json:"audiences"`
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
			slices.Contains(x.Audiences, k.Audience) && ed25519.Verify(pub, message, sig) {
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

type run struct {
	Now   uint64           `json:"now"`
	Trust trust            `json:"trust"`
	Steps []discovery.Step `json:"steps"`
	Query wire.Raw         `json:"query"`
}

func capabilities() any {
	return map[string]any{"schema": "WWAA-IMPL-CAPABILITIES/0.1",
		"implementation": map[string]any{"name": "wwap-go", "version": "corrected", "vendor": "WWAA", "language": "Go", "runtime": runtime.Version(),
			"source_available": true, "source_reference": "https://github.com/worldwideagent/wwaa"},
		"interface": "WWAA-IMPL-EXAM/0.1", "profiles": []string{wire.Profile}, "auth_profiles": []string{"EXAM-ED25519/0.1"},
		"operations":         []string{"canonical", "capabilities", "case.evaluate", "directory.export", "directory.run", "evidence.assess", "offer.check", "offer.sign", "offer.signing_input", "offer.verify"},
		"roles":              []string{"service", "adapter", "settlement"},
		"query_requirements": []string{"role", "capability", "audience", "effect", "terms", "proof", "release", "asset_id", "rail_id", "operations", "issuers", "settlers", "include_sponsored", "paid"},
		"limits":             []string{}}
}

func do(op string, raw wire.Raw) (any, error) {
	if op == "capabilities" {
		return capabilities(), nil
	}
	if op == "directory.run" || op == "directory.export" {
		var r run
		if json.Unmarshal(raw, &r, json.RejectUnknownMembers(true)) != nil {
			return nil, wire.Err("SCHEMA")
		}
		if op == "directory.export" {
			return discovery.ExportState(r.Now, r.Steps, r.Trust)
		}
		if len(r.Query) == 0 {
			return nil, wire.Err("QUERY")
		}
		return discovery.Resolve(r.Now, r.Steps, r.Query, r.Trust)
	}
	if op == "evidence.assess" {
		return evidence.Assess(raw)
	}
	var in struct {
		Raw       string      `json:"raw"`
		SecretKey string      `json:"secret_key"`
		Record    string      `json:"record"`
		Trust     trust       `json:"trust"`
		Slug      string      `json:"slug"`
		Facts     wire.Object `json:"facts"`
	}
	if json.Unmarshal(raw, &in, json.RejectUnknownMembers(true)) != nil {
		return nil, wire.Err("SCHEMA")
	}
	switch op {
	case "canonical":
		b, err := wire.Canonical([]byte(in.Raw))
		return map[string]any{"bytes": hex.EncodeToString(b)}, err
	case "offer.check", "offer.signing_input", "offer.sign":
		r, err := wire.ParseBody([]byte(in.Raw))
		if err != nil {
			return nil, err
		}
		switch op {
		case "offer.check":
			return body(r), nil
		case "offer.signing_input":
			return map[string]any{"bytes": hex.EncodeToString(r.Message())}, nil
		default:
			seed, err := hex.DecodeString(in.SecretKey)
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
		r, err := wire.Parse([]byte(in.Record))
		if err != nil {
			return nil, err
		}
		if err = in.Trust.Verify(r.Key, r.Message(), r.Signature); err != nil {
			return nil, err
		}
		return body(r), nil
	case "case.evaluate":
		var cases map[string]conformance.Case
		if json.Unmarshal(conformance.Published(), &cases) != nil {
			return nil, wire.Err("VECTORS")
		}
		c, ok := cases[in.Slug]
		if !ok {
			return nil, problem{"refused", "UNSUPPORTED", "unknown case"}
		}
		comparison, err := conformance.Evaluate(c, in.Facts)
		if err != nil {
			return nil, err
		}
		return map[string]any{"result": comparison.Result}, nil
	}
	return nil, unsupported("unknown operation")
}

func main() {
	in := bufio.NewReader(os.Stdin)
	for {
		line, err := in.ReadBytes('\n')
		if len(line) > 0 {
			var q struct {
				ID    string   `json:"id"`
				Op    string   `json:"op"`
				Input wire.Raw `json:"input"`
			}
			out := answer{Status: "refused", Class: "MALFORMED", Reason: "request"}
			if json.Unmarshal(line, &q) == nil {
				if len(q.Input) == 0 {
					q.Input = wire.Raw("{}")
				}
				value, failure := do(q.Op, q.Input)
				out = answer{ID: q.ID, Status: "ok", Value: value}
				if p, bad := classed(failure).(problem); bad {
					out = answer{ID: q.ID, Status: p.status, Class: p.class, Reason: p.reason}
				}
			}
			b, _ := json.Marshal(out, json.Deterministic(true))
			fmt.Println(string(b))
		}
		if err != nil {
			return
		}
	}
}
