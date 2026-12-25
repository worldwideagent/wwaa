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
	"strconv"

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

type trustQuad struct {
	publicKey string
	issuer    string
	role      string
	audience  string
}

type capSet struct {
	all  bool
	caps map[string]bool
}

func trustAllowed(t trust) map[trustQuad]*capSet {
	out := make(map[trustQuad]*capSet)
	for _, e := range t {
		if e.Capabilities != nil && len(*e.Capabilities) == 0 {
			continue
		}
		for _, role := range e.Roles {
			for _, aud := range e.Audiences {
				q := trustQuad{
					publicKey: e.PublicKey,
					issuer:    e.Issuer,
					role:      role,
					audience:  aud,
				}
				cs := out[q]
				if cs == nil {
					cs = &capSet{}
					out[q] = cs
				}
				if e.Capabilities == nil {
					cs.all = true
					cs.caps = nil
					continue
				}
				if cs.all {
					continue
				}
				if cs.caps == nil {
					cs.caps = make(map[string]bool, len(*e.Capabilities))
				}
				for _, c := range *e.Capabilities {
					cs.caps[c] = true
				}
			}
		}
	}
	return out
}

func trustAcceptsMore(oldTrust, newTrust trust) bool {
	oldAllowed := trustAllowed(oldTrust)
	newAllowed := trustAllowed(newTrust)
	for q, newCaps := range newAllowed {
		oldCaps := oldAllowed[q]
		if oldCaps == nil {
			return true
		}
		if oldCaps.all {
			continue
		}
		if newCaps.all {
			return true
		}
		for c := range newCaps.caps {
			if !oldCaps.caps[c] {
				return true
			}
		}
	}
	return false
}

// Verify implements the examination authentication profile. Signature text is
// decoded here, never by the wire library.
func (t trust) Verify(k wire.Key, message []byte, signature string) error {
	if !isLowerHex(signature, ed25519.SignatureSize*2) {
		return wire.Err("BAD_SIGNATURE")
	}
	sig, err := hex.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return wire.Err("BAD_SIGNATURE")
	}
	for _, x := range t {
		if !isLowerHex(x.PublicKey, ed25519.PublicKeySize*2) {
			continue
		}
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

type examKeySeq struct {
	Issuer     string `json:"issuer"`
	Role       string `json:"role"`
	Capability string `json:"capability"`
	Audience   string `json:"audience"`
	Sequence   uint64 `json:"sequence"`
}

type examState struct {
	Records    []string     `json:"records"`
	Refused    bool         `json:"refused"`
	Dropped    []examKeySeq `json:"dropped"`
	Floors     []examKeySeq `json:"floors"`
	Unreadable bool         `json:"unreadable"`
}

func toExamState(s discovery.PortableState) examState {
	records := s.Records
	if records == nil {
		records = []string{}
	}
	dropped := make([]examKeySeq, 0, len(s.Statement.Dropped))
	for _, ks := range s.Statement.Dropped {
		dropped = append(dropped, examKeySeq{
			Issuer:     ks.Key.Issuer,
			Role:       ks.Key.Role,
			Capability: ks.Key.Capability,
			Audience:   ks.Key.Audience,
			Sequence:   ks.Sequence,
		})
	}
	floors := make([]examKeySeq, 0, len(s.Statement.Floors))
	for _, ks := range s.Statement.Floors {
		floors = append(floors, examKeySeq{
			Issuer:     ks.Key.Issuer,
			Role:       ks.Key.Role,
			Capability: ks.Key.Capability,
			Audience:   ks.Key.Audience,
			Sequence:   ks.Sequence,
		})
	}
	return examState{
		Records:    records,
		Refused:    s.Statement.RefusedKey,
		Dropped:    dropped,
		Floors:     floors,
		Unreadable: s.Statement.UnrecognizedRecord,
	}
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

func decodeJSONBool(raw wire.Raw) (bool, bool) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("true")) {
		return true, true
	}
	if bytes.Equal(trimmed, []byte("false")) {
		return false, true
	}
	return false, false
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validRole(s string) bool {
	return s == "service" || s == "adapter" || s == "settlement"
}

func decodeJSONUint(raw wire.Raw) (uint64, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > 1 && trimmed[0] == '0' {
		return 0, false
	}
	for _, c := range trimmed {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(string(trimmed), 10, 64)
	if err != nil || n > wire.Max {
		return 0, false
	}
	return n, true
}

func decodeJSONStringSlice(raw wire.Raw) ([]string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	var items []wire.Raw
	if json.Unmarshal(trimmed, &items) != nil {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := decodeJSONString(item)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func isJSONObject(raw wire.Raw) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

func decodeObject(raw wire.Raw) (map[string]wire.Raw, bool) {
	if !isJSONObject(raw) {
		return nil, false
	}
	var obj map[string]wire.Raw
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

func parseTrust(raw wire.Raw) (trust, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, wire.Err("SCHEMA")
	}
	var items []wire.Raw
	if json.Unmarshal(trimmed, &items) != nil {
		return nil, wire.Err("SCHEMA")
	}
	out := make(trust, 0, len(items))
	for _, item := range items {
		obj, ok := decodeObject(item)
		if !ok {
			return nil, wire.Err("SCHEMA")
		}
		for name := range obj {
			switch name {
			case "issuer", "public_key", "roles", "audiences", "capabilities":
			default:
				return nil, wire.Err("SCHEMA")
			}
		}
		issuer, ok1 := decodeJSONString(obj["issuer"])
		pubKey, ok2 := decodeJSONString(obj["public_key"])
		roles, ok3 := decodeJSONStringSlice(obj["roles"])
		audiences, ok4 := decodeJSONStringSlice(obj["audiences"])
		if !ok1 || !ok2 || !ok3 || !ok4 || !wire.IDs(issuer) || !isLowerHex(pubKey, ed25519.PublicKeySize*2) || !wire.IDs(audiences...) {
			return nil, wire.Err("SCHEMA")
		}
		for _, role := range roles {
			if !validRole(role) {
				return nil, wire.Err("SCHEMA")
			}
		}
		var caps *[]string
		if rawCaps, present := obj["capabilities"]; present {
			c, ok := decodeJSONStringSlice(rawCaps)
			if !ok || !wire.IDs(c...) {
				return nil, wire.Err("SCHEMA")
			}
			caps = &c
		}
		out = append(out, trusted{
			Issuer:       issuer,
			PublicKey:    pubKey,
			Roles:        roles,
			Audiences:    audiences,
			Capabilities: caps,
		})
	}
	return out, nil
}

func parseExamKeySeqs(raw wire.Raw) ([]discovery.KeySequence, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, wire.Err("SCHEMA")
	}
	var items []wire.Raw
	if json.Unmarshal(trimmed, &items) != nil {
		return nil, wire.Err("SCHEMA")
	}
	out := make([]discovery.KeySequence, 0, len(items))
	for _, item := range items {
		obj, ok := decodeObject(item)
		if !ok || len(obj) != 5 {
			return nil, wire.Err("SCHEMA")
		}
		issuer, ok1 := decodeJSONString(obj["issuer"])
		role, ok2 := decodeJSONString(obj["role"])
		capability, ok3 := decodeJSONString(obj["capability"])
		audience, ok4 := decodeJSONString(obj["audience"])
		seq, ok5 := decodeJSONUint(obj["sequence"])
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
			return nil, wire.Err("SCHEMA")
		}
		k := wire.Key{Issuer: issuer, Role: role, Capability: capability, Audience: audience}
		if !k.Valid() || seq == 0 || seq > wire.Max {
			return nil, wire.Err("SCHEMA")
		}
		out = append(out, discovery.KeySequence{Key: k, Sequence: seq})
	}
	return out, nil
}

func parseExamState(raw wire.Raw) (discovery.PortableState, error) {
	obj, ok := decodeObject(raw)
	if !ok || len(obj) != 5 {
		return discovery.PortableState{}, wire.Err("SCHEMA")
	}
	records, ok1 := decodeJSONStringSlice(obj["records"])
	refused, ok2 := decodeJSONBool(obj["refused"])
	droppedRaw, hasDropped := obj["dropped"]
	floorsRaw, hasFloors := obj["floors"]
	unreadable, ok5 := decodeJSONBool(obj["unreadable"])
	if !ok1 || !ok2 || !hasDropped || !hasFloors || !ok5 {
		return discovery.PortableState{}, wire.Err("SCHEMA")
	}
	dropped, err := parseExamKeySeqs(droppedRaw)
	if err != nil {
		return discovery.PortableState{}, err
	}
	floors, err := parseExamKeySeqs(floorsRaw)
	if err != nil {
		return discovery.PortableState{}, err
	}
	return discovery.PortableState{
		Records: records,
		Statement: discovery.Statement{
			RefusedKey:         refused,
			Dropped:            dropped,
			Floors:             floors,
			UnrecognizedRecord: unreadable,
		},
	}, nil
}

func parseExamSteps(raw wire.Raw, initial trust) ([]discovery.Step, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, wire.Err("SCHEMA")
	}
	var items []wire.Raw
	if json.Unmarshal(trimmed, &items) != nil {
		return nil, wire.Err("SCHEMA")
	}
	out := make([]discovery.Step, 0, len(items))
	curTrust := initial
	for i, item := range items {
		obj, ok := decodeObject(item)
		if !ok {
			return nil, wire.Err("SCHEMA")
		}
		switch len(obj) {
		case 2:
			ing, ok1 := decodeJSONString(obj["ingest"])
			src, ok2 := decodeJSONString(obj["source"])
			if !ok1 || !ok2 || !wire.IDs(src) {
				return nil, wire.Err("SCHEMA")
			}
			out = append(out, discovery.Step{Ingest: &ing, Source: src})
		case 1:
			if v, present := obj["restart"]; present {
				b, ok := decodeJSONBool(v)
				if !ok || !b {
					return nil, wire.Err("SCHEMA")
				}
				out = append(out, discovery.Step{Restart: true})
			} else if v, present := obj["now"]; present {
				n, ok := decodeJSONUint(v)
				if !ok {
					return nil, wire.Err("SCHEMA")
				}
				out = append(out, discovery.Step{Now: &n})
			} else if v, present := obj["trust"]; present {
				tr, err := parseTrust(v)
				if err != nil {
					return nil, err
				}
				widened := trustAcceptsMore(curTrust, tr)
				curTrust = tr
				out = append(out, discovery.ReplaceAuth(tr, widened))
			} else if v, present := obj["handover"]; present {
				if i != 0 {
					return nil, wire.Err("SCHEMA")
				}
				st, err := parseExamState(v)
				if err != nil {
					return nil, err
				}
				out = append(out, discovery.Step{Handover: &st})
			} else if v, present := obj["all_sources"]; present {
				recs, ok := decodeJSONStringSlice(v)
				if !ok {
					return nil, wire.Err("SCHEMA")
				}
				out = append(out, discovery.Step{AllSources: &recs})
			} else {
				return nil, wire.Err("SCHEMA")
			}
		default:
			return nil, wire.Err("SCHEMA")
		}
	}
	return out, nil
}

func caseSlug(raw wire.Raw) (string, bool) {
	top, ok := decodeObject(raw)
	if !ok {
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
	if op == "evidence.assess" {
		return evidence.Assess(raw)
	}
	if op == "case.evaluate" {
		top, ok := decodeObject(raw)
		if !ok {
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

	var top map[string]wire.Raw
	if wire.Decode(raw, &top) != nil || top == nil {
		return nil, wire.Err("SCHEMA")
	}

	switch op {
	case "directory.run", "directory.export":
		wantMembers := 3
		if op == "directory.run" {
			wantMembers = 4
		}
		if len(top) != wantMembers {
			return nil, wire.Err("SCHEMA")
		}
		nowVal, okNow := decodeJSONUint(top["now"])
		trustRaw, hasTrust := top["trust"]
		stepsRaw, hasSteps := top["steps"]
		if !okNow || !hasTrust || !hasSteps {
			return nil, wire.Err("SCHEMA")
		}
		tr, err := parseTrust(trustRaw)
		if err != nil {
			return nil, err
		}
		steps, err := parseExamSteps(stepsRaw, tr)
		if err != nil {
			return nil, err
		}
		if op == "directory.export" {
			state, err := discovery.ExportState(nowVal, steps, tr)
			if err != nil {
				return nil, err
			}
			return toExamState(state), nil
		}
		queryRaw, hasQuery := top["query"]
		if !hasQuery {
			return nil, wire.Err("SCHEMA")
		}
		return discovery.Resolve(nowVal, steps, queryRaw, tr)

	case "canonical":
		if len(top) != 1 {
			return nil, wire.Err("SCHEMA")
		}
		rawText, ok := decodeJSONString(top["raw"])
		if !ok {
			return nil, wire.Err("SCHEMA")
		}
		b, err := wire.Canonical([]byte(rawText))
		return map[string]any{"bytes": hex.EncodeToString(b)}, err

	case "offer.check", "offer.signing_input":
		if len(top) != 1 {
			return nil, wire.Err("SCHEMA")
		}
		rawText, ok := decodeJSONString(top["raw"])
		if !ok {
			return nil, wire.Err("SCHEMA")
		}
		r, err := wire.ParseBody([]byte(rawText))
		if err != nil {
			return nil, err
		}
		if op == "offer.check" {
			return body(r), nil
		}
		return map[string]any{"bytes": hex.EncodeToString(r.Message())}, nil

	case "offer.sign":
		if len(top) != 2 {
			return nil, wire.Err("SCHEMA")
		}
		rawText, ok1 := decodeJSONString(top["raw"])
		secretKey, ok2 := decodeJSONString(top["secret_key"])
		if !ok1 || !ok2 || !isLowerHex(secretKey, ed25519.SeedSize*2) {
			return nil, wire.Err("SCHEMA")
		}
		seed, err := hex.DecodeString(secretKey)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, wire.Err("SEED")
		}
		r, err := wire.ParseBody([]byte(rawText))
		if err != nil {
			return nil, err
		}
		var b any = wire.Withdrawal{Header: r.Header, Withdrawn: true}
		if r.Offer != nil {
			b = *r.Offer
		}
		signed, err := wire.Sign(b, hexSeed(seed))
		return map[string]any{"record": string(signed)}, err

	case "offer.verify":
		if len(top) != 2 {
			return nil, wire.Err("SCHEMA")
		}
		recText, ok1 := decodeJSONString(top["record"])
		trustRaw, ok2 := top["trust"]
		if !ok1 || !ok2 {
			return nil, wire.Err("SCHEMA")
		}
		tr, err := parseTrust(trustRaw)
		if err != nil {
			return nil, err
		}
		r, err := wire.Authenticate([]byte(recText), tr)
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
	badID := true
	if idRaw, ok := top["id"]; ok {
		if s, ok := decodeJSONString(idRaw); ok {
			id = s
			badID = false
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
	if op == "case.evaluate" {
		if slug, ok := caseSlug(top["input"]); ok && !knownCase(slug) {
			return answer{ID: id, Status: "refused", Class: "UNSUPPORTED", Reason: "UNSUPPORTED_CASE"}
		}
	}
	if badID {
		return answer{ID: "", Status: "refused", Class: "MALFORMED", Reason: "request"}
	}
	for name := range top {
		if name != "id" && name != "op" && name != "input" {
			return answer{ID: id, Status: "refused", Class: "MALFORMED", Reason: "request"}
		}
	}
	if op == "capabilities" {
		return answer{ID: id, Status: "ok", Value: capabilities()}
	}
	inputRaw, hasInput := top["input"]
	if !hasInput {
		return answer{ID: id, Status: "refused", Class: "MALFORMED", Reason: "request"}
	}
	value, failure := do(op, inputRaw)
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
