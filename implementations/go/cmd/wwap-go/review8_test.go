package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"github.com/worldwideagent/wwaa/implementations/go/discovery"
	"github.com/worldwideagent/wwaa/implementations/go/evidence"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestDiscoverDetectsOfflinePinChanges(t *testing.T) {
	s1 := makeCLISeed(81)
	s2 := makeCLISeed(82)
	pub1 := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(s1)[32:])
	pub2 := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(s2)[32:])
	scope := evidence.Scope{Observer: "obs", Domain: "d", Policy: "p", Cohort: "c", Use: "u", Audience: "demo"}

	o1 := wire.Offer{
		Header: wire.Header{
			Key:      wire.Key{Issuer: "demo:svc", Role: "service", Capability: "cap-1", Audience: "demo"},
			Profile:  wire.Profile,
			Sequence: 1,
		},
		Release: "v1", Expires: 2500000000, Transport: "HTTPS", Endpoint: "https://svc.example/api",
		Terms: "t", Proof: "p", Effect: "observe", Rails: []wire.Rail{},
	}
	rec1, err := wire.Sign(o1, s1)
	if err != nil {
		t.Fatal(err)
	}
	sub1, err := evidence.Bind(o1, wire.Tuple{}, "ctrl")
	if err != nil {
		t.Fatal(err)
	}

	makeReq := func(pins wire.Pins) discovery.Request {
		return discovery.Request{
			Need: discovery.Need{
				Scope: scope, Principal: "pr", Authority: "auth",
				Service:    discovery.Criteria{Capability: "cap-1", Release: "v1", Terms: "t", Proof: "p", Effect: "observe", Transport: "HTTPS"},
				Adapter:    []discovery.Criteria{},
				Settlement: []discovery.Criteria{},
				Rails:      []wire.Rail{},
				AllowFree:  true, Trial: true, MaxExposure: 0,
			},
			Pins: pins,
			Approvals: []discovery.Approval{{
				Subject: sub1, Scope: scope, Principal: "pr", Authority: "auth",
				Mapping: "m", Exposure: 0, Until: 2600000000,
			}},
			Histories: []evidence.History{},
		}
	}

	pin1 := wire.Pin{
		Key: o1.Key, Public: pub1, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: o1.Endpoint, Control: "ctrl", Active: true,
	}
	pinOther := wire.Pin{
		Key:    wire.Key{Issuer: "demo:other", Role: "service", Capability: "cap-2", Audience: "demo"},
		Public: pub2, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: "https://other.example/api", Control: "ctrl2", Active: true,
	}

	hasIncomplete := func(issues []discovery.Issue) bool {
		return slices.Contains(issues, discovery.Issue{Ref: "predecessor", Reason: "INCOMPLETE"})
	}
	stateRefused := func(t *testing.T, statePath string, pins wire.Pins) bool {
		t.Helper()
		b, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		j, err := discovery.Restore(b, pins)
		if err != nil {
			t.Fatal(err)
		}
		return j.Statement().RefusedKey
	}

	t.Run("same reordered split or narrowed pins open no gap", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		manPath := filepath.Join(dir, "man.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})

		reqInit := filepath.Join(dir, "req1.json")
		writeJSONFile(t, reqInit, makeReq(wire.Pins{pin1, pinOther}))
		v, err := run([]string{"discover", "--init", reqInit, statePath, manPath})
		if err != nil {
			t.Fatal(err)
		}
		if hasIncomplete(v.(response).Cache.Issues) || stateRefused(t, statePath, wire.Pins{pin1, pinOther}) {
			t.Fatalf("init opened unexpected gap: %#v", v)
		}

		// Reorder + split pin1 [1..10] into [1..5] and [6..10] + remove pinOther -> no gap.
		p1a := pin1
		p1a.Last = 5
		p1b := pin1
		p1b.First = 6
		reqNarrow := filepath.Join(dir, "req2.json")
		narrowPins := wire.Pins{p1b, p1a}
		writeJSONFile(t, reqNarrow, makeReq(narrowPins))
		v2, err := run([]string{"discover", reqNarrow, statePath})
		if err != nil {
			t.Fatal(err)
		}
		resp2 := v2.(response)
		if hasIncomplete(resp2.Cache.Issues) || hasIncomplete(resp2.Selection.Issues) || stateRefused(t, statePath, narrowPins) {
			t.Fatalf("split/narrow pins wrongly opened gap: %#v", resp2)
		}
	})

	wideningCases := []struct {
		name  string
		init  wire.Pins
		after wire.Pins
	}{
		{
			name:  "new pin added while not running",
			init:  wire.Pins{pin1},
			after: wire.Pins{pin1, pinOther},
		},
		{
			name: "sequence range widened while not running",
			init: wire.Pins{pin1},
			after: func() wire.Pins {
				p := pin1
				p.Last = 20
				return wire.Pins{p}
			}(),
		},
		{
			name: "public key changed while not running",
			init: wire.Pins{pin1},
			after: func() wire.Pins {
				p := pin1
				p.Public = pub2
				return wire.Pins{p}
			}(),
		},
		{
			name: "removing overlapping pin unblocks ambiguous sequence range",
			init: func() wire.Pins {
				conflict := pin1
				conflict.Public = pub2
				return wire.Pins{pin1, conflict}
			}(),
			after: wire.Pins{pin1},
		},
	}

	for _, tc := range wideningCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "state.json")
			manPath := filepath.Join(dir, "man.json")
			writeJSONFile(t, manPath, []wire.Raw{rec1})

			req1 := filepath.Join(dir, "req1.json")
			req2 := filepath.Join(dir, "req2.json")
			writeJSONFile(t, req1, makeReq(tc.init))
			writeJSONFile(t, req2, makeReq(tc.after))

			// Init may return NO_MATCH (e.g., ambiguous init pins) or nil; either way state is saved.
			if _, err := run([]string{"discover", "--init", req1, statePath, manPath}); err != nil && err.Error() != "NO_MATCH" && err.Error() != "UNRESOLVED" {
				t.Fatalf("init failed unexpectedly: %v", err)
			}

			v2, err := run([]string{"discover", req2, statePath})
			if err != nil && err.Error() != "NO_MATCH" {
				t.Fatalf("second run failed unexpectedly: %v", err)
			}
			resp2 := v2.(response)
			if !hasIncomplete(resp2.Cache.Issues) || !hasIncomplete(resp2.Selection.Issues) {
				t.Fatalf("%s: expected INCOMPLETE issue, got cache=%#v sel=%#v", tc.name, resp2.Cache.Issues, resp2.Selection.Issues)
			}
			if !stateRefused(t, statePath, tc.after) {
				t.Fatalf("%s: saved state did not persist refused_key=true", tc.name)
			}
		})
	}

	t.Run("retire then reaccept between runs opens gap", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		manPath := filepath.Join(dir, "man.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})

		reqBoth := filepath.Join(dir, "both.json")
		reqOnly1 := filepath.Join(dir, "only1.json")
		writeJSONFile(t, reqBoth, makeReq(wire.Pins{pin1, pinOther}))
		writeJSONFile(t, reqOnly1, makeReq(wire.Pins{pin1}))

		if _, err := run([]string{"discover", "--init", reqBoth, statePath, manPath}); err != nil {
			t.Fatal(err)
		}
		vRetire, err := run([]string{"discover", reqOnly1, statePath})
		if err != nil {
			t.Fatal(err)
		}
		if hasIncomplete(vRetire.(response).Cache.Issues) || stateRefused(t, statePath, wire.Pins{pin1}) {
			t.Fatalf("retiring pinOther wrongly opened gap: %#v", vRetire)
		}
		vReaccept, err := run([]string{"discover", reqBoth, statePath})
		if err != nil {
			t.Fatal(err)
		}
		if !hasIncomplete(vReaccept.(response).Cache.Issues) || !stateRefused(t, statePath, wire.Pins{pin1, pinOther}) {
			t.Fatalf("reaccepting pinOther did not open gap: %#v", vReaccept)
		}
	})

	t.Run("older saved state without pins sidecar fails closed", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		var j discovery.Journal
		if err := j.Add(wire.Pins{pin1}, "origin", 1, rec1); err != nil {
			t.Fatal(err)
		}
		saved, err := j.Save()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, saved, 0600); err != nil {
			t.Fatal(err)
		}
		reqPath := filepath.Join(dir, "req.json")
		writeJSONFile(t, reqPath, makeReq(wire.Pins{pin1}))

		v, err := run([]string{"discover", reqPath, statePath})
		if err != nil {
			t.Fatal(err)
		}
		if !hasIncomplete(v.(response).Cache.Issues) || !stateRefused(t, statePath, wire.Pins{pin1}) {
			t.Fatalf("missing pins sidecar did not fail closed: %#v", v)
		}
	})
}

func TestDiscoverAllSources(t *testing.T) {
	s1 := makeCLISeed(91)
	s2 := makeCLISeed(92)
	s3 := makeCLISeed(93)
	pub1 := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(s1)[32:])
	pub2 := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(s2)[32:])
	pub3 := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(s3)[32:])
	scope := evidence.Scope{Observer: "obs", Domain: "d", Policy: "p", Cohort: "c", Use: "u", Audience: "demo"}

	o1 := wire.Offer{
		Header: wire.Header{
			Key:      wire.Key{Issuer: "demo:svc", Role: "service", Capability: "cap-1", Audience: "demo"},
			Profile:  wire.Profile,
			Sequence: 1,
		},
		Release: "v1", Expires: 2500000000, Transport: "HTTPS", Endpoint: "https://svc.example/api",
		Terms: "t", Proof: "p", Effect: "observe", Rails: []wire.Rail{},
	}
	rec1, err := wire.Sign(o1, s1)
	if err != nil {
		t.Fatal(err)
	}
	o1Seq2 := o1
	o1Seq2.Sequence = 2
	rec1Seq2, err := wire.Sign(o1Seq2, s1)
	if err != nil {
		t.Fatal(err)
	}
	w1Seq2 := wire.Withdrawal{Header: o1.Header, Withdrawn: true}
	w1Seq2.Sequence = 2
	recW1ByS2, err := wire.Sign(w1Seq2, s2)
	if err != nil {
		t.Fatal(err)
	}

	oOther := o1
	oOther.Key = wire.Key{Issuer: "demo:other", Role: "service", Capability: "cap-2", Audience: "demo"}
	oOther.Endpoint = "https://other.example/api"
	wOther := wire.Withdrawal{Header: oOther.Header, Withdrawn: true}
	wOther.Sequence = 1
	recWOther, err := wire.Sign(wOther, s1)
	if err != nil {
		t.Fatal(err)
	}

	oUnknown := o1
	oUnknown.Key = wire.Key{Issuer: "demo:untrusted", Role: "service", Capability: "cap-3", Audience: "demo"}
	oUnknown.Endpoint = "https://untrusted.example/api"
	recUntrusted, err := wire.Sign(oUnknown, s3)
	if err != nil {
		t.Fatal(err)
	}

	sub1, err := evidence.Bind(o1, wire.Tuple{}, "ctrl")
	if err != nil {
		t.Fatal(err)
	}
	makeReq := func(pins wire.Pins) discovery.Request {
		return discovery.Request{
			Need: discovery.Need{
				Scope: scope, Principal: "pr", Authority: "auth",
				Service:    discovery.Criteria{Capability: "cap-1", Release: "v1", Terms: "t", Proof: "p", Effect: "observe", Transport: "HTTPS"},
				Adapter:    []discovery.Criteria{},
				Settlement: []discovery.Criteria{},
				Rails:      []wire.Rail{},
				AllowFree:  true, Trial: true, MaxExposure: 0,
			},
			Pins: pins,
			Approvals: []discovery.Approval{{
				Subject: sub1, Scope: scope, Principal: "pr", Authority: "auth",
				Mapping: "m", Exposure: 0, Until: 2600000000,
			}},
			Histories: []evidence.History{},
		}
	}

	pin1 := wire.Pin{
		Key: o1.Key, Public: pub1, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: o1.Endpoint, Control: "ctrl", Active: true,
	}
	pinOther := wire.Pin{
		Key: oOther.Key, Public: pub1, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: oOther.Endpoint, Control: "ctrl2", Active: true,
	}
	pinExtra := wire.Pin{
		Key:    wire.Key{Issuer: "demo:extra", Role: "service", Capability: "cap-x", Audience: "demo"},
		Public: pub2, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: "https://extra.example/api", Control: "ctrl3", Active: true,
	}
	pin1Seq1 := pin1
	pin1Seq1.Last = 1
	pin1Seq2ByS2 := pin1
	pin1Seq2ByS2.Public = pub2
	pin1Seq2ByS2.First = 2
	pin1Seq2ByS2.Last = 10

	hasPredecessorIncomplete := func(issues []discovery.Issue) bool {
		return slices.Contains(issues, discovery.Issue{Ref: "predecessor", Reason: "INCOMPLETE"})
	}
	stateStatement := func(t *testing.T, statePath string, pins wire.Pins) discovery.Statement {
		t.Helper()
		b, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		j, err := discovery.Restore(b, pins)
		if err != nil {
			t.Fatal(err)
		}
		return j.Statement()
	}

	// Helper to set up a saved state with an open row-1 gap (from offline key widening)
	// and a previously recorded withdrawal that must not be forgotten.
	setupOpenGap := func(t *testing.T) (dir, reqBoth, statePath, manPath string) {
		t.Helper()
		dir = t.TempDir()
		statePath = filepath.Join(dir, "state.json")
		manInit := filepath.Join(dir, "man-init.json")
		manPath = filepath.Join(dir, "man.json")
		reqInit := filepath.Join(dir, "req-init.json")
		reqBoth = filepath.Join(dir, "req-both.json")
		writeJSONFile(t, manInit, []wire.Raw{rec1, recWOther})
		writeJSONFile(t, manPath, []wire.Raw{rec1})
		writeJSONFile(t, reqInit, makeReq(wire.Pins{pin1, pinOther}))
		writeJSONFile(t, reqBoth, makeReq(wire.Pins{pin1, pinOther, pinExtra}))

		if _, err := run([]string{"discover", "--init", reqInit, statePath, manInit}); err != nil {
			t.Fatalf("init failed: %v", err)
		}
		v, err := run([]string{"discover", reqBoth, statePath})
		if err != nil {
			t.Fatalf("widen run failed: %v", err)
		}
		if !hasPredecessorIncomplete(v.(response).Cache.Issues) || !stateStatement(t, statePath, wire.Pins{pin1, pinOther, pinExtra}).RefusedKey {
			t.Fatalf("setup did not open gap: %#v", v)
		}
		return dir, reqBoth, statePath, manPath
	}

	t.Run("all-sources with no source at all is refused", func(t *testing.T) {
		dir, reqBoth, statePath, manPath := setupOpenGap(t)
		for _, argv := range [][]string{
			{"discover", "--all-sources", reqBoth, statePath},
			{"discover", "--init", "--all-sources", reqBoth, filepath.Join(dir, "new1.json")},
			{"discover", "--all-sources", "--init", reqBoth, filepath.Join(dir, "new2.json")},
			{"discover", "--all-sources", "--all-sources", reqBoth, statePath, manPath},
			{"discover", "--init", "--init", reqBoth, filepath.Join(dir, "new3.json"), manPath},
		} {
			if _, err := run(argv); err == nil || err.Error() != "USAGE" {
				t.Fatalf("argv %v: got %v, want USAGE", argv, err)
			}
		}
		if !stateStatement(t, statePath, wire.Pins{pin1, pinOther, pinExtra}).RefusedKey {
			t.Fatal("refused --all-sources call unexpectedly modified saved state")
		}
		// Both flag orders with a source succeed on --init.
		if _, err := run([]string{"discover", "--init", "--all-sources", reqBoth, filepath.Join(dir, "ok1.json"), manPath}); err != nil {
			t.Fatalf("--init --all-sources with source failed: %v", err)
		}
		if _, err := run([]string{"discover", "--all-sources", "--init", reqBoth, filepath.Join(dir, "ok2.json"), manPath}); err != nil {
			t.Fatalf("--all-sources --init with source failed: %v", err)
		}
	})

	t.Run("without all-sources reading every source ends nothing; with all-sources it ends gap and keeps withdrawals", func(t *testing.T) {
		dir, reqBoth, statePath, manPath := setupOpenGap(t)
		emptyManifest := filepath.Join(dir, "empty-manifest.json")
		if err := os.WriteFile(emptyManifest, []byte(`{"issuer":"demo:mirror","profiles":["WWAP-SERVICE/0.1"]}`), 0600); err != nil {
			t.Fatal(err)
		}
		pinsBoth := wire.Pins{pin1, pinOther, pinExtra}

		// Reading all sources WITHOUT --all-sources must NOT end the gap.
		vNoOpt, err := run([]string{"discover", reqBoth, statePath, manPath, emptyManifest})
		if err != nil {
			t.Fatalf("discover without --all-sources failed: %v", err)
		}
		respNoOpt := vNoOpt.(response)
		if !hasPredecessorIncomplete(respNoOpt.Cache.Issues) || !hasPredecessorIncomplete(respNoOpt.Selection.Issues) {
			t.Fatalf("without --all-sources, gap wrongly ended: %#v", respNoOpt)
		}
		if !stateStatement(t, statePath, pinsBoth).RefusedKey {
			t.Fatal("without --all-sources, saved state cleared refused_key")
		}

		// Reading all sources WITH --all-sources ends the gap and preserves the prior withdrawal.
		vAll, err := run([]string{"discover", "--all-sources", reqBoth, statePath, manPath, emptyManifest})
		if err != nil {
			t.Fatalf("discover --all-sources failed: %v", err)
		}
		respAll := vAll.(response)
		if hasPredecessorIncomplete(respAll.Cache.Issues) || hasPredecessorIncomplete(respAll.Selection.Issues) {
			t.Fatalf("--all-sources did not end gap: cache=%#v sel=%#v", respAll.Cache.Issues, respAll.Selection.Issues)
		}
		if stateStatement(t, statePath, pinsBoth).RefusedKey {
			t.Fatal("--all-sources did not clear refused_key in saved state")
		}
		if len(respAll.Selection.Alternatives) != 1 {
			t.Fatalf("expected 1 alternative after --all-sources, got %#v", respAll.Selection.Alternatives)
		}
		if !slices.ContainsFunc(respAll.Cache.Issues, func(i discovery.Issue) bool { return i.Reason == "WITHDRAWN" }) {
			t.Fatalf("--all-sources forgot previously seen withdrawal: %#v", respAll.Cache.Issues)
		}
	})

	t.Run("unreachable source prevents gap from ending", func(t *testing.T) {
		dir, reqBoth, statePath, manPath := setupOpenGap(t)
		missing := filepath.Join(dir, "missing.json")
		v, err := run([]string{"discover", "--all-sources", reqBoth, statePath, manPath, missing})
		if err == nil || err.Error() != "UNRESOLVED" {
			t.Fatalf("unreachable source: got %v, want UNRESOLVED", err)
		}
		resp := v.(response)
		if len(resp.Coverage) != 2 || resp.Coverage[1].Status != "unreachable" {
			t.Fatalf("unexpected coverage: %#v", resp.Coverage)
		}
		if !hasPredecessorIncomplete(resp.Cache.Issues) || !stateStatement(t, statePath, wire.Pins{pin1, pinOther, pinExtra}).RefusedKey {
			t.Fatalf("unreachable source wrongly ended gap: %#v", resp.Cache.Issues)
		}
	})

	t.Run("cut off or unsearched source prevents gap from ending", func(t *testing.T) {
		t.Run("over byte budget", func(t *testing.T) {
			dir, reqBoth, statePath, manPath := setupOpenGap(t)
			bigPath := filepath.Join(dir, "big.json")
			if err := os.WriteFile(bigPath, make([]byte, budget+1), 0600); err != nil {
				t.Fatal(err)
			}
			v, err := run([]string{"discover", "--all-sources", reqBoth, statePath, manPath, bigPath})
			if err == nil || err.Error() != "UNRESOLVED" {
				t.Fatalf("over-budget source: got %v, want UNRESOLVED", err)
			}
			resp := v.(response)
			if len(resp.Coverage) != 2 || resp.Coverage[1].Status != "incomplete" {
				t.Fatalf("unexpected coverage: %#v", resp.Coverage)
			}
			if !hasPredecessorIncomplete(resp.Cache.Issues) || !stateStatement(t, statePath, wire.Pins{pin1, pinOther, pinExtra}).RefusedKey {
				t.Fatalf("cut-off source wrongly ended gap: %#v", resp.Cache.Issues)
			}
		})

		t.Run("budget exhausted leaves later source unsearched", func(t *testing.T) {
			dir, reqBoth, statePath, manPath := setupOpenGap(t)
			fullPath := filepath.Join(dir, "exact-budget.json")
			// Valid JSON array padded with trailing spaces to exactly budget bytes.
			full := append([]byte("[]"), bytes.Repeat([]byte(" "), budget-2)...)
			if err := os.WriteFile(fullPath, full, 0600); err != nil {
				t.Fatal(err)
			}
			v, err := run([]string{"discover", "--all-sources", reqBoth, statePath, fullPath, manPath})
			if err == nil || err.Error() != "UNRESOLVED" {
				t.Fatalf("exhausted budget: got %v, want UNRESOLVED", err)
			}
			resp := v.(response)
			if len(resp.Coverage) != 2 || resp.Coverage[0].Status != "searched" || resp.Coverage[1].Status != "unsearched" {
				t.Fatalf("unexpected coverage: %#v", resp.Coverage)
			}
			if !hasPredecessorIncomplete(resp.Cache.Issues) || !stateStatement(t, statePath, wire.Pins{pin1, pinOther, pinExtra}).RefusedKey {
				t.Fatalf("unsearched second source wrongly ended gap: %#v", resp.Cache.Issues)
			}
		})

		t.Run("http response cut off mid-body", func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Skip("listening refused: " + err.Error())
			}
			addr := l.Addr().String()
			l.Close()
			d, err := net.DialTimeout("tcp", addr, time.Second)
			if d != nil {
				d.Close()
			}
			if err != nil && (errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)) {
				t.Skip("connecting refused: " + err.Error())
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", "1000")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"service_catalog":[]}`))
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
					}
				}
			}))
			defer srv.Close()

			_, reqBoth, statePath, manPath := setupOpenGap(t)
			v, err := run([]string{"discover", "--all-sources", reqBoth, statePath, manPath, srv.URL + "/wwap/manifest"})
			if err == nil || err.Error() != "UNRESOLVED" {
				t.Fatalf("cut-off http source: got %v, want UNRESOLVED", err)
			}
			resp := v.(response)
			if len(resp.Coverage) != 2 || resp.Coverage[1].Status != "incomplete" {
				t.Fatalf("unexpected coverage: %#v", resp.Coverage)
			}
			if !hasPredecessorIncomplete(resp.Cache.Issues) || !stateStatement(t, statePath, wire.Pins{pin1, pinOther, pinExtra}).RefusedKey {
				t.Fatalf("cut-off http source wrongly ended gap: %#v", resp.Cache.Issues)
			}
		})
	})

	t.Run("invalid manifest prevents gap from ending", func(t *testing.T) {
		badManifests := map[string]string{
			"broken json":   `{broken`,
			"null":          `null`,
			"duplicate key": `{"a":1,"a":2,"service_catalog":[]}`,
			"null catalog":  `{"service_catalog":null}`,
		}
		for name, content := range badManifests {
			t.Run(name, func(t *testing.T) {
				dir, reqBoth, statePath, manPath := setupOpenGap(t)
				badPath := filepath.Join(dir, "bad.json")
				if err := os.WriteFile(badPath, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
				v, err := run([]string{"discover", "--all-sources", reqBoth, statePath, manPath, badPath})
				if err == nil || err.Error() != "UNRESOLVED" {
					t.Fatalf("%s: got %v, want UNRESOLVED", name, err)
				}
				resp := v.(response)
				if len(resp.Coverage) != 2 || resp.Coverage[1].Status != "incomplete" {
					t.Fatalf("%s: unexpected coverage: %#v", name, resp.Coverage)
				}
				if !hasPredecessorIncomplete(resp.Cache.Issues) || !stateStatement(t, statePath, wire.Pins{pin1, pinOther, pinExtra}).RefusedKey {
					t.Fatalf("%s: invalid manifest wrongly ended gap: %#v", name, resp.Cache.Issues)
				}
			})
		}
	})

	t.Run("refused record in a valid manifest counts as read and ends gap", func(t *testing.T) {
		t.Run("unauthentic record", func(t *testing.T) {
			dir, reqBoth, statePath, _ := setupOpenGap(t)
			manWithRefused := filepath.Join(dir, "refused.json")
			writeJSONFile(t, manWithRefused, []wire.Raw{rec1, recUntrusted})

			v, err := run([]string{"discover", "--all-sources", reqBoth, statePath, manWithRefused})
			if err == nil || err.Error() != "UNRESOLVED" {
				t.Fatalf("manifest with unauthentic record: got %v, want UNRESOLVED", err)
			}
			resp := v.(response)
			if len(resp.Coverage) != 1 || resp.Coverage[0].Status != "searched" || !slices.Contains(resp.Coverage[0].Issues, "NO_AUTHORITY") {
				t.Fatalf("unexpected coverage: %#v", resp.Coverage)
			}
			if hasPredecessorIncomplete(resp.Cache.Issues) || stateStatement(t, statePath, wire.Pins{pin1, pinOther, pinExtra}).RefusedKey {
				t.Fatalf("unauthentic record wrongly prevented gap from ending: %#v", resp.Cache.Issues)
			}
			// Subsequent cache lookup is clean and complete.
			vNext, err := run([]string{"discover", reqBoth, statePath})
			if err != nil {
				t.Fatalf("subsequent lookup failed: %v", err)
			}
			if hasPredecessorIncomplete(vNext.(response).Cache.Issues) || hasPredecessorIncomplete(vNext.(response).Selection.Issues) {
				t.Fatalf("gap remained after complete reading with refused record: %#v", vNext)
			}
		})

		t.Run("malformed record", func(t *testing.T) {
			dir, reqBoth, statePath, _ := setupOpenGap(t)
			manWithBadRec := filepath.Join(dir, "bad-rec.json")
			writeJSONFile(t, manWithBadRec, []wire.Raw{rec1, wire.Raw(`{"profile":"WWAP-SERVICE/0.1"}`)})

			v, err := run([]string{"discover", "--all-sources", reqBoth, statePath, manWithBadRec})
			if err == nil || err.Error() != "UNRESOLVED" {
				t.Fatalf("manifest with malformed record: got %v, want UNRESOLVED", err)
			}
			resp := v.(response)
			if len(resp.Coverage) != 1 || resp.Coverage[0].Status != "searched" || len(resp.Coverage[0].Issues) == 0 {
				t.Fatalf("unexpected coverage: %#v", resp.Coverage)
			}
			if hasPredecessorIncomplete(resp.Cache.Issues) || stateStatement(t, statePath, wire.Pins{pin1, pinOther, pinExtra}).RefusedKey {
				t.Fatalf("malformed record wrongly prevented gap from ending: %#v", resp.Cache.Issues)
			}
		})

		t.Run("stale sequence record", func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "state.json")
			manSeq2 := filepath.Join(dir, "seq2.json")
			manSeq1 := filepath.Join(dir, "seq1.json")
			reqInit := filepath.Join(dir, "req1.json")
			reqBoth := filepath.Join(dir, "req2.json")
			writeJSONFile(t, manSeq2, []wire.Raw{rec1Seq2})
			writeJSONFile(t, manSeq1, []wire.Raw{rec1})
			writeJSONFile(t, reqInit, makeReq(wire.Pins{pin1}))
			writeJSONFile(t, reqBoth, makeReq(wire.Pins{pin1, pinExtra}))

			if _, err := run([]string{"discover", "--init", reqInit, statePath, manSeq2}); err != nil {
				t.Fatal(err)
			}
			if _, err := run([]string{"discover", reqBoth, statePath}); err != nil {
				t.Fatal(err)
			}
			v, err := run([]string{"discover", "--all-sources", reqBoth, statePath, manSeq1})
			if err != nil {
				t.Fatalf("stale record in --all-sources failed: %v", err)
			}
			resp := v.(response)
			if !slices.Contains(resp.Coverage[0].Issues, "STALE_SEQUENCE") {
				t.Fatalf("expected STALE_SEQUENCE issue, got %#v", resp.Coverage)
			}
			if hasPredecessorIncomplete(resp.Cache.Issues) || stateStatement(t, statePath, wire.Pins{pin1, pinExtra}).RefusedKey {
				t.Fatalf("stale record prevented gap from ending: %#v", resp.Cache.Issues)
			}
		})
	})

	t.Run("all-sources ends dropped and unaccepted-hold gaps and preserves floor, unreadable, and conflict", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		reqPath := filepath.Join(dir, "req.json")
		manPath := filepath.Join(dir, "man.json")
		pins := wire.Pins{pin1}
		writeJSONFile(t, reqPath, makeReq(pins))
		writeJSONFile(t, manPath, []wire.Raw{rec1})

		oRet := o1
		oRet.Key = wire.Key{Issuer: "demo:retired", Role: "service", Capability: "cap-r", Audience: "demo"}
		oRet.Endpoint = "https://retired.example/api"
		recRet, err := wire.Sign(oRet, s2)
		if err != nil {
			t.Fatal(err)
		}
		pinRet := wire.Pin{
			Key: oRet.Key, Public: pub2, First: 1, Last: 10, Start: 1, End: 2600000000,
			Endpoint: oRet.Endpoint, Control: "ctrlr", Active: true,
		}
		oConf1 := o1
		oConf1.Key = wire.Key{Issuer: "demo:conf", Role: "service", Capability: "cap-c", Audience: "demo"}
		oConf1.Endpoint = "https://conf1.example/api"
		oConf2 := oConf1
		oConf2.Endpoint = "https://conf2.example/api"
		recConf1, err := wire.Sign(oConf1, s2)
		if err != nil {
			t.Fatal(err)
		}
		recConf2, err := wire.Sign(oConf2, s2)
		if err != nil {
			t.Fatal(err)
		}
		pinConf := wire.Pin{
			Key: oConf1.Key, Public: pub2, First: 1, Last: 10, Start: 1, End: 2600000000,
			Endpoint: oConf1.Endpoint, Control: "ctrlc", Active: true,
		}

		var j discovery.Journal
		seedPins := wire.Pins{pin1, pinRet, pinConf}
		if err := j.Add(seedPins, "origin", 1, rec1); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(seedPins, "origin", 1, recRet); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(seedPins, "origin", 1, recConf1); err != nil {
			t.Fatal(err)
		}
		if err := j.Add(seedPins, "origin", 1, recConf2); err == nil || err.Error() != "CONFLICT" {
			t.Fatalf("expected CONFLICT, got %v", err)
		}
		floorKey := wire.Key{Issuer: "demo:floor", Role: "service", Capability: "cap-f", Audience: "demo"}
		j.NotePredecessor(discovery.Statement{
			Dropped:            []discovery.KeySequence{{Key: o1.Key, Sequence: 1}},
			Floors:             []discovery.KeySequence{{Key: floorKey, Sequence: 5}},
			UnrecognizedRecord: true,
		})
		saved, err := j.Save()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, saved, 0600); err != nil {
			t.Fatal(err)
		}
		if err := savePins(statePath, pins); err != nil {
			t.Fatal(err)
		}

		retEnv, err := wire.Envelope(recRet)
		if err != nil {
			t.Fatal(err)
		}
		retRef := wire.Ref(retEnv.Body)

		// Without --all-sources, dropped and row-3 unaccepted hold stay.
		vNoOpt, err := run([]string{"discover", reqPath, statePath, manPath})
		if err != nil {
			t.Fatal(err)
		}
		if st := stateStatement(t, statePath, pins); len(st.Dropped) != 1 || len(st.Floors) != 1 || !st.UnrecognizedRecord {
			t.Fatalf("without --all-sources statement changed: %#v", st)
		}
		if !slices.Contains(vNoOpt.(response).Cache.Issues, discovery.Issue{Ref: retRef, Reason: "INCOMPLETE"}) {
			t.Fatalf("without --all-sources, row-3 unaccepted hold missing: %#v", vNoOpt.(response).Cache.Issues)
		}

		// With --all-sources, dropped and row-3 unaccepted hold end while floor, unreadable, and conflict stay.
		vAll, err := run([]string{"discover", "--all-sources", reqPath, statePath, manPath})
		if err != nil {
			t.Fatal(err)
		}
		st := stateStatement(t, statePath, pins)
		if len(st.Dropped) != 0 {
			t.Fatalf("--all-sources did not clear dropped signature: %#v", st)
		}
		if !slices.Contains(vAll.(response).Cache.Issues, discovery.Issue{Ref: retRef, Reason: "UNAUTHENTIC"}) ||
			slices.Contains(vAll.(response).Cache.Issues, discovery.Issue{Ref: retRef, Reason: "INCOMPLETE"}) {
			t.Fatalf("--all-sources did not end row-3 unaccepted hold: %#v", vAll.(response).Cache.Issues)
		}
		if len(st.Floors) != 1 || st.Floors[0].Key != floorKey || st.Floors[0].Sequence != 5 {
			t.Fatalf("--all-sources wrongly cleared floor: %#v", st)
		}
		if !st.UnrecognizedRecord {
			t.Fatalf("--all-sources wrongly cleared unreadable handover record: %#v", st)
		}
		if !slices.ContainsFunc(vAll.(response).Cache.Issues, func(i discovery.Issue) bool { return i.Reason == "CONFLICT" }) {
			t.Fatalf("--all-sources wrongly cleared conflict: %#v", vAll.(response).Cache.Issues)
		}
	})

	t.Run("key accepted later in the same run counts as reading after the change", func(t *testing.T) {
		t.Run("complete reading with all-sources ends the same-run gap", func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "state.json")
			manPath := filepath.Join(dir, "man.json")
			reqInit := filepath.Join(dir, "req1.json")
			reqWidened := filepath.Join(dir, "req2.json")
			writeJSONFile(t, manPath, []wire.Raw{rec1})
			writeJSONFile(t, reqInit, makeReq(wire.Pins{pin1}))
			writeJSONFile(t, reqWidened, makeReq(wire.Pins{pin1, pinExtra}))

			if _, err := run([]string{"discover", "--init", reqInit, statePath, manPath}); err != nil {
				t.Fatal(err)
			}
			v, err := run([]string{"discover", "--all-sources", reqWidened, statePath, manPath})
			if err != nil {
				t.Fatalf("same-run widen with --all-sources failed: %v", err)
			}
			resp := v.(response)
			if hasPredecessorIncomplete(resp.Cache.Issues) || hasPredecessorIncomplete(resp.Selection.Issues) {
				t.Fatalf("same-run --all-sources did not end widened-key gap: cache=%#v sel=%#v", resp.Cache.Issues, resp.Selection.Issues)
			}
			if stateStatement(t, statePath, wire.Pins{pin1, pinExtra}).RefusedKey {
				t.Fatal("same-run --all-sources left refused_key=true")
			}
		})

		t.Run("same-run widen with all-sources ingests withdrawal signed by newly accepted key", func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "state.json")
			manInit := filepath.Join(dir, "man1.json")
			manWithW := filepath.Join(dir, "man2.json")
			reqInit := filepath.Join(dir, "req1.json")
			reqWidened := filepath.Join(dir, "req2.json")
			writeJSONFile(t, manInit, []wire.Raw{rec1})
			writeJSONFile(t, manWithW, []wire.Raw{rec1, recW1ByS2})
			writeJSONFile(t, reqInit, makeReq(wire.Pins{pin1Seq1}))
			writeJSONFile(t, reqWidened, makeReq(wire.Pins{pin1Seq1, pin1Seq2ByS2}))

			if _, err := run([]string{"discover", "--init", reqInit, statePath, manInit}); err != nil {
				t.Fatal(err)
			}
			v, err := run([]string{"discover", "--all-sources", reqWidened, statePath, manWithW})
			if err == nil || err.Error() != "NO_MATCH" {
				t.Fatalf("expected NO_MATCH after withdrawal by newly accepted key, got %v (%#v)", err, v)
			}
			resp := v.(response)
			if hasPredecessorIncomplete(resp.Cache.Issues) || stateStatement(t, statePath, wire.Pins{pin1Seq1, pin1Seq2ByS2}).RefusedKey {
				t.Fatalf("same-run --all-sources left gap open: %#v", resp.Cache.Issues)
			}
			if !slices.ContainsFunc(resp.Cache.Issues, func(i discovery.Issue) bool { return i.Reason == "WITHDRAWN" }) {
				t.Fatalf("withdrawal by newly accepted key was not applied: %#v", resp.Cache.Issues)
			}
		})

		t.Run("same-run widen with all-sources keeps gap when a source fails", func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "state.json")
			manPath := filepath.Join(dir, "man.json")
			missing := filepath.Join(dir, "missing.json")
			reqInit := filepath.Join(dir, "req1.json")
			reqWidened := filepath.Join(dir, "req2.json")
			writeJSONFile(t, manPath, []wire.Raw{rec1})
			writeJSONFile(t, reqInit, makeReq(wire.Pins{pin1}))
			writeJSONFile(t, reqWidened, makeReq(wire.Pins{pin1, pinExtra}))

			if _, err := run([]string{"discover", "--init", reqInit, statePath, manPath}); err != nil {
				t.Fatal(err)
			}
			v, err := run([]string{"discover", "--all-sources", reqWidened, statePath, manPath, missing})
			if err == nil || err.Error() != "UNRESOLVED" {
				t.Fatalf("expected UNRESOLVED, got %v", err)
			}
			if !hasPredecessorIncomplete(v.(response).Cache.Issues) || !stateStatement(t, statePath, wire.Pins{pin1, pinExtra}).RefusedKey {
				t.Fatalf("same-run widen with failed source wrongly ended gap: %#v", v)
			}
		})

		t.Run("missing pins sidecar with all-sources ends gap when every source is read completely", func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "state.json")
			manPath := filepath.Join(dir, "man.json")
			reqPath := filepath.Join(dir, "req.json")
			writeJSONFile(t, manPath, []wire.Raw{rec1})
			writeJSONFile(t, reqPath, makeReq(wire.Pins{pin1}))

			var j discovery.Journal
			if err := j.Add(wire.Pins{pin1}, "origin", 1, rec1); err != nil {
				t.Fatal(err)
			}
			saved, err := j.Save()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(statePath, saved, 0600); err != nil {
				t.Fatal(err)
			}

			v, err := run([]string{"discover", "--all-sources", reqPath, statePath, manPath})
			if err != nil {
				t.Fatalf("missing sidecar with --all-sources failed: %v", err)
			}
			if hasPredecessorIncomplete(v.(response).Cache.Issues) || stateStatement(t, statePath, wire.Pins{pin1}).RefusedKey {
				t.Fatalf("missing sidecar with complete --all-sources did not end gap: %#v", v)
			}
		})
	})

	_ = pub3
}

func TestDiscoverWriteOrderCrashSafety(t *testing.T) {
	s1 := makeCLISeed(94)
	s2 := makeCLISeed(95)
	s3 := makeCLISeed(96)
	pub1 := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(s1)[32:])
	pub2 := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(s2)[32:])
	pub3 := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(s3)[32:])
	scope := evidence.Scope{Observer: "obs", Domain: "d", Policy: "p", Cohort: "c", Use: "u", Audience: "demo"}

	o1 := wire.Offer{
		Header: wire.Header{
			Key:      wire.Key{Issuer: "demo:svc", Role: "service", Capability: "cap-1", Audience: "demo"},
			Profile:  wire.Profile,
			Sequence: 1,
		},
		Release: "v1", Expires: 2500000000, Transport: "HTTPS", Endpoint: "https://svc.example/api",
		Terms: "t", Proof: "p", Effect: "observe", Rails: []wire.Rail{},
	}
	rec1, err := wire.Sign(o1, s1)
	if err != nil {
		t.Fatal(err)
	}
	w1Seq2 := wire.Withdrawal{Header: o1.Header, Withdrawn: true}
	w1Seq2.Sequence = 2
	recW1ByS2, err := wire.Sign(w1Seq2, s2)
	if err != nil {
		t.Fatal(err)
	}
	sub1, err := evidence.Bind(o1, wire.Tuple{}, "ctrl")
	if err != nil {
		t.Fatal(err)
	}

	makeReq := func(pins wire.Pins) discovery.Request {
		return discovery.Request{
			Need: discovery.Need{
				Scope: scope, Principal: "pr", Authority: "auth",
				Service:    discovery.Criteria{Capability: "cap-1", Release: "v1", Terms: "t", Proof: "p", Effect: "observe", Transport: "HTTPS"},
				Adapter:    []discovery.Criteria{},
				Settlement: []discovery.Criteria{},
				Rails:      []wire.Rail{},
				AllowFree:  true, Trial: true, MaxExposure: 0,
			},
			Pins: pins,
			Approvals: []discovery.Approval{{
				Subject: sub1, Scope: scope, Principal: "pr", Authority: "auth",
				Mapping: "m", Exposure: 0, Until: 2600000000,
			}},
			Histories: []evidence.History{},
		}
	}

	pin1 := wire.Pin{
		Key: o1.Key, Public: pub1, First: 1, Last: 1, Start: 1, End: 2600000000,
		Endpoint: o1.Endpoint, Control: "ctrl", Active: true,
	}
	pin1Seq2 := wire.Pin{
		Key: o1.Key, Public: pub2, First: 2, Last: 10, Start: 1, End: 2600000000,
		Endpoint: o1.Endpoint, Control: "ctrl", Active: true,
	}
	pinA := wire.Pin{
		Key:    wire.Key{Issuer: "demo:a", Role: "service", Capability: "cap-a", Audience: "demo"},
		Public: pub1, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: "https://a.example/api", Control: "ctrla", Active: true,
	}
	pinB := wire.Pin{
		Key:    wire.Key{Issuer: "demo:b", Role: "service", Capability: "cap-b", Audience: "demo"},
		Public: pub2, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: "https://b.example/api", Control: "ctrlb", Active: true,
	}
	pinC := wire.Pin{
		Key:    wire.Key{Issuer: "demo:c", Role: "service", Capability: "cap-c", Audience: "demo"},
		Public: pub3, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: "https://c.example/api", Control: "ctrlc", Active: true,
	}

	hasPredecessorIncomplete := func(issues []discovery.Issue) bool {
		return slices.Contains(issues, discovery.Issue{Ref: "predecessor", Reason: "INCOMPLETE"})
	}
	stopAfterSync := func(t *testing.T, nth int) func() {
		t.Helper()
		orig := syncDirectory
		calls := 0
		syncDirectory = func(dir string) error {
			calls++
			if calls == nth {
				return errors.New("simulated stop between writes")
			}
			return orig(dir)
		}
		return func() { syncDirectory = orig }
	}
	copyStore := func(t *testing.T, srcState string) string {
		t.Helper()
		dstDir := t.TempDir()
		dstState := filepath.Join(dstDir, "state.json")
		if b, err := os.ReadFile(srcState); err == nil {
			if err := os.WriteFile(dstState, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if b, err := os.ReadFile(pinsPath(srcState)); err == nil {
			if err := os.WriteFile(pinsPath(dstState), b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return dstState
	}

	t.Run("init stopped between state and pins fails closed", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		manPath := filepath.Join(dir, "man.json")
		reqPath := filepath.Join(dir, "req.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})
		writeJSONFile(t, reqPath, makeReq(wire.Pins{pin1}))

		restore := stopAfterSync(t, 1)
		_, err := run([]string{"discover", "--init", reqPath, statePath, manPath})
		restore()
		if err == nil || err.Error() != "STATE_SYNC" {
			t.Fatalf("expected STATE_SYNC, got %v", err)
		}
		if _, err := os.Lstat(statePath); err != nil {
			t.Fatalf("state was not written before pins on --init: %v", err)
		}
		if _, err := os.Lstat(pinsPath(statePath)); !os.IsNotExist(err) {
			t.Fatalf("pins file existed after stop on --init: %v", err)
		}
		v, err := run([]string{"discover", reqPath, statePath})
		if err != nil {
			t.Fatal(err)
		}
		if !hasPredecessorIncomplete(v.(response).Cache.Issues) {
			t.Fatalf("next run after interrupted --init did not fail closed: %#v", v)
		}
	})

	t.Run("widening without all-sources stopped between writes fails closed for both old and new pins", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		manPath := filepath.Join(dir, "man.json")
		reqOld := filepath.Join(dir, "req-old.json")
		reqNew := filepath.Join(dir, "req-new.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})
		writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1}))
		writeJSONFile(t, reqNew, makeReq(wire.Pins{pin1, pinB}))

		if _, err := run([]string{"discover", "--init", reqOld, statePath, manPath}); err != nil {
			t.Fatal(err)
		}
		restore := stopAfterSync(t, 1)
		_, err := run([]string{"discover", reqNew, statePath})
		restore()
		if err == nil || err.Error() != "STATE_SYNC" {
			t.Fatalf("expected STATE_SYNC, got %v", err)
		}

		// Both continuing with new pins and reverting to old pins must fail closed.
		for label, req := range map[string]string{"new pins": reqNew, "old pins": reqOld} {
			cp := copyStore(t, statePath)
			v, err := run([]string{"discover", req, cp})
			if err != nil {
				t.Fatalf("%s: unexpected error %v", label, err)
			}
			if !hasPredecessorIncomplete(v.(response).Cache.Issues) {
				t.Fatalf("%s: failed open after stop between state and pins: %#v", label, v)
			}
		}
	})

	t.Run("widening with all-sources stopped between writes keeps withdrawal and fails closed on retry", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		manInit := filepath.Join(dir, "man1.json")
		manW := filepath.Join(dir, "man2.json")
		reqOld := filepath.Join(dir, "req-old.json")
		reqNew := filepath.Join(dir, "req-new.json")
		writeJSONFile(t, manInit, []wire.Raw{rec1})
		writeJSONFile(t, manW, []wire.Raw{rec1, recW1ByS2})
		writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1}))
		writeJSONFile(t, reqNew, makeReq(wire.Pins{pin1, pin1Seq2}))

		if _, err := run([]string{"discover", "--init", reqOld, statePath, manInit}); err != nil {
			t.Fatal(err)
		}
		restore := stopAfterSync(t, 1)
		_, err := run([]string{"discover", "--all-sources", reqNew, statePath, manW})
		restore()
		if err == nil || err.Error() != "STATE_SYNC" {
			t.Fatalf("expected STATE_SYNC, got %v", err)
		}

		// Retrying with new pins without --all-sources must not resurrect offer 1 as complete.
		v, err := run([]string{"discover", reqNew, statePath})
		if err == nil || err.Error() != "NO_MATCH" {
			t.Fatalf("expected NO_MATCH (withdrawal preserved), got %v (%#v)", err, v)
		}
		resp := v.(response)
		if !hasPredecessorIncomplete(resp.Cache.Issues) {
			t.Fatalf("retry after interrupted widen+--all-sources did not fail closed: %#v", resp.Cache.Issues)
		}
		if len(resp.Cache.Candidates) != 0 {
			t.Fatalf("offer 1 resurrected after interrupted widen+--all-sources: %#v", resp.Cache.Candidates)
		}
	})

	t.Run("narrowing with all-sources stopped between writes keeps gap and records narrowed pins", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		manPath := filepath.Join(dir, "man.json")
		reqWide := filepath.Join(dir, "req-wide.json")
		reqNarrow := filepath.Join(dir, "req-narrow.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})
		writeJSONFile(t, reqWide, makeReq(wire.Pins{pin1, pinA, pinB}))
		writeJSONFile(t, reqNarrow, makeReq(wire.Pins{pin1, pinA}))

		// Open a gap (init with pin1+pinA, widen to pin1+pinA+pinB).
		if _, err := run([]string{"discover", "--init", reqNarrow, statePath, manPath}); err != nil {
			t.Fatal(err)
		}
		if _, err := run([]string{"discover", reqWide, statePath}); err != nil {
			t.Fatal(err)
		}

		// Narrow back to pin1+pinA with --all-sources, stopping after the first write.
		restore := stopAfterSync(t, 1)
		_, err := run([]string{"discover", "--all-sources", reqNarrow, statePath, manPath})
		restore()
		if err == nil || err.Error() != "STATE_SYNC" {
			t.Fatalf("expected STATE_SYNC, got %v", err)
		}

		// Both continuing with narrowed pins and re-accepting wide pins without --all-sources must stay incomplete.
		for label, req := range map[string]string{"narrow pins": reqNarrow, "wide pins": reqWide} {
			cp := copyStore(t, statePath)
			v, err := run([]string{"discover", req, cp})
			if err != nil {
				t.Fatalf("%s: unexpected error %v", label, err)
			}
			if !hasPredecessorIncomplete(v.(response).Cache.Issues) {
				t.Fatalf("%s: failed open after interrupted narrowing+--all-sources: %#v", label, v)
			}
		}
	})

	t.Run("simultaneous widen and narrow with all-sources fails closed when stopped after write 1 or write 2", func(t *testing.T) {
		for _, priorGap := range []bool{false, true} {
			for _, stopStep := range []int{1, 2} {
				dir := t.TempDir()
				statePath := filepath.Join(dir, "state.json")
				manPath := filepath.Join(dir, "man.json")
				reqInit := filepath.Join(dir, "req-init.json")
				reqAC := filepath.Join(dir, "req-ac.json")
				reqBC := filepath.Join(dir, "req-bc.json")
				writeJSONFile(t, manPath, []wire.Raw{rec1})
				writeJSONFile(t, reqInit, makeReq(wire.Pins{pin1, pinC}))
				writeJSONFile(t, reqAC, makeReq(wire.Pins{pin1, pinA, pinC}))
				writeJSONFile(t, reqBC, makeReq(wire.Pins{pin1, pinB, pinC}))

				if priorGap {
					// Start with pin1+pinC, widen to pin1+pinA+pinC so a prior gap is open.
					if _, err := run([]string{"discover", "--init", reqInit, statePath, manPath}); err != nil {
						t.Fatal(err)
					}
					if _, err := run([]string{"discover", reqAC, statePath}); err != nil {
						t.Fatal(err)
					}
				} else {
					// Start cleanly with pin1+pinA+pinC (no prior gap).
					if _, err := run([]string{"discover", "--init", reqAC, statePath, manPath}); err != nil {
						t.Fatal(err)
					}
				}

				// Replace pinA with pinB (both widens and narrows) with --all-sources, stopping at stopStep.
				restore := stopAfterSync(t, stopStep)
				_, err := run([]string{"discover", "--all-sources", reqBC, statePath, manPath})
				restore()
				if err == nil || err.Error() != "STATE_SYNC" {
					t.Fatalf("priorGap=%v stopStep=%d: expected STATE_SYNC, got %v", priorGap, stopStep, err)
				}

				// Next run with EITHER the old key set (AC) OR the new key set (BC) without --all-sources MUST fail closed.
				for label, req := range map[string]string{"old AC": reqAC, "new BC": reqBC} {
					cp := copyStore(t, statePath)
					v, err := run([]string{"discover", req, cp})
					if err != nil {
						t.Fatalf("priorGap=%v stopStep=%d (%s): unexpected error %v", priorGap, stopStep, label, err)
					}
					if !hasPredecessorIncomplete(v.(response).Cache.Issues) {
						t.Fatalf("priorGap=%v stopStep=%d (%s): failed open after stop between writes: %#v", priorGap, stopStep, label, v)
					}
				}
			}
		}
	})
}
