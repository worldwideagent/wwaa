package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"github.com/worldwideagent/wwaa/implementations/go/discovery"
	"github.com/worldwideagent/wwaa/implementations/go/evidence"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
		j, _, _, err := loadStore(b, pins)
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

	t.Run("older saved state without keys fails closed", func(t *testing.T) {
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
			t.Fatalf("older state without keys did not fail closed: %#v", v)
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
		j, _, _, err := loadStore(b, pins)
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
		if err := save(statePath, &j, pins, true); err != nil {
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

		t.Run("older state without keys with all-sources ends gap when every source is read completely", func(t *testing.T) {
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
				t.Fatalf("older state with --all-sources failed: %v", err)
			}
			if hasPredecessorIncomplete(v.(response).Cache.Issues) || stateStatement(t, statePath, wire.Pins{pin1}).RefusedKey {
				t.Fatalf("older state with complete --all-sources did not end gap: %#v", v)
			}
		})
	})

	_ = pub3
}

func newDiscoverTestFixture(t *testing.T, seedBase byte) (
	rec1, recW1ByS2 wire.Raw,
	pin1Seq1, pin1Seq2, pinA, pinB, pinC wire.Pin,
	makeReq func(wire.Pins) discovery.Request,
) {
	t.Helper()
	s1 := makeCLISeed(seedBase)
	s2 := makeCLISeed(seedBase + 1)
	s3 := makeCLISeed(seedBase + 2)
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
	var err error
	rec1, err = wire.Sign(o1, s1)
	if err != nil {
		t.Fatal(err)
	}
	w1Seq2 := wire.Withdrawal{Header: o1.Header, Withdrawn: true}
	w1Seq2.Sequence = 2
	recW1ByS2, err = wire.Sign(w1Seq2, s2)
	if err != nil {
		t.Fatal(err)
	}
	sub1, err := evidence.Bind(o1, wire.Tuple{}, "ctrl")
	if err != nil {
		t.Fatal(err)
	}

	makeReq = func(pins wire.Pins) discovery.Request {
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

	pin1Seq1 = wire.Pin{
		Key: o1.Key, Public: pub1, First: 1, Last: 1, Start: 1, End: 2600000000,
		Endpoint: o1.Endpoint, Control: "ctrl", Active: true,
	}
	pin1Seq2 = wire.Pin{
		Key: o1.Key, Public: pub2, First: 2, Last: 10, Start: 1, End: 2600000000,
		Endpoint: o1.Endpoint, Control: "ctrl", Active: true,
	}
	pinA = wire.Pin{
		Key:    wire.Key{Issuer: "demo:a", Role: "service", Capability: "cap-a", Audience: "demo"},
		Public: pub1, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: "https://a.example/api", Control: "ctrla", Active: true,
	}
	pinB = wire.Pin{
		Key:    wire.Key{Issuer: "demo:b", Role: "service", Capability: "cap-b", Audience: "demo"},
		Public: pub2, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: "https://b.example/api", Control: "ctrlb", Active: true,
	}
	pinC = wire.Pin{
		Key:    wire.Key{Issuer: "demo:c", Role: "service", Capability: "cap-c", Audience: "demo"},
		Public: pub3, First: 1, Last: 10, Start: 1, End: 2600000000,
		Endpoint: "https://c.example/api", Control: "ctrlc", Active: true,
	}
	return rec1, recW1ByS2, pin1Seq1, pin1Seq2, pinA, pinB, pinC, makeReq
}

func TestDiscoverAllSourcesLocksBeforeReading(t *testing.T) {
	rec1, recW1ByS2, pin1Seq1, pin1Seq2, _, _, _, makeReq := newDiscoverTestFixture(t, 97)
	hasPredecessorIncomplete := func(issues []discovery.Issue) bool {
		return slices.Contains(issues, discovery.Issue{Ref: "predecessor", Reason: "INCOMPLETE"})
	}

	t.Run("real overlapping processes: all-sources waits for lock before reading withdrawal", func(t *testing.T) {
		dir := t.TempDir()
		bin := filepath.Join(dir, "wwap-go")
		build := exec.Command("go", "build", "-buildvcs=false", "-o", bin, ".")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build wwap-go: %v\n%s", err, out)
		}

		statePath := filepath.Join(dir, "state.json")
		manPath := filepath.Join(dir, "man.json")
		reqOld := filepath.Join(dir, "req-old.json")
		reqBoth := filepath.Join(dir, "req-both.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})
		writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1Seq1}))
		writeJSONFile(t, reqBoth, makeReq(wire.Pins{pin1Seq1, pin1Seq2}))

		if out, err := exec.Command(bin, "discover", "--init", reqOld, statePath, manPath).CombinedOutput(); err != nil {
			t.Fatalf("init failed: %v\n%s", err, out)
		}

		// Hold the store lock in a separate process (standing for Run A with old key
		// refusing the withdrawal and leaving the same stored bytes on disk).
		helper := exec.Command(os.Args[0], "-test.run=TestLockHolderHelper")
		helper.Env = append(os.Environ(), "WWAP_HOLD_LOCK="+statePath)
		stdout, err := helper.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := helper.Start(); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 6)
		if n, err := stdout.Read(buf); err != nil || string(buf[:n]) != "LOCKED" {
			_ = helper.Process.Kill()
			_ = helper.Wait()
			t.Fatalf("helper did not lock: n=%d buf=%q err=%v", n, string(buf[:n]), err)
		}

		// Start real Run B (--all-sources, accepts both keys) while man.json still
		// contains only the old offer (rec1). If Run B read before locking, it would
		// read stale [rec1] now and later end the gap with that stale reading.
		type procRes struct {
			out []byte
			err error
		}
		bDone := make(chan procRes, 1)
		go func() {
			out, err := exec.Command(bin, "discover", "--all-sources", reqBoth, statePath, manPath).CombinedOutput()
			bDone <- procRes{out, err}
		}()

		select {
		case r := <-bDone:
			_ = helper.Process.Kill()
			_ = helper.Wait()
			t.Fatalf("Run B finished while store lock was held: err=%v out=%s", r.err, r.out)
		case <-time.After(250 * time.Millisecond):
		}

		// Now publish the withdrawal signed by the new key before releasing the lock.
		manNext := filepath.Join(dir, "man-next.json")
		writeJSONFile(t, manNext, []wire.Raw{rec1, recW1ByS2})
		if err := os.Rename(manNext, manPath); err != nil {
			_ = helper.Process.Kill()
			_ = helper.Wait()
			t.Fatal(err)
		}

		// Release the lock so Run B proceeds.
		if err := helper.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = helper.Wait()

		res := <-bDone
		var parsed struct {
			Error   string   `json:"error"`
			Details response `json:"details"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(res.out), &parsed); err != nil {
			t.Fatalf("decode Run B output (%v): %s", err, res.out)
		}
		if parsed.Error != "NO_MATCH" {
			t.Fatalf("Run B showed withdrawn offer as complete (read before lock): err=%v out=%s", res.err, res.out)
		}
		if len(parsed.Details.Cache.Candidates) != 0 || !slices.ContainsFunc(parsed.Details.Cache.Issues, func(i discovery.Issue) bool { return i.Reason == "WITHDRAWN" }) {
			t.Fatalf("Run B did not apply withdrawal: %#v", parsed.Details.Cache)
		}
		saved, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		j, _, _, err := loadStore(saved, wire.Pins{pin1Seq1, pin1Seq2})
		if err != nil {
			t.Fatal(err)
		}
		if view := j.View(wire.Pins{pin1Seq1, pin1Seq2}, 2000000000); len(view.Candidates) != 0 || !slices.ContainsFunc(view.Issues, func(i discovery.Issue) bool { return i.Reason == "WITHDRAWN" }) {
			t.Fatalf("saved state did not persist withdrawal: %#v", view)
		}
	})

	t.Run("synchronized overlapping runs: Run B all-sources holds lock before reading so Run A cannot slip in", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		manOffer := filepath.Join(dir, "man-offer.json")
		manWithW := filepath.Join(dir, "man-withdraw.json")
		reqOld := filepath.Join(dir, "req-old.json")
		reqBoth := filepath.Join(dir, "req-both.json")
		writeJSONFile(t, manOffer, []wire.Raw{rec1})
		writeJSONFile(t, manWithW, []wire.Raw{rec1, recW1ByS2})
		writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1Seq1}))
		writeJSONFile(t, reqBoth, makeReq(wire.Pins{pin1Seq1, pin1Seq2}))

		if _, err := run([]string{"discover", "--init", reqOld, statePath, manOffer}); err != nil {
			t.Fatal(err)
		}

		origRead := readSourceFile
		bReading := make(chan struct{})
		releaseB := make(chan struct{})
		var once sync.Once
		readSourceFile = func(name string, n int) ([]byte, error) {
			if name == manOffer {
				once.Do(func() {
					close(bReading)
					<-releaseB
				})
			}
			return origRead(name, n)
		}
		defer func() { readSourceFile = origRead }()

		type runRes struct {
			v   any
			err error
		}
		bDone := make(chan runRes, 1)
		go func() {
			v, err := run([]string{"discover", "--all-sources", reqBoth, statePath, manOffer})
			bDone <- runRes{v, err}
		}()

		<-bReading

		// Start Run A (old key only, without --all-sources, reading withdrawal signed by new key).
		// Because Run B holds the store lock before reading sources, Run A MUST wait for Run B
		// rather than slipping in ahead of Run B and letting Run B clear the gap with its stale read.
		aDone := make(chan runRes, 1)
		go func() {
			v, err := run([]string{"discover", reqOld, statePath, manWithW})
			aDone <- runRes{v, err}
		}()

		aFinishedEarly := false
		select {
		case <-aDone:
			aFinishedEarly = true
		case <-time.After(200 * time.Millisecond):
		}

		close(releaseB)
		bRes := <-bDone
		if !aFinishedEarly {
			aRes := <-aDone
			if aRes.err == nil || aRes.err.Error() != "UNRESOLVED" {
				t.Fatalf("Run A expected UNRESOLVED after refusing withdrawal, got %v", aRes.err)
			}
		}
		if aFinishedEarly {
			t.Fatalf("Run A completed while Run B (--all-sources) was still reading sources (Run B did not hold lock before reading); Run B returned err=%v v=%#v", bRes.err, bRes.v)
		}
		if bRes.err != nil {
			t.Fatalf("Run B failed unexpectedly: %v", bRes.err)
		}

		// After Run A finished after Run B and saved its narrowed key list ({K1}),
		// a later run accepting both keys without --all-sources MUST report INCOMPLETE.
		vAfter, err := run([]string{"discover", reqBoth, statePath})
		if err != nil {
			t.Fatalf("follow-up run failed: %v", err)
		}
		if !hasPredecessorIncomplete(vAfter.(response).Cache.Issues) {
			t.Fatalf("follow-up run after Run A did not detect widened key gap: %#v", vAfter)
		}
	})

	t.Run("without all-sources, sources are still read before taking the lock", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		manOffer := filepath.Join(dir, "man-offer.json")
		reqOld := filepath.Join(dir, "req-old.json")
		reqBoth := filepath.Join(dir, "req-both.json")
		writeJSONFile(t, manOffer, []wire.Raw{rec1})
		writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1Seq1}))
		writeJSONFile(t, reqBoth, makeReq(wire.Pins{pin1Seq1, pin1Seq2}))

		if _, err := run([]string{"discover", "--init", reqOld, statePath, manOffer}); err != nil {
			t.Fatal(err)
		}

		unlock, err := lockStore(statePath)
		if err != nil {
			t.Fatal(err)
		}
		unlocked := false
		defer func() {
			if !unlocked {
				_ = unlock()
			}
		}()

		origRead := readSourceFile
		readEntered := make(chan struct{})
		readSourceFile = func(name string, n int) ([]byte, error) {
			if name == manOffer {
				close(readEntered)
			}
			return origRead(name, n)
		}
		defer func() { readSourceFile = origRead }()

		type runRes struct {
			v   any
			err error
		}
		done := make(chan runRes, 1)
		go func() {
			v, err := run([]string{"discover", reqBoth, statePath, manOffer})
			done <- runRes{v, err}
		}()

		select {
		case <-readEntered:
		case <-time.After(time.Second):
			t.Fatal("non---all-sources run blocked on lock before reading source")
		}

		unlocked = true
		if err := unlock(); err != nil {
			t.Fatal(err)
		}
		res := <-done
		if res.err != nil {
			t.Fatalf("non---all-sources run failed: %v", res.err)
		}
		if !hasPredecessorIncomplete(res.v.(response).Cache.Issues) {
			t.Fatalf("non---all-sources run wrongly ended gap: %#v", res.v)
		}
	})
}

func TestDiscoverSourceReadTimeLimit(t *testing.T) {
	rec1, _, pin1Seq1, _, _, pinB, _, makeReq := newDiscoverTestFixture(t, 100)
	hasPredecessorIncomplete := func(issues []discovery.Issue) bool {
		return slices.Contains(issues, discovery.Issue{Ref: "predecessor", Reason: "INCOMPLETE"})
	}

	setup := func(t *testing.T) (statePath, reqWide string) {
		t.Helper()
		dir := t.TempDir()
		statePath = filepath.Join(dir, "state.json")
		manPath := filepath.Join(dir, "man.json")
		reqOld := filepath.Join(dir, "req-old.json")
		reqWide = filepath.Join(dir, "req-wide.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})
		writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1Seq1}))
		writeJSONFile(t, reqWide, makeReq(wire.Pins{pin1Seq1, pinB}))
		if _, err := run([]string{"discover", "--init", reqOld, statePath, manPath}); err != nil {
			t.Fatal(err)
		}
		if _, err := run([]string{"discover", reqWide, statePath}); err != nil {
			t.Fatal(err)
		}
		return statePath, reqWide
	}

	t.Run("http header hang times out and unblocks waiting run", func(t *testing.T) {
		statePath, reqWide := setup(t)
		origTimeout := fetchTimeout
		origTransport := newHTTPTransport
		fetchTimeout = 120 * time.Millisecond
		defer func() {
			fetchTimeout = origTimeout
			newHTTPTransport = origTransport
		}()

		var wg sync.WaitGroup
		dialStarted := make(chan struct{})
		releaseSrv := make(chan struct{})
		newHTTPTransport = func() *http.Transport {
			return &http.Transport{
				DisableCompression:     true,
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: 16384,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, s := net.Pipe()
					close(dialStarted)
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer s.Close()
						<-releaseSrv
					}()
					return c, nil
				},
			}
		}

		type runRes struct {
			v   any
			err error
		}
		slowDone := make(chan runRes, 1)
		go func() {
			v, err := run([]string{"discover", "--all-sources", reqWide, statePath, "http://127.0.0.1/wwap/manifest"})
			slowDone <- runRes{v, err}
		}()

		<-dialStarted

		waitDone := make(chan runRes, 1)
		go func() {
			v, err := run([]string{"discover", reqWide, statePath})
			waitDone <- runRes{v, err}
		}()

		select {
		case res := <-slowDone:
			if res.err == nil || res.err.Error() != "UNRESOLVED" {
				t.Fatalf("expected UNRESOLVED on header timeout, got %v", res.err)
			}
			resp := res.v.(response)
			if len(resp.Coverage) != 1 || resp.Coverage[0].Status != "unreachable" {
				t.Fatalf("unexpected coverage on header timeout: %#v", resp.Coverage)
			}
			if !hasPredecessorIncomplete(resp.Cache.Issues) {
				t.Fatalf("timed-out source wrongly ended gap: %#v", resp.Cache.Issues)
			}
		case <-time.After(2 * time.Second):
			close(releaseSrv)
			wg.Wait()
			t.Fatal("discover --all-sources did not time out on hanging HTTP headers")
		}

		select {
		case wres := <-waitDone:
			if wres.err != nil {
				t.Fatalf("waiting run failed after timeout: %v", wres.err)
			}
		case <-time.After(2 * time.Second):
			close(releaseSrv)
			wg.Wait()
			t.Fatal("waiting run stayed blocked after timed-out --all-sources run")
		}

		close(releaseSrv)
		wg.Wait()
	})

	t.Run("http body hang times out and unblocks waiting run", func(t *testing.T) {
		statePath, reqWide := setup(t)
		origTimeout := fetchTimeout
		origTransport := newHTTPTransport
		fetchTimeout = 120 * time.Millisecond
		defer func() {
			fetchTimeout = origTimeout
			newHTTPTransport = origTransport
		}()

		var wg sync.WaitGroup
		bodyStarted := make(chan struct{})
		releaseSrv := make(chan struct{})
		newHTTPTransport = func() *http.Transport {
			return &http.Transport{
				DisableCompression:     true,
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: 16384,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c, s := net.Pipe()
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer s.Close()
						buf := make([]byte, 4096)
						_, _ = s.Read(buf)
						_, _ = s.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"service_catalog\":["))
						close(bodyStarted)
						<-releaseSrv
					}()
					return c, nil
				},
			}
		}

		type runRes struct {
			v   any
			err error
		}
		slowDone := make(chan runRes, 1)
		go func() {
			v, err := run([]string{"discover", "--all-sources", reqWide, statePath, "http://127.0.0.1/wwap/manifest"})
			slowDone <- runRes{v, err}
		}()

		<-bodyStarted

		waitDone := make(chan runRes, 1)
		go func() {
			v, err := run([]string{"discover", reqWide, statePath})
			waitDone <- runRes{v, err}
		}()

		select {
		case res := <-slowDone:
			if res.err == nil || res.err.Error() != "UNRESOLVED" {
				t.Fatalf("expected UNRESOLVED on body timeout, got %v", res.err)
			}
			resp := res.v.(response)
			if len(resp.Coverage) != 1 || resp.Coverage[0].Status != "incomplete" {
				t.Fatalf("unexpected coverage on body timeout: %#v", resp.Coverage)
			}
			if !hasPredecessorIncomplete(resp.Cache.Issues) {
				t.Fatalf("timed-out body wrongly ended gap: %#v", resp.Cache.Issues)
			}
		case <-time.After(2 * time.Second):
			close(releaseSrv)
			wg.Wait()
			t.Fatal("discover --all-sources did not time out on hanging HTTP body")
		}

		select {
		case wres := <-waitDone:
			if wres.err != nil {
				t.Fatalf("waiting run failed after body timeout: %v", wres.err)
			}
		case <-time.After(2 * time.Second):
			close(releaseSrv)
			wg.Wait()
			t.Fatal("waiting run stayed blocked after body timeout")
		}

		close(releaseSrv)
		wg.Wait()
	})

	t.Run("local file source stall times out and unblocks waiting run", func(t *testing.T) {
		statePath, reqWide := setup(t)
		origTimeout := fetchTimeout
		origRead := readSourceFile
		fetchTimeout = 120 * time.Millisecond
		defer func() {
			fetchTimeout = origTimeout
			readSourceFile = origRead
		}()

		readStarted := make(chan struct{})
		releaseRead := make(chan struct{})
		readFinished := make(chan struct{})
		readSourceFile = func(name string, n int) ([]byte, error) {
			close(readStarted)
			<-releaseRead
			close(readFinished)
			return nil, wire.Err("READ")
		}

		type runRes struct {
			v   any
			err error
		}
		slowDone := make(chan runRes, 1)
		go func() {
			v, err := run([]string{"discover", "--all-sources", reqWide, statePath, "stalled-file.json"})
			slowDone <- runRes{v, err}
		}()

		<-readStarted

		waitDone := make(chan runRes, 1)
		go func() {
			v, err := run([]string{"discover", reqWide, statePath})
			waitDone <- runRes{v, err}
		}()

		select {
		case res := <-slowDone:
			if res.err == nil || res.err.Error() != "UNRESOLVED" {
				t.Fatalf("expected UNRESOLVED on file read timeout, got %v", res.err)
			}
			resp := res.v.(response)
			if len(resp.Coverage) != 1 || resp.Coverage[0].Status != "incomplete" {
				t.Fatalf("unexpected coverage on file read timeout: %#v", resp.Coverage)
			}
			if !hasPredecessorIncomplete(resp.Cache.Issues) {
				t.Fatalf("timed-out file read wrongly ended gap: %#v", resp.Cache.Issues)
			}
		case <-time.After(2 * time.Second):
			close(releaseRead)
			<-readFinished
			t.Fatal("discover --all-sources did not time out on stalled local file source")
		}

		select {
		case wres := <-waitDone:
			if wres.err != nil {
				t.Fatalf("waiting run failed after file timeout: %v", wres.err)
			}
		case <-time.After(2 * time.Second):
			close(releaseRead)
			<-readFinished
			t.Fatal("waiting run stayed blocked after file timeout")
		}

		close(releaseRead)
		<-readFinished
	})
}

func TestDiscoverSingleFileState(t *testing.T) {
	rec1, recW1ByS2, pin1Seq1, pin1Seq2, _, _, _, makeReq := newDiscoverTestFixture(t, 103)
	hasPredecessorIncomplete := func(issues []discovery.Issue) bool {
		return slices.Contains(issues, discovery.Issue{Ref: "predecessor", Reason: "INCOMPLETE"})
	}

	t.Run("single file holds both journal and keys and writes no .pins file", func(t *testing.T) {
		dir := t.TempDir()
		storeDir := filepath.Join(dir, "store")
		if err := os.Mkdir(storeDir, 0700); err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(storeDir, "state.json")
		manPath := filepath.Join(dir, "man.json")
		reqPath := filepath.Join(dir, "req.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})
		writeJSONFile(t, reqPath, makeReq(wire.Pins{pin1Seq1}))

		if _, err := run([]string{"discover", "--init", reqPath, statePath, manPath}); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(storeDir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		slices.Sort(names)
		want := []string{".state.json.lock", "state.json"}
		if !slices.Equal(names, want) {
			t.Fatalf("unexpected files in store dir: got %v, want %v", names, want)
		}
		b, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		var top map[string]wire.Raw
		if err := wire.Decode(b, &top); err != nil {
			t.Fatalf("stored state invalid JSON: %v", err)
		}
		if len(top) != 3 || string(top["version"]) != `"`+storeVersion+`"` {
			t.Fatalf("unexpected stored state top-level fields: %v", top)
		}
		j, pins, hasPins, err := loadStore(b, wire.Pins{pin1Seq1})
		if err != nil || !hasPins || len(pins) != 1 || pins[0].Public != pin1Seq1.Public || j.Statement().RefusedKey {
			t.Fatalf("loadStore mismatch: err=%v hasPins=%v pins=%#v st=%#v", err, hasPins, pins, j.Statement())
		}
	})

	t.Run("deleted state with leftover wider .pins file cannot mask gap", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		leftoverPins := filepath.Join(dir, ".state.json.pins")
		manPath := filepath.Join(dir, "man.json")
		reqOld := filepath.Join(dir, "req-old.json")
		reqBoth := filepath.Join(dir, "req-both.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})
		writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1Seq1}))
		writeJSONFile(t, reqBoth, makeReq(wire.Pins{pin1Seq1, pin1Seq2}))

		// Simulate a deleted state with an old, wider .pins file left behind.
		writeJSONFile(t, leftoverPins, wire.Pins{pin1Seq1, pin1Seq2})

		if _, err := run([]string{"discover", "--init", reqOld, statePath, manPath}); err != nil {
			t.Fatal(err)
		}
		v, err := run([]string{"discover", reqBoth, statePath})
		if err != nil {
			t.Fatal(err)
		}
		if !hasPredecessorIncomplete(v.(response).Cache.Issues) {
			t.Fatalf("leftover wider .pins file masked key widening gap: %#v", v)
		}
	})

	t.Run("older local-discovery/2 state without keys is readable and opens gap even with leftover .pins", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		leftoverPins := filepath.Join(dir, ".state.json.pins")
		reqPath := filepath.Join(dir, "req.json")
		writeJSONFile(t, reqPath, makeReq(wire.Pins{pin1Seq1}))
		writeJSONFile(t, leftoverPins, wire.Pins{pin1Seq1})

		var j discovery.Journal
		if err := j.Add(wire.Pins{pin1Seq1}, "origin", 1, rec1); err != nil {
			t.Fatal(err)
		}
		saved, err := j.Save()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, saved, 0600); err != nil {
			t.Fatal(err)
		}

		v, err := run([]string{"discover", reqPath, statePath})
		if err != nil {
			t.Fatal(err)
		}
		if !hasPredecessorIncomplete(v.(response).Cache.Issues) {
			t.Fatalf("older state without keys failed to open gap: %#v", v)
		}
		// Saved file is upgraded to single-file format carrying pins and refused_key=true.
		upgraded, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		j2, pins, hasPins, err := loadStore(upgraded, wire.Pins{pin1Seq1})
		if err != nil || !hasPins || len(pins) != 1 || !j2.Statement().RefusedKey {
			t.Fatalf("upgraded state mismatch: err=%v hasPins=%v pins=%#v st=%#v", err, hasPins, pins, j2.Statement())
		}
	})

	t.Run("restoring an older copy of the state file carries its own narrower keys and opens gap", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		backupPath := filepath.Join(dir, "backup.json")
		manOffer := filepath.Join(dir, "man-offer.json")
		manW := filepath.Join(dir, "man-w.json")
		reqOld := filepath.Join(dir, "req-old.json")
		reqBoth := filepath.Join(dir, "req-both.json")
		writeJSONFile(t, manOffer, []wire.Raw{rec1})
		writeJSONFile(t, manW, []wire.Raw{rec1, recW1ByS2})
		writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1Seq1}))
		writeJSONFile(t, reqBoth, makeReq(wire.Pins{pin1Seq1, pin1Seq2}))

		if _, err := run([]string{"discover", "--init", reqOld, statePath, manOffer}); err != nil {
			t.Fatal(err)
		}
		backup, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(backupPath, backup, 0600); err != nil {
			t.Fatal(err)
		}

		// Advance state with wider keys and --all-sources (ingesting withdrawal).
		if _, err := run([]string{"discover", "--all-sources", reqBoth, statePath, manW}); err == nil || err.Error() != "NO_MATCH" {
			t.Fatalf("expected NO_MATCH, got %v", err)
		}

		// Put the older state file back.
		if err := os.WriteFile(statePath, backup, 0600); err != nil {
			t.Fatal(err)
		}

		// Next run with wider keys MUST open the gap (cannot show offer 1 as complete).
		v, err := run([]string{"discover", reqBoth, statePath})
		if err != nil {
			t.Fatal(err)
		}
		if !hasPredecessorIncomplete(v.(response).Cache.Issues) {
			t.Fatalf("putting back older state file did not open gap: %#v", v)
		}
	})
}

func TestDiscoverStopAtEachWrite(t *testing.T) {
	rec1, recW1ByS2, pin1Seq1, pin1Seq2, pinA, pinB, pinC, makeReq := newDiscoverTestFixture(t, 106)
	hasPredecessorIncomplete := func(issues []discovery.Issue) bool {
		return slices.Contains(issues, discovery.Issue{Ref: "predecessor", Reason: "INCOMPLETE"})
	}
	copyState := func(t *testing.T, src string) string {
		t.Helper()
		dst := filepath.Join(t.TempDir(), "state.json")
		if b, err := os.ReadFile(src); err == nil {
			if err := os.WriteFile(dst, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return dst
	}

	// Simulate a stop at each write step of save().
	withWriteStop := func(t *testing.T, step string) (wantErr string, restore func()) {
		t.Helper()
		origSyncFile := syncFile
		origLink := linkFile
		origRemove := removeFile
		origRename := renameFile
		origSyncDir := syncDirectory
		restore = func() {
			syncFile = origSyncFile
			linkFile = origLink
			removeFile = origRemove
			renameFile = origRename
			syncDirectory = origSyncDir
		}
		switch step {
		case "temp_sync":
			syncFile = func(*os.File) error { return errors.New("stop at temp sync") }
			return "STATE_WRITE", restore
		case "link":
			linkFile = func(string, string) error { return errors.New("stop before link") }
			return "STATE_INSTALL", restore
		case "unlink_temp":
			removeFile = func(string) error { return errors.New("stop after link before unlink temp") }
			return "STATE_INSTALL", restore
		case "rename":
			renameFile = func(string, string) error { return errors.New("stop before rename") }
			return "STATE_INSTALL", restore
		case "dir_sync":
			syncDirectory = func(string) error { return errors.New("stop after install before dir sync") }
			return "STATE_SYNC", restore
		default:
			t.Fatalf("unknown stop step %q", step)
			return "", restore
		}
	}

	t.Run("init with leftover wider .pins stopped at each write", func(t *testing.T) {
		for _, step := range []string{"temp_sync", "link", "unlink_temp", "dir_sync"} {
			t.Run(step, func(t *testing.T) {
				dir := t.TempDir()
				statePath := filepath.Join(dir, "state.json")
				leftoverPins := filepath.Join(dir, ".state.json.pins")
				manPath := filepath.Join(dir, "man.json")
				reqOld := filepath.Join(dir, "req-old.json")
				reqBoth := filepath.Join(dir, "req-both.json")
				writeJSONFile(t, manPath, []wire.Raw{rec1})
				writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1Seq1}))
				writeJSONFile(t, reqBoth, makeReq(wire.Pins{pin1Seq1, pin1Seq2}))
				writeJSONFile(t, leftoverPins, wire.Pins{pin1Seq1, pin1Seq2})

				wantErr, restore := withWriteStop(t, step)
				_, err := run([]string{"discover", "--init", reqOld, statePath, manPath})
				restore()
				if err == nil || err.Error() != wantErr {
					t.Fatalf("%s: got %v, want %s", step, err, wantErr)
				}

				if step == "temp_sync" || step == "link" {
					// State file was not installed yet; --init can be retried cleanly.
					if _, err := os.Lstat(statePath); !os.IsNotExist(err) {
						t.Fatalf("%s: state file unexpectedly exists: %v", step, err)
					}
					if _, err := run([]string{"discover", "--init", reqOld, statePath, manPath}); err != nil {
						t.Fatalf("%s: retry --init failed: %v", step, err)
					}
				} else {
					// State file was installed atomically with both journal and narrower pins.
					if _, err := run([]string{"discover", "--init", reqOld, statePath, manPath}); err == nil || err.Error() != "STATE_EXISTS" {
						t.Fatalf("%s: expected STATE_EXISTS on second --init, got %v", step, err)
					}
				}
				// Next run with wider pins MUST open row-1 gap despite leftover wider .pins.
				v, err := run([]string{"discover", reqBoth, statePath})
				if err != nil {
					t.Fatalf("%s: next run with wider pins failed: %v", step, err)
				}
				if !hasPredecessorIncomplete(v.(response).Cache.Issues) {
					t.Fatalf("%s: failed open after stop on --init: %#v", step, v)
				}
			})
		}
	})

	t.Run("widening without all-sources stopped at each write", func(t *testing.T) {
		for _, step := range []string{"temp_sync", "rename", "dir_sync"} {
			t.Run(step, func(t *testing.T) {
				dir := t.TempDir()
				statePath := filepath.Join(dir, "state.json")
				manPath := filepath.Join(dir, "man.json")
				reqOld := filepath.Join(dir, "req-old.json")
				reqNew := filepath.Join(dir, "req-new.json")
				writeJSONFile(t, manPath, []wire.Raw{rec1})
				writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1Seq1}))
				writeJSONFile(t, reqNew, makeReq(wire.Pins{pin1Seq1, pinB}))

				if _, err := run([]string{"discover", "--init", reqOld, statePath, manPath}); err != nil {
					t.Fatal(err)
				}
				wantErr, restore := withWriteStop(t, step)
				_, err := run([]string{"discover", reqNew, statePath})
				restore()
				if err == nil || err.Error() != wantErr {
					t.Fatalf("%s: got %v, want %s", step, err, wantErr)
				}

				// Continuing with new pins MUST fail closed at every stop point.
				vNew, err := run([]string{"discover", reqNew, copyState(t, statePath)})
				if err != nil {
					t.Fatalf("%s (new pins): unexpected error %v", step, err)
				}
				if !hasPredecessorIncomplete(vNew.(response).Cache.Issues) {
					t.Fatalf("%s (new pins): failed open: %#v", step, vNew)
				}
				// With old pins: before rename, old state with old pins is unchanged (no widening happened yet);
				// after rename, new state already has refused_key=true so old pins stay incomplete.
				vOld, err := run([]string{"discover", reqOld, copyState(t, statePath)})
				if err != nil {
					t.Fatalf("%s (old pins): unexpected error %v", step, err)
				}
				if step == "dir_sync" && !hasPredecessorIncomplete(vOld.(response).Cache.Issues) {
					t.Fatalf("%s (old pins): lost refused_key after rename: %#v", step, vOld)
				}
			})
		}
	})

	t.Run("widening with all-sources and withdrawal stopped at each write never shows withdrawn offer complete", func(t *testing.T) {
		for _, step := range []string{"temp_sync", "rename", "dir_sync"} {
			t.Run(step, func(t *testing.T) {
				dir := t.TempDir()
				statePath := filepath.Join(dir, "state.json")
				manOffer := filepath.Join(dir, "man-offer.json")
				manW := filepath.Join(dir, "man-w.json")
				reqOld := filepath.Join(dir, "req-old.json")
				reqNew := filepath.Join(dir, "req-new.json")
				writeJSONFile(t, manOffer, []wire.Raw{rec1})
				writeJSONFile(t, manW, []wire.Raw{rec1, recW1ByS2})
				writeJSONFile(t, reqOld, makeReq(wire.Pins{pin1Seq1}))
				writeJSONFile(t, reqNew, makeReq(wire.Pins{pin1Seq1, pin1Seq2}))

				if _, err := run([]string{"discover", "--init", reqOld, statePath, manOffer}); err != nil {
					t.Fatal(err)
				}
				wantErr, restore := withWriteStop(t, step)
				_, err := run([]string{"discover", "--all-sources", reqNew, statePath, manW})
				restore()
				if err == nil || err.Error() != wantErr {
					t.Fatalf("%s: got %v, want %s", step, err, wantErr)
				}

				v, err := run([]string{"discover", reqNew, statePath})
				if step == "dir_sync" {
					// After rename: withdrawal was atomically persisted with new pins.
					if err == nil || err.Error() != "NO_MATCH" {
						t.Fatalf("%s: expected NO_MATCH after rename, got %v (%#v)", step, err, v)
					}
					if len(v.(response).Cache.Candidates) != 0 {
						t.Fatalf("%s: offer 1 resurrected after rename: %#v", step, v)
					}
				} else {
					// Before rename: old state still has old pins, so new pins open row-1 gap.
					if err != nil {
						t.Fatalf("%s: unexpected error %v", step, err)
					}
					if !hasPredecessorIncomplete(v.(response).Cache.Issues) {
						t.Fatalf("%s: showed withdrawn offer as complete before rename: %#v", step, v)
					}
				}
			})
		}
	})

	t.Run("narrowing with all-sources stopped at each write", func(t *testing.T) {
		for _, step := range []string{"temp_sync", "rename", "dir_sync"} {
			t.Run(step, func(t *testing.T) {
				dir := t.TempDir()
				statePath := filepath.Join(dir, "state.json")
				manPath := filepath.Join(dir, "man.json")
				reqWide := filepath.Join(dir, "req-wide.json")
				reqNarrow := filepath.Join(dir, "req-narrow.json")
				writeJSONFile(t, manPath, []wire.Raw{rec1})
				writeJSONFile(t, reqWide, makeReq(wire.Pins{pin1Seq1, pinA, pinB}))
				writeJSONFile(t, reqNarrow, makeReq(wire.Pins{pin1Seq1, pinA}))

				if _, err := run([]string{"discover", "--init", reqNarrow, statePath, manPath}); err != nil {
					t.Fatal(err)
				}
				if _, err := run([]string{"discover", reqWide, statePath}); err != nil {
					t.Fatal(err)
				}

				wantErr, restore := withWriteStop(t, step)
				_, err := run([]string{"discover", "--all-sources", reqNarrow, statePath, manPath})
				restore()
				if err == nil || err.Error() != wantErr {
					t.Fatalf("%s: got %v, want %s", step, err, wantErr)
				}

				// Re-accepting wide pins MUST ALWAYS be incomplete (before rename: old gap stays;
				// after rename: stored pins are narrow so wide pins open row-1 gap).
				vWide, err := run([]string{"discover", reqWide, copyState(t, statePath)})
				if err != nil {
					t.Fatalf("%s (wide): unexpected error %v", step, err)
				}
				if !hasPredecessorIncomplete(vWide.(response).Cache.Issues) {
					t.Fatalf("%s (wide): failed open: %#v", step, vWide)
				}
				// Continuing with narrow pins: before rename old gap stays; after rename
				// the complete --all-sources reading was atomically installed with narrow pins.
				vNarrow, err := run([]string{"discover", reqNarrow, copyState(t, statePath)})
				if err != nil {
					t.Fatalf("%s (narrow): unexpected error %v", step, err)
				}
				if step != "dir_sync" && !hasPredecessorIncomplete(vNarrow.(response).Cache.Issues) {
					t.Fatalf("%s (narrow): gap disappeared before rename: %#v", step, vNarrow)
				}
			})
		}
	})

	t.Run("simultaneous widen and narrow with all-sources stopped at each write", func(t *testing.T) {
		for _, priorGap := range []bool{false, true} {
			for _, step := range []string{"temp_sync", "rename", "dir_sync"} {
				dir := t.TempDir()
				statePath := filepath.Join(dir, "state.json")
				manPath := filepath.Join(dir, "man.json")
				reqInit := filepath.Join(dir, "req-init.json")
				reqAC := filepath.Join(dir, "req-ac.json")
				reqBC := filepath.Join(dir, "req-bc.json")
				writeJSONFile(t, manPath, []wire.Raw{rec1})
				writeJSONFile(t, reqInit, makeReq(wire.Pins{pin1Seq1, pinC}))
				writeJSONFile(t, reqAC, makeReq(wire.Pins{pin1Seq1, pinA, pinC}))
				writeJSONFile(t, reqBC, makeReq(wire.Pins{pin1Seq1, pinB, pinC}))

				if priorGap {
					if _, err := run([]string{"discover", "--init", reqInit, statePath, manPath}); err != nil {
						t.Fatal(err)
					}
					if _, err := run([]string{"discover", reqAC, statePath}); err != nil {
						t.Fatal(err)
					}
				} else {
					if _, err := run([]string{"discover", "--init", reqAC, statePath, manPath}); err != nil {
						t.Fatal(err)
					}
				}

				wantErr, restore := withWriteStop(t, step)
				_, err := run([]string{"discover", "--all-sources", reqBC, statePath, manPath})
				restore()
				if err == nil || err.Error() != wantErr {
					t.Fatalf("priorGap=%v %s: got %v, want %s", priorGap, step, err, wantErr)
				}

				// Before rename: old (journal, AC) is intact -> BC widens and opens gap; AC keeps priorGap.
				// After rename: new (journal, BC) is intact (complete under BC) -> AC widens (re-accepts A) and opens gap.
				vAC, err := run([]string{"discover", reqAC, copyState(t, statePath)})
				if err != nil {
					t.Fatalf("priorGap=%v %s (AC): %v", priorGap, step, err)
				}
				vBC, err := run([]string{"discover", reqBC, copyState(t, statePath)})
				if err != nil {
					t.Fatalf("priorGap=%v %s (BC): %v", priorGap, step, err)
				}
				if step == "dir_sync" {
					if !hasPredecessorIncomplete(vAC.(response).Cache.Issues) {
						t.Fatalf("priorGap=%v %s (AC): failed open after rename: %#v", priorGap, step, vAC)
					}
				} else {
					if !hasPredecessorIncomplete(vBC.(response).Cache.Issues) {
						t.Fatalf("priorGap=%v %s (BC): failed open before rename: %#v", priorGap, step, vBC)
					}
					if priorGap && !hasPredecessorIncomplete(vAC.(response).Cache.Issues) {
						t.Fatalf("priorGap=%v %s (AC): lost prior gap before rename: %#v", priorGap, step, vAC)
					}
				}
			}
		}
	})
}

func TestDiscoverAuditGuards(t *testing.T) {
	rec1, _, pin1Seq1, _, _, _, _, makeReq := newDiscoverTestFixture(t, 109)

	t.Run("leftover temp file and lock file do not interfere", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		manPath := filepath.Join(dir, "man.json")
		reqPath := filepath.Join(dir, "req.json")
		writeJSONFile(t, manPath, []wire.Raw{rec1})
		writeJSONFile(t, reqPath, makeReq(wire.Pins{pin1Seq1}))

		if err := os.WriteFile(filepath.Join(dir, ".journal-leftover"), []byte("{broken"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".state.json.lock"), []byte{}, 0600); err != nil {
			t.Fatal(err)
		}

		if _, err := run([]string{"discover", "--init", reqPath, statePath, manPath}); err != nil {
			t.Fatalf("init failed with leftover temp/lock: %v", err)
		}
		if _, err := run([]string{"discover", reqPath, statePath}); err != nil {
			t.Fatalf("discover failed with leftover temp/lock: %v", err)
		}
	})

	t.Run("malformed single-file state with missing pins is refused", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "state.json")
		reqPath := filepath.Join(dir, "req.json")
		writeJSONFile(t, reqPath, makeReq(wire.Pins{pin1Seq1}))

		bad := `{"version":"` + storeVersion + `","journal":{"version":"local-discovery/2","events":[]}}`
		if err := os.WriteFile(statePath, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := run([]string{"discover", reqPath, statePath}); err == nil || !strings.HasPrefix(err.Error(), "STATE_") {
			t.Fatalf("expected STATE_ error for missing pins field, got %v", err)
		}
	})
}
