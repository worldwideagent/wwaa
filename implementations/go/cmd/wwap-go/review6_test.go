package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/worldwideagent/wwaa/implementations/go/discovery"
	"github.com/worldwideagent/wwaa/implementations/go/evidence"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func makeCLISeed(b byte) wire.Seed {
	s := wire.Seed(make([]byte, ed25519.SeedSize))
	for i := range s {
		s[i] = b
	}
	return s
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSaveSyncsDirectoryAndChecksErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.json")
	j := new(discovery.Journal)

	// Positive: syncDirectory is called for both init=true (Link) and init=false (Rename).
	orig := syncDirectory
	defer func() { syncDirectory = orig }()
	calls := 0
	var syncedDir string
	syncDirectory = func(d string) error {
		calls++
		syncedDir = d
		return orig(d)
	}
	if err := save(path, j, wire.Pins{}, true); err != nil {
		t.Fatalf("save init failed: %v", err)
	}
	if calls != 1 || syncedDir != filepath.Clean(dir) {
		t.Fatalf("save init did not sync dir: calls=%d dir=%q want=%q", calls, syncedDir, filepath.Clean(dir))
	}
	if err := save(path, j, wire.Pins{}, false); err != nil {
		t.Fatalf("save update failed: %v", err)
	}
	if calls != 2 || syncedDir != filepath.Clean(dir) {
		t.Fatalf("save update did not sync dir: calls=%d dir=%q want=%q", calls, syncedDir, filepath.Clean(dir))
	}

	// Negative: directory sync error fails save instead of reporting success.
	syncDirectory = func(string) error { return errors.New("disk sync failed") }
	if err := save(path, j, wire.Pins{}, false); err == nil || err.Error() != "STATE_SYNC" {
		t.Fatalf("save ignored dir sync error: %v", err)
	}
}

func TestDiscoverTruncatesReturnedListAndChoosesFromFullSet(t *testing.T) {
	dir := t.TempDir()
	s := makeCLISeed(55)
	pub := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(s)[32:])
	scope := evidence.Scope{Observer: "obs", Domain: "d", Policy: "p", Cohort: "c", Use: "u", Audience: "demo"}

	var pins wire.Pins
	var catalog []wire.Raw
	var approvals []discovery.Approval
	var chosenOffer wire.Offer

	// Create 135 valid offers: 134 with another capability, and 1 matching target
	// placed among them, plus also test 135 matching offers so Alternatives truncates too.
	for i := range 135 {
		issuer := fmt.Sprintf("svc-%03d", i)
		capName := "other-cap"
		if i == 134 {
			capName = "target-cap"
		}
		o := wire.Offer{
			Header: wire.Header{
				Key:      wire.Key{Issuer: issuer, Role: "service", Capability: capName, Audience: "demo"},
				Profile:  wire.Profile,
				Sequence: 1,
			},
			Release:   "v1",
			Expires:   2500000000,
			Transport: "HTTPS",
			Endpoint:  fmt.Sprintf("https://svc-%03d.example/api", i),
			Terms:     "t",
			Proof:     "p",
			Effect:    "observe",
			Rails:     []wire.Rail{},
		}
		rec, err := wire.Sign(o, s)
		if err != nil {
			t.Fatal(err)
		}
		catalog = append(catalog, rec)
		pins = append(pins, wire.Pin{
			Key: o.Key, Public: pub, First: 1, Last: 10, Start: 1, End: 2600000000,
			Endpoint: o.Endpoint, Control: "ctrl-" + issuer, Active: true,
		})
		if i == 134 {
			chosenOffer = o
			sub, err := evidence.Bind(o, wire.Tuple{}, "ctrl-"+issuer)
			if err != nil {
				t.Fatal(err)
			}
			approvals = append(approvals, discovery.Approval{
				Subject: sub, Scope: scope, Principal: "pr", Authority: "auth",
				Mapping: "map-1", Exposure: 0, Until: 2600000000,
			})
		}
	}

	req := discovery.Request{
		Need: discovery.Need{
			Scope: scope, Principal: "pr", Authority: "auth",
			Service:    discovery.Criteria{Capability: "target-cap", Release: "v1", Terms: "t", Proof: "p", Effect: "observe", Transport: "HTTPS"},
			Adapter:    []discovery.Criteria{},
			Settlement: []discovery.Criteria{},
			Rails:      []wire.Rail{},
			AllowFree:  true, Trial: true, MaxExposure: 0,
		},
		Pins:      pins,
		Approvals: approvals,
		Histories: []evidence.History{},
	}
	reqPath := filepath.Join(dir, "req.json")
	manPath := filepath.Join(dir, "manifest.json")
	statePath := filepath.Join(dir, "state.json")
	writeJSONFile(t, reqPath, req)
	writeJSONFile(t, manPath, catalog)

	v, err := run([]string{"discover", "--init", reqPath, statePath, manPath})
	if err != nil {
		t.Fatalf("discover with >128 candidates failed: %v", err)
	}
	resp := v.(response)
	if !resp.Truncated {
		t.Fatal("expected Truncated=true for 135 candidates")
	}
	if len(resp.Cache.Candidates) != candidateLimit {
		t.Fatalf("Cache.Candidates len=%d, want %d", len(resp.Cache.Candidates), candidateLimit)
	}
	if len(resp.Selection.Alternatives) != 1 || resp.Selection.Alternatives[0].Roles[0].Candidate.Offer.Issuer != chosenOffer.Issuer {
		t.Fatalf("selection did not choose from full candidate list: %#v", resp.Selection.Alternatives)
	}
}

func TestDiscoverManifestOverBudgetIsIncomplete(t *testing.T) {
	dir := t.TempDir()
	bigPath := filepath.Join(dir, "big.json")
	if err := os.WriteFile(bigPath, make([]byte, budget+1), 0600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "state.json")
	v, err := run([]string{"discover", "--init", "../../examples/request.json", statePath, bigPath})
	if err == nil || err.Error() != "UNRESOLVED" {
		t.Fatalf("over-budget manifest: got %v, want UNRESOLVED", err)
	}
	resp := v.(response)
	if !resp.Truncated || len(resp.Coverage) != 1 || resp.Coverage[0].Status != "incomplete" {
		t.Fatalf("over-budget manifest coverage: %#v", resp)
	}
}

func TestConcurrentDiscoverTwoRealProcesses(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "wwap-go")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build wwap-go: %v\n%s", err, out)
	}

	s := makeCLISeed(77)
	pub := base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(s)[32:])
	scope := evidence.Scope{Observer: "obs", Domain: "d", Policy: "p", Cohort: "c", Use: "u", Audience: "demo"}
	o := wire.Offer{
		Header: wire.Header{
			Key:      wire.Key{Issuer: "demo:svc", Role: "service", Capability: "cap", Audience: "demo"},
			Profile:  wire.Profile,
			Sequence: 1,
		},
		Release: "v1", Expires: 2500000000, Transport: "HTTPS", Endpoint: "https://svc.example/api",
		Terms: "t", Proof: "p", Effect: "observe", Rails: []wire.Rail{},
	}
	offerRec, err := wire.Sign(o, s)
	if err != nil {
		t.Fatal(err)
	}
	w := wire.Withdrawal{Header: o.Header, Withdrawn: true}
	w.Sequence = 2
	withdrawRec, err := wire.Sign(w, s)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := evidence.Bind(o, wire.Tuple{}, "ctrl")
	if err != nil {
		t.Fatal(err)
	}
	req := discovery.Request{
		Need: discovery.Need{
			Scope: scope, Principal: "pr", Authority: "auth",
			Service:    discovery.Criteria{Capability: "cap", Release: "v1", Terms: "t", Proof: "p", Effect: "observe", Transport: "HTTPS"},
			Adapter:    []discovery.Criteria{},
			Settlement: []discovery.Criteria{},
			Rails:      []wire.Rail{},
			AllowFree:  true, Trial: true, MaxExposure: 0,
		},
		Pins: wire.Pins{{
			Key: o.Key, Public: pub, First: 1, Last: 10, Start: 1, End: 2600000000,
			Endpoint: o.Endpoint, Control: "ctrl", Active: true,
		}},
		Approvals: []discovery.Approval{{
			Subject: sub, Scope: scope, Principal: "pr", Authority: "auth",
			Mapping: "m", Exposure: 0, Until: 2600000000,
		}},
		Histories: []evidence.History{},
	}
	reqPath := filepath.Join(dir, "req.json")
	offerMan := filepath.Join(dir, "offer.json")
	withdrawMan := filepath.Join(dir, "withdraw.json")
	writeJSONFile(t, reqPath, req)
	writeJSONFile(t, offerMan, []wire.Raw{offerRec})
	writeJSONFile(t, withdrawMan, []wire.Raw{withdrawRec})

	// Run multiple rounds of two concurrent real processes against the same store:
	// Process A ingests withdrawal seq 2 while Process B ingests old offer seq 1.
	for round := range 5 {
		statePath := filepath.Join(dir, fmt.Sprintf("state-%d.json", round))
		initCmd := exec.Command(bin, "discover", "--init", reqPath, statePath, offerMan)
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("round %d init failed: %v\n%s", round, err, out)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		runProc := func(man string) {
			defer wg.Done()
			cmd := exec.Command(bin, "discover", reqPath, statePath, man)
			_, _ = cmd.CombinedOutput()
		}
		go runProc(withdrawMan)
		go runProc(offerMan)
		wg.Wait()

		// Final store MUST still hold withdrawal seq 2, never resurrecting offer seq 1.
		saved, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatalf("round %d read final state: %v", round, err)
		}
		j, _, _, err := loadStore(saved, req.Pins)
		if err != nil {
			t.Fatalf("round %d restore final state: %v", round, err)
		}
		view := j.View(req.Pins, 2000000000)
		if len(view.Candidates) != 0 || len(view.Issues) != 1 || view.Issues[0].Reason != "WITHDRAWN" {
			t.Fatalf("round %d lost withdrawal after concurrent processes: %#v", round, view)
		}
	}

	// Dead process test: acquire lock in a child process and SIGKILL it; next discover must succeed.
	statePath := filepath.Join(dir, "crash-state.json")
	initCmd := exec.Command(bin, "discover", "--init", reqPath, statePath, offerMan)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("crash test init failed: %v\n%s", err, out)
	}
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
	n, err := stdout.Read(buf)
	if err != nil || string(buf[:n]) != "LOCKED" {
		_ = helper.Process.Kill()
		t.Fatalf("helper did not lock: n=%d buf=%q err=%v", n, string(buf[:n]), err)
	}

	// While helper holds the lock, start a real discover process; it MUST wait for the lock.
	afterKill := exec.Command(bin, "discover", reqPath, statePath, withdrawMan)
	type res struct {
		out []byte
		err error
	}
	doneCh := make(chan res, 1)
	go func() {
		out, err := afterKill.CombinedOutput()
		doneCh <- res{out, err}
	}()
	select {
	case r := <-doneCh:
		_ = helper.Process.Kill()
		_ = helper.Wait()
		t.Fatalf("discover completed while another process held the store lock: err=%v out=%s", r.err, r.out)
	case <-time.After(200 * time.Millisecond):
	}

	// Kill the lock holder with SIGKILL; the waiting discover process must acquire the lock and finish.
	if err := helper.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = helper.Wait()
	<-doneCh

	saved, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("after kill read state: %v", err)
	}
	j, _, _, err := loadStore(saved, req.Pins)
	if err != nil {
		t.Fatalf("after kill restore: %v", err)
	}
	if view := j.View(req.Pins, 2000000000); len(view.Candidates) != 0 || len(view.Issues) != 1 || view.Issues[0].Reason != "WITHDRAWN" {
		t.Fatalf("store unusable after lock holder died: %#v", view)
	}
}

func TestLockHolderHelper(t *testing.T) {
	path := os.Getenv("WWAP_HOLD_LOCK")
	if path == "" {
		return
	}
	unlock, err := lockStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	_, _ = os.Stdout.Write([]byte("LOCKED"))
	time.Sleep(time.Hour)
}
