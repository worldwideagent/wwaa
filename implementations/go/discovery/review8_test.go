package discovery

import (
	"encoding/json/v2"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"testing"
)

func TestNoteKeyAcceptedOpensRow1Gap(t *testing.T) {
	s1 := reviewSeed(210)
	s2 := reviewSeed(211)
	k1 := keyRing{publicKey(s1)}
	both := keyRing{publicKey(s1), publicKey(s2)}

	o1 := sample()
	o1.Capability = "cap-1"
	o2 := sample()
	o2.Capability = "cap-2"
	r1 := mustReviewSign(t, o1, s1)
	r2 := mustReviewSign(t, o2, s2)

	q1 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-1", "audience": "a"})
	q2 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-2", "audience": "a"})
	qOther := rawQuery(t, map[string]any{"role": "service", "capability": "unrelated", "audience": "other-aud"})
	qImpossible := rawQuery(t, map[string]any{"role": "service", "capability": "cap-1", "audience": "a", "issuers": []string{}})

	t.Run("reaches all non-impossible answers and ends only on complete SourcesRead after it", func(t *testing.T) {
		var j Journal
		if err := j.Add(k1, "origin", 1, r1); err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(&j, 2, q1, k1); err != nil || !got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("baseline before key accepted: %#v %v", got, err)
		}

		// Accepting s2 opens row 1 gap across all non-impossible answers.
		j.NoteKeyAccepted()
		if !j.Statement().RefusedKey {
			t.Fatalf("NoteKeyAccepted did not set Statement.RefusedKey: %#v", j.Statement())
		}
		for name, q := range map[string][]byte{"own": q1, "new": q2, "unrelated": qOther} {
			got, err := ResolveJournal(&j, 2, q, both)
			if err != nil || got.Complete {
				t.Fatalf("NoteKeyAccepted did not reach %s query: %#v %v", name, got, err)
			}
		}
		// Closed impossible-need list stays complete.
		if got, err := ResolveJournal(&j, 2, qImpossible, both); err != nil || !got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("impossible need became incomplete: %#v %v", got, err)
		}

		// Single authentic record arrival does NOT end the gap.
		if err := j.Add(both, "origin", 3, r2); err != nil {
			t.Fatal(err)
		}
		if got, err := ResolveJournal(&j, 3, q1, both); err != nil || got.Complete || len(got.Candidates) != 1 {
			t.Fatalf("single-key Add wrongly ended later-accepted-key gap: %#v %v", got, err)
		}

		// Incomplete SourcesRead (returns false) does NOT end the gap.
		j.SourcesRead(func() bool {
			_ = j.Add(both, "mirror-a", 4, r1)
			return false
		})
		if !j.Statement().RefusedKey {
			t.Fatalf("incomplete SourcesRead cleared RefusedKey: %#v", j.Statement())
		}
		if got, err := ResolveJournal(&j, 4, q1, both); err != nil || got.Complete {
			t.Fatalf("incomplete SourcesRead ended later-accepted-key gap: %#v %v", got, err)
		}

		// Complete SourcesRead that began AFTER NoteKeyAccepted ends the gap.
		j.SourcesRead(func() bool {
			_ = j.Add(both, "mirror-a", 5, r1)
			return true
		})
		if j.Statement().RefusedKey {
			t.Fatalf("complete SourcesRead did not clear RefusedKey: %#v", j.Statement())
		}
		for name, q := range map[string][]byte{"own": q1, "new": q2, "unrelated": qOther} {
			got, err := ResolveJournal(&j, 5, q, both)
			if err != nil || !got.Complete {
				t.Fatalf("complete SourcesRead did not clear gap for %s: %#v %v", name, got, err)
			}
		}
	})

	t.Run("NoteKeyAccepted during SourcesRead stays open until a later complete SourcesRead", func(t *testing.T) {
		var j Journal
		if err := j.Add(k1, "origin", 1, r1); err != nil {
			t.Fatal(err)
		}
		j.SourcesRead(func() bool {
			j.NoteKeyAccepted()
			_ = j.Add(both, "origin", 2, r2)
			return true
		})
		if !j.Statement().RefusedKey {
			t.Fatalf("NoteKeyAccepted during SourcesRead was cleared: %#v", j.Statement())
		}
		if got, err := ResolveJournal(&j, 2, q1, both); err != nil || got.Complete {
			t.Fatalf("NoteKeyAccepted during SourcesRead became complete: %#v %v", got, err)
		}
		// A subsequent complete SourcesRead ends it.
		j.SourcesRead(func() bool { return true })
		if got, err := ResolveJournal(&j, 3, q1, both); err != nil || !got.Complete {
			t.Fatalf("subsequent SourcesRead did not end gap: %#v %v", got, err)
		}
	})

	t.Run("opens gap even on an empty journal", func(t *testing.T) {
		var j Journal
		j.NoteKeyAccepted()
		if !j.Statement().RefusedKey {
			t.Fatalf("empty journal NoteKeyAccepted did not set RefusedKey: %#v", j.Statement())
		}
		if got, err := ResolveJournal(&j, 2, q1, k1); err != nil || got.Complete || len(got.Candidates) != 0 {
			t.Fatalf("empty journal with NoteKeyAccepted became complete: %#v %v", got, err)
		}
	})
}

func TestNoteKeyAcceptedSurvivesSaveRestoreExportImport(t *testing.T) {
	s1 := reviewSeed(212)
	k1 := keyRing{publicKey(s1)}
	none := keyRing{}

	o1 := sample()
	o1.Capability = "cap-1"
	r1 := mustReviewSign(t, o1, s1)
	q1 := rawQuery(t, map[string]any{"role": "service", "capability": "cap-1", "audience": "a"})

	var j Journal
	if err := j.Add(k1, "origin", 1, r1); err != nil {
		t.Fatal(err)
	}
	j.NoteKeyAccepted()

	// Save writes refused_key: true and Restore preserves it even when all kept signatures are accepted.
	saved, err := j.Save()
	if err != nil {
		t.Fatal(err)
	}
	var rawState map[string]wire.Raw
	if err := json.Unmarshal(saved, &rawState); err != nil {
		t.Fatal(err)
	}
	var stmtObj map[string]wire.Raw
	if err := json.Unmarshal(rawState["statement"], &stmtObj); err != nil {
		t.Fatal(err)
	}
	if string(stmtObj["refused_key"]) != "true" {
		t.Fatalf("Save did not serialize NoteKeyAccepted in refused_key: %s", saved)
	}
	restored, err := Restore(saved, k1)
	if err != nil {
		t.Fatal(err)
	}
	if !restored.Statement().RefusedKey {
		t.Fatalf("Restore lost RefusedKey: %#v", restored.Statement())
	}
	if got, err := ResolveJournal(restored, 2, q1, k1); err != nil || got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("Restore with NoteKeyAccepted became complete: %#v %v", got, err)
	}

	// Export and ImportState preserve it in Statement.RefusedKey.
	exp := roundTripPortable(t, j.Export(k1))
	if !exp.Statement.RefusedKey {
		t.Fatalf("Export lost RefusedKey: %#v", exp.Statement)
	}
	imported, err := ImportState(exp, k1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !imported.Statement().RefusedKey {
		t.Fatalf("ImportState lost RefusedKey: %#v", imported.Statement())
	}
	if got, err := ResolveJournal(imported, 2, q1, k1); err != nil || got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("ImportState with NoteKeyAccepted became complete: %#v %v", got, err)
	}

	// Older saved state without new fields still restores cleanly.
	older := []byte(`{"version":"local-discovery/2","events":[{"source":"origin","seen":1,"signed":` + mustJSONString(t, string(r1)) + `}],"statement":{"refused_key":true}}`)
	oldRestored, err := Restore(older, k1)
	if err != nil {
		t.Fatalf("Restore failed on older saved state: %v", err)
	}
	if got, err := ResolveJournal(oldRestored, 2, q1, k1); err != nil || got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("older saved state refused_key lost: %#v %v", got, err)
	}

	// Offline change: restore under widened profile, caller tells journal via NoteKeyAccepted.
	var clean Journal
	if err := clean.Add(k1, "origin", 1, r1); err != nil {
		t.Fatal(err)
	}
	cleanSaved, err := clean.Save()
	if err != nil {
		t.Fatal(err)
	}
	afterOffline, err := Restore(cleanSaved, none)
	if err != nil {
		t.Fatal(err)
	}
	afterOffline.NoteKeyAccepted()
	if got, err := ResolveJournal(afterOffline, 2, q1, k1); err != nil || got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("offline key acceptance did not keep answer incomplete: %#v %v", got, err)
	}
	afterOffline.SourcesRead(func() bool { return true })
	if got, err := ResolveJournal(afterOffline, 3, q1, k1); err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("SourcesRead did not end offline key acceptance gap: %#v %v", got, err)
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReplaceAuthStep(t *testing.T) {
	s1 := reviewSeed(213)
	s2 := reviewSeed(214)
	k1 := keyRing{publicKey(s1)}
	both := keyRing{publicKey(s1), publicKey(s2)}
	none := keyRing{}

	o1 := sample()
	r1 := string(mustReviewSign(t, o1, s1))
	q := rawQuery(t, basicQuery("service"))
	empty := []string{}

	// ReplaceAuth with keyAccepted=true opens row 1 gap in Resolve and ExportState.
	got, err := Resolve(2, []Step{
		{Ingest: &r1, Source: "origin"},
		ReplaceAuth(both, true),
	}, q, k1)
	if err != nil || got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("ReplaceAuth(true) in Resolve: %#v %v", got, err)
	}
	exp, err := ExportState(2, []Step{
		{Ingest: &r1, Source: "origin"},
		ReplaceAuth(both, true),
	}, k1)
	if err != nil || !exp.Statement.RefusedKey {
		t.Fatalf("ReplaceAuth(true) in ExportState: %#v %v", exp, err)
	}

	// AllSources after ReplaceAuth(true) ends the gap.
	got, err = Resolve(2, []Step{
		{Ingest: &r1, Source: "origin"},
		ReplaceAuth(both, true),
		{AllSources: &empty},
	}, q, k1)
	if err != nil || !got.Complete || len(got.Candidates) != 1 {
		t.Fatalf("AllSources after ReplaceAuth(true): %#v %v", got, err)
	}

	// ReplaceAuth with keyAccepted=false opens no gap.
	got, err = Resolve(2, []Step{
		{Ingest: &r1, Source: "origin"},
		ReplaceAuth(none, false),
	}, q, k1)
	if err != nil || !got.Complete || len(got.Candidates) != 0 {
		t.Fatalf("ReplaceAuth(false) wrongly opened gap: %#v %v", got, err)
	}
	exp, err = ExportState(2, []Step{
		{Ingest: &r1, Source: "origin"},
		ReplaceAuth(none, false),
	}, k1)
	if err != nil || exp.Statement.RefusedKey {
		t.Fatalf("ReplaceAuth(false) set RefusedKey: %#v %v", exp, err)
	}

	// Nil auth in ReplaceAuth or zero AuthChange is rejected as RUN_INPUT.
	if _, err := Resolve(2, []Step{ReplaceAuth(nil, false)}, q, k1); err == nil || err.Error() != "RUN_INPUT" {
		t.Fatalf("ReplaceAuth(nil): got %v, want RUN_INPUT", err)
	}
	if _, err := Resolve(2, []Step{{Auth: &AuthChange{}}}, q, k1); err == nil || err.Error() != "RUN_INPUT" {
		t.Fatalf("zero AuthChange: got %v, want RUN_INPUT", err)
	}
}
