package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/worldwideagent/wwaa/implementations/go/discovery"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
)

func examPub(seed []byte) string {
	return hex.EncodeToString(ed25519.NewKeyFromSeed(seed)[32:])
}

func TestTrustStepAcceptsLaterInRunAndExport(t *testing.T) {
	s1 := examSeed(201)
	s2 := examSeed(202)
	pub1 := examPub(s1)
	pub2 := examPub(s2)

	o1 := examOffer()
	o1.Sequence = 1
	r1 := mustSignExam(t, o1, s1)

	o2 := examOffer()
	o2.Capability = "cap-b"
	o2.Sequence = 1
	r2 := mustSignExam(t, o2, s2)

	qA := map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"}
	qOther := map[string]any{"role": "service", "capability": "cap-unrelated", "audience": "other-aud"}
	qImpossible := map[string]any{"role": "service", "capability": "cap-a", "audience": "demo", "issuers": []string{}}

	entry := func(issuer, pub string, roles, auds []string, caps *[]string) map[string]any {
		m := map[string]any{
			"issuer":     issuer,
			"public_key": pub,
			"roles":      roles,
			"audiences":  auds,
		}
		if caps != nil {
			m["capabilities"] = *caps
		}
		return m
	}
	caps := func(ss ...string) *[]string { return &ss }

	base := []map[string]any{entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a"))}

	wideningCases := []struct {
		name  string
		start []map[string]any
		next  []map[string]any
	}{
		{
			name:  "new key for same issuer",
			start: base,
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
				entry("demo:service", pub2, []string{"service"}, []string{"demo"}, caps("cap-a")),
			},
		},
		{
			name:  "new key for another issuer",
			start: base,
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
				entry("demo:other", pub2, []string{"service"}, []string{"demo"}, caps("cap-a")),
			},
		},
		{
			name:  "replace key A with key B",
			start: base,
			next:  []map[string]any{entry("demo:service", pub2, []string{"service"}, []string{"demo"}, caps("cap-a"))},
		},
		{
			name:  "same key granted to additional issuer",
			start: base,
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
				entry("demo:other", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
			},
		},
		{
			name:  "wider role",
			start: base,
			next:  []map[string]any{entry("demo:service", pub1, []string{"service", "adapter"}, []string{"demo"}, caps("cap-a"))},
		},
		{
			name:  "wider audience",
			start: base,
			next:  []map[string]any{entry("demo:service", pub1, []string{"service"}, []string{"demo", "demo2"}, caps("cap-a"))},
		},
		{
			name:  "additional capability",
			start: base,
			next:  []map[string]any{entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a", "cap-b"))},
		},
		{
			name:  "explicit capabilities widened to all capabilities",
			start: base,
			next:  []map[string]any{entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil)},
		},
		{
			name:  "empty capabilities widened to one capability",
			start: []map[string]any{entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps())},
			next:  base,
		},
		{
			name:  "empty roles widened to service",
			start: []map[string]any{entry("demo:service", pub1, []string{}, []string{"demo"}, caps("cap-a"))},
			next:  base,
		},
		{
			name:  "empty audiences widened to demo",
			start: []map[string]any{entry("demo:service", pub1, []string{"service"}, []string{}, caps("cap-a"))},
			next:  base,
		},
		{
			name:  "empty trust widened to key",
			start: []map[string]any{},
			next:  base,
		},
		{
			name: "split entry adds one new combination",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
				entry("demo:service", pub1, []string{"adapter"}, []string{"demo2"}, caps("cap-a")),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service", "adapter"}, []string{"demo", "demo2"}, caps("cap-a")),
			},
		},
	}

	for _, tc := range wideningCases {
		t.Run(tc.name, func(t *testing.T) {
			steps := []map[string]any{
				{"ingest": r1, "source": "a"},
				{"trust": tc.next},
			}
			// Own query and unrelated query must both be incomplete.
			for qLabel, q := range map[string]map[string]any{"own": qA, "unrelated": qOther} {
				ans := mustCallOK(t, "directory.run", map[string]any{
					"now":   1999999000,
					"trust": tc.start,
					"steps": steps,
					"query": q,
				})
				if m := ans.Value.(discovery.Matches); m.Complete {
					t.Fatalf("%s (%s query): got complete=true, want false", tc.name, qLabel)
				}
			}
			// Closed impossible-need list stays complete.
			ansImp := mustCallOK(t, "directory.run", map[string]any{
				"now":   1999999000,
				"trust": tc.start,
				"steps": steps,
				"query": qImpossible,
			})
			if m := ansImp.Value.(discovery.Matches); !m.Complete || len(m.Candidates) != 0 {
				t.Fatalf("%s impossible need: got %#v, want empty complete", tc.name, m)
			}
			// directory.export must set refused=true.
			ansExp := mustCallOK(t, "directory.export", map[string]any{
				"now":   1999999000,
				"trust": tc.start,
				"steps": steps,
			})
			if st := ansExp.Value.(examState); !st.Refused {
				t.Fatalf("%s export: got refused=false, want true (%#v)", tc.name, st)
			}
			// all_sources ends the gap in both directory.run and directory.export.
			stepsAfterRead := append(steps, map[string]any{"all_sources": []string{r1}})
			ansRead := mustCallOK(t, "directory.run", map[string]any{
				"now":   1999999000,
				"trust": tc.start,
				"steps": stepsAfterRead,
				"query": qOther,
			})
			if m := ansRead.Value.(discovery.Matches); !m.Complete {
				t.Fatalf("%s after all_sources: got complete=false, want true", tc.name)
			}
			ansExpRead := mustCallOK(t, "directory.export", map[string]any{
				"now":   1999999000,
				"trust": tc.start,
				"steps": stepsAfterRead,
			})
			if st := ansExpRead.Value.(examState); st.Refused {
				t.Fatalf("%s export after all_sources: got refused=true, want false", tc.name)
			}
		})
	}

	t.Run("retire then reaccept compares against previous trust step and opens row 1", func(t *testing.T) {
		both := []map[string]any{
			entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil),
			entry("demo:service", pub2, []string{"service"}, []string{"demo"}, nil),
		}
		only1 := both[:1]
		// Start with both -> retire key 2 (no gap) -> reaccept key 2 (opens gap!).
		steps := []map[string]any{
			{"ingest": r1, "source": "a"},
			{"trust": only1},
			{"trust": both},
		}
		ans := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": both,
			"steps": steps,
			"query": qA,
		})
		if m := ans.Value.(discovery.Matches); m.Complete || len(m.Candidates) != 1 {
			t.Fatalf("retire then reaccept: got %#v, want 1 candidate incomplete", m)
		}
		// Restart and single ingest do not end row 1.
		stepsKeep := append(steps, map[string]any{"restart": true}, map[string]any{"ingest": r2, "source": "a"})
		ansKeep := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": both,
			"steps": stepsKeep,
			"query": qA,
		})
		if m := ansKeep.Value.(discovery.Matches); m.Complete || len(m.Candidates) != 1 {
			t.Fatalf("restart+ingest wrongly ended row 1: %#v", m)
		}
		// Export carries refused=true through handover, and only all_sources ends it.
		exp := mustCallOK(t, "directory.export", map[string]any{
			"now":   1999999000,
			"trust": both,
			"steps": stepsKeep,
		}).Value.(examState)
		if !exp.Refused {
			t.Fatalf("export lost refused=true: %#v", exp)
		}
		ansHo := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": both,
			"steps": []map[string]any{{"handover": exp}},
			"query": qA,
		})
		if m := ansHo.Value.(discovery.Matches); m.Complete || len(m.Candidates) != 1 {
			t.Fatalf("handover lost refused=true from later-accepted key: %#v", m)
		}
		ansHoRead := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": both,
			"steps": []map[string]any{{"handover": exp}, {"all_sources": []string{r1, r2}}},
			"query": qA,
		})
		if m := ansHoRead.Value.(discovery.Matches); !m.Complete || len(m.Candidates) != 1 {
			t.Fatalf("all_sources after handover did not clear refused=true: %#v", m)
		}
	})

	t.Run("old offer held when later-accepted key withdrew it earlier stays incomplete", func(t *testing.T) {
		// Exact fault from the prompt: reader refuses withdrawal signed by untrusted key 2,
		// holds seq 1 signed by key 1, later accepts key 2 -> answer MUST be incomplete!
		w := wire.Withdrawal{Header: o1.Header, Withdrawn: true}
		w.Sequence = 2
		recW, err := wire.Sign(w, hexSeed(s2))
		if err != nil {
			t.Fatal(err)
		}
		t1 := []map[string]any{entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil)}
		tBoth := []map[string]any{
			entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil),
			entry("demo:service", pub2, []string{"service"}, []string{"demo"}, nil),
		}
		ans := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": t1,
			"steps": []map[string]any{
				{"ingest": r1, "source": "a"},
				{"ingest": string(recW), "source": "a"},
				{"trust": tBoth},
			},
			"query": qA,
		})
		if m := ans.Value.(discovery.Matches); m.Complete || len(m.Candidates) != 1 {
			t.Fatalf("missed withdrawal after accepting key 2: got %#v, want 1 candidate incomplete", m)
		}
	})

	t.Run("row 3 reaccept plus second restart ends row 3 and not row 1", func(t *testing.T) {
		t1 := []map[string]any{entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil)}
		steps := []map[string]any{
			{"ingest": r1, "source": "a"},
			{"trust": []any{}},
			{"restart": true},
			{"trust": t1},
			{"restart": true},
		}
		ans := mustCallOK(t, "directory.run", map[string]any{
			"now":   1999999000,
			"trust": t1,
			"steps": steps,
			"query": qA,
		})
		if m := ans.Value.(discovery.Matches); m.Complete || len(m.Candidates) != 1 {
			t.Fatalf("second restart while accepted wrongly ended row 1: %#v", m)
		}
		exp := mustCallOK(t, "directory.export", map[string]any{
			"now":   1999999000,
			"trust": t1,
			"steps": steps,
		}).Value.(examState)
		if !exp.Refused {
			t.Fatalf("export after second restart lost refused=true: %#v", exp)
		}
	})
}

func TestTrustStepNoGapWhenNothingNewAccepted(t *testing.T) {
	s1 := examSeed(203)
	s2 := examSeed(204)
	pub1 := examPub(s1)
	pub2 := examPub(s2)

	o1 := examOffer()
	r1 := mustSignExam(t, o1, s1)
	qA := map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"}

	entry := func(issuer, pub string, roles, auds []string, caps *[]string) map[string]any {
		m := map[string]any{
			"issuer":     issuer,
			"public_key": pub,
			"roles":      roles,
			"audiences":  auds,
		}
		if caps != nil {
			m["capabilities"] = *caps
		}
		return m
	}
	caps := func(ss ...string) *[]string { return &ss }

	noGapCases := []struct {
		name  string
		start []map[string]any
		next  []map[string]any
	}{
		{
			name:  "identical single entry",
			start: []map[string]any{entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil)},
			next:  []map[string]any{entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil)},
		},
		{
			name: "reordered trust entries",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil),
				entry("demo:other", pub2, []string{"adapter"}, []string{"demo2"}, caps("cap-b")),
			},
			next: []map[string]any{
				entry("demo:other", pub2, []string{"adapter"}, []string{"demo2"}, caps("cap-b")),
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil),
			},
		},
		{
			name: "reordered roles audiences capabilities",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service", "adapter"}, []string{"demo", "demo2"}, caps("cap-a", "cap-b")),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"adapter", "service"}, []string{"demo2", "demo"}, caps("cap-b", "cap-a")),
			},
		},
		{
			name: "repeated entry added",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
			},
		},
		{
			name: "repeated entry removed",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
			},
		},
		{
			name: "split by role",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service", "adapter"}, []string{"demo"}, nil),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil),
				entry("demo:service", pub1, []string{"adapter"}, []string{"demo"}, nil),
			},
		},
		{
			name: "merged by role",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil),
				entry("demo:service", pub1, []string{"adapter"}, []string{"demo"}, nil),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service", "adapter"}, []string{"demo"}, nil),
			},
		},
		{
			name: "split by audience",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo", "demo2"}, caps("cap-a")),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
				entry("demo:service", pub1, []string{"service"}, []string{"demo2"}, caps("cap-a")),
			},
		},
		{
			name: "split by capability",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a", "cap-b")),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-b")),
			},
		},
		{
			name: "split Cartesian product across roles audiences capabilities",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service", "adapter"}, []string{"demo", "demo2"}, caps("cap-a", "cap-b")),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo", "demo2"}, caps("cap-a")),
				entry("demo:service", pub1, []string{"service"}, []string{"demo", "demo2"}, caps("cap-b")),
				entry("demo:service", pub1, []string{"adapter"}, []string{"demo"}, caps("cap-a", "cap-b")),
				entry("demo:service", pub1, []string{"adapter"}, []string{"demo2"}, caps("cap-a", "cap-b")),
			},
		},
		{
			name: "all capabilities narrowed to explicit capability",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
			},
		},
		{
			name: "wildcard plus explicit equivalent to wildcard",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil),
			},
		},
		{
			name: "remove key role audience capability",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service", "adapter"}, []string{"demo", "demo2"}, caps("cap-a", "cap-b")),
				entry("demo:other", pub2, []string{"service"}, []string{"demo"}, nil),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
			},
		},
		{
			name: "retire all keys",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, nil),
			},
			next: []map[string]any{},
		},
		{
			name: "inert entries with empty roles audiences or capabilities add nothing",
			start: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
			},
			next: []map[string]any{
				entry("demo:service", pub1, []string{"service"}, []string{"demo"}, caps("cap-a")),
				entry("demo:other", pub2, []string{}, []string{"demo"}, nil),
				entry("demo:other", pub2, []string{"service"}, []string{}, nil),
				entry("demo:other", pub2, []string{"service"}, []string{"demo"}, caps()),
			},
		},
	}

	for _, tc := range noGapCases {
		t.Run(tc.name, func(t *testing.T) {
			steps := []map[string]any{
				{"ingest": r1, "source": "a"},
				{"trust": tc.next},
			}
			ans := mustCallOK(t, "directory.run", map[string]any{
				"now":   1999999000,
				"trust": tc.start,
				"steps": steps,
				"query": qA,
			})
			if m := ans.Value.(discovery.Matches); !m.Complete {
				t.Fatalf("%s: got complete=false, want true (%#v)", tc.name, m)
			}
			ansExp := mustCallOK(t, "directory.export", map[string]any{
				"now":   1999999000,
				"trust": tc.start,
				"steps": steps,
			})
			if st := ansExp.Value.(examState); st.Refused {
				t.Fatalf("%s export: got refused=true, want false (%#v)", tc.name, st)
			}
		})
	}
}

func TestTrustPublicKeyForm(t *testing.T) {
	seed := examSeed(209)
	pub := examPub(seed)
	o := examOffer()
	rec := mustSignExam(t, o, seed)
	q := map[string]any{"role": "service", "capability": "cap-a", "audience": "demo"}
	validEntry := map[string]any{
		"issuer":     o.Issuer,
		"public_key": pub,
		"roles":      []string{o.Role},
		"audiences":  []string{o.Audience},
	}

	// Baseline: 64 lowercase hexadecimal digits are accepted across all trust-taking operations.
	mustCallOK(t, "offer.verify", map[string]any{
		"record": rec,
		"trust":  []map[string]any{validEntry},
	})
	mustCallOK(t, "directory.run", map[string]any{
		"now":   1999999000,
		"trust": []map[string]any{validEntry},
		"steps": []map[string]any{{"trust": []map[string]any{validEntry}}},
		"query": q,
	})
	mustCallOK(t, "directory.export", map[string]any{
		"now":   1999999000,
		"trust": []map[string]any{validEntry},
		"steps": []map[string]any{{"trust": []map[string]any{validEntry}}},
	})

	// Construct a single-uppercase-hex variant of the valid key.
	oneUpper := pub
	for i := 0; i < len(pub); i++ {
		if pub[i] >= 'a' && pub[i] <= 'f' {
			oneUpper = pub[:i] + strings.ToUpper(pub[i:i+1]) + pub[i+1:]
			break
		}
	}
	if oneUpper == pub {
		oneUpper = "A" + pub[1:]
	}

	badKeys := []struct {
		name string
		val  any
	}{
		{"empty", ""},
		{"63 hex chars", pub[:63]},
		{"65 hex chars", pub + "0"},
		{"all uppercase hex", strings.ToUpper(pub)},
		{"single uppercase hex", oneUpper},
		{"non-hex letter", "g" + pub[1:]},
		{"whitespace in key", " " + pub[1:]},
		{"hyphen in key", "-" + pub[1:]},
		{"number", 12345},
		{"null", nil},
	}

	for _, tc := range badKeys {
		badEntry := map[string]any{
			"issuer":     o.Issuer,
			"public_key": tc.val,
			"roles":      []string{o.Role},
			"audiences":  []string{o.Audience},
		}
		calls := []struct {
			label string
			op    string
			input map[string]any
		}{
			{
				label: "offer.verify",
				op:    "offer.verify",
				input: map[string]any{
					"record": rec,
					"trust":  []map[string]any{badEntry},
				},
			},
			{
				label: "directory.run top-level trust",
				op:    "directory.run",
				input: map[string]any{
					"now":   1999999000,
					"trust": []map[string]any{badEntry},
					"steps": []map[string]any{},
					"query": q,
				},
			},
			{
				label: "directory.run trust step",
				op:    "directory.run",
				input: map[string]any{
					"now":   1999999000,
					"trust": []map[string]any{validEntry},
					"steps": []map[string]any{{"trust": []map[string]any{badEntry}}},
					"query": q,
				},
			},
			{
				label: "directory.export top-level trust",
				op:    "directory.export",
				input: map[string]any{
					"now":   1999999000,
					"trust": []map[string]any{badEntry},
					"steps": []map[string]any{},
				},
			},
			{
				label: "directory.export trust step",
				op:    "directory.export",
				input: map[string]any{
					"now":   1999999000,
					"trust": []map[string]any{validEntry},
					"steps": []map[string]any{{"trust": []map[string]any{badEntry}}},
				},
			},
		}
		for _, call := range calls {
			t.Run(tc.name+"/"+call.label, func(t *testing.T) {
				req, err := json.Marshal(map[string]any{
					"id":    "pk-1",
					"op":    call.op,
					"input": call.input,
				})
				if err != nil {
					t.Fatal(err)
				}
				ans := handle(req)
				if ans.Status != "refused" || ans.Class != "MALFORMED" || ans.ID != "pk-1" {
					t.Fatalf("%s (%s): got %#v, want refused MALFORMED id=pk-1", call.label, tc.name, ans)
				}
			})
		}
	}
}
