package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json/v2"
	"testing"

	"github.com/worldwideagent/wwaa/implementations/go/wire"
)

func TestDirectoryExportJSONMatchesInterface(t *testing.T) {
	offer := wire.Offer{
		Header: wire.Header{
			Key:      wire.Key{Issuer: "demo:service", Role: "service", Capability: "temporal-standing.examine", Audience: "demo"},
			Profile:  wire.Profile,
			Sequence: 1,
		},
		Release:   "v1",
		Expires:   2000000000,
		Transport: "HTTPS",
		Endpoint:  "https://service.example/api",
		Terms:     "terms-v1",
		Proof:     "proof-v1",
		Effect:    "observe",
		Rails:     []wire.Rail{},
	}

	makeCase := func(signers int) map[string]any {
		t.Helper()
		tr := make([]trusted, 0, signers)
		steps := make([]map[string]any, 0, signers)
		for i := range signers {
			seed := make([]byte, ed25519.SeedSize)
			for j := range seed {
				seed[j] = byte(1 + i)
			}
			pub := ed25519.NewKeyFromSeed(seed)[32:]
			tr = append(tr, trusted{
				Issuer:    offer.Issuer,
				PublicKey: hex.EncodeToString(pub),
				Roles:     []string{offer.Role},
				Audiences: []string{offer.Audience},
			})
			rec, err := wire.Sign(offer, hexSeed(seed))
			if err != nil {
				t.Fatal(err)
			}
			steps = append(steps, map[string]any{"ingest": string(rec), "source": "mirror-a"})
		}
		return map[string]any{"now": 1999999000, "trust": tr, "steps": steps}
	}

	for _, tc := range []struct {
		name        string
		signers     int
		wantRecords int
	}{
		{"without loss", 1, 1},
		{"with dropped signature", 9, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, err := json.Marshal(makeCase(tc.signers))
			if err != nil {
				t.Fatal(err)
			}
			val, err := do("directory.export", wire.Raw(in))
			if err != nil {
				t.Fatalf("directory.export failed: %v", err)
			}
			raw, err := json.Marshal(val, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			var obj map[string]wire.Raw
			if err := json.Unmarshal(raw, &obj); err != nil {
				t.Fatal(err)
			}
			if len(obj) != 1 || len(obj["records"]) == 0 {
				t.Fatalf("directory.export JSON must contain only records, got: %s", raw)
			}
			var records []string
			if err := json.Unmarshal(obj["records"], &records); err != nil {
				t.Fatal(err)
			}
			if len(records) != tc.wantRecords {
				t.Fatalf("got %d records, want %d", len(records), tc.wantRecords)
			}
		})
	}
}
