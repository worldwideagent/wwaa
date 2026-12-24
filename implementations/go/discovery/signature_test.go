package discovery

import (
	"crypto/ed25519"
	"encoding/base64"
	"github.com/worldwideagent/wwaa/implementations/go/wire"
	"testing"
)

type keyRing []ed25519.PublicKey

func (ring keyRing) Verify(_ wire.Key, message []byte, signature string) error {
	sig, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return wire.Err("BAD_SIGNATURE")
	}
	for _, public := range ring {
		if ed25519.Verify(public, message, sig) {
			return nil
		}
	}
	return wire.Err("BAD_SIGNATURE")
}
func (keyRing) Current(wire.Offer, uint64) error { return nil }

func publicKey(seed wire.Seed) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

func TestMultipleAcceptedSignatures(t *testing.T) {
	secondSeed := wire.Seed(make([]byte, 32))
	for i := range secondSeed {
		secondSeed[i] = 1
	}
	o := sample()
	first, err := wire.Sign(o, seed)
	if err != nil {
		t.Fatal(err)
	}
	second, err := wire.Sign(o, secondSeed)
	if err != nil {
		t.Fatal(err)
	}
	ring := keyRing{publicKey(seed), publicKey(secondSeed)}
	var journal Journal
	if err := journal.Add(ring, "one", 1, first); err != nil {
		t.Fatal(err)
	}
	if err := journal.Add(ring, "two", 1, second); err != nil {
		t.Fatal(err)
	}
	if len(journal.Portable(ring)) != 2 {
		t.Fatal("a second signature over the same body was discarded")
	}
	view := journal.View(keyRing{publicKey(secondSeed)}, 2)
	if len(view.Candidates) != 1 || len(view.Issues) != 0 {
		t.Fatalf("remaining accepted signature did not keep body usable: %#v", view)
	}
}
