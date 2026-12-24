package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"slices"
)

func Ref(b []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }

var encoding = base64.RawURLEncoding.Strict()

type Seed []byte

func (s Seed) Sign(_ Key, b []byte) (string, error) {
	if len(s) != ed25519.SeedSize {
		return "", Err("SEED")
	}
	return encoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(s), b)), nil
}

// Pins is a private agreement. End is exclusive Unix time.
// Historical sequence ranges must not overlap for a given Key.
type Pin struct {
	Key
	Public   string `json:"public"`
	First    uint64 `json:"first"`
	Last     uint64 `json:"last"`
	Start    uint64 `json:"start"`
	End      uint64 `json:"end"`
	Skew     uint64 `json:"skew"`
	Endpoint string `json:"endpoint"`
	Control  string `json:"control"`
	Active   bool   `json:"active"`
}
type Pins []Pin

func (p Pins) At(k Key, n uint64) (Pin, error) {
	var found Pin
	ok := false
	for _, v := range p {
		if v.Key == k && v.First > 0 && v.First <= n && n <= v.Last {
			if ok {
				return Pin{}, Err("AMBIGUOUS_AUTHORITY")
			}
			found = v
			ok = true
		}
	}
	if !ok {
		return Pin{}, Err("NO_AUTHORITY")
	}
	return found, nil
}
func (p Pins) Verify(k Key, b []byte, s string) error {
	var h Header
	zero := bytes.IndexByte(b, 0)
	if zero <= 0 || zero+1 >= len(b) || json.Unmarshal(b[zero+1:], &h) != nil || h.Key != k || h.Profile != string(b[:zero]) || !IDs(h.Profile) {
		return Err("BINDING")
	}
	v, e := p.At(k, h.Sequence)
	if e != nil {
		return e
	}
	pk, e := encoding.DecodeString(v.Public)
	sig, se := encoding.DecodeString(s)
	if e != nil || se != nil || len(pk) != ed25519.PublicKeySize || encoding.EncodeToString(pk) != v.Public || encoding.EncodeToString(sig) != s || !ed25519.Verify(pk, b, sig) {
		return Err("BAD_SIGNATURE")
	}
	return nil
}
func (p Pins) Current(o Offer, now uint64) error {
	v, e := p.At(o.Key, o.Sequence)
	if e != nil {
		return e
	}
	if !v.Active || !IDs(v.Control) || now > Max || v.Skew > Max || now < v.Skew || now-v.Skew < v.Start || now+v.Skew >= v.End || now+v.Skew >= o.Expires {
		return Err("STATUS_UNRESOLVED")
	}
	if v.Endpoint != o.Endpoint {
		return Err("ENDPOINT_POLICY")
	}
	return nil
}

// Manifest is the closed local subset of Appendix A.
type Catalog []Raw
type Manifest struct {
	Issuer   string   `json:"issuer"`
	Profiles []string `json:"profiles"`
	Catalog  Catalog  `json:"service_catalog"`
}

func Negotiate(local, remote, required []string) (string, error) {
	if !List(local) || !List(remote) || !List(required) {
		return "", Err("PROFILE_LIST")
	}
	for _, s := range required {
		if s != Profile {
			return "", Err("UNSUPPORTED_REQUIRED")
		}
	}
	if !slices.Contains(local, Profile) || !slices.Contains(remote, Profile) {
		return "", Err("NO_COMMON_PROFILE")
	}
	return Profile, nil
}
func ReadCatalog(b []byte) (Catalog, error) {
	var c Catalog
	if e := Decode(b, &c); e != nil {
		return nil, e
	}
	for _, x := range c {
		if _, e := Parse(x); e != nil {
			return nil, e
		}
	}
	return c, nil
}

// Extract reads a service catalog without treating a legacy manifest as damage.
// A catalog without service_catalog offers no evidence.
// Other manifest members, including the Appendix A illustration, are not offer fields.
// A JSON array is the scoped feed of the same records.
func Extract(b []byte) (Manifest, error) {
	canon, e := validateJSON(b, false, false)
	if e != nil {
		return Manifest{}, e
	}
	if canon[0] == '{' {
		var obj Object
		if json.Unmarshal(b, &obj) != nil || obj == nil {
			return Manifest{}, Err("JSON")
		}
		raw, ok := obj["service_catalog"]
		if !ok {
			return Manifest{}, nil
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '[' {
			return Manifest{}, Err("CATALOG")
		}
		var m Manifest
		if json.Unmarshal(raw, &m.Catalog) != nil {
			return Manifest{}, Err("CATALOG")
		}
		return m, nil
	}
	if canon[0] == '[' {
		var c Catalog
		if json.Unmarshal(b, &c) != nil {
			return Manifest{}, Err("JSON")
		}
		return Manifest{Catalog: c}, nil
	}
	return Manifest{}, Err("JSON")
}
func ReadManifest(b []byte) (Manifest, error) {
	m, e := Extract(b)
	if e != nil {
		return Manifest{}, e
	}
	for _, x := range m.Catalog {
		if _, e = Parse(x); e != nil {
			return Manifest{}, e
		}
	}
	return m, nil
}
