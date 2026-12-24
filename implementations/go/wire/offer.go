package wire

import (
	"encoding/json/v2"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const Profile = "WWAP-SERVICE/0.1"

type Key struct {
	Issuer     string `json:"issuer"`
	Role       string `json:"role"`
	Capability string `json:"capability"`
	Audience   string `json:"audience"`
}
type Header struct {
	Key
	Profile  string `json:"profile"`
	Sequence uint64 `json:"sequence"`
}
type Tuple struct {
	RailID      string `json:"rail_id"`
	Asset       string `json:"asset_id"`
	Exponent    uint64 `json:"exponent"`
	ProofPolicy string `json:"proof_policy"`
	Finality    string `json:"finality"`
}
type Rail struct {
	Tuple
	Operations []string `json:"operations"`
	Allowed    []string `json:"allowed_issuers"`
}
type Offer struct {
	Header
	Release   string `json:"release"`
	Expires   uint64 `json:"expires"`
	Transport string `json:"transport"`
	Endpoint  string `json:"endpoint"`
	Terms     string `json:"terms"`
	Proof     string `json:"proof"`
	Effect    string `json:"effect"`
	Sponsored bool   `json:"sponsored"`
	Rails     []Rail `json:"rails"`
}
type Withdrawal struct {
	Header
	Withdrawn bool `json:"withdrawn"`
}
type Record struct {
	Header
	Body      Raw // canonical unsigned
	Signature string
	Original  Raw
	Offer     *Offer // nil on withdrawal or invalid body
}

func IDs(ss ...string) bool {
	for _, s := range ss {
		if len(s) < 1 || len(s) > 256 {
			return false
		}
		for _, c := range s {
			if c < 33 || c > 126 {
				return false
			}
		}
	}
	return true
}
func List(ss []string) bool {
	seen := map[string]bool{}
	for _, s := range ss {
		if seen[s] || !IDs(s) {
			return false
		}
		seen[s] = true
	}
	return len(ss) <= 32
}
func (k Key) Valid() bool {
	return IDs(k.Issuer, k.Capability, k.Audience) && (k.Role == "service" || k.Role == "adapter" || k.Role == "settlement")
}
func HTTPS(s string) bool {
	u, e := url.Parse(s)
	if !IDs(s) || e != nil || !strings.HasPrefix(s, "https://") || u.Hostname() == "" || u.User != nil || strings.ContainsAny(s, "#\\") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if p := u.Port(); p != "" {
		n, e := strconv.ParseUint(p, 10, 16)
		if e != nil || n == 0 {
			return false
		}
	}
	return true
}
func (t Tuple) Valid() bool {
	return IDs(t.RailID, t.Asset, t.ProofPolicy, t.Finality) && t.Exponent <= 18 && (t.Asset != "KNC-GENESIS" || t.Exponent == 6)
}
func (r Rail) Validate(settler bool) error {
	if !r.Tuple.Valid() {
		return Err("RAIL")
	}
	if !List(r.Operations) || !slices.Contains(r.Operations, "status") || !slices.Contains(r.Operations, "reconcile") {
		return Err("OPERATIONS")
	}
	if !List(r.Allowed) || settler != (len(r.Allowed) == 0) {
		return Err("ISSUERS")
	}
	return nil
}
func (o Offer) Validate() error {
	if o.Profile != Profile {
		return Err("UNSUPPORTED_PROFILE")
	}
	if !o.Key.Valid() || !IDs(o.Release, o.Terms, o.Proof) {
		return Err("IDENTIFIER")
	}
	if o.Sequence == 0 || o.Sequence > Max || o.Expires > Max {
		return Err("INTEGER")
	}
	if !HTTPS(o.Endpoint) {
		return Err("ENDPOINT")
	}
	if o.Transport != "MCP" && o.Transport != "A2A" && o.Transport != "HTTPS" {
		return Err("TRANSPORT")
	}
	s := o.Role == "settlement"
	if s && o.Effect != "settle" || !s && o.Effect != "observe" && o.Effect != "execute" {
		return Err("EFFECT")
	}
	if len(o.Rails) > 16 || s && len(o.Rails) == 0 {
		return Err("RAIL_COUNT")
	}
	seen := map[Tuple]bool{}
	for _, r := range o.Rails {
		if e := r.Validate(s); e != nil {
			return e
		}
		if seen[r.Tuple] {
			return Err("DUPLICATE_RAIL")
		}
		seen[r.Tuple] = true
	}
	return nil
}

// Envelope extracts only the authenticated ordering fields. A newer
// unsupported body can still fence an old record. See PROFILE line 59.
func Envelope(b []byte) (Record, error) {
	var m Object
	var r Record
	if e := Decode(b, &m); e != nil {
		return r, e
	}
	if json.Unmarshal(m["signature"], &r.Signature) != nil || r.Signature == "" {
		return r, Err("SIGNATURE")
	}
	delete(m, "signature")
	var h Header
	if json.Unmarshal(b, &h) != nil || !h.Key.Valid() || h.Sequence == 0 {
		return r, Err("HEADER")
	}
	if h.Profile != Profile {
		return r, Err("UNSUPPORTED_PROFILE")
	}
	body, e := Canon(m)
	if e != nil {
		return r, e
	}
	return Record{h, body, r.Signature, Raw(b).Clone(), nil}, nil
}
func Parse(b []byte) (Record, error) {
	r, e := Envelope(b)
	if e != nil {
		return Record{}, e
	}
	var m Object
	if e := Decode(r.Body, &m); e != nil {
		return Record{}, e
	}
	if _, ok := m["withdrawn"]; ok {
		var w Withdrawal
		if Exact(r.Body, &w) != nil || !w.Withdrawn {
			return Record{}, Err("WITHDRAWAL")
		}
	} else {
		var o Offer
		if e := Exact(r.Body, &o); e != nil {
			return Record{}, e
		}
		if e := o.Validate(); e != nil {
			return Record{}, e
		}
		r.Offer = &o
	}
	return r, nil
}
func (r Record) Message() []byte { return append([]byte(Profile+"\x00"), r.Body...) }

type Signer interface {
	Sign(Key, []byte) (string, error)
}
type Auth interface {
	Verify(Key, []byte, string) error // historical authority to issue
	Current(Offer, uint64) error      // current key, status, endpoint and skew policy
}

func Sign(body any, s Signer) (Raw, error) {
	if s == nil {
		return nil, Err("SIGNER")
	}
	switch body.(type) {
	case Offer, Withdrawal:
	default:
		return nil, Err("BODY")
	}
	b, e := json.Marshal(body)
	var m Object
	if e != nil || Decode(b, &m) != nil {
		return nil, Err("BODY")
	}
	m["signature"] = Raw(`"pending"`)
	b, e = Canon(m)
	if e != nil {
		return nil, e
	}
	r, e := Parse(b)
	if e != nil {
		return nil, e
	}
	sig, e := s.Sign(r.Key, r.Message())
	if e != nil {
		return nil, e
	}
	if sig == "" {
		return nil, Err("SIGNATURE")
	}
	m["signature"], e = Canon(sig)
	if e != nil {
		return nil, e
	}
	return Canon(m)
}
func Verify(b []byte, a Auth, now uint64) (Record, error) {
	r, e := Parse(b)
	if e != nil {
		return Record{}, e
	}
	if a == nil {
		return Record{}, Err("AUTH_REQUIRED")
	}
	if e = a.Verify(r.Key, r.Message(), r.Signature); e != nil {
		return Record{}, e
	}
	if r.Offer != nil {
		if r.Offer.Expires <= now {
			return Record{}, Err("EXPIRED")
		}
		if e = a.Current(*r.Offer, now); e != nil {
			return Record{}, e
		}
	}
	return r, nil
}
