package wire

import (
	"encoding/json/v2"
	"net/netip"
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
	Body      Raw
	Signature string
	Original  Raw
	Offer     *Offer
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
func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func validPort(p string) bool {
	if p == "" || len(p) > 5 || p[0] == '0' {
		return false
	}
	for _, c := range []byte(p) {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, e := strconv.ParseUint(p, 10, 16)
	return e == nil && n >= 1 && n <= 65535
}

func HTTPS(s string) bool {
	if !IDs(s) || !strings.HasPrefix(s, "https://") {
		return false
	}
	rest := s[len("https://"):]
	authority, path := rest, ""
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		authority, path = rest[:slash], rest[slash:]
	}
	if authority == "" {
		return false
	}
	if authority[0] == '[' {
		close := strings.IndexByte(authority, ']')
		if close < 0 {
			return false
		}
		ipStr := authority[1:close]
		if strings.Contains(ipStr, "%") {
			return false
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return false
		}
		after := authority[close+1:]
		if after != "" {
			if after[0] != ':' || !validPort(after[1:]) {
				return false
			}
		}
	} else {
		host, port := authority, ""
		hasColon := false
		if colon := strings.IndexByte(authority, ':'); colon >= 0 {
			host, port = authority[:colon], authority[colon+1:]
			hasColon = true
		}
		if host == "" {
			return false
		}
		for _, c := range []byte(host) {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
				return false
			}
		}
		if hasColon && !validPort(port) {
			return false
		}
	}
	if path != "" {
		if strings.ContainsAny(path, "@?#\\") {
			return false
		}
		for i := 0; i < len(path); i++ {
			if path[i] == '%' {
				if i+2 >= len(path) || !isHexByte(path[i+1]) || !isHexByte(path[i+2]) {
					return false
				}
			}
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
func profileClass(p string) error {
	if p == Profile {
		return nil
	}
	if IDs(p) {
		return Err("UNSUPPORTED_PROFILE")
	}
	return Err("MALFORMED_PROFILE")
}

func (o Offer) Validate() error {
	if e := profileClass(o.Profile); e != nil {
		return e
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

func profileVersion(p string) bool {
	if !strings.HasPrefix(p, "WWAP-SERVICE/") || !IDs(p) {
		return false
	}
	v := strings.TrimPrefix(p, "WWAP-SERVICE/")
	parts := strings.Split(v, ".")
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, c := range []byte(part) {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// Envelope extracts the authenticated ordering fields. It accepts a recognizable
// later profile version so admission can fence an older record.
func Envelope(b []byte) (Record, error) {
	var r Record
	if len(b) > MaxReceivedRecordBytes {
		return r, Err("RECEIVED_SIZE")
	}
	signed, e := Canonical(b)
	if e != nil {
		return r, e
	}
	if len(signed) == 0 || signed[0] != '{' {
		return r, Err("JSON")
	}
	var m Object
	if json.Unmarshal(b, &m) != nil || m == nil {
		return r, Err("JSON")
	}
	for _, name := range []string{"profile", "issuer", "role", "capability", "audience", "sequence", "signature"} {
		if _, ok := m[name]; !ok {
			return r, Err("HEADER")
		}
	}
	if json.Unmarshal(m["signature"], &r.Signature) != nil || r.Signature == "" {
		return r, Err("SIGNATURE")
	}
	var h Header
	if json.Unmarshal(b, &h) != nil || !h.Key.Valid() || h.Sequence == 0 || h.Sequence > Max {
		return r, Err("HEADER")
	}
	if !profileVersion(h.Profile) {
		if IDs(h.Profile) {
			return r, Err("UNSUPPORTED_PROFILE")
		}
		return r, Err("HEADER")
	}
	delete(m, "signature")
	body, e := Canon(m)
	if e != nil {
		return r, e
	}
	r = Record{h, body, r.Signature, Raw(b).Clone(), nil}
	if len(signed) > MaxRecordBytes {
		return r, Err("RECORD_SIZE")
	}
	return r, nil
}

func parseRecordBody(r Record) (Record, error) {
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

func Parse(b []byte) (Record, error) {
	r, e := Envelope(b)
	if e != nil {
		return Record{}, e
	}
	if r.Profile != Profile {
		return Record{}, Err("UNSUPPORTED_PROFILE")
	}
	return parseRecordBody(r)
}

// ParseBody reads an unsigned offer or withdrawal for local signing and inspection.
func ParseBody(b []byte) (Record, error) {
	if len(b) > MaxReceivedRecordBytes {
		return Record{}, Err("RECEIVED_SIZE")
	}
	body, e := Canonical(b)
	if e != nil {
		return Record{}, e
	}
	if len(body) == 0 || body[0] != '{' {
		return Record{}, Err("JSON")
	}
	var m Object
	if json.Unmarshal(body, &m) != nil || m == nil {
		return Record{}, Err("JSON")
	}
	if _, ok := m["signature"]; ok {
		return Record{}, Err("SCHEMA")
	}
	for _, name := range []string{"profile", "issuer", "role", "capability", "audience", "sequence"} {
		if _, ok := m[name]; !ok {
			return Record{}, Err("HEADER")
		}
	}
	var h Header
	if json.Unmarshal(body, &h) != nil || !h.Key.Valid() || h.Sequence == 0 || h.Sequence > Max {
		return Record{}, Err("HEADER")
	}
	if e := profileClass(h.Profile); e != nil {
		return Record{}, e
	}
	if len(body) > MaxRecordBytes {
		return Record{}, Err("RECORD_SIZE")
	}
	return parseRecordBody(Record{Header: h, Body: body, Original: body.Clone()})
}

func (r Record) Message() []byte { return append([]byte(r.Profile+"\x00"), r.Body...) }

type Signer interface {
	Sign(Key, []byte) (string, error)
}
type Auth interface {
	Verify(Key, []byte, string) error
	Current(Offer, uint64) error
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
	if e != nil {
		return nil, Err("BODY")
	}
	r, e := ParseBody(b)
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
	var m Object
	if json.Unmarshal(r.Body, &m) != nil {
		return nil, Err("BODY")
	}
	m["signature"], e = Canon(sig)
	if e != nil {
		return nil, e
	}
	signed, e := Canon(m)
	if e != nil || len(signed) > MaxRecordBytes {
		return nil, Err("RECORD_SIZE")
	}
	_, e = Parse(signed)
	if e != nil {
		return nil, e
	}
	return signed, nil
}

// Authenticate applies common-header, profile, and signature checks before the rules of this version.
func Authenticate(b []byte, a Auth) (Record, error) {
	r, envelopeErr := Envelope(b)
	if envelopeErr != nil && envelopeErr.Error() != "RECORD_SIZE" {
		return Record{}, envelopeErr
	}
	if a == nil {
		return Record{}, Err("AUTH_REQUIRED")
	}
	if e := a.Verify(r.Key, r.Message(), r.Signature); e != nil {
		return Record{}, e
	}
	if r.Profile != Profile {
		return Record{}, Err("UNSUPPORTED_PROFILE")
	}
	if envelopeErr != nil {
		return Record{}, envelopeErr
	}
	return parseRecordBody(r)
}

func Verify(b []byte, a Auth, now uint64) (Record, error) {
	r, e := Authenticate(b, a)
	if e != nil {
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
