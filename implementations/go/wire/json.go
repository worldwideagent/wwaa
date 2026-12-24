// Package wire implements the review profile and a local JCS agreement.
package wire

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"
)

const Max = 1<<53 - 1
const MaxRecordBytes = 131072
const MaxReceivedRecordBytes = 1048576

type Raw = jsontext.Value
type Object = map[string]Raw

func Err(code string) error { return errors.New(code) }

func validNumber(s string) bool {
	if s == "" || len(s) > 1 && s[0] == '0' {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, e := strconv.ParseUint(s, 10, 64)
	return e == nil && n <= Max
}

func hex4(b []byte) (uint16, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var v uint16
	for _, c := range b[:4] {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint16(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

func hasLoneSurrogate(b []byte) bool {
	inString := false
	for i := 0; i < len(b); {
		if !inString {
			if b[i] == '"' {
				inString = true
			}
			i++
			continue
		}
		switch b[i] {
		case '"':
			inString = false
			i++
		case '\\':
			if i+1 >= len(b) {
				return false
			}
			if b[i+1] != 'u' {
				i += 2
				continue
			}
			if i+6 > len(b) {
				return false
			}
			u, ok := hex4(b[i+2 : i+6])
			if !ok {
				return false
			}
			i += 6
			if u >= 0xDC00 && u <= 0xDFFF {
				return true
			}
			if u >= 0xD800 && u <= 0xDBFF {
				if i+6 > len(b) || b[i] != '\\' || b[i+1] != 'u' {
					return true
				}
				u2, ok := hex4(b[i+2 : i+6])
				if !ok || u2 < 0xDC00 || u2 > 0xDFFF {
					return true
				}
				i += 6
			}
		default:
			i++
		}
	}
	return false
}

func validateJSON(b []byte, checkNumbers, checkDepth bool) (Raw, error) {
	if len(b) == 0 || bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) || !utf8.Valid(b) || hasLoneSurrogate(b) {
		return nil, Err("JSON")
	}
	d := jsontext.NewDecoder(bytes.NewReader(b))
	seenRoot := false
	for {
		t, e := d.ReadToken()
		if e == io.EOF {
			break
		}
		if e != nil || seenRoot || checkDepth && d.StackDepth() > 64 {
			return nil, Err("JSON")
		}
		if checkNumbers && t.Kind() == '0' && !validNumber(t.String()) {
			return nil, Err("INTEGER")
		}
		if d.StackDepth() == 0 {
			seenRoot = true
		}
	}
	if !seenRoot {
		return nil, Err("JSON")
	}
	r := Raw(b).Clone()
	if r.Canonicalize() != nil {
		return nil, Err("CANONICAL")
	}
	return r, nil
}

// Canonical validates the JSON representation used by the profile and returns RFC 8785 bytes.
func Canonical(b []byte) (Raw, error) {
	return validateJSON(b, true, true)
}

func Canon(v any) (Raw, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return nil, Err("ENCODING")
	}
	return Canonical(b)
}

// Decode rejects duplicate names, invalid Unicode, nulls and unsafe numbers.
// Synthetic comparisons use a separate decoder because null is meaningful there.
func Decode(b []byte, v any) error {
	if _, e := Canonical(b); e != nil {
		return e
	}
	d := jsontext.NewDecoder(bytes.NewReader(b))
	for {
		t, e := d.ReadToken()
		if e == io.EOF {
			break
		}
		if e != nil {
			return Err("JSON")
		}
		if t.Kind() == 'n' {
			return Err("NULL")
		}
	}
	if json.Unmarshal(b, v, json.RejectUnknownMembers(true)) != nil {
		return Err("SCHEMA")
	}
	return nil
}

// Exact is for closed schemas. Even zero-valued members must be supplied.
func Exact(b []byte, v any) error {
	if e := Decode(b, v); e != nil {
		return e
	}
	r, e := Canon(v)
	x, xe := Canonical(b)
	if e != nil || xe != nil || !bytes.Equal(x, r) {
		return Err("REQUIRED_FIELDS")
	}
	return nil
}
