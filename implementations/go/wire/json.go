// Package wire implements the review profile and a local JCS agreement.
package wire

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"strconv"
)

const Max = 1<<53 - 1
const MaxRecordBytes = 131072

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

// Canonical validates the JSON representation used by the profile and returns RFC 8785 bytes.
func Canonical(b []byte) (Raw, error) {
	d := jsontext.NewDecoder(bytes.NewReader(b))
	for {
		t, e := d.ReadToken()
		if e == io.EOF {
			break
		}
		if e != nil || d.StackDepth() > 64 {
			return nil, Err("JSON")
		}
		if t.Kind() == '0' && !validNumber(t.String()) {
			return nil, Err("INTEGER")
		}
	}
	r := Raw(b).Clone()
	if r.Canonicalize() != nil {
		return nil, Err("CANONICAL")
	}
	return r, nil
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
