// Package wire implements the review profile and a local JCS agreement.
package wire

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
)

const Max = 1<<53 - 1

type Raw = jsontext.Value
type Object = map[string]Raw

func Err(code string) error { return errors.New(code) }
func Canon(v any) (Raw, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return nil, Err("ENCODING")
	}
	r := Raw(b)
	if r.Canonicalize() != nil {
		return nil, Err("CANONICAL")
	}
	return r, nil
}

// Decode rejects duplicate names, invalid Unicode, nulls and unsafe numbers.
// Synthetic comparisons use a separate decoder because null is meaningful there.
func Decode(b []byte, v any) error {
	d := jsontext.NewDecoder(bytes.NewReader(b))
	for {
		t, e := d.ReadToken()
		if e == io.EOF {
			break
		}
		if e != nil || d.StackDepth() > 64 {
			return Err("JSON")
		}
		switch t.Kind() {
		case 'n':
			return Err("NULL")
		case '0':
			n, e := t.Uint()
			if e != nil || n > Max {
				return Err("INTEGER")
			}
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
	x := Raw(b).Clone()
	if e != nil || x.Canonicalize() != nil || !bytes.Equal(x, r) {
		return Err("REQUIRED_FIELDS")
	}
	return nil
}
