package wire

import "slices"

// BasisReference returns the portable reference defined by the evidence-scope rule.
func BasisReference(o Offer, rail *Tuple) (string, error) {
	if o.Validate() != nil {
		return "", Err("BASIS")
	}
	if len(o.Rails) == 0 {
		if rail != nil {
			return "", Err("BASIS_RAIL")
		}
	} else if rail == nil || !slices.ContainsFunc(o.Rails, func(r Rail) bool { return r.Tuple == *rail }) {
		return "", Err("BASIS_RAIL")
	}
	b, e := Canon(o)
	if e != nil {
		return "", e
	}
	var body Object
	if e = Decode(b, &body); e != nil {
		return "", e
	}
	delete(body, "sequence")
	delete(body, "expires")
	var selected any
	if rail != nil {
		selected = *rail
	}
	payload, e := Canon([]any{body, selected})
	if e != nil {
		return "", e
	}
	message := append([]byte(Profile+"/basis\x00"), payload...)
	return Ref(message), nil
}
