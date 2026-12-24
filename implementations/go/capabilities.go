// Package capabilities provides the local feature declaration.
package capabilities

import _ "embed"

//go:embed CAPABILITIES.json
var JSON []byte
