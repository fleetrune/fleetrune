// Package schemas embeds the published JSON Schemas so that
// "fleetrune schema" prints exactly the files in this directory.
package schemas

import _ "embed"

// Inventory is schemas/inventory-v1.json.
//
//go:embed inventory-v1.json
var Inventory []byte

// Advisories is schemas/advisories-v1.json.
//
//go:embed advisories-v1.json
var Advisories []byte
