// Package schemas embeds the published JSON Schemas so that
// "fleetrune schema" prints exactly the files in this directory.
package schemas

import _ "embed"

// Inventory is schemas/inventory-v1.json.
//
//go:embed inventory-v1.json
var Inventory []byte

// InventoryV13 is the schema published with FleetRune 0.5.0.
//
//go:embed inventory-v1.3.json
var InventoryV13 []byte

// InventoryV12 is the schema published with FleetRune 0.4.0.
//
//go:embed inventory-v1.2.json
var InventoryV12 []byte

// Accepted is schemas/accepted-v1.json.
//
//go:embed accepted-v1.json
var Accepted []byte

// Exploited is schemas/exploited-v1.json.
//
//go:embed exploited-v1.json
var Exploited []byte

// Advisories is schemas/advisories-v1.json.
//
//go:embed advisories-v1.json
var Advisories []byte

// Brief is schemas/brief-v1.1.json.
//
//go:embed brief-v1.1.json
var Brief []byte

// Answer is schemas/answer-v1.json.
//
//go:embed answer-v1.json
var Answer []byte
