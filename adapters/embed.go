// Package adapters embeds Standard 1.0 declarative capture descriptors (adapters/*.json).
// Release binaries embed these built-in descriptors; external descriptors may only
// be loaded from host-local $SULA_BIO_CONFIG/adapters/*.json when approved in trust.json.
package adapters

import "embed"

//go:embed *.json
var BuiltinFS embed.FS
