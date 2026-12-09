package lok

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var rawVersion string

// Version returns the single-source SemVer string embedded from VERSION.
func Version() string {
	return strings.TrimSpace(rawVersion)
}
