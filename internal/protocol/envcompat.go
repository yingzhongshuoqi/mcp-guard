package protocol

import (
	"os"
	"strings"
)

// GetenvCompat reads the primary environment variable if set and non-blank,
// falling back to legacy if primary is unset or blank. It never writes to
// stdout or stderr; callers decide whether and how to emit deprecation notices.
func GetenvCompat(primary, legacy string) (val string, usedLegacy bool) {
	v, _, used := LookupEnvWithCompat(os.LookupEnv, primary, legacy)
	return v, used
}

// LookupEnvWithCompat resolves primary then legacy using the supplied lookup
// function (defaulting to os.LookupEnv when nil).
func LookupEnvWithCompat(lookup func(string) (string, bool), primary, legacy string) (val string, ok bool, usedLegacy bool) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if primary != "" {
		if v, exists := lookup(primary); exists && strings.TrimSpace(v) != "" {
			return v, true, false
		}
	}
	if legacy != "" {
		if v, exists := lookup(legacy); exists && strings.TrimSpace(v) != "" {
			return v, true, true
		}
	}
	return "", false, false
}
