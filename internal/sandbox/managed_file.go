package sandbox

import (
	"os"
	"strings"
)

// PreForwardCheck validates rawPath against allowedRoots and verifies on disk
// that no existing path component from the matched root down to the target
// is a symlink, Windows reparse point, or escapes the physical workspace boundary.
// Missing tail components (e.g. a not-yet-created file for write_file) are allowed
// provided all existing ancestors are clean.
func PreForwardCheck(allowedRoots []string, rawPath string) (string, error) {
	return preForwardCheckOS(allowedRoots, rawPath)
}

// ManagedReadFile atomically opens and reads rawPath within allowedRoots,
// immune to TOCTOU symlink/junction races. maxBytes <= 0 reads without a size cap.
func ManagedReadFile(allowedRoots []string, rawPath string, maxBytes int) ([]byte, error) {
	return managedReadFileOS(allowedRoots, rawPath, maxBytes)
}

// ManagedWriteFile atomically creates or overwrites rawPath within allowedRoots
// without following symlinks or Windows reparse points, and without pre-check truncation.
func ManagedWriteFile(allowedRoots []string, rawPath string, data []byte, perm os.FileMode) error {
	if perm == 0 {
		perm = 0o640
	}
	return managedWriteFileOS(allowedRoots, rawPath, data, perm)
}

func splitRelSegments(rel string) []string {
	if rel == "" || rel == "." {
		return nil
	}
	parts := strings.FieldsFunc(rel, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}
