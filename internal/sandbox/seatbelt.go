package sandbox

import (
	"fmt"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

var darwinSystemReadExecRoots = []string{
	"/usr",
	"/bin",
	"/sbin",
	"/System",
	"/Library",
	"/opt",
	"/private/var/db",
	"/dev",
}

func validateSeatbeltStringChars(label, val string) error {
	if strings.ContainsAny(val, "\x00\r\n\"\\") {
		return fmt.Errorf("sandbox: seatbelt %s %q contains forbidden character", label, val)
	}
	return nil
}

func validateSeatbeltAbsPath(label, raw string) (string, error) {
	if err := validateSeatbeltStringChars(label, raw); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	clean := path.Clean(trimmed)
	if !strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("sandbox: seatbelt %s %q must be an absolute POSIX path", label, raw)
	}
	return clean, nil
}

// BuildSeatbeltProfile generates a macOS Seatbelt (SBPL) profile enforcing
// directory isolation, /tmp execution denial, StateDir protection, and optional
// network restriction while rejecting S-expression injection characters.
func BuildSeatbeltProfile(cfg Layer2Config, targetBinary, workDir string) (string, error) {
	if err := validateSeatbeltStringChars("targetBinary", targetBinary); err != nil {
		return "", err
	}
	if err := validateSeatbeltStringChars("workDir", workDir); err != nil {
		return "", err
	}

	var cleanTarget string
	var resolvedTarget string
	if trimmed := strings.TrimSpace(targetBinary); trimmed != "" {
		clean := path.Clean(trimmed)
		if strings.HasPrefix(clean, "/") && clean != "/" {
			cleanTarget = clean
			if runtime.GOOS != "windows" {
				if resolved, err := filepath.EvalSymlinks(cleanTarget); err == nil {
					resolvedClean := filepath.ToSlash(filepath.Clean(resolved))
					if err := validateSeatbeltStringChars("resolved targetBinary", resolvedClean); err != nil {
						return "", err
					}
					if !strings.HasPrefix(resolvedClean, "/") {
						return "", fmt.Errorf("sandbox: seatbelt resolved targetBinary %q must be an absolute POSIX path", resolved)
					}
					if resolvedClean == "/" {
						return "", fmt.Errorf("sandbox: seatbelt resolved targetBinary cannot be '/'")
					}
					if resolvedClean != cleanTarget {
						resolvedTarget = resolvedClean
					}
				}
			}
		}
	}

	cleanStateDir, err := validateSeatbeltAbsPath("stateDir", cfg.StateDir)
	if err != nil {
		return "", err
	}
	if cleanStateDir == "/" {
		return "", fmt.Errorf("sandbox: seatbelt stateDir cannot be '/'")
	}

	cleanRoots := make([]string, 0, len(cfg.AllowedRoots))
	seenRoots := make(map[string]struct{}, len(cfg.AllowedRoots))
	for _, root := range cfg.AllowedRoots {
		cleanRoot, rerr := validateSeatbeltAbsPath("allowedRoot", root)
		if rerr != nil {
			return "", rerr
		}
		if cleanRoot == "" || cleanRoot == "/" {
			continue
		}
		if _, exists := seenRoots[cleanRoot]; exists {
			continue
		}
		seenRoots[cleanRoot] = struct{}{}
		cleanRoots = append(cleanRoots, cleanRoot)
	}
	sort.Strings(cleanRoots)

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(allow process-exec)\n")
	b.WriteString("(allow process-fork)\n")
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow mach-lookup)\n")
	b.WriteString("(allow file-read-metadata)\n")

	for _, sysRoot := range darwinSystemReadExecRoots {
		fmt.Fprintf(&b, "(allow file-read* file-exec* (subpath %q))\n", sysRoot)
	}
	b.WriteString("(allow file-read* file-write* (literal \"/dev/null\"))\n")

	if cleanTarget != "" {
		fmt.Fprintf(&b, "(allow file-read* file-exec* (subpath %q))\n", cleanTarget)
	}
	if resolvedTarget != "" && resolvedTarget != cleanTarget {
		fmt.Fprintf(&b, "(allow file-read* file-exec* (subpath %q))\n", resolvedTarget)
	}

	for _, root := range cleanRoots {
		fmt.Fprintf(&b, "(allow file-read* file-write* (subpath %q))\n", root)
	}

	if cleanStateDir != "" {
		fmt.Fprintf(&b, "(deny file-read* file-write* (subpath %q))\n", cleanStateDir)
	}

	b.WriteString("(deny file-exec* (subpath \"/tmp\"))\n")
	b.WriteString("(deny file-exec* (subpath \"/private/tmp\"))\n")

	if cfg.RestrictNetwork {
		b.WriteString("(deny network*)\n")
		ports := make([]uint16, 0, len(cfg.AllowedNetPorts))
		seenPorts := make(map[uint16]struct{}, len(cfg.AllowedNetPorts))
		for _, p := range cfg.AllowedNetPorts {
			if p == 0 {
				continue
			}
			if _, ok := seenPorts[p]; ok {
				continue
			}
			seenPorts[p] = struct{}{}
			ports = append(ports, p)
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
		for _, p := range ports {
			fmt.Fprintf(&b, "(allow network-outbound (remote ip \"*:%d\"))\n", p)
		}
	} else {
		b.WriteString("(allow network*)\n")
	}

	return b.String(), nil
}
