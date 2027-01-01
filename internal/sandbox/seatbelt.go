package sandbox

import (
	"fmt"
	"os"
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
	var evalStateDir string
	if cleanStateDir != "" && runtime.GOOS != "windows" {
		if resolved, rerr := filepath.EvalSymlinks(cleanStateDir); rerr == nil {
			rclean := filepath.ToSlash(filepath.Clean(resolved))
			if err := validateSeatbeltStringChars("resolved stateDir", rclean); err != nil {
				return "", err
			}
			if rclean != "/" && rclean != cleanStateDir {
				evalStateDir = rclean
			}
		}
	}

	cleanIsolatedHome, err := validateSeatbeltAbsPath("isolatedHome", cfg.IsolatedHome)
	if err != nil {
		return "", err
	}
	if cleanIsolatedHome == "/" {
		return "", fmt.Errorf("sandbox: seatbelt isolatedHome cannot be '/'")
	}
	if cleanIsolatedHome != "" && runtime.GOOS != "windows" {
		if resolved, rerr := filepath.EvalSymlinks(cleanIsolatedHome); rerr == nil {
			rclean := filepath.ToSlash(filepath.Clean(resolved))
			if err := validateSeatbeltStringChars("resolved isolatedHome", rclean); err != nil {
				return "", err
			}
			if rclean != "" && rclean != "/" {
				cleanIsolatedHome = rclean
			}
		}
	}

	isInsideStateDir := func(p string) bool {
		if cleanStateDir != "" && (p == cleanStateDir || strings.HasPrefix(p, cleanStateDir+"/")) {
			return true
		}
		if evalStateDir != "" && (p == evalStateDir || strings.HasPrefix(p, evalStateDir+"/")) {
			return true
		}
		return false
	}

	// 收集需要放行非执行读写的临时目录与隔离 HOME 目录（先 EvalSymlinks，回退 clean）。
	var rwNoExecCandidates []string
	if runtime.GOOS != "windows" {
		if tmpDir := strings.TrimSpace(os.TempDir()); tmpDir != "" {
			slashTmp := filepath.ToSlash(filepath.Clean(tmpDir))
			if strings.HasPrefix(slashTmp, "/") {
				rwNoExecCandidates = append(rwNoExecCandidates, slashTmp)
			}
		}
	}
	rwNoExecCandidates = append(rwNoExecCandidates, "/private/var/folders", "/private/tmp", "/tmp")
	if cleanIsolatedHome != "" && !isInsideStateDir(cleanIsolatedHome) {
		rwNoExecCandidates = append(rwNoExecCandidates, cleanIsolatedHome)
	}

	rwNoExecDirs := make([]string, 0, len(rwNoExecCandidates))
	seenRWNoExec := make(map[string]struct{}, len(rwNoExecCandidates))
	addRWNoExec := func(raw string) error {
		cleanP, perr := validateSeatbeltAbsPath("rwNoExecDir", raw)
		if perr != nil {
			return perr
		}
		if cleanP == "" || cleanP == "/" {
			return nil
		}
		target := cleanP
		if runtime.GOOS != "windows" {
			if resolved, rerr := filepath.EvalSymlinks(cleanP); rerr == nil {
				rclean := filepath.ToSlash(filepath.Clean(resolved))
				if err := validateSeatbeltStringChars("resolved rwNoExecDir", rclean); err != nil {
					return err
				}
				if strings.HasPrefix(rclean, "/") && rclean != "/" {
					target = rclean
				}
			}
		}
		if isInsideStateDir(target) {
			return nil
		}
		if _, exists := seenRWNoExec[target]; exists {
			return nil
		}
		seenRWNoExec[target] = struct{}{}
		rwNoExecDirs = append(rwNoExecDirs, target)
		return nil
	}
	for _, cand := range rwNoExecCandidates {
		if err := addRWNoExec(cand); err != nil {
			return "", err
		}
	}
	sort.Strings(rwNoExecDirs)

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
	for _, dir := range rwNoExecDirs {
		fmt.Fprintf(&b, "(allow file-read* file-write* (subpath %q))\n", dir)
	}

	if cleanStateDir != "" {
		fmt.Fprintf(&b, "(deny file-read* file-write* (subpath %q))\n", cleanStateDir)
	}
	if evalStateDir != "" && evalStateDir != cleanStateDir {
		fmt.Fprintf(&b, "(deny file-read* file-write* (subpath %q))\n", evalStateDir)
	}

	b.WriteString("(deny file-exec* (subpath \"/tmp\"))\n")
	b.WriteString("(deny file-exec* (subpath \"/private/tmp\"))\n")
	if cleanIsolatedHome != "" && cleanIsolatedHome != "/tmp" && cleanIsolatedHome != "/private/tmp" {
		fmt.Fprintf(&b, "(deny file-exec* (subpath %q))\n", cleanIsolatedHome)
	}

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
