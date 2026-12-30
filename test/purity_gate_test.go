package m0_test

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yingzhongshuoqi/mcp-guard/internal/testutil"
)

var alwaysForbiddenExternalPrefixes = []string{
	"mattn/go-sqlite3",
	"github.com/mattn/go-sqlite3",
	"github.com/docker/docker",
	"go.opentelemetry.io/otel",
}

var lightForbiddenExternalPrefixes = []string{
	"modernc.org/sqlite",
	"mattn/go-sqlite3",
	"github.com/mattn/go-sqlite3",
	"database/sql",
	"github.com/docker/docker",
	"github.com/google/cel-go",
	"github.com/santhosh-tekuri/jsonschema",
	"go.opentelemetry.io/otel",
}

func runGoList(t *testing.T, root string, format string, pkg string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-f", format, pkg)
	testutil.ConfigureNoWindowCmd(cmd)
	cmd.Dir = root
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list %s %s failed: %v\nstderr: %s", format, pkg, err, errBuf.String())
	}
	raw := strings.TrimSpace(out.String())
	raw = strings.TrimPrefix(raw, "[")
	raw = strings.TrimSuffix(raw, "]")
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.Fields(raw)
}

func hasForbiddenPrefix(pkg string, prefixes []string) (string, bool) {
	for _, p := range prefixes {
		if pkg == p || strings.HasPrefix(pkg, p+"/") {
			return p, true
		}
	}
	return "", false
}

func TestPurityGate_GoListDepsAndImports(t *testing.T) {
	root, err := testutil.FindRepoRoot()
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}

	// 1. ./cmd/mcp-guard/... may depend on modernc.org/sqlite, cel-go, and jsonschema/v6,
	// but must NEVER depend on CGO SQLite (mattn/go-sqlite3), Docker SDK, or OTel SDKs.
	cmdDepsCmd := exec.Command("go", "list", "-deps", "./cmd/mcp-guard/...")
	testutil.ConfigureNoWindowCmd(cmdDepsCmd)
	cmdDepsCmd.Dir = root
	var cmdOut, cmdErr bytes.Buffer
	cmdDepsCmd.Stdout = &cmdOut
	cmdDepsCmd.Stderr = &cmdErr
	if err := cmdDepsCmd.Run(); err != nil {
		t.Fatalf("go list -deps ./cmd/mcp-guard/... failed: %v\n%s", err, cmdErr.String())
	}
	for _, dep := range strings.Fields(cmdOut.String()) {
		if match, bad := hasForbiddenPrefix(dep, alwaysForbiddenExternalPrefixes); bad {
			t.Fatalf("./cmd/mcp-guard/... depends on forbidden package %q (matched %q)", dep, match)
		}
	}

	// 2. Strict light packages must NEVER depend on internal/daemon, internal/store,
	// internal/dockersandbox, internal/observability, internal/policy, or forbidden heavy
	// packages (including sqlite, database/sql, cel-go, and jsonschema), and must NEVER
	// directly import "embed".
	strictLightPkgs := []string{
		"./internal/protocol",
		"./internal/ipc",
		"./internal/config",
		"./internal/scanner",
		"./internal/sandbox",
		"./internal/taint",
		"./internal/initgen",
		"./internal/i18n",
	}
	strictLightForbiddenDeps := append([]string{
		"github.com/yingzhongshuoqi/mcp-guard/internal/daemon",
		"github.com/yingzhongshuoqi/mcp-guard/internal/store",
		"github.com/yingzhongshuoqi/mcp-guard/internal/dockersandbox",
		"github.com/yingzhongshuoqi/mcp-guard/internal/observability",
		"github.com/yingzhongshuoqi/mcp-guard/internal/policy",
	}, lightForbiddenExternalPrefixes...)

	for _, pkg := range strictLightPkgs {
		deps := runGoList(t, root, "{{.Deps}}", pkg)
		for _, dep := range deps {
			if match, bad := hasForbiddenPrefix(dep, strictLightForbiddenDeps); bad {
				t.Fatalf("light package %s has forbidden transitive dependency %q (matched %q)", pkg, dep, match)
			}
		}

		directImports := runGoList(t, root, "{{.Imports}}", pkg)
		for _, imp := range directImports {
			if imp == "embed" {
				t.Fatalf("light package %s directly imports forbidden stdlib package %q", pkg, imp)
			}
		}
	}

	// 3. Policy and proxy packages may use cel-go and jsonschema/v6 (and proxy may use internal/sandbox),
	// but must NEVER depend on internal/daemon, internal/store, internal/dockersandbox,
	// internal/observability, SQLite (modernc/mattn), database/sql, docker, otel, or direct "embed".
	policyProxyPkgs := []string{
		"./internal/proxy",
		"./internal/policy",
		"./internal/hook",
	}
	policyProxyForbiddenDeps := []string{
		"github.com/yingzhongshuoqi/mcp-guard/internal/daemon",
		"github.com/yingzhongshuoqi/mcp-guard/internal/store",
		"github.com/yingzhongshuoqi/mcp-guard/internal/dockersandbox",
		"github.com/yingzhongshuoqi/mcp-guard/internal/observability",
		"modernc.org/sqlite",
		"mattn/go-sqlite3",
		"github.com/mattn/go-sqlite3",
		"database/sql",
		"github.com/docker/docker",
		"go.opentelemetry.io/otel",
	}

	for _, pkg := range policyProxyPkgs {
		deps := runGoList(t, root, "{{.Deps}}", pkg)
		for _, dep := range deps {
			if match, bad := hasForbiddenPrefix(dep, policyProxyForbiddenDeps); bad {
				t.Fatalf("package %s has forbidden transitive dependency %q (matched %q)", pkg, dep, match)
			}
		}

		directImports := runGoList(t, root, "{{.Imports}}", pkg)
		for _, imp := range directImports {
			if imp == "embed" {
				t.Fatalf("package %s directly imports forbidden stdlib package %q", pkg, imp)
			}
		}
	}

	// 4. internal/protocol must use Go stdlib only (no external module dependencies).
	protoDeps := runGoList(t, root, "{{.Deps}}", "./internal/protocol")
	for _, dep := range protoDeps {
		firstSeg, _, _ := strings.Cut(dep, "/")
		if strings.Contains(firstSeg, ".") {
			t.Fatalf("./internal/protocol must depend on stdlib only, found external dep %q", dep)
		}
	}

	// 5. Exclusive importer boundaries for M2/M3:
	//    - internal/dockersandbox ONLY imported by internal/daemon (among internal/... and cmd/...).
	//    - internal/observability ONLY imported by internal/daemon (and its test files) among internal/... and cmd/...
	//    - internal/store ONLY imported by internal/daemon among internal/... packages
	//      (preserving cmd/mcp-guard offline `trust` and `audit` subcommands).
	const (
		daemonPkg        = "github.com/yingzhongshuoqi/mcp-guard/internal/daemon"
		storePkg         = "github.com/yingzhongshuoqi/mcp-guard/internal/store"
		dockerSandboxPkg = "github.com/yingzhongshuoqi/mcp-guard/internal/dockersandbox"
		observabilityPkg = "github.com/yingzhongshuoqi/mcp-guard/internal/observability"
	)
	allInternalPkgs := runGoList(t, root, "{{.ImportPath}}", "./internal/...")
	allCmdPkgs := runGoList(t, root, "{{.ImportPath}}", "./cmd/...")
	allCheckedPkgs := append(append([]string(nil), allInternalPkgs...), allCmdPkgs...)
	for _, pkg := range allCheckedPkgs {
		if pkg == "" {
			continue
		}
		directImports := runGoList(t, root, "{{.Imports}}", pkg)
		for _, imp := range directImports {
			if imp == dockerSandboxPkg && pkg != daemonPkg {
				t.Fatalf("package %s imports %s, which is exclusively allowed for %s", pkg, dockerSandboxPkg, daemonPkg)
			}
			if imp == observabilityPkg && pkg != daemonPkg {
				t.Fatalf("package %s imports %s, which is exclusively allowed for %s", pkg, observabilityPkg, daemonPkg)
			}
			if imp == storePkg && strings.HasPrefix(pkg, "github.com/yingzhongshuoqi/mcp-guard/internal/") && pkg != daemonPkg {
				t.Fatalf("internal package %s imports %s, which is exclusively allowed for %s", pkg, storePkg, daemonPkg)
			}
		}

		testImports := runGoList(t, root, "{{.TestImports}}", pkg)
		xTestImports := runGoList(t, root, "{{.XTestImports}}", pkg)
		for _, imp := range append(testImports, xTestImports...) {
			if imp == observabilityPkg && pkg != daemonPkg && pkg != observabilityPkg {
				t.Fatalf("test files in package %s import %s, which is exclusively allowed for %s", pkg, observabilityPkg, daemonPkg)
			}
		}
	}
}

func TestPurityGate_GoModAllowlist(t *testing.T) {
	root, err := testutil.FindRepoRoot()
	if err != nil {
		t.Fatalf("FindRepoRoot: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}

	allowedDirectExternal := map[string]bool{
		"gopkg.in/yaml.v3":                      true,
		"golang.org/x/sys":                      true,
		"modernc.org/sqlite":                    true,
		"github.com/google/cel-go":              true,
		"github.com/santhosh-tekuri/jsonschema/v6": true,
	}

	seen := make(map[string]bool)
	inRequireBlock := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		rawLine := strings.TrimSpace(scanner.Text())
		line := rawLine
		comment := ""
		if idx := strings.Index(rawLine, "//"); idx >= 0 {
			line = strings.TrimSpace(rawLine[:idx])
			comment = strings.TrimSpace(rawLine[idx+2:])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "replace ") || strings.HasPrefix(line, "replace(") {
			t.Fatalf("go.mod must not contain unexpected replace directives: %q", line)
		}
		if line == "require (" {
			inRequireBlock = true
			continue
		}
		if inRequireBlock && line == ")" {
			inRequireBlock = false
			continue
		}

		var modLine string
		if strings.HasPrefix(line, "require ") {
			modLine = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else if inRequireBlock {
			modLine = line
		} else {
			continue
		}

		fields := strings.Fields(modLine)
		if len(fields) < 2 {
			continue
		}
		modPath := fields[0]
		if match, bad := hasForbiddenPrefix(modPath, alwaysForbiddenExternalPrefixes); bad {
			t.Fatalf("go.mod contains banned dependency %q (matched %q)", modPath, match)
		}
		isIndirect := strings.Contains(comment, "indirect")
		if isIndirect {
			continue
		}
		if !allowedDirectExternal[modPath] {
			t.Fatalf("go.mod contains unlisted direct dependency %q (M1 allowlist: yaml.v3, x/sys, modernc.org/sqlite, cel-go, jsonschema/v6)", modPath)
		}
		seen[modPath] = true
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan go.mod: %v", err)
	}

	for req := range allowedDirectExternal {
		if !seen[req] {
			t.Fatalf("expected required direct dependency %q in go.mod", req)
		}
	}
}
