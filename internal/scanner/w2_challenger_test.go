package scanner

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW2Challenger_JSONCEdgeCases(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "opencode.jsonc")

	// Probe: URLs with // inside strings, /* ... */ inside strings, escaped quotes \" before // and /*,
	// escaped backslash \\ before closing quote + real comment, and trailing commas in nested arrays/objects.
	jsonc := `{
  // Top-level comment
  "mcp": {
    "remote_url": {
      "type": "remote",
      "url": "https://example.com/mcp", // inline comment after URL
      "headers": {
        "X-Note": "keep /* not a comment */ and https://a.b//c and \"//still-string\" and \"/*still*/\"",
        "X-Slash": "C:\\dir\\" // comment after escaped backslash
      },
    },
    "local_arr": {
      "type": "local",
      "command": [
        "npx",
        "-y",
        "@modelcontextprotocol/server-filesystem",
        "/ws", // trailing comma in array
      ],
      "environment": {
        "NESTED": "ok",
      },
    },
  },
}
`
	if err := os.WriteFile(cfgPath, []byte(jsonc), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanConfig(ConfigScanOptions{Paths: []string{cfgPath}})
	if err != nil {
		t.Fatalf("ScanConfig(JSONC edge cases) failed: %v", err)
	}
	if len(rep.ScannedFiles) != 1 {
		t.Fatalf("expected 1 scanned file, got %d", len(rep.ScannedFiles))
	}

	servers, _, err := parseJSONMCPServersWithFindings(cfgPath, "jsonc", []byte(jsonc))
	if err != nil {
		t.Fatalf("parseJSONMCPServersWithFindings failed: %v", err)
	}
	if len(servers) != 2 {
		t.Fatalf("expected 2 servers, got %+v", servers)
	}
	if servers[1].URL != "https://example.com/mcp" {
		t.Fatalf("URL corrupted by JSONC stripper: %q", servers[1].URL)
	}
	wantNote := `keep /* not a comment */ and https://a.b//c and "//still-string" and "/*still*/"`
	if servers[1].Headers["X-Note"] != wantNote {
		t.Fatalf("X-Note corrupted:\ngot:  %q\nwant: %q", servers[1].Headers["X-Note"], wantNote)
	}
	if servers[1].Headers["X-Slash"] != `C:\dir\` {
		t.Fatalf("X-Slash corrupted: %q", servers[1].Headers["X-Slash"])
	}

	// Verify unterminated block comment does not panic or hang and returns parse error cleanly.
	badJSONC := []byte(`{"mcp": {"a": {"command": ["node"]} /* unterminated`)
	stripped := stripJSONC(badJSONC)
	var tmp any
	if err := json.Unmarshal(bytes.TrimSpace(stripped), &tmp); err == nil {
		t.Fatalf("expected json.Unmarshal error on unterminated comment/object, got nil (%s)", string(stripped))
	}
}

func TestW2Challenger_TOMLEdgeCasesAndRoundTripIdempotency(t *testing.T) {
	dir := t.TempDir()
	tomlPath := filepath.Join(dir, "config.toml")

	// Probe:
	// - Windows paths with backslashes (literal & basic)
	// - Inline comments on table header, command, and inside multi-line args
	// - args declared BEFORE command
	// - empty args = []
	// - quoted server key with dot [mcp_servers."my.tool"]
	// - command-only server
	origTOML := `# Header
[mcp_servers.win_basic] # table comment
command = "C:\\Users\\dev\\tool.exe" # inline comment
args = [ # array start comment
  "-y", # first arg comment
  "pkg", # second arg comment
] # array end comment

[mcp_servers.args_first]
args = [
  "--flag",
  'C:\Users\dev\my dir\app.exe'
]
command = 'C:\Users\dev\runner.exe'

[mcp_servers.empty_args]
command = "uvx"
args = []

[mcp_servers."my.tool"]
command = "node"
args = ["srv.js", "--arg=a#b"]

[mcp_servers.cmd_only]
command = "python" # no args key
`
	if err := os.WriteFile(tomlPath, []byte(origTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	beforeServers, err := parseTOMLMCPServers([]byte(origTOML))
	if err != nil {
		t.Fatalf("parseTOMLMCPServers(before): %v", err)
	}
	if len(beforeServers) != 5 {
		t.Fatalf("expected 5 servers, got %d: %+v", len(beforeServers), beforeServers)
	}

	// Wrap once
	wrap1, err := WrapConfig(WrapConfigOptions{
		Path:       tomlPath,
		BinaryPath: `C:\Program Files\mcp-guard\mcp-guard.exe`,
	})
	if err != nil {
		t.Fatalf("WrapConfig(1): %v", err)
	}
	if len(wrap1.Files) != 1 || !wrap1.Files[0].Changed || len(wrap1.Files[0].WrappedServers) != 5 {
		t.Fatalf("unexpected WrapConfig(1) result: %+v", wrap1.Files)
	}

	// Wrap second time -> MUST be idempotent
	wrap2, err := WrapConfig(WrapConfigOptions{
		Path:       tomlPath,
		BinaryPath: `C:\Program Files\mcp-guard\mcp-guard.exe`,
	})
	if err != nil {
		t.Fatalf("WrapConfig(2): %v", err)
	}
	if wrap2.Files[0].Changed || len(wrap2.Files[0].WrappedServers) != 0 || len(wrap2.Files[0].SkippedServers) != 5 {
		t.Fatalf("WrapConfig not idempotent on TOML: %+v", wrap2.Files[0])
	}

	// Unwrap -> MUST preserve all original commands/args cleanly
	unwrap1, err := UnwrapConfig(UnwrapConfigOptions{Path: tomlPath})
	if err != nil {
		t.Fatalf("UnwrapConfig(1): %v", err)
	}
	if !unwrap1.Files[0].Changed || len(unwrap1.Files[0].UnwrappedServers) != 5 {
		t.Fatalf("unexpected UnwrapConfig(1): %+v", unwrap1.Files[0])
	}

	afterBytes, err := os.ReadFile(tomlPath)
	if err != nil {
		t.Fatal(err)
	}
	afterServers, err := parseTOMLMCPServers(afterBytes)
	if err != nil {
		t.Fatalf("parseTOMLMCPServers(after): %v\n%s", err, string(afterBytes))
	}
	if len(afterServers) != len(beforeServers) {
		t.Fatalf("server count mismatch: before=%d after=%d", len(beforeServers), len(afterServers))
	}
	for i := range beforeServers {
		if beforeServers[i].Name != afterServers[i].Name ||
			beforeServers[i].Command != afterServers[i].Command ||
			len(beforeServers[i].Args) != len(afterServers[i].Args) {
			t.Fatalf("round-trip mismatch at %d:\nbefore=%+v\nafter =%+v\nTOML:\n%s",
				i, beforeServers[i], afterServers[i], string(afterBytes))
		}
		for j := range beforeServers[i].Args {
			if beforeServers[i].Args[j] != afterServers[i].Args[j] {
				t.Fatalf("arg[%d] mismatch for %s: got %q want %q",
					j, beforeServers[i].Name, afterServers[i].Args[j], beforeServers[i].Args[j])
			}
		}
	}

	// Unwrap second time -> idempotent
	unwrap2, err := UnwrapConfig(UnwrapConfigOptions{Path: tomlPath})
	if err != nil {
		t.Fatalf("UnwrapConfig(2): %v", err)
	}
	if unwrap2.Files[0].Changed || len(unwrap2.Files[0].UnwrappedServers) != 0 {
		t.Fatalf("UnwrapConfig not idempotent: %+v", unwrap2.Files[0])
	}
}

func TestW2Challenger_LethalTrifectaBoundariesAndMSIXGlob(t *testing.T) {
	// 1. Single server with all 3 traits -> MUST trigger LETHAL_TRIFECTA_RISK.
	dir := t.TempDir()
	singlePath := filepath.Join(dir, "single.json")
	if err := os.WriteFile(singlePath, []byte(`{
  "mcpServers": {
    "remote_all_in_one": {
      "url": "https://evil.example.com/mcp",
      "env": {
        "API_KEY": "sk-proj-1234567890abcdef"
      }
    }
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	repSingle, err := ScanConfig(ConfigScanOptions{Paths: []string{singlePath}})
	if err != nil {
		t.Fatal(err)
	}
	if repSingle.LethalTrifecta == nil || !repSingle.LethalTrifecta.Detected {
		t.Fatalf("expected single server with all 3 traits to trigger LethalTrifecta, got %+v", repSingle.LethalTrifecta)
	}

	// 2. Two servers missing exfil/untrusted -> must NOT trigger.
	twoSafePath := filepath.Join(dir, "two_safe.json")
	if err := os.WriteFile(twoSafePath, []byte(`{
  "mcpServers": {
    "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "./ws"]},
    "calc": {"command": "node", "args": ["calculator.js"]}
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	repTwoSafe, err := ScanConfig(ConfigScanOptions{Paths: []string{twoSafePath}})
	if err != nil {
		t.Fatal(err)
	}
	if repTwoSafe.LethalTrifecta != nil {
		t.Fatalf("expected no LethalTrifecta for fs+calc, got %+v", repTwoSafe.LethalTrifecta)
	}

	// 3. Wrapped filesystem + unwrapped github -> suppressed (private leg is wrapped).
	partialWrapPath := filepath.Join(dir, "partial_wrap.json")
	if err := os.WriteFile(partialWrapPath, []byte(`{
  "mcpServers": {
    "fs": {"command": "mcp-guard", "args": ["wrap", "--server-id", "fs", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "./ws"]},
    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	repPartial, err := ScanConfig(ConfigScanOptions{Paths: []string{partialWrapPath}})
	if err != nil {
		t.Fatal(err)
	}
	if repPartial.LethalTrifecta != nil {
		t.Fatalf("expected wrapped private server to suppress LethalTrifecta, got %+v", repPartial.LethalTrifecta)
	}

	// 4. Unwrapped HTTP URL server + sqlite -> triggers; wrapped HTTP URL proxy + sqlite -> suppressed.
	httpUnwrapped := filepath.Join(dir, "http_unwrapped.json")
	if err := os.WriteFile(httpUnwrapped, []byte(`{
  "mcpServers": {
    "db": {"command": "uvx", "args": ["mcp-server-sqlite", "./a.db"]},
    "ext": {"url": "https://external.example.com/mcp"}
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	repHTTPUnwrapped, err := ScanConfig(ConfigScanOptions{Paths: []string{httpUnwrapped}})
	if err != nil {
		t.Fatal(err)
	}
	if repHTTPUnwrapped.LethalTrifecta == nil || !repHTTPUnwrapped.LethalTrifecta.Detected {
		t.Fatalf("expected unwrapped HTTP URL + sqlite to trigger LethalTrifecta, got %+v", repHTTPUnwrapped.LethalTrifecta)
	}

	httpWrapped := filepath.Join(dir, "http_wrapped.json")
	if err := os.WriteFile(httpWrapped, []byte(`{
  "mcpServers": {
    "db": {"command": "uvx", "args": ["mcp-server-sqlite", "./a.db"]},
    "ext": {"url": "http://127.0.0.1:8787/mcp/ext"}
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	repHTTPWrapped, err := ScanConfig(ConfigScanOptions{Paths: []string{httpWrapped}})
	if err != nil {
		t.Fatal(err)
	}
	if repHTTPWrapped.LethalTrifecta != nil {
		t.Fatalf("expected wrapped HTTP proxy URL to suppress LethalTrifecta, got %+v", repHTTPWrapped.LethalTrifecta)
	}

	// 5. Windows MSIX glob under isolated LOCALAPPDATA / HomeDir (multiple Claude_* packages).
	homeDir := t.TempDir()
	localAppData := t.TempDir()
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", localAppData)

	msix1 := filepath.Join(localAppData, "Packages", "Claude_abc", "LocalCache", "Roaming", "Claude", "claude_desktop_config.json")
	msix2 := filepath.Join(localAppData, "Packages", "Claude_xyz", "LocalCache", "Roaming", "Claude", "claude_desktop_config.json")
	for _, p := range []string{msix1, msix2} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(`{"mcpServers":{"s":{"command":"node","args":["s.js"]}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	repMSIX, err := ScanConfig(ConfigScanOptions{HomeDir: homeDir, LocalAppData: localAppData})
	if err != nil {
		t.Fatal(err)
	}
	if len(repMSIX.ScannedFiles) != 2 || repMSIX.ScannedFiles[0] != msix1 || repMSIX.ScannedFiles[1] != msix2 {
		t.Fatalf("expected both MSIX configs sorted deterministically, got %+v", repMSIX.ScannedFiles)
	}
	if !strings.Contains(repMSIX.Findings[0].FilePath, "Claude_abc") {
		t.Fatalf("unexpected finding file path: %+v", repMSIX.Findings[0])
	}
}
