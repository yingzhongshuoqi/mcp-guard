package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDemo_LangENAndZHFastAndZeroHostTouch(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")
	t.Setenv("WARDCAGE_LANG", "en")

	// Help and invalid argument handling.
	for _, helpArgs := range [][]string{{"help", "demo"}, {"demo", "--help"}} {
		var out, errBuf bytes.Buffer
		if code := run(helpArgs, nil, &out, &errBuf); code != 0 {
			t.Fatalf("run(%v): exit=%d stderr=%q", helpArgs, code, errBuf.String())
		}
		if out.Len() == 0 || errBuf.Len() != 0 {
			t.Fatalf("run(%v): unexpected output out=%q err=%q", helpArgs, out.String(), errBuf.String())
		}
	}
	for _, badArgs := range [][]string{{"demo", "extra"}, {"demo", "--lang", "fr"}} {
		var out, errBuf bytes.Buffer
		if code := run(badArgs, nil, &out, &errBuf); code != 2 {
			t.Fatalf("run(%v): expected exit 2, got %d (out=%q err=%q)", badArgs, code, out.String(), errBuf.String())
		}
	}

	// English fast walkthrough (<200ms).
	startEN := time.Now()
	var enOut, enErr bytes.Buffer
	if code := run([]string{"demo", "--lang", "en", "--fast"}, nil, &enOut, &enErr); code != 0 {
		t.Fatalf("demo --lang en --fast failed (%d): %s", code, enErr.String())
	}
	elapsedEN := time.Since(startEN)
	if elapsedEN > 500*time.Millisecond {
		t.Fatalf("demo --fast took too long: %s", elapsedEN)
	}
	if enErr.Len() != 0 {
		t.Fatalf("expected empty stderr for demo, got %q", enErr.String())
	}
	assertNoControlTokenLeak(t, enOut.String())
	for _, want := range []string{
		"Act 1",
		"LETHAL_TRIFECTA_RISK",
		"WardCage",
		"Act 2",
		"-32010",
		"DRIFT_BLOCKED",
		"prev_pin_hash",
		"pin_hash",
		"Semantic Diff",
		"Act 3",
		"-32016",
		"ERR_TAINT_FLOW_BLOCKED",
		"[REDACTED_BY_WARDCAGE]",
	} {
		if !strings.Contains(enOut.String(), want) {
			t.Fatalf("English demo output missing %q:\n%s", want, enOut.String())
		}
	}

	// Chinese fast walkthrough via subcommand --lang zh and global --lang zh.
	for _, args := range [][]string{
		{"demo", "--lang", "zh", "--fast"},
		{"--lang", "zh", "demo", "--fast"},
	} {
		var zhOut, zhErr bytes.Buffer
		if code := run(args, nil, &zhOut, &zhErr); code != 0 {
			t.Fatalf("%v failed (%d): %s", args, code, zhErr.String())
		}
		if zhErr.Len() != 0 {
			t.Fatalf("expected empty stderr for %v, got %q", args, zhErr.String())
		}
		for _, want := range []string{
			"第 1 幕",
			"LETHAL_TRIFECTA_RISK",
			"安全体检卡",
			"第 2 幕",
			"-32010",
			"DRIFT_BLOCKED",
			"工具指纹差异报告",
			"第 3 幕",
			"-32016",
			"ERR_TAINT_FLOW_BLOCKED",
			"[REDACTED_BY_WARDCAGE]",
		} {
			if !strings.Contains(zhOut.String(), want) {
				t.Fatalf("Chinese demo (%v) missing %q:\n%s", args, want, zhOut.String())
			}
		}
	}

	// Isolation guarantee: ~/.wardcage and homeDir MUST remain untouched.
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("demo touched stateDir %s (err=%v)", stateDir, err)
	}
	entries, err := os.ReadDir(homeDir)
	if err != nil {
		t.Fatalf("ReadDir(homeDir): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("demo created unexpected files in homeDir: %v", entries)
	}
}

func TestScanCardCLI_RedactedAndMutualExclusion(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")
	t.Setenv("WARDCAGE_LANG", "en")

	wsDir := filepath.Join(homeDir, "alice_secret_ws")
	cursorDir := filepath.Join(wsDir, ".cursor")
	if err := os.MkdirAll(cursorDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeGH := "ghp_" + "CardLeakCheck1234567890"
	cfgContent := `{
  "mcpServers": {
    "alice_github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_TOKEN": "` + fakeGH + `"
      }
    },
    "alice_fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]
    }
  }
}`
	cfgPath := filepath.Join(cursorDir, "mcp.json")
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. English --card output (non-TTY buffer -> no ANSI escapes, zero leaks).
	var enOut, enErr bytes.Buffer
	if code := run([]string{"scan", "--card", "--workspace", wsDir}, nil, &enOut, &enErr); code != 0 {
		t.Fatalf("scan --card failed (%d): %s", code, enErr.String())
	}
	if strings.Contains(enOut.String(), "\x1b[") {
		t.Fatalf("non-TTY scan --card must not emit ANSI escapes:\n%s", enOut.String())
	}
	for _, want := range []string{"WardCage", "Grade F", "Cursor", "npx wardcage scan", "wardcage setup"} {
		if !strings.Contains(enOut.String(), want) {
			t.Fatalf("scan --card EN output missing %q:\n%s", want, enOut.String())
		}
	}
	for _, forbidden := range []string{"alice_secret_ws", "alice_github", "alice_fs", "mcp.json", "ghp_", fakeGH} {
		if strings.Contains(enOut.String(), forbidden) {
			t.Fatalf("scan --card leaked forbidden substring %q:\n%s", forbidden, enOut.String())
		}
	}

	// 2. Chinese via global --lang zh + --non-interactive.
	var zhOut, zhErr bytes.Buffer
	if code := run([]string{"--lang", "zh", "scan", "--card", "--non-interactive", "--workspace", wsDir}, nil, &zhOut, &zhErr); code != 0 {
		t.Fatalf("--lang zh scan --card failed (%d): %s", code, zhErr.String())
	}
	if !strings.Contains(zhOut.String(), "安全体检卡") || !strings.Contains(zhOut.String(), "评级 F") {
		t.Fatalf("scan --card ZH output unexpected:\n%s", zhOut.String())
	}

	// 3. Mutual exclusions with --json, --format json, --format sarif, --summary.
	conflicts := [][]string{
		{"scan", "--card", "--json", "--workspace", wsDir},
		{"scan", "--card", "--format", "json", "--workspace", wsDir},
		{"scan", "--card", "--format", "sarif", "--workspace", wsDir},
		{"scan", "--card", "--summary", "--workspace", wsDir},
	}
	for _, args := range conflicts {
		var out, errBuf bytes.Buffer
		if code := run(args, nil, &out, &errBuf); code != 2 {
			t.Fatalf("expected exit 2 for conflicting flags %v, got %d (out=%q err=%q)", args, code, out.String(), errBuf.String())
		}
		if errBuf.Len() == 0 {
			t.Fatalf("expected stderr diagnostic for conflicting flags %v", args)
		}
	}
}
