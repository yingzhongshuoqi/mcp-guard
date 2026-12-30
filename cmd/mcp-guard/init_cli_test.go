package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
)

func TestInitCLIHelpAndTopLevelUsage(t *testing.T) {
	for _, args := range [][]string{
		{"help"},
		{"--help"},
		{"help", "init"},
		{"init", "--help"},
		{"init", "-h"},
	} {
		var out, errBuf bytes.Buffer
		code := run(args, nil, &out, &errBuf)
		if code != 0 {
			t.Fatalf("args %v: expected exit 0, got %d (stderr=%q)", args, code, errBuf.String())
		}
		if errBuf.Len() != 0 {
			t.Fatalf("args %v: expected empty stderr, got %q", args, errBuf.String())
		}
		if !strings.Contains(out.String(), "init") {
			t.Fatalf("args %v: expected output to mention init, got %q", args, out.String())
		}
	}
}

func TestInitCLIGenerateWriteOverwriteAndForce(t *testing.T) {
	tmpDir := t.TempDir()
	wsDir := filepath.Join(tmpDir, "workspace")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatalf("mkdir workspace: %v", err)
	}
	outPath := filepath.Join(tmpDir, "nested", "mcp-guard.yaml")

	// 1. Initial creation succeeds and passes config.Load() + policy.NewEngine().
	var out, errBuf bytes.Buffer
	code := run([]string{
		"init",
		"--preset", "filesystem,git",
		"--mode", "strict",
		"--workspace", wsDir,
		"--output", outPath,
		"--client", "all",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init failed: exit=%d stderr=%q", code, errBuf.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected empty stderr, got %q", errBuf.String())
	}
	for _, needle := range []string{
		"mcpServers",
		"[mcp_servers.filesystem]",
		"[mcp_servers.git]",
		"mcp-guard trust filesystem",
		"mcp-guard trust git",
		"mcp-guard ui",
		"mcp-guard scan",
	} {
		if !strings.Contains(out.String(), needle) {
			t.Fatalf("stdout missing %q:\n%s", needle, out.String())
		}
	}

	cfg, err := config.Load(outPath)
	if err != nil {
		t.Fatalf("config.Load(%q): %v", outPath, err)
	}
	if _, err := policy.NewEngine(cfg); err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	if _, ok := cfg.Servers["filesystem"]; !ok {
		t.Fatalf("missing filesystem server")
	}
	if _, ok := cfg.Servers["git"]; !ok {
		t.Fatalf("missing git server")
	}
	if _, ok := cfg.Servers["github"]; ok {
		t.Fatalf("unexpected github server when preset=filesystem,git")
	}

	// 2. Second run without --force refuses overwrite and leaves existing file untouched.
	sentinel := []byte("# sentinel existing config\n")
	if err := os.WriteFile(outPath, sentinel, 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"init",
		"--output", outPath,
		"--workspace", wsDir,
	}, nil, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 when refusing overwrite, got %d (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout on overwrite refusal, got %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "already exists") {
		t.Fatalf("expected 'already exists' diagnostic, got %q", errBuf.String())
	}
	gotAfterRefusal, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read after refusal: %v", err)
	}
	if string(gotAfterRefusal) != string(sentinel) {
		t.Fatalf("existing file was mutated despite refusal")
	}

	// 3. Re-run with --force overwrites cleanly with observe mode & all presets.
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"init",
		"--preset", "all",
		"--mode", "observe",
		"--workspace", wsDir,
		"--output", outPath,
		"--client", "codex",
		"--force",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init --force failed: exit=%d stderr=%q", code, errBuf.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected empty stderr on --force, got %q", errBuf.String())
	}
	if strings.Contains(out.String(), `"mcpServers"`) {
		t.Fatalf("--client codex should not emit JSON mcpServers block:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "[mcp_servers.github]") {
		t.Fatalf("--client codex missing [mcp_servers.github]:\n%s", out.String())
	}

	cfg2, err := config.Load(outPath)
	if err != nil {
		t.Fatalf("config.Load after --force: %v", err)
	}
	if _, err := policy.NewEngine(cfg2); err != nil {
		t.Fatalf("policy.NewEngine after --force: %v", err)
	}
	for _, id := range []string{"filesystem", "git", "github"} {
		srv, ok := cfg2.Servers[id]
		if !ok {
			t.Fatalf("missing server %q in --preset all output", id)
		}
		if !srv.TrustOnFirstUse {
			t.Fatalf("expected trust_on_first_use=true in observe mode for %q", id)
		}
	}
}

func TestInitCLIStdoutAndClientNone(t *testing.T) {
	tmpDir := t.TempDir()
	existingFile := filepath.Join(tmpDir, "existing.yaml")
	sentinel := "do-not-touch\n"
	if err := os.WriteFile(existingFile, []byte(sentinel), 0o600); err != nil {
		t.Fatalf("write existingFile: %v", err)
	}

	// --stdout emits pure valid YAML to stdout and never touches --output.
	var out, errBuf bytes.Buffer
	code := run([]string{
		"init",
		"--preset", "all",
		"--mode", "strict",
		"--workspace", "/workspace/demo",
		"--output", existingFile,
		"--stdout",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init --stdout failed: exit=%d stderr=%q", code, errBuf.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected empty stderr for --stdout, got %q", errBuf.String())
	}
	raw, err := os.ReadFile(existingFile)
	if err != nil {
		t.Fatalf("read existingFile: %v", err)
	}
	if string(raw) != sentinel {
		t.Fatalf("--stdout must never touch --output file")
	}

	// Verify stdout alone is valid mcp-guard.yaml passing config.Load() + policy.NewEngine().
	parsedPath := filepath.Join(tmpDir, "from-stdout.yaml")
	if err := os.WriteFile(parsedPath, out.Bytes(), 0o600); err != nil {
		t.Fatalf("write from-stdout.yaml: %v", err)
	}
	cfg, err := config.Load(parsedPath)
	if err != nil {
		t.Fatalf("config.Load on --stdout YAML failed: %v\nYAML:\n%s", err, out.String())
	}
	if _, err := policy.NewEngine(cfg); err != nil {
		t.Fatalf("policy.NewEngine on --stdout YAML failed: %v", err)
	}

	// --client none omits client snippets but writes file and prints next steps.
	noneOutPath := filepath.Join(tmpDir, "none.yaml")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"init",
		"--output", noneOutPath,
		"--workspace", "/workspace/demo",
		"--client", "none",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init --client none failed: exit=%d stderr=%q", code, errBuf.String())
	}
	if strings.Contains(out.String(), `"mcpServers"`) || strings.Contains(out.String(), "[mcp_servers.") {
		t.Fatalf("--client none must not print client snippets:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Next 30s steps") {
		t.Fatalf("--client none should still print Next 30s steps:\n%s", out.String())
	}
}

func TestInitCLIUsageErrors(t *testing.T) {
	badCases := [][]string{
		{"init", "--unknown-flag"},
		{"init", "extra-positional"},
		{"init", "--preset", ""},
		{"init", "--preset", "postgres"},
		{"init", "--preset", "filesystem,bad"},
		{"init", "--mode", "allow-all"},
		{"init", "--client", "vscode"},
		{"init", "--output", ""},
		{"init", "--workspace", `\\server\share\dir`},
		{"init", "--lang", "fr"},
		{"--lang", "fr", "--help"},
		{"--lang"},
		{"help", "--lang", "fr"},
	}

	for _, args := range badCases {
		var out, errBuf bytes.Buffer
		code := run(args, nil, &out, &errBuf)
		if code != 2 {
			t.Fatalf("args %v: expected exit 2, got %d (stdout=%q stderr=%q)", args, code, out.String(), errBuf.String())
		}
		if out.Len() != 0 {
			t.Fatalf("args %v: expected empty stdout on usage error, got %q", args, out.String())
		}
		if errBuf.Len() == 0 {
			t.Fatalf("args %v: expected diagnostic on stderr", args)
		}
	}
}

func TestCLIBilingualLangFlagAndEnv(t *testing.T) {
	// 1. Top-level --help with --lang zh vs --lang en.
	var zhOut, zhErr bytes.Buffer
	if code := run([]string{"--lang", "zh", "--help"}, nil, &zhOut, &zhErr); code != 0 || zhErr.Len() != 0 {
		t.Fatalf("--lang zh --help failed: code=%d stderr=%q", code, zhErr.String())
	}
	if !strings.Contains(zhOut.String(), "面向 AI Coding Agent") || !strings.Contains(zhOut.String(), "init") {
		t.Fatalf("unexpected zh usage:\n%s", zhOut.String())
	}

	var enOut, enErr bytes.Buffer
	if code := run([]string{"--help", "--lang", "en"}, nil, &enOut, &enErr); code != 0 || enErr.Len() != 0 {
		t.Fatalf("--help --lang en failed: code=%d stderr=%q", code, enErr.String())
	}
	if !strings.Contains(enOut.String(), "Zero-trust MCP security gateway") || !strings.Contains(enOut.String(), "init") {
		t.Fatalf("unexpected en usage:\n%s", enOut.String())
	}

	// 2. MCP_GUARD_LANG env controls default language, overridden by --lang.
	t.Setenv("MCP_GUARD_LANG", "zh")
	tmpDir := t.TempDir()

	var initZHOut, initZHErr bytes.Buffer
	zhYAMLPath := filepath.Join(tmpDir, "zh.yaml")
	if code := run([]string{"init", "--workspace", "/workspace/demo", "--output", zhYAMLPath}, nil, &initZHOut, &initZHErr); code != 0 {
		t.Fatalf("init with MCP_GUARD_LANG=zh failed: code=%d stderr=%q", code, initZHErr.String())
	}
	if !strings.Contains(initZHOut.String(), "已生成配置文件") || !strings.Contains(initZHOut.String(), "后续 30 秒上手步骤") {
		t.Fatalf("expected Chinese init output, got:\n%s", initZHOut.String())
	}
	cfgZH, err := config.Load(zhYAMLPath)
	if err != nil {
		t.Fatalf("config.Load(zh.yaml): %v", err)
	}
	if _, err := policy.NewEngine(cfgZH); err != nil {
		t.Fatalf("policy.NewEngine(zh.yaml): %v", err)
	}

	var initENOut, initENErr bytes.Buffer
	enYAMLPath := filepath.Join(tmpDir, "en.yaml")
	if code := run([]string{"init", "--lang", "en", "--workspace", "/workspace/demo", "--output", enYAMLPath}, nil, &initENOut, &initENErr); code != 0 {
		t.Fatalf("init --lang en failed: code=%d stderr=%q", code, initENErr.String())
	}
	if !strings.Contains(initENOut.String(), "Generated ") || !strings.Contains(initENOut.String(), "Next 30s steps:") {
		t.Fatalf("expected English init output, got:\n%s", initENOut.String())
	}

	// 3. Global --lang before subcommand also propagates to init.
	var globalOut, globalErr bytes.Buffer
	globalYAMLPath := filepath.Join(tmpDir, "global-en.yaml")
	if code := run([]string{"--lang=en", "init", "--workspace", "/workspace/demo", "--output", globalYAMLPath}, nil, &globalOut, &globalErr); code != 0 {
		t.Fatalf("--lang=en init failed: code=%d stderr=%q", code, globalErr.String())
	}
	if !strings.Contains(globalOut.String(), "Generated ") {
		t.Fatalf("expected global --lang=en to propagate to init, got:\n%s", globalOut.String())
	}
}

func TestInitCLISubprocessNeverMutatesUserClientConfigs(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	fakeHome := t.TempDir()
	workDir := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("mkdir workDir: %v", err)
	}

	// Plant sentinel Claude / Cursor / Codex configs inside fakeHome.
	clientFiles := map[string]string{
		filepath.Join(fakeHome, ".claude.json"):           `{"mcpServers":{"existing":{"command":"node"}}}`,
		filepath.Join(fakeHome, ".cursor", "mcp.json"):    `{"mcpServers":{"existing":{"command":"node"}}}`,
		filepath.Join(fakeHome, ".codex", "config.toml"):  "[mcp_servers.existing]\ncommand = \"node\"\n",
	}
	for p, content := range clientFiles {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", filepath.Dir(p), err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %q: %v", p, err)
		}
	}

	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv(envCLITestHelper, "cli-subprocess")

	outPath := filepath.Join(workDir, "mcp-guard.yaml")
	cmd := exec.Command(exe, "init", "--preset", "all", "--mode", "strict", "--output", outPath)
	configureNoWindowCmd(cmd)
	cmd.Dir = workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("subprocess mcp-guard init failed: %v\nstderr=%s", err, stderr.String())
	}

	cfg, err := config.Load(outPath)
	if err != nil {
		t.Fatalf("config.Load subprocess output: %v", err)
	}
	if _, err := policy.NewEngine(cfg); err != nil {
		t.Fatalf("policy.NewEngine subprocess output: %v", err)
	}

	// Verify none of the user's client configs were touched.
	for p, want := range clientFiles {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %q: %v", p, err)
		}
		if string(got) != want {
			t.Fatalf("client config %q was modified! got=%q want=%q", p, string(got), want)
		}
	}
}
