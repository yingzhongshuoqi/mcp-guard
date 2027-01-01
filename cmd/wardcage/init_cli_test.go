package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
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
	outPath := filepath.Join(tmpDir, "nested", "wardcage.yaml")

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
		"wardcage trust filesystem",
		"wardcage trust git",
		"wardcage ui",
		"wardcage scan",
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

	// Verify stdout alone is valid wardcage.yaml passing config.Load() + policy.NewEngine().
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

	// 2. WARDCAGE_LANG env controls default language, overridden by --lang.
	t.Setenv("WARDCAGE_LANG", "zh")
	tmpDir := t.TempDir()

	var initZHOut, initZHErr bytes.Buffer
	zhYAMLPath := filepath.Join(tmpDir, "zh.yaml")
	if code := run([]string{"init", "--workspace", "/workspace/demo", "--output", zhYAMLPath}, nil, &initZHOut, &initZHErr); code != 0 {
		t.Fatalf("init with WARDCAGE_LANG=zh failed: code=%d stderr=%q", code, initZHErr.String())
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
		filepath.Join(fakeHome, ".claude.json"):          `{"mcpServers":{"existing":{"command":"node"}}}`,
		filepath.Join(fakeHome, ".cursor", "mcp.json"):   `{"mcpServers":{"existing":{"command":"node"}}}`,
		filepath.Join(fakeHome, ".codex", "config.toml"): "[mcp_servers.existing]\ncommand = \"node\"\n",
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

	outPath := filepath.Join(workDir, "wardcage.yaml")
	cmd := exec.Command(exe, "init", "--preset", "all", "--mode", "strict", "--output", outPath)
	configureNoWindowCmd(cmd)
	cmd.Dir = workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("subprocess wardcage init failed: %v\nstderr=%s", err, stderr.String())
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

func TestM3B_GlobalFlagsLevenshteinAndCompletion(t *testing.T) {
	// 1. 任意位置全局标志（--lang / -q / --no-color / --non-interactive）及 "--" 透传隔离。
	t.Setenv("WARDCAGE_STATE_DIR", t.TempDir())
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")
	cfgYAML := "version: 1\nsecurity:\n  default_action: deny\n  namespace_prefix: false\nservers:\n  s1:\n    transport: stdio\n    trust_on_first_use: true\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 将 -q 和 --no-color 置于子命令之后、"--" 之前，同时在 "--" 之后携带同名子进程参数；
	// 期望：-q 抑制 "loaded config" stderr 提示，且 "--" 之后参数原样透传给 mock-stdio。
	t.Setenv(envCLITestHelper, "mock-stdio")
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf syncBuffer
	done := make(chan int, 1)
	go func() {
		defer func() { _ = outW.Close() }()
		done <- runWithContext(context.Background(), []string{
			"--no-color",
			"wrap",
			"--standalone",
			"--server-id", "s1",
			"--config", cfgPath,
			"--state-dir", t.TempDir(),
			"-q",
			"--",
			exe, "--no-color", "-q", "--lang", "en",
		}, inR, outW, &errBuf)
	}()

	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
	var initLine string
	buf := make([]byte, 4096)
	n, _ := outR.Read(buf)
	initLine = string(buf[:n])
	_ = inW.Close()
	if code := <-done; code != 0 {
		t.Fatalf("wrap with -q failed (%d): stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(initLine, `"protocolVersion"`) {
		t.Fatalf("expected valid initialize response, got %q", initLine)
	}
	if strings.Contains(errBuf.String(), "loaded config") {
		t.Fatalf("-q/--quiet must suppress loaded config stderr message, got %q", errBuf.String())
	}

	// 2. 未知子命令 Levenshtein 距离 <= 2 拼写纠错（双语）与不误报。
	for _, tc := range []struct {
		args    []string
		wantSub string
	}{
		{[]string{"--lang", "en", "statu"}, `Did you mean "status"?`},
		{[]string{"--lang", "en", "confg"}, `Did you mean "config"?`},
		{[]string{"--lang", "zh", "loogs"}, `你是不是想输入 "logs"`},
		{[]string{"--lang", "en", "taintz"}, `Did you mean "taint"?`},
	} {
		var out, eBuf bytes.Buffer
		code := run(tc.args, nil, &out, &eBuf)
		if code != 2 {
			t.Fatalf("args %v: expected exit 2, got %d", tc.args, code)
		}
		if !strings.Contains(eBuf.String(), tc.wantSub) {
			t.Fatalf("args %v: expected stderr to contain %q, got:\n%s", tc.args, tc.wantSub, eBuf.String())
		}
	}

	// 距离 > 2 或以 "-" 开头的非法标志不应误报 Did you mean。
	for _, args := range [][]string{{"zzzzzzzz"}, {"--bogus-flag"}} {
		var out, eBuf bytes.Buffer
		if code := run(args, nil, &out, &eBuf); code != 2 {
			t.Fatalf("args %v: expected exit 2, got %d", args, code)
		}
		if strings.Contains(eBuf.String(), "Did you mean") {
			t.Fatalf("args %v: unexpected Did you mean suggestion in:\n%s", args, eBuf.String())
		}
	}

	// 3. completion <bash|zsh|fish|powershell> 与 help 覆盖。
	for _, tc := range []struct {
		shell string
		want  string
	}{
		{"bash", "_wardcage_completions"},
		{"zsh", "#compdef wardcage"},
		{"fish", "complete -c wardcage"},
		{"powershell", "Register-ArgumentCompleter"},
	} {
		var out, eBuf bytes.Buffer
		code := run([]string{"completion", tc.shell}, nil, &out, &eBuf)
		if code != 0 || eBuf.Len() != 0 {
			t.Fatalf("completion %s failed: code=%d stderr=%q", tc.shell, code, eBuf.String())
		}
		s := out.String()
		for _, sub := range []string{tc.want, "status", "logs", "config", "hitl", "taint", "completion"} {
			if !strings.Contains(s, sub) {
				t.Fatalf("completion %s missing %q", tc.shell, sub)
			}
		}
	}
	var badCompOut, badCompErr bytes.Buffer
	if code := run([]string{"completion", "tcsh"}, nil, &badCompOut, &badCompErr); code != 2 {
		t.Fatalf("expected exit 2 for unsupported shell, got %d", code)
	}

	// 4. 顶层 help 与各新命令 help 均应正常返回 0。
	for _, sub := range []string{"logs", "config", "status", "hitl", "taint", "completion"} {
		var out, eBuf bytes.Buffer
		if code := run([]string{"help", sub}, nil, &out, &eBuf); code != 0 || out.Len() == 0 {
			t.Fatalf("help %s failed: code=%d stderr=%q", sub, code, eBuf.String())
		}
	}
}

func TestM3B_TrailingGlobalFlagsRegression(t *testing.T) {
	// 1. wrap 后置 --lang zh --non-interactive（在 `--` 之前生效，而 `--` 之后参数原样透传给子进程）
	stateDir := t.TempDir()
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")
	cfgYAML := "version: 1\nsecurity:\n  default_action: deny\n  namespace_prefix: false\nservers:\n  s1:\n    transport: stdio\n    trust_on_first_use: true\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv(envCLITestHelper, "mock-stdio")
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf syncBuffer
	done := make(chan int, 1)
	go func() {
		defer func() { _ = outW.Close() }()
		done <- runWithContext(context.Background(), []string{
			"wrap",
			"--standalone",
			"--config", cfgPath,
			"--state-dir", stateDir,
			"--server-id", "s1",
			"--lang", "zh",
			"--non-interactive",
			"--",
			exe, "--lang", "en", "--non-interactive",
		}, inR, outW, &errBuf)
	}()

	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
	buf := make([]byte, 4096)
	n, _ := outR.Read(buf)
	initLine := string(buf[:n])
	_ = inW.Close()
	if code := <-done; code != 0 {
		t.Fatalf("wrap with trailing --lang/--non-interactive failed (%d): stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(initLine, `"protocolVersion"`) {
		t.Fatalf("expected valid initialize response, got %q", initLine)
	}
	if !strings.Contains(errBuf.String(), "已加载配置") {
		t.Fatalf("expected zh loaded config message on stderr, got %q", errBuf.String())
	}

	// 2. proxy --help --lang zh 不得报 rc=2
	var proxyOut, proxyErr bytes.Buffer
	if code := run([]string{"proxy", "--help", "--lang", "zh"}, nil, &proxyOut, &proxyErr); code != 0 || proxyErr.Len() != 0 {
		t.Fatalf("proxy --help --lang zh failed: code=%d stderr=%q", code, proxyErr.String())
	}

	// 3. completion bash --lang zh 与直调 runCompletionCommand([]string{"bash", "--lang", "zh"}) 均返回 0
	var compOut, compErr bytes.Buffer
	if code := run([]string{"completion", "bash", "--lang", "zh"}, nil, &compOut, &compErr); code != 0 || compErr.Len() != 0 {
		t.Fatalf("completion bash --lang zh failed: code=%d stderr=%q", code, compErr.String())
	}
	if !strings.Contains(compOut.String(), "_wardcage_completions") {
		t.Fatalf("unexpected completion bash output: %q", compOut.String())
	}

	compOut.Reset()
	compErr.Reset()
	if code := runCompletionCommand(context.Background(), []string{"bash", "--lang", "zh", "--non-interactive"}, &compOut, &compErr); code != 0 || compErr.Len() != 0 {
		t.Fatalf("direct runCompletionCommand trailing flags failed: code=%d stderr=%q", code, compErr.String())
	}

	// 4. ui --open --lang zh --non-interactive 不打开浏览器且返回 0
	uiStateDir := t.TempDir()
	dCtx, dCancel := context.WithCancel(context.Background())
	var dOut, dErr syncBuffer
	dDone := make(chan int, 1)
	go func() {
		dDone <- runWithContext(dCtx, []string{"daemon", "--state-dir", uiStateDir, "--listen", "127.0.0.1:0"}, strings.NewReader(""), &dOut, &dErr)
	}()
	defer func() {
		dCancel()
		<-dDone
	}()

	// 等待 daemon 就绪
	var uiReady bool
	dl := time.Now().Add(5 * time.Second)
	for time.Now().Before(dl) {
		dialCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		c, derr := ipc.Dial(dialCtx, uiStateDir)
		if derr == nil {
			_, perr := c.Ping(dialCtx)
			_ = c.Close()
			if perr == nil {
				cancel()
				uiReady = true
				break
			}
		}
		cancel()
		time.Sleep(25 * time.Millisecond)
	}
	if !uiReady {
		t.Fatalf("daemon for ui test not ready: %s", dErr.String())
	}

	origOpenBrowser := openBrowserFn
	browserCalled := false
	openBrowserFn = func(string) error {
		browserCalled = true
		return nil
	}
	t.Cleanup(func() { openBrowserFn = origOpenBrowser })

	var uiOut, uiErr bytes.Buffer
	if code := run([]string{"ui", "--open", "--state-dir", uiStateDir, "--lang", "zh", "--non-interactive"}, nil, &uiOut, &uiErr); code != 0 {
		t.Fatalf("ui --open --lang zh --non-interactive failed: code=%d stderr=%q", code, uiErr.String())
	}
	if browserCalled {
		t.Fatal("ui --non-interactive must not launch browser")
	}
	if !strings.Contains(uiOut.String(), "http://127.0.0.1:") {
		t.Fatalf("expected launch URL on stdout, got %q", uiOut.String())
	}
}
