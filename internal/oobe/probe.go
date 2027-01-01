package oobe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/sandbox"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
)

// DefaultProbeTimeout bounds each live MCP handshake probe during OOBE setup and doctor.
const DefaultProbeTimeout = 5 * time.Second

// DefaultDynamicLauncherProbeTimeout 为 npx/uvx/bunx/pnpx 等动态包启动器赋予更宽裕的冷启动探活预算。
const DefaultDynamicLauncherProbeTimeout = 15 * time.Second

// IsDynamicPackageLauncher 判断命令是否为 npx/uvx/bunx/pnpx（含 .cmd/.bat/.exe 与全路径形式）。
func IsDynamicPackageLauncher(command string) bool {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return false
	}
	slashed := strings.ReplaceAll(trimmed, `\`, "/")
	base := strings.ToLower(path.Base(slashed))
	for _, ext := range []string{".cmd", ".bat", ".exe"} {
		base = strings.TrimSuffix(base, ext)
	}
	switch base {
	case "npx", "uvx", "bunx", "pnpx":
		return true
	default:
		return false
	}
}

// EffectiveProbeTimeout 计算给定命令的生效探活超时：显式指定时优先使用 explicit；
// 未显式指定（<= 0）时，动态包启动器默认 15s，普通命令保持 DefaultProbeTimeout（5s）。
func EffectiveProbeTimeout(command string, explicit time.Duration) time.Duration {
	if explicit > 0 {
		return explicit
	}
	if IsDynamicPackageLauncher(command) {
		return DefaultDynamicLauncherProbeTimeout
	}
	return DefaultProbeTimeout
}

const (
	maxProbeLineBytes   = 2 * 1024 * 1024 // 2 MiB per JSON-RPC line/body
	maxProbeStderrBytes = 8 * 1024
)

// ProbeResult captures the outcome of a bounded MCP initialize + tools/list probe.
type ProbeResult struct {
	ServerID        string                `json:"server_id,omitempty"`
	Client          string                `json:"client,omitempty"`
	Transport       string                `json:"transport"` // "stdio" | "streamable-http"
	Target          string                `json:"target"`
	OK              bool                  `json:"ok"`
	ProtocolVersion string                `json:"protocol_version,omitempty"`
	ToolsCount      int                   `json:"tools_count"`
	PoisonFindings  []scanner.ScanFinding `json:"poison_findings,omitempty"`
	LatencyMs       int64                 `json:"latency_ms"`
	Error           string                `json:"error,omitempty"`
	Warning         string                `json:"warning,omitempty"`
}

// ProbeSTDIO runs a bounded MCP initialize + tools/list handshake against a local STDIO MCP server,
// wrapping .cmd/.bat targets safely and suppressing Windows console popups.
func ProbeSTDIO(ctx context.Context, command string, args []string, env []string, timeout time.Duration) ProbeResult {
	return ProbeSTDIOServer(ctx, "", command, args, env, timeout)
}

// ProbeSTDIOServer runs ProbeSTDIO with an explicit serverID for cross-server shadowing checks.
func ProbeSTDIOServer(ctx context.Context, serverID, command string, args []string, env []string, timeout time.Duration) ProbeResult {
	start := time.Now()
	timeout = EffectiveProbeTimeout(command, timeout)
	res := ProbeResult{
		ServerID:  serverID,
		Transport: "stdio",
		Target:    strings.TrimSpace(command),
	}

	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	trimmedCmd := strings.TrimSpace(command)
	if trimmedCmd == "" {
		res.Error = "probe stdio: empty command"
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	resolvedCmd := trimmedCmd
	if lp, lerr := exec.LookPath(trimmedCmd); lerr == nil && strings.TrimSpace(lp) != "" {
		resolvedCmd = lp
	}
	isDynamicLauncher := IsDynamicPackageLauncher(trimmedCmd) || IsDynamicPackageLauncher(resolvedCmd)

	exe, cmdArgs, isBatch, werr := sandbox.ResolveWindowsCmdWrapper(resolvedCmd, args)
	if werr != nil {
		res.Error = fmt.Sprintf("probe stdio: %v", werr)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	var cmd *exec.Cmd
	if isBatch && runtime.GOOS == "windows" {
		batchCmdLine, berr := sandbox.ComposeWindowsBatchCommandLine(exe, resolvedCmd, args)
		if berr != nil {
			res.Error = fmt.Sprintf("probe stdio: %v", berr)
			res.LatencyMs = time.Since(start).Milliseconds()
			return res
		}
		cmd = exec.CommandContext(probeCtx, exe)
		sandbox.ConfigureNoWindowCmd(cmd)
		applyWindowsBatchCmdLine(cmd, batchCmdLine)
	} else {
		cmd = exec.CommandContext(probeCtx, exe, cmdArgs...)
		sandbox.ConfigureNoWindowCmd(cmd)
	}
	if len(env) > 0 {
		cmd.Env = mergeProbeEnv(os.Environ(), env)
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		res.Error = fmt.Sprintf("probe stdio: stdin pipe: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		res.Error = fmt.Sprintf("probe stdio: stdout pipe: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	stderrBuf := &cappedBuffer{max: maxProbeStderrBytes}
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		res.Error = fmt.Sprintf("probe stdio: start %q: %v", trimmedCmd, err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	var closeStdinOnce sync.Once
	closeStdin := func() {
		closeStdinOnce.Do(func() { _ = stdin.Close() })
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	defer func() {
		closeStdin()
		select {
		case <-waitDone:
		case <-time.After(150 * time.Millisecond):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitDone
		}
	}()

	lineCh, errCh := startProbeLineReader(stdout)

	// 1. Send initialize request (id: 1)
	initPayload, err := buildJSONRPCRequest(1, "initialize", map[string]any{
		"protocolVersion": protocol.Version20251125,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "wardcage-probe",
			"version": "0.6.0",
		},
	})
	if err != nil {
		res.Error = fmt.Sprintf("probe stdio: build initialize: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if err := writeProbeLine(stdin, initPayload); err != nil {
		res.Error = formatProbeOpErr("write initialize", err, probeCtx.Err(), trimmedCmd, timeout, isDynamicLauncher, stderrBuf.String())
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	initResp, err := awaitJSONRPCResponse(probeCtx, lineCh, errCh, "1")
	if err != nil {
		res.Error = formatProbeOpErr("await initialize", err, probeCtx.Err(), trimmedCmd, timeout, isDynamicLauncher, stderrBuf.String())
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if len(bytes.TrimSpace(initResp.Error)) > 0 {
		res.Error = fmt.Sprintf("probe stdio: initialize returned error: %s", string(initResp.Error))
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	res.ProtocolVersion = extractProtocolVersion(initResp.Result)

	// 2. Send notifications/initialized
	notifPayload, err := buildJSONRPCNotification("notifications/initialized")
	if err != nil {
		res.Error = fmt.Sprintf("probe stdio: build initialized notification: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if err := writeProbeLine(stdin, notifPayload); err != nil {
		res.Error = formatProbeOpErr("write notifications/initialized", err, probeCtx.Err(), trimmedCmd, timeout, isDynamicLauncher, stderrBuf.String())
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	// 3. Send tools/list request (id: 2)
	toolsPayload, err := buildJSONRPCRequest(2, "tools/list", map[string]any{})
	if err != nil {
		res.Error = fmt.Sprintf("probe stdio: build tools/list: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if err := writeProbeLine(stdin, toolsPayload); err != nil {
		res.Error = formatProbeOpErr("write tools/list", err, probeCtx.Err(), trimmedCmd, timeout, isDynamicLauncher, stderrBuf.String())
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	toolsResp, err := awaitJSONRPCResponse(probeCtx, lineCh, errCh, "2")
	if err != nil {
		res.Error = formatProbeOpErr("await tools/list", err, probeCtx.Err(), trimmedCmd, timeout, isDynamicLauncher, stderrBuf.String())
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if len(bytes.TrimSpace(toolsResp.Error)) > 0 {
		res.Error = fmt.Sprintf("probe stdio: tools/list returned error: %s", string(toolsResp.Error))
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	toolsCount, parseErr := countToolsInResult(toolsResp.Result)
	if parseErr != nil {
		res.Error = fmt.Sprintf("probe stdio: parse tools/list result: %v", parseErr)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	res.ToolsCount = toolsCount

	findings := scanner.ScanToolsList(serverID, toolsResp.Result)
	if len(findings) > 0 {
		res.PoisonFindings = findings
		res.OK = false
		res.Error = fmt.Sprintf("tool poisoning/shadowing detected (%d finding(s): %s)", len(findings), findings[0].RuleID)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	res.OK = true
	res.LatencyMs = time.Since(start).Milliseconds()
	return res
}

// ProbeHTTP runs a bounded, SSRF-checked MCP initialize + tools/list probe over HTTP(S).
func ProbeHTTP(ctx context.Context, rawURL string, timeout time.Duration) ProbeResult {
	return ProbeHTTPServer(ctx, "", rawURL, nil, false, timeout)
}

// ProbeHTTPServer runs ProbeHTTP with optional serverID, custom headers, and allowPrivate toggle.
func ProbeHTTPServer(ctx context.Context, serverID, rawURL string, headers map[string]string, allowPrivate bool, timeout time.Duration) ProbeResult {
	start := time.Now()
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	res := ProbeResult{
		ServerID:  serverID,
		Transport: "streamable-http",
		Target:    strings.TrimSpace(rawURL),
	}

	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if _, err := protocol.ValidateSSRFURL(probeCtx, rawURL, allowPrivate); err != nil {
		res.Error = err.Error()
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if _, err := protocol.ValidateSSRFURL(req.Context(), req.URL.String(), allowPrivate); err != nil {
				return err
			}
			return nil
		},
	}

	// 1. initialize
	initPayload, err := buildJSONRPCRequest(1, "initialize", map[string]any{
		"protocolVersion": protocol.Version20251125,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "wardcage-probe",
			"version": "0.6.0",
		},
	})
	if err != nil {
		res.Error = fmt.Sprintf("probe http: build initialize: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	status, respHeaders, body, err := postMCPHTTP(probeCtx, client, rawURL, "", headers, initPayload)
	if err != nil {
		res.Error = fmt.Sprintf("probe http: initialize request: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		res.OK = true
		res.Warning = fmt.Sprintf("remote server returned HTTP %d (authentication required on first tool use)", status)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if status < 200 || status >= 300 {
		res.Error = fmt.Sprintf("probe http: initialize returned HTTP %d", status)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	initEnv, err := decodeMCPHTTPResponse(body, "1")
	if err != nil {
		res.Error = fmt.Sprintf("probe http: decode initialize response: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if len(bytes.TrimSpace(initEnv.Error)) > 0 {
		res.Error = fmt.Sprintf("probe http: initialize error: %s", string(initEnv.Error))
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	res.ProtocolVersion = extractProtocolVersion(initEnv.Result)
	sessionID := strings.TrimSpace(respHeaders.Get("Mcp-Session-Id"))

	// 2. notifications/initialized (best-effort)
	if notifPayload, nerr := buildJSONRPCNotification("notifications/initialized"); nerr == nil {
		_, _, _, _ = postMCPHTTP(probeCtx, client, rawURL, sessionID, headers, notifPayload)
	}

	// 3. tools/list
	toolsPayload, err := buildJSONRPCRequest(2, "tools/list", map[string]any{})
	if err != nil {
		res.Error = fmt.Sprintf("probe http: build tools/list: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	status, _, toolsBody, err := postMCPHTTP(probeCtx, client, rawURL, sessionID, headers, toolsPayload)
	if err != nil {
		res.Error = fmt.Sprintf("probe http: tools/list request: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if status < 200 || status >= 300 {
		res.Error = fmt.Sprintf("probe http: tools/list returned HTTP %d", status)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	toolsEnv, err := decodeMCPHTTPResponse(toolsBody, "2")
	if err != nil {
		res.Error = fmt.Sprintf("probe http: decode tools/list response: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if len(bytes.TrimSpace(toolsEnv.Error)) > 0 {
		res.Error = fmt.Sprintf("probe http: tools/list error: %s", string(toolsEnv.Error))
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	toolsCount, err := countToolsInResult(toolsEnv.Result)
	if err != nil {
		res.Error = fmt.Sprintf("probe http: parse tools/list result: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	res.ToolsCount = toolsCount

	findings := scanner.ScanToolsList(serverID, toolsEnv.Result)
	if len(findings) > 0 {
		res.PoisonFindings = findings
		res.OK = false
		res.Error = fmt.Sprintf("tool poisoning/shadowing detected (%d finding(s): %s)", len(findings), findings[0].RuleID)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	res.OK = true
	res.LatencyMs = time.Since(start).Milliseconds()
	return res
}

func postMCPHTTP(ctx context.Context, client *http.Client, rawURL, sessionID string, customHeaders map[string]string, payload []byte) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", protocol.Version20251125)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	for k, v := range customHeaders {
		if strings.TrimSpace(k) == "" {
			continue
		}
		if scanner.IsSecretPlaceholder(v) {
			continue
		}
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxProbeLineBytes+1))
	if rerr != nil {
		return resp.StatusCode, resp.Header, nil, rerr
	}
	if len(body) > maxProbeLineBytes {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("response body exceeds %d bytes", maxProbeLineBytes)
	}
	return resp.StatusCode, resp.Header, body, nil
}

func decodeMCPHTTPResponse(body []byte, expectedID string) (*protocol.JSONRPCEnvelope, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("empty response body")
	}
	if trimmed[0] == '{' {
		var env protocol.JSONRPCEnvelope
		if err := json.Unmarshal(trimmed, &env); err != nil {
			return nil, err
		}
		if !isMatchingJSONRPCID(env.ID, expectedID) {
			return nil, fmt.Errorf("unexpected response id %s (want %s)", string(env.ID), expectedID)
		}
		return &env, nil
	}

	// Parse SSE "data: {...}" frames.
	sc := bufio.NewScanner(bytes.NewReader(trimmed))
	sc.Buffer(make([]byte, 0, 16*1024), maxProbeLineBytes)
	var dataLines []string
	flushEvent := func() (*protocol.JSONRPCEnvelope, bool) {
		if len(dataLines) == 0 {
			return nil, false
		}
		joined := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		if joined == "" || joined[0] != '{' {
			return nil, false
		}
		var env protocol.JSONRPCEnvelope
		if err := json.Unmarshal([]byte(joined), &env); err != nil {
			return nil, false
		}
		if isMatchingJSONRPCID(env.ID, expectedID) {
			return &env, true
		}
		return nil, false
	}

	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			if env, ok := flushEvent(); ok {
				return env, nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if env, ok := flushEvent(); ok {
		return env, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("no matching JSON-RPC response for id %s", expectedID)
}

func startProbeLineReader(r io.Reader) (<-chan []byte, <-chan error) {
	lineCh := make(chan []byte, 8)
	errCh := make(chan error, 1)
	go func() {
		defer close(lineCh)
		defer close(errCh)
		br := bufio.NewReaderSize(r, 16*1024)
		for {
			line, err := readBoundedLine(br, maxProbeLineBytes)
			if len(line) > 0 {
				lineCh <- line
			}
			if err != nil {
				errCh <- err
				return
			}
		}
	}()
	return lineCh, errCh
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if len(buf)+len(frag) > maxBytes {
				return nil, fmt.Errorf("line exceeds %d bytes", maxBytes)
			}
			buf = append(buf, frag...)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		trimmed := bytes.TrimSpace(buf)
		return trimmed, err
	}
	return bytes.TrimSpace(buf), nil
}

func awaitJSONRPCResponse(ctx context.Context, lineCh <-chan []byte, errCh <-chan error, expectedID string) (*protocol.JSONRPCEnvelope, error) {
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case line, ok := <-lineCh:
			if !ok {
				select {
				case err := <-errCh:
					if err != nil && !errors.Is(err, io.EOF) {
						return nil, err
					}
				default:
				}
				return nil, io.EOF
			}
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 || trimmed[0] != '{' {
				continue
			}
			var env protocol.JSONRPCEnvelope
			if err := json.Unmarshal(trimmed, &env); err != nil {
				continue
			}
			if env.IsResponse() && isMatchingJSONRPCID(env.ID, expectedID) {
				return &env, nil
			}
		case err, ok := <-errCh:
			if !ok {
				errCh = nil
				continue
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
		}
	}
}

func isMatchingJSONRPCID(raw json.RawMessage, want string) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == want {
		return true
	}
	if unquoted, err := strconv.Unquote(trimmed); err == nil && unquoted == want {
		return true
	}
	return false
}

func buildJSONRPCRequest(id int, method string, params any) ([]byte, error) {
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(req); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func buildJSONRPCNotification(method string) ([]byte, error) {
	notif := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(notif); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func writeProbeLine(w io.Writer, line []byte) error {
	payload := append(append([]byte(nil), line...), '\n')
	_, err := w.Write(payload)
	return err
}

func extractProtocolVersion(result json.RawMessage) string {
	if len(bytes.TrimSpace(result)) == 0 {
		return ""
	}
	var body struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(result, &body); err != nil {
		return ""
	}
	return strings.TrimSpace(body.ProtocolVersion)
}

func countToolsInResult(result json.RawMessage) (int, error) {
	if len(bytes.TrimSpace(result)) == 0 {
		return 0, errors.New("empty tools/list result")
	}
	var body struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(result, &body); err != nil {
		return 0, err
	}
	return len(body.Tools), nil
}

func mergeProbeEnv(base, overrides []string) []string {
	type kv struct {
		key string
		val string
	}
	index := make(map[string]int, len(base)+len(overrides))
	items := make([]kv, 0, len(base)+len(overrides))

	normKey := func(k string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}

	apply := func(entry string) {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return
		}
		nk := normKey(k)
		if idx, exists := index[nk]; exists {
			items[idx] = kv{key: k, val: v}
		} else {
			index[nk] = len(items)
			items = append(items, kv{key: k, val: v})
		}
	}

	for _, e := range base {
		apply(e)
	}
	for _, e := range overrides {
		apply(e)
	}

	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.key+"="+it.val)
	}
	return out
}

func formatProbeOpErr(op string, err, ctxErr error, command string, timeout time.Duration, isDynamicLauncher bool, stderr string) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctxErr, context.DeadlineExceeded) {
		var base string
		if isDynamicLauncher {
			base = fmt.Sprintf(
				"probe stdio: %s timed out after %s for dynamic package launcher %q (cold-start package download may still be warming cache; retry with --probe-timeout 20s or pre-warm the package cache)",
				op, timeout, command,
			)
		} else {
			base = fmt.Sprintf(
				"probe stdio: %s timed out after %s (retry with --probe-timeout <duration>)",
				op, timeout,
			)
		}
		if trimmed := strings.TrimSpace(stderr); trimmed != "" {
			return fmt.Sprintf("%s (stderr: %s)", base, trimmed)
		}
		return base
	}
	return formatProbeReadWriteErr(op, err, stderr)
}

func formatProbeReadWriteErr(op string, err error, stderr string) string {
	trimmed := strings.TrimSpace(stderr)
	if trimmed != "" {
		return fmt.Sprintf("probe stdio: %s: %v (stderr: %s)", op, err, trimmed)
	}
	return fmt.Sprintf("probe stdio: %s: %v", op, err)
}

type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.max - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// unwrapCommandArgsForProbe extracts the underlying MCP command and args when
// a client config entry is already wrapped with `wardcage wrap ... -- cmd args...`.
func unwrapCommandArgsForProbe(command string, args []string) (string, []string) {
	if !scanner.IsWrappedWithWardCage(command, args) {
		return command, args
	}
	for i := 0; i < len(args); i++ {
		if args[i] == "--" && i+1 < len(args) {
			return args[i+1], append([]string(nil), args[i+2:]...)
		}
	}
	return command, args
}

func mapToProbeEnv(envMap map[string]string) []string {
	if len(envMap) == 0 {
		return nil
	}
	out := make([]string, 0, len(envMap))
	for k, v := range envMap {
		if strings.TrimSpace(k) == "" {
			continue
		}
		if scanner.IsSecretPlaceholder(v) {
			continue
		}
		out = append(out, k+"="+v)
	}
	return out
}
