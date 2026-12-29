package testutil

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// EnvMockStdioHelper activates subprocess mode when RunTestMain is wired into TestMain.
	EnvMockStdioHelper = "MCP_GUARD_TESTUTIL_STDIO_HELPER"
	// EnvMockStdioOpts carries JSON-encoded MockStdioOptions to helper subprocesses.
	EnvMockStdioOpts = "MCP_GUARD_TESTUTIL_STDIO_OPTS"
)

// MockStdioOptions configures the pure-Go STDIO mock MCP server.
type MockStdioOptions struct {
	ServerName             string        `json:"server_name,omitempty"`
	ServerVersion          string        `json:"server_version,omitempty"`
	DefaultProtocolVersion string        `json:"default_protocol_version,omitempty"`
	NoisyStderrLines       int           `json:"noisy_stderr_lines,omitempty"`
	StderrPerRequestLines  int           `json:"stderr_per_request_lines,omitempty"`
	SpawnGrandchild        bool          `json:"spawn_grandchild,omitempty"`
	TCPNotifyAddr          string        `json:"tcp_notify_addr,omitempty"`
	GrandchildPIDFile      string        `json:"grandchild_pid_file,omitempty"`
	HoldAfterEOF           time.Duration `json:"hold_after_eof,omitempty"`
	GrandchildHold         time.Duration `json:"grandchild_hold,omitempty"`
}

// RunTestMain dispatches mock STDIO child/grandchild helper subprocesses if
// EnvMockStdioHelper is set; otherwise it runs m.Run() and cleans up any cached
// test CLI binary directory before returning the exit code.
func RunTestMain(m *testing.M) int {
	helper := os.Getenv(EnvMockStdioHelper)
	if helper == "" {
		helper = os.Getenv(EnvMockMode)
	}
	if helper == "" {
		helper = detectM2MockCLIArg(os.Args[1:])
	}
	switch helper {
	case "server":
		var opts MockStdioOptions
		if raw := os.Getenv(EnvMockStdioOpts); raw != "" {
			_ = json.Unmarshal([]byte(raw), &opts)
		}
		if err := RunMockStdioServer(os.Stdin, os.Stdout, os.Stderr, opts); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "mock stdio server error: %v\n", err)
			return 1
		}
		return 0

	case "grandchild":
		var opts MockStdioOptions
		if raw := os.Getenv(EnvMockStdioOpts); raw != "" {
			_ = json.Unmarshal([]byte(raw), &opts)
		}
		return runMockGrandchild(opts)

	case "adversarial", "mock-rugpull-server", "mock-poison-server", "mock-leaky-env-server", "mock-shadow-server", "mock-reverse-req-server":
		var opts AdversarialMockOptions
		if raw := os.Getenv(EnvMockStdioOpts); raw != "" {
			_ = json.Unmarshal([]byte(raw), &opts)
		}
		if opts.Mode == "" {
			if helper != "adversarial" {
				mode := strings.TrimPrefix(helper, "mock-")
				mode = strings.TrimSuffix(mode, "-server")
				opts.Mode = strings.ReplaceAll(mode, "-", "_")
			}
		}
		if err := RunAdversarialStdioServer(os.Stdin, os.Stdout, os.Stderr, opts); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "adversarial mock stdio server error: %v\n", err)
			return 1
		}
		return 0

	case "mock-symlink-racer", "symlink-racer",
		"mock-v8-probe-server", "v8-probe",
		"mock-oom-fork-server", "oom-fork", "mock-slow-or-oom-server",
		"mock-sleep-child":
		return runM2MockMain(helper)

	default:
		code := m.Run()
		CleanupBuiltCLI()
		return code
	}
}

func runMockGrandchild(opts MockStdioOptions) int {
	var conn net.Conn
	if opts.TCPNotifyAddr != "" {
		c, err := net.DialTimeout("tcp", opts.TCPNotifyAddr, 2*time.Second)
		if err == nil {
			conn = c
			_, _ = fmt.Fprintf(c, "grandchild:%d\n", os.Getpid())
		}
	}
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	hold := opts.GrandchildHold
	if hold <= 0 {
		hold = 30 * time.Second
	}
	time.Sleep(hold)
	return 0
}

// RunMockStdioServer executes a pure-Go STDIO MCP server reading newline-delimited
// JSON-RPC 2.0 frames from stdin and writing compact single-line JSON-RPC 2.0
// frames to stdout. Non-JSON diagnostic noise (if configured) is written only to stderr.
func RunMockStdioServer(stdin io.Reader, stdout io.Writer, stderr io.Writer, opts MockStdioOptions) error {
	if stdin == nil {
		stdin = strings.NewReader("")
	}
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if opts.ServerName == "" {
		opts.ServerName = "mock-stdio-mcp"
	}
	if opts.ServerVersion == "" {
		opts.ServerVersion = "0.1.0"
	}
	if opts.DefaultProtocolVersion == "" {
		opts.DefaultProtocolVersion = "2025-06-18"
	}

	var childTCP net.Conn
	if opts.TCPNotifyAddr != "" {
		c, err := net.DialTimeout("tcp", opts.TCPNotifyAddr, 2*time.Second)
		if err == nil {
			childTCP = c
			_, _ = fmt.Fprintf(c, "child:%d\n", os.Getpid())
		}
	}
	defer func() {
		if childTCP != nil {
			_ = childTCP.Close()
		}
	}()

	var grandCmd *exec.Cmd
	if opts.SpawnGrandchild {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve executable for grandchild: %w", err)
		}
		grandCmd = exec.Command(exe)
		ConfigureNoWindowCmd(grandCmd)
		rawOpts, _ := json.Marshal(opts)
		env := make([]string, 0, len(os.Environ())+2)
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, EnvMockStdioHelper+"=") || strings.HasPrefix(kv, EnvMockStdioOpts+"=") {
				continue
			}
			env = append(env, kv)
		}
		env = append(env, EnvMockStdioHelper+"=grandchild", EnvMockStdioOpts+"="+string(rawOpts))
		grandCmd.Env = env
		if err := grandCmd.Start(); err != nil {
			return fmt.Errorf("start grandchild process: %w", err)
		}
		if opts.GrandchildPIDFile != "" {
			_ = os.WriteFile(opts.GrandchildPIDFile, []byte(strconv.Itoa(grandCmd.Process.Pid)), 0o600)
		}
		defer func() {
			if grandCmd != nil && grandCmd.Process != nil {
				_ = grandCmd.Process.Kill()
				_ = grandCmd.Wait()
			}
		}()
	}

	for i := 0; i < opts.NoisyStderrLines; i++ {
		_, _ = fmt.Fprintf(stderr, "[mock-stdio-stderr] startup noise line %d: NOT JSON-RPC <&>\n", i+1)
	}

	var outMu sync.Mutex
	writeFrame := func(v any) error {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return err
		}
		outMu.Lock()
		defer outMu.Unlock()
		_, err := stdout.Write(buf.Bytes())
		return err
	}

	negotiatedVer := opts.DefaultProtocolVersion
	br := bufio.NewReaderSize(stdin, 64*1024)

	for {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			for i := 0; i < opts.StderrPerRequestLines; i++ {
				_, _ = fmt.Fprintf(stderr, "[mock-stdio-stderr] request diagnostic noise %d (non-json)\n", i+1)
			}

			if trimmed[0] == '[' {
				var items []json.RawMessage
				if jerr := json.Unmarshal(trimmed, &items); jerr == nil && len(items) > 0 {
					var resps []json.RawMessage
					for _, item := range items {
						respObj, ok := handleMockStdioObject(item, &negotiatedVer, opts, writeFrame)
						if ok {
							var buf bytes.Buffer
							enc := json.NewEncoder(&buf)
							enc.SetEscapeHTML(false)
							if enc.Encode(respObj) == nil {
								resps = append(resps, bytes.TrimSpace(buf.Bytes()))
							}
						}
					}
					if len(resps) > 0 {
						var arr bytes.Buffer
						arr.WriteByte('[')
						for i, r := range resps {
							if i > 0 {
								arr.WriteByte(',')
							}
							arr.Write(r)
						}
						arr.WriteString("]\n")
						outMu.Lock()
						_, werr := stdout.Write(arr.Bytes())
						outMu.Unlock()
						if werr != nil {
							return werr
						}
					}
				}
			} else {
				respObj, ok := handleMockStdioObject(trimmed, &negotiatedVer, opts, writeFrame)
				if ok {
					if werr := writeFrame(respObj); werr != nil {
						return werr
					}
				}
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
	}

	if opts.HoldAfterEOF > 0 {
		time.Sleep(opts.HoldAfterEOF)
	}
	return nil
}

func handleMockStdioObject(
	raw []byte,
	negotiatedVer *string,
	opts MockStdioOptions,
	emitNotification func(any) error,
) (map[string]any, bool) {
	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
		Meta    json.RawMessage `json:"_meta"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error": map[string]any{
				"code":    -32700,
				"message": "parse error",
			},
		}, true
	}

	if len(bytes.TrimSpace(req.ID)) == 0 {
		// Notification: no response.
		return nil, false
	}

	var paramsMap map[string]any
	if len(bytes.TrimSpace(req.Params)) > 0 {
		_ = json.Unmarshal(req.Params, &paramsMap)
	}

	switch req.Method {
	case "initialize":
		ver := *negotiatedVer
		if paramsMap != nil {
			if pv, ok := paramsMap["protocolVersion"].(string); ok && isKnownMockVersion(pv) {
				ver = pv
				*negotiatedVer = pv
			}
		}
		res := map[string]any{
			"protocolVersion": ver,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": true},
				"resources": map[string]any{"subscribe": false},
				"prompts":   map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    opts.ServerName,
				"version": opts.ServerVersion,
			},
		}
		if paramsMap != nil {
			if pm, ok := paramsMap["_meta"]; ok {
				res["_meta"] = pm
			}
		}
		resp := map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result":  res,
		}
		if len(bytes.TrimSpace(req.Meta)) > 0 {
			resp["_meta"] = json.RawMessage(bytes.TrimSpace(req.Meta))
		}
		return resp, true

	case "ping":
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result":  map[string]any{},
		}, true

	case "resources/list":
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result": map[string]any{
				"resources": []any{
					map[string]any{
						"uri":         "file:///workspace/readme.md",
						"name":        "readme",
						"annotations": map[string]any{"audience": []string{"assistant"}},
					},
				},
				"_meta": map[string]any{"resourceSource": "mock"},
			},
		}, true

	case "prompts/list":
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result": map[string]any{
				"prompts": []any{
					map[string]any{
						"name":        "summarize",
						"description": "Summarize workspace <&>",
						"annotations": map[string]any{"title": "Summarize"},
					},
				},
				"_meta": map[string]any{"promptSource": "mock"},
			},
		}, true

	case "tools/list":
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result": map[string]any{
				"tools": []any{
					map[string]any{
						"name":        "echo_lossless",
						"description": "Echo arguments with lossless MCP metadata <&>",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"message": map[string]any{"type": "string"},
							},
						},
						"outputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"echo": map[string]any{"type": "string"},
							},
						},
						"annotations": map[string]any{"readOnlyHint": true, "title": "Echo<&>"},
						"execution":   map[string]any{"taskSupport": "optional"},
						"tasks":       map[string]any{"enabled": true},
						"_meta":       map[string]any{"toolMeta": "preserved<&>"},
					},
				},
				"_meta": map[string]any{"catalogMeta": "preserved"},
			},
		}, true

	case "tools/call":
		toolName := ""
		var toolArgs any
		if paramsMap != nil {
			if n, ok := paramsMap["name"].(string); ok {
				toolName = n
			}
			toolArgs = paramsMap["arguments"]
		}
		if toolName == "trigger_list_changed" && emitNotification != nil {
			_ = emitNotification(map[string]any{
				"jsonrpc": "2.0",
				"method":  "notifications/tools/list_changed",
			})
		}

		res := map[string]any{
			"content": []any{
				map[string]any{
					"type":        "text",
					"text":        "echo:<&>",
					"annotations": map[string]any{"audience": []string{"user", "assistant"}},
				},
			},
			"structuredContent": map[string]any{
				"tool":      toolName,
				"arguments": toolArgs,
				"tag":       "<&>",
			},
			"outputSchema": map[string]any{"type": "object"},
			"execution":    map[string]any{"mode": "sync", "taskId": "task-1"},
			"tasks":        map[string]any{"status": "completed"},
			"annotations":  map[string]any{"readOnlyHint": true},
			"_meta":        map[string]any{"trace": "stdio-lossless", "raw": "<&>"},
		}
		if paramsMap != nil {
			if pm, ok := paramsMap["_meta"]; ok {
				res["echoedParamMeta"] = pm
			}
		}

		resp := map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result":  res,
			"_meta":   map[string]any{"envelopeMeta": "preserved<&>"},
			"tasks":   map[string]any{"topLevelTask": true},
		}
		return resp, true

	default:
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"error": map[string]any{
				"code":    -32601,
				"message": fmt.Sprintf("method not found: %s", req.Method),
			},
		}, true
	}
}

func isKnownMockVersion(v string) bool {
	switch v {
	case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25":
		return true
	default:
		return false
	}
}
