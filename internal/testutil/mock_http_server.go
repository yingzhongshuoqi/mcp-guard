package testutil

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
)

// MockHTTPOptions configures a pure-Go Streamable HTTP MCP upstream server.
type MockHTTPOptions struct {
	ServerName               string
	ServerVersion            string
	DefaultProtocolVersion   string
	RequireUpstreamSessionID bool
	RedirectTargetURL        string
}

// MockHTTPServer wraps an httptest.Server acting as an upstream Streamable HTTP MCP server.
type MockHTTPServer struct {
	srv      *httptest.Server
	opts     MockHTTPOptions
	mu       sync.Mutex
	redirect string
	lastHdr  http.Header
	reqCount atomic.Int64
	sessSeq  atomic.Uint64
	sessions map[string]struct{}
}

// NewMockHTTPServer starts a pure-Go httptest.Server Streamable HTTP MCP upstream.
func NewMockHTTPServer(opts MockHTTPOptions) *MockHTTPServer {
	if opts.ServerName == "" {
		opts.ServerName = "mock-http-mcp"
	}
	if opts.ServerVersion == "" {
		opts.ServerVersion = "0.1.0"
	}
	if opts.DefaultProtocolVersion == "" {
		opts.DefaultProtocolVersion = "2025-06-18"
	}

	m := &MockHTTPServer{
		opts:     opts,
		redirect: opts.RedirectTargetURL,
		sessions: make(map[string]struct{}),
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	return m
}

// BaseURL returns the root URL of the mock server (without path).
func (m *MockHTTPServer) BaseURL() string {
	return m.srv.URL
}

// URL returns the Streamable HTTP MCP endpoint URL (<BaseURL>/mcp).
func (m *MockHTTPServer) URL() string {
	return m.srv.URL + "/mcp"
}

// RedirectURL returns the HTTP 302 redirect endpoint URL (<BaseURL>/redirect).
func (m *MockHTTPServer) RedirectURL() string {
	return m.srv.URL + "/redirect"
}

// SetRedirectTarget updates the Location header returned by /redirect.
func (m *MockHTTPServer) SetRedirectTarget(target string) {
	m.mu.Lock()
	m.redirect = target
	m.mu.Unlock()
}

// Close shuts down the underlying httptest.Server.
func (m *MockHTTPServer) Close() {
	m.srv.Close()
}

// RequestCount returns the total number of HTTP requests received by the mock server.
func (m *MockHTTPServer) RequestCount() int64 {
	return m.reqCount.Load()
}

// LastHeaders returns a cloned copy of the headers from the most recent request.
func (m *MockHTTPServer) LastHeaders() http.Header {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastHdr == nil {
		return make(http.Header)
	}
	return m.lastHdr.Clone()
}

func (m *MockHTTPServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	m.reqCount.Add(1)
	m.mu.Lock()
	m.lastHdr = r.Header.Clone()
	redirectTarget := m.redirect
	m.mu.Unlock()

	if r.URL.Path == "/redirect" {
		if redirectTarget == "" {
			redirectTarget = "http://127.0.0.1:1/mcp"
		}
		http.Redirect(w, r, redirectTarget, http.StatusFound)
		return
	}

	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "failed to read body", http.StatusBadRequest)
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}

	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			http.Error(w, "invalid batch", http.StatusBadRequest)
			return
		}
		if m.opts.RequireUpstreamSessionID && !m.hasValidSession(r.Header.Get("Mcp-Session-Id")) {
			http.Error(w, "missing or unknown upstream Mcp-Session-Id", http.StatusBadRequest)
			return
		}
		var resps []json.RawMessage
		for _, item := range items {
			respObj, _, emit := m.handleSingle(item, r)
			if emit {
				b, err := encodeNoEscapeJSON(respObj)
				if err == nil {
					resps = append(resps, b)
				}
			}
		}
		if len(resps) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var out bytes.Buffer
		out.WriteByte('[')
		for i, rb := range resps {
			if i > 0 {
				out.WriteByte(',')
			}
			out.Write(rb)
		}
		out.WriteByte(']')
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out.Bytes())
		return
	}

	respObj, newSessionID, emit := m.handleSingle(trimmed, r)
	if newSessionID != "" {
		w.Header().Set("Mcp-Session-Id", newSessionID)
	}
	if !emit {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if m.opts.RequireUpstreamSessionID && newSessionID == "" && !m.hasValidSession(r.Header.Get("Mcp-Session-Id")) {
		http.Error(w, "missing or unknown upstream Mcp-Session-Id", http.StatusBadRequest)
		return
	}

	payload, err := encodeNoEscapeJSON(respObj)
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (m *MockHTTPServer) hasValidSession(sid string) bool {
	if sid == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.sessions[sid]
	return ok
}

func (m *MockHTTPServer) handleSingle(raw []byte, r *http.Request) (respObj map[string]any, issuedSessionID string, emit bool) {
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
		}, "", true
	}

	if len(bytes.TrimSpace(req.ID)) == 0 {
		return nil, "", false
	}

	var paramsMap map[string]any
	if len(bytes.TrimSpace(req.Params)) > 0 {
		_ = json.Unmarshal(req.Params, &paramsMap)
	}

	switch req.Method {
	case "initialize":
		ver := m.opts.DefaultProtocolVersion
		if paramsMap != nil {
			if pv, ok := paramsMap["protocolVersion"].(string); ok && isKnownMockVersion(pv) {
				ver = pv
			}
		}
		seq := m.sessSeq.Add(1)
		issuedSessionID = fmt.Sprintf("upstream-mcp-session-%d", seq)
		m.mu.Lock()
		m.sessions[issuedSessionID] = struct{}{}
		m.mu.Unlock()

		res := map[string]any{
			"protocolVersion": ver,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": true},
				"resources": map[string]any{"subscribe": false},
				"prompts":   map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    m.opts.ServerName,
				"version": m.opts.ServerVersion,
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
		return resp, issuedSessionID, true

	case "ping":
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result":  map[string]any{},
		}, "", true

	case "resources/list":
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result": map[string]any{
				"resources": []any{
					map[string]any{
						"uri":         "https://example.invalid/doc",
						"name":        "doc",
						"annotations": map[string]any{"audience": []string{"assistant"}},
					},
				},
				"_meta": map[string]any{"resourceSource": "mock-http"},
			},
		}, "", true

	case "prompts/list":
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result": map[string]any{
				"prompts": []any{
					map[string]any{
						"name":        "summarize_http",
						"description": "Summarize via HTTP <&>",
						"annotations": map[string]any{"title": "SummarizeHTTP"},
					},
				},
				"_meta": map[string]any{"promptSource": "mock-http"},
			},
		}, "", true

	case "tools/list":
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result": map[string]any{
				"tools": []any{
					map[string]any{
						"name":        "echo_lossless",
						"description": "HTTP echo tool <&>",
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
						"annotations": map[string]any{"readOnlyHint": true},
						"execution":   map[string]any{"taskSupport": "optional"},
						"tasks":       map[string]any{"enabled": true},
						"_meta":       map[string]any{"toolMeta": "http-preserved<&>"},
					},
				},
				"_meta": map[string]any{"catalogMeta": "http-preserved"},
			},
		}, "", true

	case "tools/call":
		toolName := ""
		var toolArgs any
		if paramsMap != nil {
			if n, ok := paramsMap["name"].(string); ok {
				toolName = n
			}
			toolArgs = paramsMap["arguments"]
		}
		res := map[string]any{
			"content": []any{
				map[string]any{
					"type":        "text",
					"text":        "http-echo:<&>",
					"annotations": map[string]any{"audience": []string{"user", "assistant"}},
				},
			},
			"structuredContent": map[string]any{
				"tool":            toolName,
				"arguments":       toolArgs,
				"tag":             "<&>",
				"protocolHeader":  strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")),
				"upstreamSession": strings.TrimSpace(r.Header.Get("Mcp-Session-Id")),
			},
			"outputSchema": map[string]any{"type": "object"},
			"execution":    map[string]any{"mode": "sync", "taskId": "http-task-1"},
			"tasks":        map[string]any{"status": "completed"},
			"annotations":  map[string]any{"readOnlyHint": true},
			"_meta":        map[string]any{"trace": "http-lossless", "raw": "<&>"},
		}
		resp := map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"result":  res,
			"_meta":   map[string]any{"envelopeMeta": "http-preserved<&>"},
			"tasks":   map[string]any{"topLevelTask": true},
		}
		return resp, "", true

	default:
		return map[string]any{
			"jsonrpc": "2.0",
			"id":      json.RawMessage(bytes.TrimSpace(req.ID)),
			"error": map[string]any{
				"code":    -32601,
				"message": fmt.Sprintf("method not found: %s", req.Method),
			},
		}, "", true
	}
}

func encodeNoEscapeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
