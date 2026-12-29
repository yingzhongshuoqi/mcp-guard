package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

// HTTPProxyOptions configures the Streamable HTTP POST proxy handler (/mcp/{server_id}).
type HTTPProxyOptions struct {
	Config         *config.Config
	AllowedOrigins []string
	Standalone     bool
	StrictDaemon   bool
	IsDaemonKilled func() bool
	IPCClient      *ipc.Client
	StateDir       string
	Validator      protocol.ToolCatalogValidator
	HTTPClient     *http.Client // optional test hook; defaults to per-server NewSSRFHTTPClient
}

type httpSession struct {
	mcpSessionID      string
	serverID          string
	sessionID         string
	upstreamSessionID string
	sm                *protocol.SessionStateMachine
}

// HTTPProxyHandler implements Streamable HTTP POST proxying for /mcp/{server_id}.
type HTTPProxyHandler struct {
	cfg            *config.Config
	allowedOrigins map[string]struct{}
	standalone     bool
	strictDaemon   bool
	isDaemonKilled func() bool
	ipcClient      *ipc.Client
	stateDir       string
	validator      protocol.ToolCatalogValidator
	overrideClient *http.Client

	clientsMu sync.RWMutex
	clients   map[string]*http.Client

	sessionsMu sync.RWMutex
	sessions   map[string]*httpSession
}

// NewHTTPProxyHandler constructs an HTTPProxyHandler from opts.
func NewHTTPProxyHandler(opts HTTPProxyOptions) *HTTPProxyHandler {
	cfg := opts.Config
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	validator := opts.Validator
	if validator == nil {
		validator = protocol.DefaultM0CatalogValidator{}
	}

	origins := opts.AllowedOrigins
	if len(origins) == 0 && len(cfg.Daemon.AllowedOrigins) > 0 {
		origins = cfg.Daemon.AllowedOrigins
	}
	originSet := make(map[string]struct{}, len(origins))
	for _, o := range origins {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			originSet[trimmed] = struct{}{}
		}
	}

	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir = cfg.Daemon.StateDir
	}

	strict := opts.StrictDaemon
	if opts.Standalone {
		strict = false
	}

	return &HTTPProxyHandler{
		cfg:            cfg,
		allowedOrigins: originSet,
		standalone:     opts.Standalone,
		strictDaemon:   strict,
		isDaemonKilled: opts.IsDaemonKilled,
		ipcClient:      opts.IPCClient,
		stateDir:       stateDir,
		validator:      validator,
		overrideClient: opts.HTTPClient,
		clients:        make(map[string]*http.Client),
		sessions:       make(map[string]*httpSession),
	}
}

// SessionCount returns the number of active gateway sessions (useful in tests).
func (h *HTTPProxyHandler) SessionCount() int {
	h.sessionsMu.RLock()
	defer h.sessionsMu.RUnlock()
	return len(h.sessions)
}

// GetSessionInfo returns the unified deterministic sessionID and upstreamSessionID
// for a gateway Mcp-Session-Id, if present.
func (h *HTTPProxyHandler) GetSessionInfo(mcpSessionID string) (sessionID string, upstreamSessionID string, ok bool) {
	h.sessionsMu.RLock()
	defer h.sessionsMu.RUnlock()
	s, exists := h.sessions[mcpSessionID]
	if !exists {
		return "", "", false
	}
	return s.sessionID, s.upstreamSessionID, true
}

// ServeHTTP handles POST /mcp/{server_id} requests.
func (h *HTTPProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/mcp/") {
		http.NotFound(w, r)
		return
	}
	serverID := strings.TrimPrefix(r.URL.Path, "/mcp/")
	if serverID == "" || strings.Contains(serverID, "/") {
		http.NotFound(w, r)
		return
	}

	srv, ok := h.cfg.Servers[serverID]
	if !ok {
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Validate Origin header(s) if present; reject duplicate Origin headers.
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		if len(origins) != 1 || !h.isAllowedOrigin(origins[0], r.Host) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
	}

	// Reject stdio servers on Streamable HTTP endpoint.
	if srv.Transport == "" || srv.Transport == "stdio" {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, "server does not support streamable-http transport")
		return
	}

	// Validate MCP-Protocol-Version header when provided.
	headerProtoVer := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
	if headerProtoVer != "" && !protocol.IsSupportedVersion(headerProtoVer) {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, fmt.Sprintf("unsupported MCP-Protocol-Version: %q", headerProtoVer))
		return
	}

	// Check daemon kill-switch & strict-daemon control-plane health.
	if !h.standalone {
		if killed, cpErr := h.checkControlPlane(r.Context()); killed {
			writeHTTPJSONRPCError(w, http.StatusForbidden, nil, protocol.ErrKillSwitchActive, "kill switch active")
			return
		} else if cpErr != nil && h.strictDaemon {
			writeHTTPJSONRPCError(w, http.StatusServiceUnavailable, nil, protocol.ErrControlPlaneUnavailable, "control plane unavailable")
			return
		}
	}

	// Enforce bounded request body size (max_frame_bytes).
	maxFrame := h.cfg.Security.MaxFrameBytes
	if maxFrame <= 0 {
		maxFrame = config.DefaultMaxFrameBytes
	}
	maxDepth := h.cfg.Security.MaxJSONDepth
	if maxDepth <= 0 {
		maxDepth = config.DefaultMaxJSONDepth
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, int64(maxFrame)+1))
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, "failed to read request body")
		return
	}
	if len(body) > maxFrame {
		writeHTTPJSONRPCError(w, http.StatusRequestEntityTooLarge, nil, protocol.ErrFrameLimitExceeded, fmt.Sprintf("request exceeds max_frame_bytes (%d)", maxFrame))
		return
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, "empty request body")
		return
	}

	// Validate JSON structure, duplicate keys, and nesting depth before session lookup.
	if err := protocol.ValidateJSON(trimmed, maxDepth); err != nil {
		reqID := extractTopLevelID(trimmed)
		code := protocol.ErrInvalidRequest
		msg := err.Error()
		if pe, ok := protocol.AsProtocolError(err); ok {
			code = pe.Code
			msg = pe.Message
		}
		writeHTTPJSONRPCError(w, http.StatusBadRequest, reqID, code, msg)
		return
	}

	// Determine whether this is a single initialize request or an existing-session request.
	isInitRequest := false
	var initEnv protocol.JSONRPCEnvelope
	if trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &initEnv); err == nil && initEnv.Method == "initialize" {
			isInitRequest = true
		}
	}

	clientMcpSessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))

	if isInitRequest {
		if !initEnv.HasValidVersion() || !initEnv.IsRequest() {
			writeHTTPJSONRPCError(w, http.StatusBadRequest, extractTopLevelID(trimmed), protocol.ErrInvalidRequest, "invalid initialize request")
			return
		}
		if clientMcpSessionID != "" {
			if _, exists := h.getSession(clientMcpSessionID); exists {
				writeHTTPJSONRPCError(w, http.StatusBadRequest, initEnv.ID, protocol.ErrInvalidRequest, "initialize cannot reuse an existing Mcp-Session-Id")
				return
			}
			writeHTTPJSONRPCError(w, http.StatusNotFound, initEnv.ID, protocol.ErrInvalidRequest, "unknown Mcp-Session-Id")
			return
		}

		h.handleInitialize(w, r, serverID, srv, trimmed, &initEnv, maxFrame, maxDepth)
		return
	}

	// Non-initialize: require an established gateway Mcp-Session-Id (prevents Session Fixation).
	if clientMcpSessionID == "" {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, extractTopLevelID(trimmed), protocol.ErrInvalidRequest, "missing Mcp-Session-Id header")
		return
	}
	sess, exists := h.getSession(clientMcpSessionID)
	if !exists || sess.serverID != serverID {
		writeHTTPJSONRPCError(w, http.StatusNotFound, extractTopLevelID(trimmed), protocol.ErrInvalidRequest, "unknown Mcp-Session-Id")
		return
	}

	negotiatedVer := sess.sm.NegotiatedVersion()
	if negotiatedVer == "" {
		negotiatedVer = headerProtoVer
	}

	items, isBatch, err := protocol.ParseFrame(trimmed, negotiatedVer, maxDepth)
	if err != nil {
		code := protocol.ErrInvalidRequest
		msg := err.Error()
		if pe, ok := protocol.AsProtocolError(err); ok {
			code = pe.Code
			msg = pe.Message
		}
		writeHTTPJSONRPCError(w, http.StatusBadRequest, extractTopLevelID(trimmed), code, msg)
		return
	}

	if !isBatch {
		h.handleSingleItem(w, r, serverID, srv, sess, items[0], maxFrame, maxDepth)
		return
	}

	h.handleBatchItems(w, r, serverID, srv, sess, items, maxFrame, maxDepth)
}

func (h *HTTPProxyHandler) handleInitialize(
	w http.ResponseWriter,
	r *http.Request,
	serverID string,
	srv config.ServerConfig,
	rawBody []byte,
	initEnv *protocol.JSONRPCEnvelope,
	maxFrame int,
	maxDepth int,
) {
	sessionKey := r.URL.Query().Get("session_key")
	if sessionKey == "" {
		sessionKey = r.Header.Get("X-MCP-Guard-Session-Key")
	}

	var sessionID string
	if sessionKey != "" {
		sessionID = DeriveSessionID(sessionKey, "", 0, "")
	} else {
		rnd, err := randomHex(32)
		if err != nil {
			writeHTTPJSONRPCError(w, http.StatusInternalServerError, initEnv.ID, protocol.ErrInvalidRequest, "failed to allocate session id")
			return
		}
		sessionID = rnd
	}

	sm := protocol.NewSessionStateMachine()
	if err := sm.OnInitializeRequest(); err != nil {
		code, msg := extractProtoErr(err, protocol.ErrInvalidRequest)
		writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), initEnv.ID, code, msg)
		return
	}

	canon, err := protocol.CanonicalizeJSON(rawBody, maxDepth)
	if err != nil {
		code, msg := extractProtoErr(err, protocol.ErrInvalidRequest)
		writeHTTPJSONRPCError(w, http.StatusBadRequest, initEnv.ID, code, msg)
		return
	}

	upBody, upHeader, statusCode, err := h.forwardUpstream(r.Context(), serverID, srv, nil, "", canon, maxFrame)
	if err != nil {
		if IsSSRFError(err) {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrSSRFBlocked, err.Error())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream error: %v", err))
		return
	}
	if statusCode >= 400 && len(bytes.TrimSpace(upBody)) == 0 {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream returned status %d", statusCode))
		return
	}

	if err := protocol.ValidateJSON(upBody, maxDepth); err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc response")
		return
	}
	var upEnv protocol.JSONRPCEnvelope
	if err := json.Unmarshal(upBody, &upEnv); err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc envelope")
		return
	}

	if len(bytes.TrimSpace(upEnv.Error)) > 0 {
		marshaled, err := upEnv.MarshalJSON()
		if err != nil {
			marshaled = bytes.TrimSpace(upBody)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(marshaled)
		return
	}

	if len(bytes.TrimSpace(upEnv.Result)) > 0 {
		var initRes struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if err := json.Unmarshal(upEnv.Result, &initRes); err == nil && initRes.ProtocolVersion != "" {
			sm.SetNegotiatedVersion(initRes.ProtocolVersion)
		}
	}

	mcpSessionID, err := randomCSPRNGToken(32)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusInternalServerError, initEnv.ID, protocol.ErrInvalidRequest, "failed to generate Mcp-Session-Id")
		return
	}

	sess := &httpSession{
		mcpSessionID:      mcpSessionID,
		serverID:          serverID,
		sessionID:         sessionID,
		upstreamSessionID: strings.TrimSpace(upHeader.Get("Mcp-Session-Id")),
		sm:                sm,
	}

	h.sessionsMu.Lock()
	h.sessions[mcpSessionID] = sess
	h.sessionsMu.Unlock()

	marshaled, err := upEnv.MarshalJSON()
	if err != nil {
		marshaled = bytes.TrimSpace(upBody)
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Mcp-Session-Id", mcpSessionID)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(marshaled)
}

func (h *HTTPProxyHandler) handleSingleItem(
	w http.ResponseWriter,
	r *http.Request,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	rawItem json.RawMessage,
	maxFrame int,
	maxDepth int,
) {
	var env protocol.JSONRPCEnvelope
	if err := json.Unmarshal(rawItem, &env); err != nil || !env.HasValidVersion() {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, extractTopLevelID(rawItem), protocol.ErrInvalidRequest, "invalid json-rpc 2.0 request")
		return
	}
	if !env.IsRequest() && !env.IsNotification() {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, env.ID, protocol.ErrInvalidRequest, "json-rpc object must specify method")
		return
	}

	if err := checkAndTransitionInbound(sess.sm, &env); err != nil {
		code, msg := extractProtoErr(err, protocol.ErrPolicyDenied)
		writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), env.ID, code, msg)
		return
	}

	canon, err := protocol.CanonicalizeJSON(rawItem, maxDepth)
	if err != nil {
		code, msg := extractProtoErr(err, protocol.ErrInvalidRequest)
		writeHTTPJSONRPCError(w, http.StatusBadRequest, env.ID, code, msg)
		return
	}

	upBody, _, statusCode, err := h.forwardUpstream(r.Context(), serverID, srv, sess, sess.sm.NegotiatedVersion(), canon, maxFrame)
	if err != nil {
		if IsSSRFError(err) {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrSSRFBlocked, err.Error())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream error: %v", err))
		return
	}

	trimmedResp := bytes.TrimSpace(upBody)
	if env.IsNotification() && (statusCode == http.StatusAccepted || len(trimmedResp) == 0) {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if statusCode >= 400 && len(trimmedResp) == 0 {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream returned status %d", statusCode))
		return
	}

	if err := protocol.ValidateJSON(trimmedResp, maxDepth); err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc response")
		return
	}
	var upEnv protocol.JSONRPCEnvelope
	if err := json.Unmarshal(trimmedResp, &upEnv); err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc envelope")
		return
	}

	if env.Method == "tools/list" && len(bytes.TrimSpace(upEnv.Error)) == 0 && len(bytes.TrimSpace(upEnv.Result)) > 0 {
		verr := h.validator.ValidateToolsList(r.Context(), serverID, upEnv.Result)
		sess.sm.OnToolsListValidated(verr)
		if verr != nil {
			code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
			writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), env.ID, code, msg)
			return
		}
	}

	marshaled, err := upEnv.MarshalJSON()
	if err != nil {
		marshaled = trimmedResp
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(marshaled)
}

func (h *HTTPProxyHandler) handleBatchItems(
	w http.ResponseWriter,
	r *http.Request,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	items []json.RawMessage,
	maxFrame int,
	maxDepth int,
) {
	var responses []json.RawMessage

	for _, rawItem := range items {
		var env protocol.JSONRPCEnvelope
		if err := json.Unmarshal(rawItem, &env); err != nil || !env.HasValidVersion() {
			if resp, merr := protocol.MarshalErrorResponse(extractTopLevelID(rawItem), protocol.ErrInvalidRequest, "invalid json-rpc 2.0 request"); merr == nil {
				responses = append(responses, resp)
			}
			continue
		}
		if !env.IsRequest() && !env.IsNotification() {
			if resp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "json-rpc object must specify method"); merr == nil {
				responses = append(responses, resp)
			}
			continue
		}
		if err := checkAndTransitionInbound(sess.sm, &env); err != nil {
			if !env.IsNotification() {
				code, msg := extractProtoErr(err, protocol.ErrPolicyDenied)
				if resp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
					responses = append(responses, resp)
				}
			}
			continue
		}

		canon, err := protocol.CanonicalizeJSON(rawItem, maxDepth)
		if err != nil {
			if !env.IsNotification() {
				code, msg := extractProtoErr(err, protocol.ErrInvalidRequest)
				if resp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
					responses = append(responses, resp)
				}
			}
			continue
		}

		upBody, _, statusCode, err := h.forwardUpstream(r.Context(), serverID, srv, sess, sess.sm.NegotiatedVersion(), canon, maxFrame)
		if err != nil {
			if IsSSRFError(err) {
				writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrSSRFBlocked, err.Error())
				return
			}
			if !env.IsNotification() {
				if resp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream error: %v", err)); merr == nil {
					responses = append(responses, resp)
				}
			}
			continue
		}

		trimmedResp := bytes.TrimSpace(upBody)
		if env.IsNotification() && (statusCode == http.StatusAccepted || len(trimmedResp) == 0) {
			continue
		}
		if len(trimmedResp) == 0 {
			continue
		}

		if err := protocol.ValidateJSON(trimmedResp, maxDepth); err != nil {
			if !env.IsNotification() {
				if resp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc response"); merr == nil {
					responses = append(responses, resp)
				}
			}
			continue
		}
		var upEnv protocol.JSONRPCEnvelope
		if err := json.Unmarshal(trimmedResp, &upEnv); err != nil {
			if !env.IsNotification() {
				if resp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc envelope"); merr == nil {
					responses = append(responses, resp)
				}
			}
			continue
		}

		if env.Method == "tools/list" && len(bytes.TrimSpace(upEnv.Error)) == 0 && len(bytes.TrimSpace(upEnv.Result)) > 0 {
			verr := h.validator.ValidateToolsList(r.Context(), serverID, upEnv.Result)
			sess.sm.OnToolsListValidated(verr)
			if verr != nil {
				code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
				if resp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
					responses = append(responses, resp)
				}
				continue
			}
		}

		if env.IsNotification() {
			continue
		}
		marshaled, err := upEnv.MarshalJSON()
		if err != nil {
			marshaled = trimmedResp
		}
		responses = append(responses, marshaled)
	}

	if out, ok := marshalBatchResponses(responses); ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *HTTPProxyHandler) forwardUpstream(
	ctx context.Context,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	protoVersion string,
	payload []byte,
	maxFrame int,
) ([]byte, http.Header, int, error) {
	if _, err := ValidateUpstreamURL(srv.UpstreamURL, srv.AllowPrivateUpstream); err != nil {
		return nil, nil, 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.UpstreamURL, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sess != nil && sess.upstreamSessionID != "" {
		req.Header.Set("Mcp-Session-Id", sess.upstreamSessionID)
	}
	if protoVersion != "" {
		req.Header.Set("MCP-Protocol-Version", protoVersion)
	}

	client := h.httpClientForServer(serverID, srv)
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxFrame)+1))
	if err != nil {
		return nil, resp.Header, resp.StatusCode, err
	}
	if len(body) > maxFrame {
		return nil, resp.Header, resp.StatusCode, &protocol.ProtocolError{
			Code:    protocol.ErrFrameLimitExceeded,
			Message: fmt.Sprintf("upstream response exceeds max_frame_bytes (%d)", maxFrame),
		}
	}
	return body, resp.Header, resp.StatusCode, nil
}

func (h *HTTPProxyHandler) httpClientForServer(serverID string, srv config.ServerConfig) *http.Client {
	if h.overrideClient != nil {
		return h.overrideClient
	}
	h.clientsMu.RLock()
	c, ok := h.clients[serverID]
	h.clientsMu.RUnlock()
	if ok {
		return c
	}

	timeout := time.Duration(srv.TimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(config.DefaultServerTimeoutMs) * time.Millisecond
	}
	c = NewSSRFHTTPClient(srv.AllowPrivateUpstream, timeout)

	h.clientsMu.Lock()
	if existing, exists := h.clients[serverID]; exists {
		h.clientsMu.Unlock()
		return existing
	}
	h.clients[serverID] = c
	h.clientsMu.Unlock()
	return c
}

func (h *HTTPProxyHandler) getSession(mcpSessionID string) (*httpSession, bool) {
	h.sessionsMu.RLock()
	defer h.sessionsMu.RUnlock()
	s, ok := h.sessions[mcpSessionID]
	return s, ok
}

func (h *HTTPProxyHandler) checkControlPlane(ctx context.Context) (killed bool, err error) {
	if h.isDaemonKilled != nil {
		return h.isDaemonKilled(), nil
	}

	pingCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()

	if h.ipcClient != nil {
		resp, err := h.ipcClient.Ping(pingCtx)
		if err != nil {
			return false, err
		}
		return resp != nil && resp.Killed, nil
	}

	if h.stateDir != "" {
		c, err := ipc.Dial(pingCtx, h.stateDir)
		if err != nil {
			return false, err
		}
		defer func() { _ = c.Close() }()
		resp, err := c.Ping(pingCtx)
		if err != nil {
			return false, err
		}
		return resp != nil && resp.Killed, nil
	}

	return false, ipc.ErrUnavailable
}

func (h *HTTPProxyHandler) isAllowedOrigin(origin, reqHost string) bool {
	if origin == "" || strings.EqualFold(origin, "null") {
		return false
	}
	if len(h.allowedOrigins) > 0 {
		_, ok := h.allowedOrigins[origin]
		return ok
	}

	// Default loopback origins derived from configured listen address or loopback request Host.
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	oh := strings.ToLower(u.Hostname())
	if oh != "127.0.0.1" && oh != "localhost" && oh != "::1" {
		return false
	}

	expectedPort := ""
	if _, p, err := net.SplitHostPort(h.cfg.Daemon.Listen); err == nil && p != "" && p != "0" {
		expectedPort = p
	}
	if hHost, p, err := net.SplitHostPort(reqHost); err == nil && p != "" {
		if hHost == "127.0.0.1" || strings.EqualFold(hHost, "localhost") || hHost == "::1" {
			expectedPort = p
		}
	}
	if expectedPort == "" {
		return false
	}
	return u.Port() == expectedPort
}

func writeHTTPJSONRPCError(w http.ResponseWriter, statusCode int, id json.RawMessage, code int, message string) {
	payload, err := protocol.MarshalErrorResponse(id, code, message)
	if err != nil {
		http.Error(w, message, statusCode)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(payload)
}

func httpStatusForJSONRPCCode(code int) int {
	switch code {
	case protocol.ErrInvalidRequest:
		return http.StatusBadRequest
	case protocol.ErrFrameLimitExceeded:
		return http.StatusBadRequest
	case protocol.ErrRugPullDetected,
		protocol.ErrToolPoisoningDetected,
		protocol.ErrPolicyDenied,
		protocol.ErrHITLTimeoutOrRejected,
		protocol.ErrKillSwitchActive:
		return http.StatusForbidden
	case protocol.ErrSSRFBlocked:
		return http.StatusBadGateway
	case protocol.ErrControlPlaneUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadRequest
	}
}

func extractProtoErr(err error, fallbackCode int) (int, string) {
	if pe, ok := protocol.AsProtocolError(err); ok {
		return pe.Code, pe.Message
	}
	return fallbackCode, err.Error()
}

func randomCSPRNGToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
