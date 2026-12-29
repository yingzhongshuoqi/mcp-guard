package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/config"
	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
	"github.com/yingzhongshuoqi/mcp-guard/internal/taint"
)

// HTTPProxyOptions configures the Streamable HTTP proxy handler (/mcp/{server_id}).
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
	PinStore     scanner.PinStore
	PolicyEngine *policy.Engine
	HITLApprover policy.HITLApprover
	TaintClient     TaintClient
	LeaseClient     LeaseClient
	HITLClient      HITLClient
	DockerClient    DockerClient
	AuditClient     AuditClient
	ClassifierHook  policy.ClassifierHook
	LocalTaintCache *taint.LocalTaintCache
	OnSecretLeak    func(policy.SecretLeakEvent)
}

type httpSession struct {
	mcpSessionID      string
	serverID          string
	sessionID         string
	upstreamSessionID string
	sm                *protocol.SessionStateMachine
	nsMapper          *scanner.NamespaceMapper
	taskMeta          *taskMetaTracker
	revalMu           sync.Mutex
	catalogMu         sync.Mutex
	cachedPins        []scanner.PinVerifyInput
}

// HTTPProxyHandler implements Streamable HTTP POST and GET SSE proxying for /mcp/{server_id}.
type HTTPProxyHandler struct {
	cfg               *config.Config
	allowedOrigins    map[string]struct{}
	standalone        bool
	strictDaemon      bool
	isDaemonKilled    func() bool
	ipcClient         *ipc.Client
	stateDir          string
	validator         protocol.ToolCatalogValidator
	overrideClient    *http.Client
	pinStore          scanner.PinStore
	policyEngine      *policy.Engine
	policyErr         error
	hitlApprover      policy.HITLApprover
	effectiveApprover policy.HITLApprover
	pipeClients       pipelineClients
	classifierHook    policy.ClassifierHook
	localTaintCache   *taint.LocalTaintCache
	hitlReg           *hitlCancelRegistry
	onSecretLeak      func(policy.SecretLeakEvent)

	clientsMu sync.RWMutex
	clients   map[string]*http.Client

	streamClientsMu sync.RWMutex
	streamClients   map[string]*http.Client

	redactorsMu sync.RWMutex
	redactors   map[string]*policy.Redactor

	sessionCatalogsMu sync.Mutex
	sessionCatalogs   map[string]*scanner.NamespaceMapper

	sessionsMu sync.RWMutex
	sessions   map[string]*httpSession

	revalSeq atomic.Uint64
}

// NewHTTPProxyHandler constructs an HTTPProxyHandler from opts.
func NewHTTPProxyHandler(opts HTTPProxyOptions) *HTTPProxyHandler {
	cfg := opts.Config
	if cfg == nil {
		cfg = config.DefaultConfig()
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

	pinStore := opts.PinStore
	if pinStore == nil {
		if opts.IPCClient != nil {
			pinStore = scanner.NewIPCPinStore(opts.IPCClient)
		} else {
			pinStore = scanner.NewMemoryPinStore()
		}
	}

	policyEngine := opts.PolicyEngine
	var policyErr error
	if policyEngine == nil {
		policyEngine, policyErr = policy.NewEngine(cfg)
	}

	hitlTimeoutSec := cfg.Daemon.HitlTimeoutSec
	if hitlTimeoutSec <= 0 {
		hitlTimeoutSec = config.DefaultHitlTimeoutSec
	}
	pipeClients, effectiveApprover := resolvePipelineClients(
		opts.Standalone,
		opts.IPCClient,
		opts.TaintClient,
		opts.LeaseClient,
		opts.HITLClient,
		opts.DockerClient,
		opts.AuditClient,
		opts.HITLApprover,
		hitlTimeoutSec,
	)

	return &HTTPProxyHandler{
		cfg:               cfg,
		allowedOrigins:    originSet,
		standalone:        opts.Standalone,
		strictDaemon:      strict,
		isDaemonKilled:    opts.IsDaemonKilled,
		ipcClient:         opts.IPCClient,
		stateDir:          stateDir,
		validator:         opts.Validator,
		overrideClient:    opts.HTTPClient,
		pinStore:          pinStore,
		policyEngine:      policyEngine,
		policyErr:         policyErr,
		hitlApprover:      opts.HITLApprover,
		effectiveApprover: effectiveApprover,
		pipeClients:       pipeClients,
		classifierHook:    opts.ClassifierHook,
		localTaintCache:   opts.LocalTaintCache,
		hitlReg:           newHITLCancelRegistry(),
		onSecretLeak:      opts.OnSecretLeak,
		clients:           make(map[string]*http.Client),
		streamClients:     make(map[string]*http.Client),
		redactors:         make(map[string]*policy.Redactor),
		sessionCatalogs:   make(map[string]*scanner.NamespaceMapper),
		sessions:          make(map[string]*httpSession),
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

// ServeHTTP handles POST and GET /mcp/{server_id} requests.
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

	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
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
			h.hitlReg.killAll()
			writeHTTPJSONRPCError(w, http.StatusForbidden, nil, protocol.ErrKillSwitchActive, "kill switch active")
			return
		} else if cpErr != nil && h.strictDaemon {
			writeHTTPJSONRPCError(w, http.StatusServiceUnavailable, nil, protocol.ErrControlPlaneUnavailable, "control plane unavailable")
			return
		}
	}

	maxFrame := h.cfg.Security.MaxFrameBytes
	if maxFrame <= 0 {
		maxFrame = config.DefaultMaxFrameBytes
	}
	maxDepth := h.cfg.Security.MaxJSONDepth
	if maxDepth <= 0 {
		maxDepth = config.DefaultMaxJSONDepth
	}

	if r.Method == http.MethodGet {
		h.handleGETStream(w, r, serverID, srv, headerProtoVer, maxFrame, maxDepth)
		return
	}

	// Enforce bounded request body size (max_frame_bytes).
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

func (h *HTTPProxyHandler) handleGETStream(
	w http.ResponseWriter,
	r *http.Request,
	serverID string,
	srv config.ServerConfig,
	headerProtoVer string,
	maxFrame int,
	maxDepth int,
) {
	clientMcpSessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if clientMcpSessionID == "" {
		writeHTTPJSONRPCError(w, http.StatusBadRequest, nil, protocol.ErrInvalidRequest, "missing Mcp-Session-Id header")
		return
	}
	sess, exists := h.getSession(clientMcpSessionID)
	if !exists || sess.serverID != serverID {
		writeHTTPJSONRPCError(w, http.StatusNotFound, nil, protocol.ErrInvalidRequest, "unknown Mcp-Session-Id")
		return
	}

	redactor, err := h.redactorForServer(serverID)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusForbidden, nil, protocol.ErrPolicyDenied, fmt.Sprintf("credential broker error: %v", err))
		return
	}

	if _, err := ValidateUpstreamURL(srv.UpstreamURL, srv.AllowPrivateUpstream); err != nil {
		if IsSSRFError(err) {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrSSRFBlocked, err.Error())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrInvalidRequest, err.Error())
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, srv.UpstreamURL, nil)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrInvalidRequest, fmt.Sprintf("build upstream GET failed: %v", err))
		return
	}
	req.Header.Set("Accept", "text/event-stream")
	if sess.upstreamSessionID != "" {
		req.Header.Set("Mcp-Session-Id", sess.upstreamSessionID)
	}
	protoVer := sess.sm.NegotiatedVersion()
	if protoVer == "" {
		protoVer = headerProtoVer
	}
	if protoVer != "" {
		req.Header.Set("MCP-Protocol-Version", protoVer)
	}
	if lastEventID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}

	client := h.streamClientForServer(serverID, srv)
	resp, err := client.Do(req)
	if err != nil {
		if IsSSRFError(err) {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrSSRFBlocked, err.Error())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrInvalidRequest, fmt.Sprintf("upstream GET error: %v", err))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "upstream does not support GET SSE stream", http.StatusMethodNotAllowed)
		return
	}
	if resp.StatusCode >= 400 {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrInvalidRequest, fmt.Sprintf("upstream GET returned status %d", resp.StatusCode))
		return
	}
	if !isSSEContentType(resp.Header) {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, nil, protocol.ErrInvalidRequest, "upstream GET did not return text/event-stream")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	h.streamSSE(r.Context(), w, resp.Body, serverID, srv, sess, redactor, outboundCallMeta{startTime: time.Now()}, nil, 0, maxFrame, maxDepth, true)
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
	startTime := time.Now()
	redactor, err := h.redactorForServer(serverID)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusForbidden, initEnv.ID, protocol.ErrPolicyDenied, fmt.Sprintf("credential broker error: %v", err))
		return
	}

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

	resp, err := h.forwardUpstreamStream(r.Context(), serverID, srv, nil, "", canon)
	if err != nil {
		if IsSSRFError(err) {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrSSRFBlocked, err.Error())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream error: %v", err))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	var upEnv protocol.JSONRPCEnvelope
	var rawResp []byte
	if isSSEContentType(resp.Header) {
		collected, _, cerr := h.collectSSEResponse(r.Context(), resp.Body, serverID, srv, nil, redactor, "initialize", maxFrame, maxDepth)
		if cerr != nil {
			code, msg := extractProtoErr(cerr, protocol.ErrInvalidRequest)
			writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), initEnv.ID, code, msg)
			return
		}
		upEnv = *collected
	} else {
		upBody, rerr := readBoundedBody(resp.Body, maxFrame)
		if rerr != nil {
			code, msg := extractProtoErr(rerr, protocol.ErrInvalidRequest)
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, code, msg)
			return
		}
		if resp.StatusCode >= 400 && len(bytes.TrimSpace(upBody)) == 0 {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream returned status %d", resp.StatusCode))
			return
		}
		if err := protocol.ValidateJSON(upBody, maxDepth); err != nil {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc response")
			return
		}
		if err := json.Unmarshal(upBody, &upEnv); err != nil {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc envelope")
			return
		}
		rawResp = bytes.TrimSpace(upBody)
	}

	if redacted, rerr := redactor.RedactEnvelope(serverID, sessionID, "initialize", &upEnv); rerr != nil {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, initEnv.ID, protocol.ErrInvalidRequest, "failed to redact upstream response")
		return
	} else if redacted {
		_ = emitAuditRecord(r.Context(), h.pipeClients.audit, h.standalone, ipc.AuditRecord{
			SessionID:     sessionID,
			ServerID:      serverID,
			ToolName:      "initialize",
			Decision:      "SECRET_LEAK_ATTEMPT",
			ErrorCode:     extractErrorCode(upEnv.Error),
			RiskLevel:     "low",
			LatencyUs:     time.Since(startTime).Microseconds(),
			OperationName: "initialize",
			ToolCallID:    canonicalIDKey(initEnv.ID),
		}, true)
	}

	if len(bytes.TrimSpace(upEnv.Error)) > 0 {
		marshaled, err := upEnv.MarshalJSON()
		if err != nil {
			marshaled = rawResp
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
		upstreamSessionID: strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")),
		sm:                sm,
		nsMapper:          h.getOrCreateSessionMapper(sessionID),
		taskMeta:          newTaskMetaTracker(),
	}

	h.sessionsMu.Lock()
	h.sessions[mcpSessionID] = sess
	h.sessionsMu.Unlock()

	marshaled, err := upEnv.MarshalJSON()
	if err != nil {
		marshaled = rawResp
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
	redactor, err := h.redactorForServer(serverID)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusForbidden, extractTopLevelID(rawItem), protocol.ErrPolicyDenied, fmt.Sprintf("credential broker error: %v", err))
		return
	}

	env, canon, meta, syntheticResult, errCode, errMsg, ok := h.prepareInboundHTTPItem(r.Context(), serverID, srv, sess, redactor, rawItem, maxFrame, maxDepth)
	if !ok {
		if !env.IsNotification() {
			writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(errCode), env.ID, errCode, errMsg)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	reqEpoch := sess.sm.CatalogEpoch()
	if len(syntheticResult) > 0 {
		if env.IsNotification() {
			if !meta.preAudited {
				decision := meta.decision
				if decision == "" {
					decision = "ALLOW"
				}
				_ = emitAuditRecord(r.Context(), h.pipeClients.audit, h.standalone, ipc.AuditRecord{
					SessionID:         sess.sessionID,
					ServerID:          serverID,
					ToolName:          meta.toolName,
					ArgsSHA256:        meta.argsSHA256,
					Decision:          decision,
					RiskLevel:         meta.riskLevel,
					TaintFlags:        meta.taintFlags,
					LatencyUs:         time.Since(meta.startTime).Microseconds(),
					ClassifierTimeout: meta.classifierTimedOut,
					OperationName:     "execute_tool",
				}, false)
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
		upEnv := protocol.JSONRPCEnvelope{
			JSONRPC: "2.0",
			ID:      env.ID,
			Result:  syntheticResult,
		}
		if verr := h.processUpstreamEnvelope(r.Context(), serverID, srv, sess, redactor, meta, &upEnv, true, reqEpoch); verr != nil {
			code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
			writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), env.ID, code, msg)
			return
		}
		marshaled, merr := upEnv.MarshalJSON()
		if merr != nil {
			writeHTTPJSONRPCError(w, http.StatusInternalServerError, env.ID, protocol.ErrInvalidRequest, "failed to marshal synthetic response")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(marshaled)
		return
	}

	resp, err := h.forwardUpstreamStream(r.Context(), serverID, srv, sess, sess.sm.NegotiatedVersion(), canon)
	if err != nil {
		if IsSSRFError(err) {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrSSRFBlocked, err.Error())
			return
		}
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream error: %v", err))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if isSSEContentType(resp.Header) {
		h.streamSSE(r.Context(), w, resp.Body, serverID, srv, sess, redactor, meta, env.ID, reqEpoch, maxFrame, maxDepth, false)
		return
	}

	upBody, rerr := readBoundedBody(resp.Body, maxFrame)
	if rerr != nil {
		code, msg := extractProtoErr(rerr, protocol.ErrInvalidRequest)
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, code, msg)
		return
	}

	trimmedResp := bytes.TrimSpace(upBody)
	if env.IsNotification() && (resp.StatusCode == http.StatusAccepted || len(trimmedResp) == 0) {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if resp.StatusCode >= 400 && len(trimmedResp) == 0 {
		writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream returned status %d", resp.StatusCode))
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

	// Intercept server -> client reverse requests in JSON response.
	if upEnv.IsRequest() && policy.IsGovernedReverseMethod(upEnv.Method) {
		revErr := h.evaluateReverseRequest(r.Context(), serverID, srv, sess, upEnv.Method, upEnv.Params)
		if revErr != nil {
			code, msg := extractProtoErr(revErr, protocol.ErrPolicyDenied)
			h.postReverseErrorUpstream(r.Context(), serverID, srv, sess, upEnv.ID, code, msg)
			writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), env.ID, code, msg)
			return
		}
		if _, rerr := redactor.RedactEnvelope(serverID, sess.sessionID, upEnv.Method, &upEnv); rerr != nil {
			writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrInvalidRequest, "failed to redact reverse request")
			return
		}
		marshaled, merr := upEnv.MarshalJSON()
		if merr != nil {
			marshaled = trimmedResp
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(marshaled)
		return
	}

	if verr := h.processUpstreamEnvelope(r.Context(), serverID, srv, sess, redactor, meta, &upEnv, true, reqEpoch); verr != nil {
		code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
		writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), env.ID, code, msg)
		return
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
	redactor, err := h.redactorForServer(serverID)
	if err != nil {
		writeHTTPJSONRPCError(w, http.StatusForbidden, nil, protocol.ErrPolicyDenied, fmt.Sprintf("credential broker error: %v", err))
		return
	}

	var responses []json.RawMessage

	for _, rawItem := range items {
		env, canon, meta, syntheticResult, errCode, errMsg, ok := h.prepareInboundHTTPItem(r.Context(), serverID, srv, sess, redactor, rawItem, maxFrame, maxDepth)
		if !ok {
			if !env.IsNotification() {
				if resp, merr := protocol.MarshalErrorResponse(env.ID, errCode, errMsg); merr == nil {
					responses = append(responses, resp)
				}
			}
			continue
		}

		reqEpoch := sess.sm.CatalogEpoch()
		if len(syntheticResult) > 0 {
			if env.IsNotification() {
				if !meta.preAudited {
					decision := meta.decision
					if decision == "" {
						decision = "ALLOW"
					}
					_ = emitAuditRecord(r.Context(), h.pipeClients.audit, h.standalone, ipc.AuditRecord{
						SessionID:         sess.sessionID,
						ServerID:          serverID,
						ToolName:          meta.toolName,
						ArgsSHA256:        meta.argsSHA256,
						Decision:          decision,
						RiskLevel:         meta.riskLevel,
						TaintFlags:        meta.taintFlags,
						LatencyUs:         time.Since(meta.startTime).Microseconds(),
						ClassifierTimeout: meta.classifierTimedOut,
						OperationName:     "execute_tool",
					}, false)
				}
				continue
			}
			upEnv := protocol.JSONRPCEnvelope{
				JSONRPC: "2.0",
				ID:      env.ID,
				Result:  syntheticResult,
			}
			if verr := h.processUpstreamEnvelope(r.Context(), serverID, srv, sess, redactor, meta, &upEnv, true, reqEpoch); verr != nil {
				code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
					responses = append(responses, errResp)
				}
				continue
			}
			if marshaled, merr := upEnv.MarshalJSON(); merr == nil {
				responses = append(responses, marshaled)
			}
			continue
		}

		resp, err := h.forwardUpstreamStream(r.Context(), serverID, srv, sess, sess.sm.NegotiatedVersion(), canon)
		if err != nil {
			if IsSSRFError(err) {
				writeHTTPJSONRPCError(w, http.StatusBadGateway, env.ID, protocol.ErrSSRFBlocked, err.Error())
				return
			}
			if !env.IsNotification() {
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, fmt.Sprintf("upstream error: %v", err)); merr == nil {
					responses = append(responses, errResp)
				}
			}
			continue
		}

		if isSSEContentType(resp.Header) {
			upEnv, revErr, cerr := h.collectSSEResponse(r.Context(), resp.Body, serverID, srv, sess, redactor, env.Method, maxFrame, maxDepth)
			_ = resp.Body.Close()
			if env.IsNotification() {
				continue
			}
			if cerr != nil {
				code, msg := extractProtoErr(cerr, protocol.ErrInvalidRequest)
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
					responses = append(responses, errResp)
				}
				continue
			}
			if upEnv == nil && revErr != nil {
				code, msg := extractProtoErr(revErr, protocol.ErrPolicyDenied)
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
					responses = append(responses, errResp)
				}
				continue
			}
			if upEnv == nil {
				continue
			}
			if verr := h.processUpstreamEnvelope(r.Context(), serverID, srv, sess, redactor, meta, upEnv, true, reqEpoch); verr != nil {
				code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
					responses = append(responses, errResp)
				}
				continue
			}
			if marshaled, merr := upEnv.MarshalJSON(); merr == nil {
				responses = append(responses, marshaled)
			}
			continue
		}

		upBody, rerr := readBoundedBody(resp.Body, maxFrame)
		statusCode := resp.StatusCode
		_ = resp.Body.Close()
		if rerr != nil {
			if !env.IsNotification() {
				code, msg := extractProtoErr(rerr, protocol.ErrInvalidRequest)
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
					responses = append(responses, errResp)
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
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc response"); merr == nil {
					responses = append(responses, errResp)
				}
			}
			continue
		}
		var upEnv protocol.JSONRPCEnvelope
		if err := json.Unmarshal(trimmedResp, &upEnv); err != nil {
			if !env.IsNotification() {
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "invalid upstream json-rpc envelope"); merr == nil {
					responses = append(responses, errResp)
				}
			}
			continue
		}

		if upEnv.IsRequest() && policy.IsGovernedReverseMethod(upEnv.Method) {
			revErr := h.evaluateReverseRequest(r.Context(), serverID, srv, sess, upEnv.Method, upEnv.Params)
			if revErr != nil {
				code, msg := extractProtoErr(revErr, protocol.ErrPolicyDenied)
				h.postReverseErrorUpstream(r.Context(), serverID, srv, sess, upEnv.ID, code, msg)
				if !env.IsNotification() {
					if errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
						responses = append(responses, errResp)
					}
				}
				continue
			}
			if _, rerr := redactor.RedactEnvelope(serverID, sess.sessionID, upEnv.Method, &upEnv); rerr != nil {
				if !env.IsNotification() {
					if errResp, merr := protocol.MarshalErrorResponse(env.ID, protocol.ErrInvalidRequest, "failed to redact reverse request"); merr == nil {
						responses = append(responses, errResp)
					}
				}
				continue
			}
			if !env.IsNotification() {
				if marshaled, merr := upEnv.MarshalJSON(); merr == nil {
					responses = append(responses, marshaled)
				}
			}
			continue
		}

		if verr := h.processUpstreamEnvelope(r.Context(), serverID, srv, sess, redactor, meta, &upEnv, true, reqEpoch); verr != nil {
			if !env.IsNotification() {
				code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
				if errResp, merr := protocol.MarshalErrorResponse(env.ID, code, msg); merr == nil {
					responses = append(responses, errResp)
				}
			}
			continue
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

func (h *HTTPProxyHandler) prepareInboundHTTPItem(
	ctx context.Context,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	redactor *policy.Redactor,
	rawItem json.RawMessage,
	maxFrame int,
	maxDepth int,
) (env protocol.JSONRPCEnvelope, canon []byte, meta outboundCallMeta, syntheticResult json.RawMessage, errCode int, errMsg string, ok bool) {
	startTime := time.Now()
	if err := json.Unmarshal(rawItem, &env); err != nil || !env.HasValidVersion() {
		env.ID = extractTopLevelID(rawItem)
		return env, nil, meta, nil, protocol.ErrInvalidRequest, "invalid json-rpc 2.0 request", false
	}
	meta = outboundCallMeta{
		method:     env.Method,
		toolName:   env.Method,
		riskLevel:  "low",
		argsSHA256: sha256Hex(env.Params),
		rawID:      append(json.RawMessage(nil), env.ID...),
		startTime:  startTime,
	}
	if !env.IsRequest() && !env.IsNotification() {
		return env, nil, meta, nil, protocol.ErrInvalidRequest, "json-rpc object must specify method", false
	}
	if isReservedRevalID(env.ID) {
		return env, nil, meta, nil, protocol.ErrInvalidRequest, "reserved internal request id namespace", false
	}

	forwardRaw := rawItem
	switch env.Method {
	case "tools/call":
		if h.policyErr != nil {
			recordInboundDenialAudit(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, "tools/call", "tools/call", env.Params, "low", 0, false, env.ID, protocol.ErrPolicyDenied, startTime)
			return env, nil, meta, nil, protocol.ErrPolicyDenied, fmt.Sprintf("policy engine error: %v", h.policyErr), false
		}
		revalidateFn := func(rctx context.Context) error {
			return h.revalidateCatalogHTTP(rctx, serverID, srv, sess, redactor, maxFrame, maxDepth)
		}
		recheckFn := func(rctx context.Context) error {
			sess.catalogMu.Lock()
			pinsCopy := append([]scanner.PinVerifyInput(nil), sess.cachedPins...)
			sess.catalogMu.Unlock()
			if len(pinsCopy) == 0 {
				return nil
			}
			return recheckCachedPins(rctx, serverID, srv, h.pinStore, sess.sm, pinsCopy)
		}
		res, perr := executeToolsCallPipeline(ctx, toolsCallPipelineInput{
			ServerID:        serverID,
			SessionID:       sess.sessionID,
			Config:          h.cfg,
			Server:          srv,
			SM:              sess.sm,
			NSMapper:        sess.nsMapper,
			PolicyEngine:    h.policyEngine,
			Clients:         h.pipeClients,
			HITLApprover:    h.hitlApprover,
			HITLRegistry:    h.hitlReg,
			ClassifierHook:  h.classifierHook,
			LocalTaintCache: h.localTaintCache,
			IsKilled:        h.isDaemonKilled,
			StrictDaemon:    h.strictDaemon,
			Standalone:      h.standalone,
			RequestID:       env.ID,
			StartTime:       startTime,
			RawItem:         rawItem,
			RawParams:       env.Params,
			RevalidateFn:    revalidateFn,
			RecheckPinsFn:   recheckFn,
		})
		if perr != nil {
			code, msg := extractProtoErr(perr, protocol.ErrPolicyDenied)
			return env, nil, meta, nil, code, msg, false
		}
		meta.toolName = res.ToolName
		meta.tags = res.Tags
		meta.riskLevel = res.RiskLevel
		meta.decision = res.Decision
		meta.argsSHA256 = res.ArgsSHA256
		meta.taintFlags = res.TaintFlags
		meta.classifierTimedOut = res.ClassifierTimedOut
		meta.preAudited = res.PreAudited

		if len(res.SyntheticResult) > 0 {
			return env, nil, meta, res.SyntheticResult, 0, "", true
		}
		if env.IsNotification() && !res.PreAudited {
			decision := res.Decision
			if decision == "" {
				decision = "ALLOW"
			}
			_ = emitAuditRecord(ctx, h.pipeClients.audit, h.standalone, ipc.AuditRecord{
				SessionID:         sess.sessionID,
				ServerID:          serverID,
				ToolName:          res.ToolName,
				ArgsSHA256:        res.ArgsSHA256,
				Decision:          decision,
				RiskLevel:         res.RiskLevel,
				TaintFlags:        res.TaintFlags,
				LatencyUs:         time.Since(startTime).Microseconds(),
				ClassifierTimeout: res.ClassifierTimedOut,
				OperationName:     "execute_tool",
			}, false)
		}
		forwardRaw = res.ForwardRaw

	case "resources/read":
		uri, rerr := evaluateResourcesReadPipeline(h.cfg, srv, sess.sm, h.isDaemonKilled, env.Params)
		if rerr != nil {
			code, msg := extractProtoErr(rerr, protocol.ErrPolicyDenied)
			recordInboundDenialAudit(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, "resources/read", "resources/read", env.Params, "low", 0, false, env.ID, code, startTime)
			return env, nil, meta, nil, code, msg, false
		}
		meta.resourceURI = uri

	case "tasks/get", "tasks/result":
		if err := checkAndTransitionInbound(sess.sm, &env); err != nil {
			code, msg := extractProtoErr(err, protocol.ErrPolicyDenied)
			recordInboundDenialAudit(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, env.Method, env.Method, env.Params, "low", 0, false, env.ID, code, startTime)
			return env, nil, meta, nil, code, msg, false
		}
		meta.taskID = extractTaskIDFromParams(env.Params)

	default:
		if err := checkAndTransitionInbound(sess.sm, &env); err != nil {
			code, msg := extractProtoErr(err, protocol.ErrPolicyDenied)
			recordInboundDenialAudit(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, env.Method, env.Method, env.Params, "low", 0, false, env.ID, code, startTime)
			return env, nil, meta, nil, code, msg, false
		}
	}

	c, cerr := protocol.CanonicalizeJSON(forwardRaw, maxDepth)
	if cerr != nil {
		code, msg := extractProtoErr(cerr, protocol.ErrInvalidRequest)
		return env, nil, meta, nil, code, msg, false
	}
	return env, c, meta, nil, 0, "", true
}

func (h *HTTPProxyHandler) revalidateCatalogHTTP(
	ctx context.Context,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	redactor *policy.Redactor,
	maxFrame int,
	maxDepth int,
) error {
	sess.revalMu.Lock()
	defer sess.revalMu.Unlock()

	const maxRevalAttempts = 5
	for attempt := 0; attempt < maxRevalAttempts; attempt++ {
		if sess.sm.ToolCatalogState() != protocol.ToolCatalogStaleRevalidating {
			return nil
		}

		expectedEpoch := sess.sm.CatalogEpoch()
		timeoutMs := srv.TimeoutMs
		if timeoutMs <= 0 {
			timeoutMs = config.DefaultServerTimeoutMs
		}
		revalCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)

		revalID := fmt.Sprintf("%s%d", reservedRevalIDPrefix, h.revalSeq.Add(1))
		reqBytes, err := json.Marshal(struct {
			JSONRPC string `json:"jsonrpc"`
			ID      string `json:"id"`
			Method  string `json:"method"`
		}{
			JSONRPC: "2.0",
			ID:      revalID,
			Method:  "tools/list",
		})
		if err != nil {
			cancel()
			return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "failed to construct tools/list revalidation"}
		}

		resp, err := h.forwardUpstreamStream(revalCtx, serverID, srv, sess, sess.sm.NegotiatedVersion(), reqBytes)
		if err != nil {
			cancel()
			if IsSSRFError(err) {
				return err
			}
			return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("tools/list revalidation failed: %v", err)}
		}

		var upEnv protocol.JSONRPCEnvelope
		if isSSEContentType(resp.Header) {
			collected, _, cerr := h.collectSSEResponse(revalCtx, resp.Body, serverID, srv, sess, redactor, "", maxFrame, maxDepth)
			_ = resp.Body.Close()
			cancel()
			if cerr != nil {
				return cerr
			}
			if collected == nil {
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "empty SSE response during tools/list revalidation"}
			}
			upEnv = *collected
		} else {
			upBody, rerr := readBoundedBody(resp.Body, maxFrame)
			statusCode := resp.StatusCode
			_ = resp.Body.Close()
			cancel()
			if rerr != nil {
				return rerr
			}
			if statusCode >= 400 && len(bytes.TrimSpace(upBody)) == 0 {
				return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: fmt.Sprintf("tools/list revalidation status %d", statusCode)}
			}
			if err := protocol.ValidateJSON(upBody, maxDepth); err != nil {
				return err
			}
			if err := json.Unmarshal(upBody, &upEnv); err != nil {
				return &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "invalid tools/list revalidation response"}
			}
		}

		if len(bytes.TrimSpace(upEnv.Error)) > 0 || len(bytes.TrimSpace(upEnv.Result)) == 0 {
			return &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "upstream returned error during tools/list revalidation"}
		}

		_, pins, verr := validateAndProcessToolsListWithEpoch(
			ctx, serverID, serverID, upEnv.Result,
			h.cfg, srv, h.pinStore, h.policyEngine, sess.nsMapper, sess.sm, h.validator,
			true, expectedEpoch, false,
		)
		if verr != nil {
			return verr
		}
		sess.catalogMu.Lock()
		sess.cachedPins = pins
		sess.catalogMu.Unlock()

		if sess.sm.ToolCatalogState() != protocol.ToolCatalogStaleRevalidating {
			return nil
		}
	}

	if sess.sm.ToolCatalogState() == protocol.ToolCatalogStaleRevalidating {
		return &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: "tools/list revalidation exceeded max attempts due to concurrent list_changed",
		}
	}
	return nil
}

func (h *HTTPProxyHandler) processUpstreamEnvelope(
	ctx context.Context,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	redactor *policy.Redactor,
	meta outboundCallMeta,
	upEnv *protocol.JSONRPCEnvelope,
	checkEpoch bool,
	expectedEpoch uint64,
) error {
	if len(bytes.TrimSpace(upEnv.Error)) == 0 && len(bytes.TrimSpace(upEnv.Result)) > 0 {
		switch meta.method {
		case "tools/list":
			rewritten, pins, verr := validateAndProcessToolsListWithEpoch(
				ctx, serverID, serverID, upEnv.Result,
				h.cfg, srv, h.pinStore, h.policyEngine, sess.nsMapper, sess.sm, h.validator,
				checkEpoch, expectedEpoch, true,
			)
			if verr != nil {
				code, _ := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
				recordInboundDenialAudit(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, meta.method, meta.method, nil, "low", 0, false, meta.rawID, code, meta.startTime)
				return verr
			}
			sess.catalogMu.Lock()
			sess.cachedPins = pins
			sess.catalogMu.Unlock()
			upEnv.Result = rewritten
		case "resources/list", "prompts/list":
			if verr := validateListScanResult(serverID, meta.method, upEnv.Result); verr != nil {
				code, _ := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
				recordInboundDenialAudit(ctx, h.pipeClients.audit, h.standalone, sess.sessionID, serverID, meta.method, meta.method, nil, "low", 0, false, meta.rawID, code, meta.startTime)
				return verr
			}
		}
	}

	return processOutboundEnvelope(ctx, outboundPipelineInput{
		ServerID:        serverID,
		SessionID:       sess.sessionID,
		Config:          h.cfg,
		Server:          srv,
		Redactor:        redactor,
		TaintClient:     h.pipeClients.taint,
		LocalTaintCache: h.localTaintCache,
		AuditClient:     h.pipeClients.audit,
		TaskTracker:     sess.taskMeta,
		StrictDaemon:    h.strictDaemon,
		Standalone:      h.standalone,
		Envelope:        upEnv,
		Meta:            meta,
	})
}

func (h *HTTPProxyHandler) streamSSE(
	ctx context.Context,
	w http.ResponseWriter,
	body io.Reader,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	redactor *policy.Redactor,
	meta outboundCallMeta,
	reqID json.RawMessage,
	reqEpoch uint64,
	maxFrame int,
	maxDepth int,
	headersAlreadySent bool,
) {
	wroteHeaders := headersAlreadySent
	clientResponded := false

	var writeMu sync.Mutex
	emitFrame := func(evName, evID string, payload []byte) {
		writeMu.Lock()
		defer writeMu.Unlock()
		if !wroteHeaders {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")
			w.WriteHeader(http.StatusOK)
			wroteHeaders = true
		}
		if evName != "" {
			_, _ = fmt.Fprintf(w, "event: %s\n", evName)
		}
		if evID != "" {
			_, _ = fmt.Fprintf(w, "id: %s\n", evID)
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", bytes.TrimSpace(payload))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}

	var revErrMu sync.Mutex
	var lastReverseErr error
	var wg sync.WaitGroup

	br := bufio.NewReaderSize(body, 64*1024)
	for {
		ev, err := readSSEEvent(br, maxFrame)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			code, msg := extractProtoErr(err, protocol.ErrInvalidRequest)
			wg.Wait()
			writeMu.Lock()
			already := wroteHeaders
			writeMu.Unlock()
			if !already {
				writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), reqID, code, msg)
				return
			}
			break
		}

		trimmedData := bytes.TrimSpace(ev.data)
		if len(trimmedData) == 0 {
			continue
		}

		if err := protocol.ValidateJSON(trimmedData, maxDepth); err != nil {
			code, msg := extractProtoErr(err, protocol.ErrInvalidRequest)
			if errPayload, merr := protocol.MarshalErrorResponse(reqID, code, msg); merr == nil {
				emitFrame(ev.event, ev.id, errPayload)
			}
			continue
		}

		var evEnv protocol.JSONRPCEnvelope
		if err := json.Unmarshal(trimmedData, &evEnv); err != nil {
			continue
		}

		if evEnv.IsNotification() {
			if evEnv.Method == "notifications/tools/list_changed" {
				sess.sm.OnToolsListChanged()
			}
			if _, rerr := redactor.RedactEnvelope(serverID, sess.sessionID, evEnv.Method, &evEnv); rerr != nil {
				continue
			}
			if marshaled, merr := evEnv.MarshalJSON(); merr == nil {
				emitFrame(ev.event, ev.id, marshaled)
			}
			continue
		}

		if evEnv.IsRequest() && policy.IsGovernedReverseMethod(evEnv.Method) {
			evCopy := cloneEnvelope(&evEnv)
			evName := ev.event
			evID := ev.id
			wg.Add(1)
			go func() {
				defer wg.Done()
				revErr := h.evaluateReverseRequest(ctx, serverID, srv, sess, evCopy.Method, evCopy.Params)
				if revErr != nil {
					revErrMu.Lock()
					lastReverseErr = revErr
					revErrMu.Unlock()
					code, msg := extractProtoErr(revErr, protocol.ErrPolicyDenied)
					h.postReverseErrorUpstream(ctx, serverID, srv, sess, evCopy.ID, code, msg)
					return
				}
				if _, rerr := redactor.RedactEnvelope(serverID, sess.sessionID, evCopy.Method, evCopy); rerr != nil {
					return
				}
				if marshaled, merr := evCopy.MarshalJSON(); merr == nil {
					emitFrame(evName, evID, marshaled)
				}
			}()
			continue
		}

		// JSON-RPC response on SSE stream.
		if verr := h.processUpstreamEnvelope(ctx, serverID, srv, sess, redactor, meta, &evEnv, meta.method == "tools/list", reqEpoch); verr != nil {
			code, msg := extractProtoErr(verr, protocol.ErrToolPoisoningDetected)
			if errPayload, merr := protocol.MarshalErrorResponse(evEnv.ID, code, msg); merr == nil {
				emitFrame(ev.event, ev.id, errPayload)
				clientResponded = true
			}
			continue
		}

		if marshaled, merr := evEnv.MarshalJSON(); merr == nil {
			emitFrame(ev.event, ev.id, marshaled)
			clientResponded = true
		}
	}

	wg.Wait()

	revErrMu.Lock()
	revErr := lastReverseErr
	revErrMu.Unlock()

	if !headersAlreadySent && !clientResponded && revErr != nil {
		code, msg := extractProtoErr(revErr, protocol.ErrPolicyDenied)
		writeMu.Lock()
		already := wroteHeaders
		writeMu.Unlock()
		if !already {
			writeHTTPJSONRPCError(w, httpStatusForJSONRPCCode(code), reqID, code, msg)
			return
		}
		if errPayload, merr := protocol.MarshalErrorResponse(reqID, code, msg); merr == nil {
			emitFrame("message", "", errPayload)
		}
	}
}

func (h *HTTPProxyHandler) collectSSEResponse(
	ctx context.Context,
	body io.Reader,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	redactor *policy.Redactor,
	reqMethod string,
	maxFrame int,
	maxDepth int,
) (*protocol.JSONRPCEnvelope, error, error) {
	var finalEnv *protocol.JSONRPCEnvelope
	var revErrMu sync.Mutex
	var lastReverseErr error
	var wg sync.WaitGroup

	br := bufio.NewReaderSize(body, 64*1024)
	for {
		ev, err := readSSEEvent(br, maxFrame)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			wg.Wait()
			return nil, nil, err
		}
		trimmedData := bytes.TrimSpace(ev.data)
		if len(trimmedData) == 0 {
			continue
		}
		if err := protocol.ValidateJSON(trimmedData, maxDepth); err != nil {
			wg.Wait()
			return nil, nil, err
		}
		var evEnv protocol.JSONRPCEnvelope
		if err := json.Unmarshal(trimmedData, &evEnv); err != nil {
			continue
		}
		if evEnv.IsNotification() {
			if sess != nil && evEnv.Method == "notifications/tools/list_changed" {
				sess.sm.OnToolsListChanged()
			}
			continue
		}
		if evEnv.IsRequest() && policy.IsGovernedReverseMethod(evEnv.Method) {
			evCopy := cloneEnvelope(&evEnv)
			wg.Add(1)
			go func() {
				defer wg.Done()
				rErr := h.evaluateReverseRequest(ctx, serverID, srv, sess, evCopy.Method, evCopy.Params)
				if rErr != nil {
					revErrMu.Lock()
					lastReverseErr = rErr
					revErrMu.Unlock()
					code, msg := extractProtoErr(rErr, protocol.ErrPolicyDenied)
					h.postReverseErrorUpstream(ctx, serverID, srv, sess, evCopy.ID, code, msg)
				}
			}()
			continue
		}
		cp := cloneEnvelope(&evEnv)
		finalEnv = cp
	}
	wg.Wait()
	revErrMu.Lock()
	revErr := lastReverseErr
	revErrMu.Unlock()
	if finalEnv == nil && revErr == nil {
		return nil, nil, &protocol.ProtocolError{Code: protocol.ErrInvalidRequest, Message: "upstream SSE stream closed without response"}
	}
	return finalEnv, revErr, nil
}

func (h *HTTPProxyHandler) evaluateReverseRequest(
	ctx context.Context,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	method string,
	params json.RawMessage,
) error {
	hitlSec := h.cfg.Daemon.HitlTimeoutSec
	if hitlSec <= 0 {
		hitlSec = config.DefaultHitlTimeoutSec
	}
	revCtx, cancel := context.WithTimeout(ctx, time.Duration(hitlSec)*time.Second)
	defer cancel()

	sid := ""
	if sess != nil {
		sid = sess.sessionID
	}
	return policy.EvaluateReverseRequest(revCtx, srv, serverID, sid, method, params, h.effectiveApprover)
}

func (h *HTTPProxyHandler) postReverseErrorUpstream(
	ctx context.Context,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	reqID json.RawMessage,
	code int,
	msg string,
) {
	payload, err := protocol.MarshalErrorResponse(reqID, code, msg)
	if err != nil {
		return
	}
	postCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	protoVer := ""
	if sess != nil {
		protoVer = sess.sm.NegotiatedVersion()
	}
	_, _, _, _ = h.forwardUpstream(postCtx, serverID, srv, sess, protoVer, payload, config.DefaultMaxFrameBytes)
}

func (h *HTTPProxyHandler) redactorForServer(serverID string) (*policy.Redactor, error) {
	h.redactorsMu.RLock()
	r, ok := h.redactors[serverID]
	h.redactorsMu.RUnlock()
	if ok {
		return r, nil
	}

	_, secretValues, err := policy.ResolveServerSecrets(h.cfg, serverID, nil)
	if err != nil {
		return nil, err
	}
	r = policy.NewRedactor(secretValues, h.onSecretLeak)

	h.redactorsMu.Lock()
	if existing, exists := h.redactors[serverID]; exists {
		h.redactorsMu.Unlock()
		return existing, nil
	}
	h.redactors[serverID] = r
	h.redactorsMu.Unlock()
	return r, nil
}

func (h *HTTPProxyHandler) getOrCreateSessionMapper(sessionID string) *scanner.NamespaceMapper {
	h.sessionCatalogsMu.Lock()
	defer h.sessionCatalogsMu.Unlock()
	if m, ok := h.sessionCatalogs[sessionID]; ok {
		return m
	}
	m := scanner.NewNamespaceMapper()
	h.sessionCatalogs[sessionID] = m
	return m
}

func (h *HTTPProxyHandler) forwardUpstreamStream(
	ctx context.Context,
	serverID string,
	srv config.ServerConfig,
	sess *httpSession,
	protoVersion string,
	payload []byte,
) (*http.Response, error) {
	if _, err := ValidateUpstreamURL(srv.UpstreamURL, srv.AllowPrivateUpstream); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.UpstreamURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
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
	return client.Do(req)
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
	resp, err := h.forwardUpstreamStream(ctx, serverID, srv, sess, protoVersion, payload)
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := readBoundedBody(resp.Body, maxFrame)
	if err != nil {
		return nil, resp.Header, resp.StatusCode, err
	}
	return body, resp.Header, resp.StatusCode, nil
}

func readBoundedBody(r io.Reader, maxFrame int) ([]byte, error) {
	if maxFrame <= 0 {
		maxFrame = config.DefaultMaxFrameBytes
	}
	body, err := io.ReadAll(io.LimitReader(r, int64(maxFrame)+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxFrame {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrFrameLimitExceeded,
			Message: fmt.Sprintf("upstream response exceeds max_frame_bytes (%d)", maxFrame),
		}
	}
	return body, nil
}

type sseEvent struct {
	event string
	id    string
	data  []byte
}

func readSSEEvent(br *bufio.Reader, maxFrame int) (sseEvent, error) {
	if maxFrame <= 0 {
		maxFrame = config.DefaultMaxFrameBytes
	}
	var ev sseEvent
	var dataBuf bytes.Buffer
	hasData := false
	totalBytes := 0

	for {
		lineBytes, err := readBoundedLine(br, maxFrame)
		if err != nil {
			if errors.Is(err, io.EOF) {
				if hasData {
					ev.data = append([]byte(nil), dataBuf.Bytes()...)
					return ev, nil
				}
				return sseEvent{}, io.EOF
			}
			return sseEvent{}, err
		}

		if len(lineBytes) == 0 {
			if hasData || ev.event != "" || ev.id != "" {
				if hasData {
					ev.data = append([]byte(nil), dataBuf.Bytes()...)
				}
				return ev, nil
			}
			continue
		}

		totalBytes += len(lineBytes)
		if totalBytes > maxFrame {
			return sseEvent{}, &protocol.ProtocolError{
				Code:    protocol.ErrFrameLimitExceeded,
				Message: fmt.Sprintf("sse event exceeds max_frame_bytes (%d)", maxFrame),
			}
		}

		line := string(lineBytes)
		if strings.HasPrefix(line, ":") {
			continue
		}

		field, val, hasColon := strings.Cut(line, ":")
		if hasColon && strings.HasPrefix(val, " ") {
			val = val[1:]
		}
		switch field {
		case "event":
			ev.event = val
		case "id":
			if !strings.ContainsRune(val, '\x00') {
				ev.id = val
			}
		case "data":
			if hasData {
				dataBuf.WriteByte('\n')
			}
			dataBuf.WriteString(val)
			hasData = true
		}
	}
}

func isSSEContentType(hdr http.Header) bool {
	ct := strings.TrimSpace(hdr.Get("Content-Type"))
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.Contains(strings.ToLower(ct), "text/event-stream")
	}
	return strings.EqualFold(mt, "text/event-stream")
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

func (h *HTTPProxyHandler) streamClientForServer(serverID string, srv config.ServerConfig) *http.Client {
	if h.overrideClient != nil {
		return h.overrideClient
	}
	h.streamClientsMu.RLock()
	c, ok := h.streamClients[serverID]
	h.streamClientsMu.RUnlock()
	if ok {
		return c
	}

	base := h.httpClientForServer(serverID, srv)
	c = &http.Client{
		Transport:     base.Transport,
		CheckRedirect: base.CheckRedirect,
		Timeout:       0, // bounded by request context & ResponseHeaderTimeout
	}

	h.streamClientsMu.Lock()
	if existing, exists := h.streamClients[serverID]; exists {
		h.streamClientsMu.Unlock()
		return existing
	}
	h.streamClients[serverID] = c
	h.streamClientsMu.Unlock()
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
		protocol.ErrToolShadowingOrConflict,
		protocol.ErrPolicyDenied,
		protocol.ErrHITLTimeoutOrRejected,
		protocol.ErrKillSwitchActive,
		protocol.ErrPathTraversalOrSymlink,
		protocol.ErrTaintFlowBlocked:
		return http.StatusForbidden
	case protocol.ErrSSRFBlocked:
		return http.StatusBadGateway
	case protocol.ErrControlPlaneUnavailable,
		protocol.ErrAuditLedgerUnavailable:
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
