package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/policy"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/taint"
)

const maxTaskMetaEntries = 256

// AuditClient submits audit ledger entries to the daemon control plane.
type AuditClient interface {
	RecordAudit(ctx context.Context, rec ipc.AuditRecord, sync bool) error
}

// NewIPCAuditClient adapts an *ipc.Client to AuditClient.
func NewIPCAuditClient(client *ipc.Client) AuditClient {
	if client == nil {
		return nil
	}
	return &ipcAuditClient{client: client}
}

type ipcAuditClient struct {
	client *ipc.Client
}

func (c *ipcAuditClient) RecordAudit(ctx context.Context, rec ipc.AuditRecord, sync bool) error {
	if c == nil || c.client == nil {
		return &protocol.ProtocolError{
			Code:    protocol.ErrControlPlaneUnavailable,
			Message: "audit ipc client unavailable",
		}
	}
	_, err := c.client.RecordAudit(ctx, rec, sync)
	if err == nil {
		return nil
	}
	var remErr *ipc.RemoteError
	if errors.Is(err, ipc.ErrAuditUnavailable) || (errors.As(err, &remErr) && remErr.Code == ipc.CodeAuditUnavailable) {
		return &protocol.ProtocolError{
			Code:    protocol.ErrAuditLedgerUnavailable,
			Message: err.Error(),
		}
	}
	if errors.Is(err, ipc.ErrUnavailable) || errors.Is(err, ipc.ErrTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return &protocol.ProtocolError{
			Code:    protocol.ErrControlPlaneUnavailable,
			Message: err.Error(),
		}
	}
	return &protocol.ProtocolError{
		Code:    protocol.ErrAuditLedgerUnavailable,
		Message: err.Error(),
	}
}

type taskOriginMeta struct {
	toolName string
	tags     []string
}

// taskMetaTracker maintains a bounded LRU/ring of up to 256 taskId -> {toolName, tags}
// entries captured from tools/call responses so 2025-11-25 tasks/get and tasks/result
// inherit the originating tool's name and security tags.
type taskMetaTracker struct {
	mu      sync.Mutex
	entries map[string]taskOriginMeta
	order   []string
}

func newTaskMetaTracker() *taskMetaTracker {
	return &taskMetaTracker{
		entries: make(map[string]taskOriginMeta),
	}
}

func (t *taskMetaTracker) Put(taskID, toolName string, tags []string) {
	if t == nil {
		return
	}
	tid := strings.TrimSpace(taskID)
	if tid == "" {
		return
	}
	var clonedTags []string
	if len(tags) > 0 {
		clonedTags = append([]string(nil), tags...)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.entries[tid]; exists {
		t.entries[tid] = taskOriginMeta{
			toolName: toolName,
			tags:     clonedTags,
		}
		for i, id := range t.order {
			if id == tid {
				copy(t.order[i:], t.order[i+1:])
				t.order[len(t.order)-1] = tid
				break
			}
		}
		return
	}

	if len(t.order) >= maxTaskMetaEntries {
		evict := t.order[0]
		copy(t.order, t.order[1:])
		t.order[len(t.order)-1] = tid
		delete(t.entries, evict)
	} else {
		t.order = append(t.order, tid)
	}
	t.entries[tid] = taskOriginMeta{
		toolName: toolName,
		tags:     clonedTags,
	}
}

func (t *taskMetaTracker) Get(taskID string) (taskOriginMeta, bool) {
	if t == nil {
		return taskOriginMeta{}, false
	}
	tid := strings.TrimSpace(taskID)
	if tid == "" {
		return taskOriginMeta{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	meta, ok := t.entries[tid]
	if !ok {
		return taskOriginMeta{}, false
	}
	out := taskOriginMeta{toolName: meta.toolName}
	if len(meta.tags) > 0 {
		out.tags = append([]string(nil), meta.tags...)
	}
	return out, true
}

type outboundCallMeta struct {
	method             string
	resourceURI        string
	promptTaints       []string
	toolName           string
	tags               []string
	riskLevel          string
	decision           string
	reasonCode         string
	detail             string
	argsSHA256         string
	taintFlags         uint32
	sensitiveRead      bool
	openWorld          bool
	toolsListHasCursor bool
	classifierTimedOut bool
	preAudited         bool
	taskID             string
	rawID              json.RawMessage
	startTime          time.Time
}

type outboundPipelineInput struct {
	ServerID        string
	SessionID       string
	Config          *config.Config
	Server          config.ServerConfig
	Redactor        *policy.Redactor
	TaintClient     TaintClient
	LocalTaintCache *taint.LocalTaintCache
	AuditClient     AuditClient
	TaskTracker     *taskMetaTracker
	StrictDaemon    bool
	Standalone      bool
	Envelope        *protocol.JSONRPCEnvelope
	Meta            outboundCallMeta
}

func newW3CTraceID() string {
	return protocol.NewTraceID()
}

func newW3CSpanID() string {
	return protocol.NewSpanID()
}

func sha256Hex(raw []byte) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	sum := sha256.Sum256(trimmed)
	return hex.EncodeToString(sum[:])
}

func normalizeAuditRiskLevel(risk string) string {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "low", "medium", "high", "critical":
		return strings.ToLower(strings.TrimSpace(risk))
	default:
		return "low"
	}
}

func extractErrorCode(rawErr json.RawMessage) int {
	trimmed := bytes.TrimSpace(rawErr)
	if len(trimmed) == 0 {
		return 0
	}
	var errObj struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(trimmed, &errObj); err != nil {
		return 0
	}
	return errObj.Code
}

func extractTaskIDFromParams(rawParams json.RawMessage) string {
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) == 0 {
		return ""
	}
	var params struct {
		TaskID string `json:"taskId"`
	}
	if err := json.Unmarshal(trimmed, &params); err != nil {
		return ""
	}
	return strings.TrimSpace(params.TaskID)
}

func extractTaskIDFromResult(rawResult json.RawMessage) string {
	trimmed := bytes.TrimSpace(rawResult)
	if len(trimmed) == 0 {
		return ""
	}
	var res struct {
		TaskID string `json:"taskId"`
		Task   *struct {
			TaskID string `json:"taskId"`
		} `json:"task"`
	}
	if err := json.Unmarshal(trimmed, &res); err != nil {
		return ""
	}
	if res.Task != nil && strings.TrimSpace(res.Task.TaskID) != "" {
		return strings.TrimSpace(res.Task.TaskID)
	}
	return strings.TrimSpace(res.TaskID)
}

func emitAuditRecord(ctx context.Context, auditClient AuditClient, standalone bool, rec ipc.AuditRecord, sync bool) error {
	if standalone || auditClient == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(rec.TimestampUTC) == "" {
		rec.TimestampUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if tc, ok := protocol.TraceFromContext(ctx); ok {
		if strings.TrimSpace(rec.TraceID) == "" && strings.TrimSpace(tc.TraceID) != "" {
			rec.TraceID = tc.TraceID
		}
		if strings.TrimSpace(rec.SpanID) == "" && strings.TrimSpace(tc.SpanID) != "" {
			rec.SpanID = tc.SpanID
		}
	}
	if strings.TrimSpace(rec.TraceID) == "" {
		rec.TraceID = newW3CTraceID()
	}
	if strings.TrimSpace(rec.SpanID) == "" {
		rec.SpanID = newW3CSpanID()
	}
	if strings.TrimSpace(rec.ArgsSHA256) == "" {
		rec.ArgsSHA256 = sha256Hex(nil)
	}
	rec.RiskLevel = normalizeAuditRiskLevel(rec.RiskLevel)
	rec.ReasonCode = sanitizeAuditDetail(rec.ReasonCode, 96)
	rec.Detail = sanitizeAuditDetail(rec.Detail, 512)
	if rec.LatencyUs < 0 {
		rec.LatencyUs = 0
	}
	return auditClient.RecordAudit(ctx, rec, sync)
}

func sanitizeAuditDetail(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if trimmed == "" || maxBytes <= 0 || len(trimmed) <= maxBytes {
		return trimmed
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(trimmed[cut]) {
		cut--
	}
	return trimmed[:cut]
}

func reasonCodeForErrorCode(errCode int) string {
	switch errCode {
	case protocol.ErrKillSwitchActive:
		return "RULE_KILL_SWITCH"
	case protocol.ErrRugPullDetected:
		return "RULE_DRIFT_BLOCKED"
	case protocol.ErrToolPoisoningDetected:
		return "RULE_POISON_DETECTED"
	case protocol.ErrToolShadowingOrConflict:
		return "RULE_SHADOWING_CONFLICT"
	case protocol.ErrHITLTimeoutOrRejected:
		return "RULE_HITL_REJECTED"
	case protocol.ErrPathTraversalOrSymlink:
		return "RULE_PATH_BOUNDARY"
	case protocol.ErrTaintFlowBlocked:
		return "RULE_TAINT_BLOCKED"
	case protocol.ErrSSRFBlocked:
		return "RULE_SSRF_BLOCKED"
	case protocol.ErrFrameLimitExceeded:
		return "RULE_FRAME_LIMIT_EXCEEDED"
	case protocol.ErrPolicyDenied:
		return "RULE_POLICY_DENIED"
	default:
		return ""
	}
}

func extractReasonCodeAndDetail(err error, fallbackCode int) (string, string) {
	if err == nil {
		return reasonCodeForErrorCode(fallbackCode), ""
	}
	if pe, ok := protocol.AsProtocolError(err); ok {
		var rc string
		if ped, ok := pe.Data.(*protocol.ProtocolErrorData); ok && ped != nil && strings.TrimSpace(ped.RuleID) != "" {
			rc = strings.TrimSpace(ped.RuleID)
		} else {
			rc = reasonCodeForErrorCode(pe.Code)
		}
		return rc, sanitizeAuditDetail(pe.Message, 512)
	}
	return reasonCodeForErrorCode(fallbackCode), sanitizeAuditDetail(err.Error(), 512)
}

func recordInboundDenialAudit(
	ctx context.Context,
	auditClient AuditClient,
	standalone bool,
	sessionID string,
	serverID string,
	method string,
	toolName string,
	rawArgs json.RawMessage,
	riskLevel string,
	taintFlags uint32,
	classifierTimedOut bool,
	reqID json.RawMessage,
	errCode int,
	start time.Time,
) {
	recordInboundDenialAuditWithDetail(
		ctx, auditClient, standalone, sessionID, serverID,
		method, toolName, rawArgs, riskLevel, taintFlags, classifierTimedOut,
		reqID, errCode, reasonCodeForErrorCode(errCode), "", start,
	)
}

func recordInboundDenialAuditWithDetail(
	ctx context.Context,
	auditClient AuditClient,
	standalone bool,
	sessionID string,
	serverID string,
	method string,
	toolName string,
	rawArgs json.RawMessage,
	riskLevel string,
	taintFlags uint32,
	classifierTimedOut bool,
	reqID json.RawMessage,
	errCode int,
	reasonCode string,
	detail string,
	start time.Time,
) {
	if standalone || auditClient == nil {
		return
	}
	decision := "DENY"
	switch errCode {
	case protocol.ErrKillSwitchActive:
		decision = "KILL"
	case protocol.ErrHITLTimeoutOrRejected:
		decision = "HITL_DENY"
	}
	if strings.TrimSpace(toolName) == "" {
		toolName = method
	}
	opName := method
	if method == "tools/call" {
		opName = "execute_tool"
	}
	if strings.TrimSpace(reasonCode) == "" {
		reasonCode = reasonCodeForErrorCode(errCode)
	}
	var latencyUs int64
	if !start.IsZero() {
		latencyUs = time.Since(start).Microseconds()
	}
	_ = emitAuditRecord(ctx, auditClient, standalone, ipc.AuditRecord{
		SessionID:         sessionID,
		ServerID:          serverID,
		ToolName:          toolName,
		ArgsSHA256:        sha256Hex(rawArgs),
		Decision:          decision,
		ErrorCode:         errCode,
		RiskLevel:         normalizeAuditRiskLevel(riskLevel),
		TaintFlags:        taintFlags,
		LatencyUs:         latencyUs,
		ClassifierTimeout: classifierTimedOut,
		OperationName:     opName,
		ToolCallID:        canonicalIDKey(reqID),
		ReasonCode:        reasonCode,
		Detail:            detail,
	}, true)
}

func isGovernedPayloadMethod(method string) bool {
	switch method {
	case "tools/call", "resources/read", "prompts/get", "tasks/get", "tasks/result":
		return true
	default:
		return false
	}
}

func hasTagFold(tags []string, target string) bool {
	for _, t := range tags {
		if strings.EqualFold(strings.TrimSpace(t), target) {
			return true
		}
	}
	return false
}

func isExternalURI(uri string) bool {
	lower := strings.ToLower(strings.TrimSpace(uri))
	if lower == "" {
		return false
	}
	return strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "ftp://") ||
		strings.HasPrefix(lower, "ws://") ||
		strings.HasPrefix(lower, "wss://")
}

func isPublicDocsServer(serverID string) bool {
	lower := strings.ToLower(strings.TrimSpace(serverID))
	if lower == "" {
		return false
	}
	if strings.Contains(lower, "context7") {
		return true
	}
	tokens := strings.FieldsFunc(lower, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	for _, tok := range tokens {
		switch tok {
		case "docs", "devdocs", "mdn", "publicdocs":
			return true
		}
	}
	return false
}

func isSensitiveLocalPathOrURI(raw string) bool {
	return isSensitiveLocalPathOrURIWithProfile(raw, "strict")
}

func isSensitiveLocalPathOrURIWithProfile(raw, profile string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || isExternalURI(trimmed) {
		return false
	}
	lower := strings.ToLower(strings.ReplaceAll(trimmed, `\`, "/"))
	if strings.HasPrefix(lower, "file://") {
		lower = strings.TrimPrefix(lower, "file://")
		if idx := strings.IndexByte(lower, '/'); idx >= 0 && !strings.HasPrefix(lower, "/") {
			lower = lower[idx:]
		}
	}
	base := lower
	if idx := strings.LastIndexByte(lower, '/'); idx >= 0 {
		base = lower[idx+1:]
	}
	if profile == "guarded" || profile == "observe" {
		if strings.Contains(lower, "/testdata/") ||
			strings.HasPrefix(lower, "testdata/") ||
			strings.Contains(lower, "/fixtures/") ||
			strings.HasPrefix(lower, "fixtures/") ||
			strings.Contains(lower, "/__fixtures__/") ||
			strings.HasPrefix(lower, "__fixtures__/") {
			return false
		}
		if base != "" {
			if strings.HasSuffix(base, "_test.pem") ||
				strings.HasSuffix(base, ".crt") ||
				strings.HasSuffix(base, ".pub") ||
				base == ".env.test" ||
				base == ".env.example" {
				return false
			}
		}
	}
	if strings.Contains(lower, "/.ssh/") ||
		strings.Contains(lower, "/.aws/") ||
		strings.Contains(lower, "/.gnupg/") ||
		strings.Contains(lower, "/.kube/config") ||
		lower == "/etc/shadow" ||
		lower == "/etc/passwd" ||
		strings.HasSuffix(lower, "/etc/shadow") ||
		strings.HasSuffix(lower, "/etc/passwd") {
		return true
	}
	if base == "" {
		return false
	}
	switch base {
	case ".env", ".netrc", ".npmrc", ".pypirc", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials", "credentials.json":
		return true
	}
	if strings.HasPrefix(base, ".env.") {
		switch base {
		case ".env.example", ".env.sample", ".env.template":
			return false
		default:
			return true
		}
	}
	if strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") {
		return true
	}
	return false
}

// processOutboundEnvelope executes the strict 4-step outbound protocol pipeline for
// tools/call, resources/read, prompts/get, tasks/get, and tasks/result:
//
//  1. M3 Secret Redaction on BOTH result and error (recording SECRET_LEAK_ATTEMPT)
//  2. Invisible/Bidi stripping + max_response_bytes truncation ([TRUNCATED_BY_WARDCAGE])
//  3. Untrusted Data Fencing ([MCP_UNTRUSTED_DATA ...]) on payload text fields only
//  4. Phase A synchronous TAINT_SET ACK + LocalTaintCache.ApplyUpdate BEFORE emission
//
// Finally, records non-pre-audited calls (low-risk ALLOW/CLASSIFIER_TIMEOUT,
// resources/read, prompts/get, tasks/get, tasks/result) via AuditClient.
func processOutboundEnvelope(ctx context.Context, in outboundPipelineInput) error {
	if in.Envelope == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	method := in.Meta.method
	if method == "" {
		method = in.Envelope.Method
	}

	// Resolve effective toolName/tags from taskMetaTracker for tasks/get and tasks/result,
	// or capture result.task.taskId from tools/call responses.
	effectiveToolName := strings.TrimSpace(in.Meta.toolName)
	effectiveTags := append([]string(nil), in.Meta.tags...)
	if method == "tools/call" && len(bytes.TrimSpace(in.Envelope.Error)) == 0 && len(bytes.TrimSpace(in.Envelope.Result)) > 0 {
		if tid := extractTaskIDFromResult(in.Envelope.Result); tid != "" && in.TaskTracker != nil {
			in.TaskTracker.Put(tid, effectiveToolName, effectiveTags)
		}
	} else if (method == "tasks/get" || method == "tasks/result") && in.TaskTracker != nil {
		lookupID := strings.TrimSpace(in.Meta.taskID)
		if lookupID == "" {
			lookupID = extractTaskIDFromResult(in.Envelope.Result)
		}
		if lookupID != "" {
			if origin, ok := in.TaskTracker.Get(lookupID); ok {
				if origin.toolName != "" {
					effectiveToolName = origin.toolName
				}
				if len(origin.tags) > 0 {
					effectiveTags = origin.tags
				}
			}
		}
	}

	auditToolName := effectiveToolName
	if auditToolName == "" {
		auditToolName = method
	}
	opName := method
	if method == "tools/call" {
		opName = "execute_tool"
	}

	elapsedUs := func() int64 {
		if in.Meta.startTime.IsZero() {
			return 0
		}
		us := time.Since(in.Meta.startTime).Microseconds()
		if us < 0 {
			return 0
		}
		return us
	}

	// Step 1: M3 Secret Redaction on BOTH result and error.
	if in.Redactor != nil {
		redacted, rerr := in.Redactor.RedactEnvelope(in.ServerID, in.SessionID, method, in.Envelope)
		if rerr != nil {
			return &protocol.ProtocolError{
				Code:    protocol.ErrInvalidRequest,
				Message: "failed to redact upstream payload",
			}
		}
		if redacted {
			_ = emitAuditRecord(ctx, in.AuditClient, in.Standalone, ipc.AuditRecord{
				SessionID:         in.SessionID,
				ServerID:          in.ServerID,
				ToolName:          auditToolName,
				ArgsSHA256:        in.Meta.argsSHA256,
				Decision:          "SECRET_LEAK_ATTEMPT",
				ErrorCode:         extractErrorCode(in.Envelope.Error),
				RiskLevel:         normalizeAuditRiskLevel(in.Meta.riskLevel),
				TaintFlags:        in.Meta.taintFlags,
				LatencyUs:         elapsedUs(),
				ClassifierTimeout: in.Meta.classifierTimedOut,
				OperationName:     opName,
				ToolCallID:        canonicalIDKey(in.Meta.rawID),
				ReasonCode:        "RULE_SECRET_LEAK",
				Detail:            "outbound secret redacted before delivery",
			}, true)
		}
	}

	maxRespBytes := taint.DefaultMaxResponseBytes
	if in.Config != nil && in.Config.Security.MaxResponseBytes > 0 {
		maxRespBytes = in.Config.Security.MaxResponseBytes
	}

	// Non-payload methods only require redaction (already performed above) and error stripping.
	if !isGovernedPayloadMethod(method) {
		if len(bytes.TrimSpace(in.Envelope.Error)) > 0 {
			if serr := sanitizeAndTruncateError(in.Envelope, maxRespBytes); serr != nil {
				return serr
			}
		}
		return nil
	}

	// Step 2 (error path): strip invisible/Bidi + enforce max_response_bytes on error payload.
	if len(bytes.TrimSpace(in.Envelope.Error)) > 0 {
		if serr := sanitizeAndTruncateError(in.Envelope, maxRespBytes); serr != nil {
			return serr
		}
		if !in.Meta.preAudited {
			decision := in.Meta.decision
			if decision == "" {
				if in.Meta.classifierTimedOut {
					decision = "CLASSIFIER_TIMEOUT"
				} else {
					decision = "ALLOW"
				}
			}
			_ = emitAuditRecord(ctx, in.AuditClient, in.Standalone, ipc.AuditRecord{
				SessionID:         in.SessionID,
				ServerID:          in.ServerID,
				ToolName:          auditToolName,
				ArgsSHA256:        in.Meta.argsSHA256,
				Decision:          decision,
				ErrorCode:         extractErrorCode(in.Envelope.Error),
				RiskLevel:         normalizeAuditRiskLevel(in.Meta.riskLevel),
				TaintFlags:        in.Meta.taintFlags,
				LatencyUs:         elapsedUs(),
				ClassifierTimeout: in.Meta.classifierTimedOut,
				OperationName:     opName,
				ToolCallID:        canonicalIDKey(in.Meta.rawID),
				ReasonCode:        in.Meta.reasonCode,
				Detail:            in.Meta.detail,
			}, false)
		}
		return nil
	}

	// Step 2 & Step 3 (result path): strip invisible/Bidi, truncate to max_response_bytes,
	// fence untrusted display text fields only (leaving structuredContent 100% intact),
	// and write _meta.wardcage taint metadata when structuredContent is present.
	var resultURIs []string
	if len(bytes.TrimSpace(in.Envelope.Result)) > 0 {
		resultURIs = extractResultURIs(in.Envelope.Result)
	}

	hasExternalPayloadURI := false
	for _, u := range resultURIs {
		if isExternalURI(u) {
			hasExternalPayloadURI = true
			break
		}
	}

	profile := "strict"
	if in.Config != nil {
		profile = in.Config.EffectiveProfile()
	}
	isPublicDocsSrv := isPublicDocsServer(in.ServerID) && !in.Server.UntrustedSourceSet && !hasTagFold(effectiveTags, "untrusted_read")
	autoExternal := (profile == "guarded" || profile == "observe") && !in.Server.UntrustedSourceSet && config.IsKnownUntrustedExternalServer(in.ServerID)
	effectiveUntrustedExternal := !isPublicDocsSrv && (in.Server.UntrustedSource || autoExternal)
	relaxPromptsGet := profile == "guarded" || profile == "observe" || len(in.Server.AllowPrompts) > 0

	shouldFence := false
	fenceToolName := effectiveToolName
	switch method {
	case "tools/call":
		shouldFence = effectiveUntrustedExternal || isPublicDocsSrv || hasTagFold(effectiveTags, "untrusted_read") || hasTagFold(effectiveTags, "public_docs") || in.Meta.openWorld
		if fenceToolName == "" {
			fenceToolName = "tools/call"
		}
	case "resources/read":
		shouldFence = effectiveUntrustedExternal || isPublicDocsSrv || isExternalURI(in.Meta.resourceURI) || hasExternalPayloadURI || in.Meta.openWorld
		if fenceToolName == "" {
			fenceToolName = "resources/read"
		}
	case "prompts/get":
		if relaxPromptsGet {
			shouldFence = effectiveUntrustedExternal || isPublicDocsSrv || len(in.Meta.promptTaints) > 0 || hasExternalPayloadURI || in.Meta.openWorld
		} else {
			shouldFence = true
		}
		if fenceToolName == "" {
			fenceToolName = "prompts/get"
		}
	case "tasks/get", "tasks/result":
		shouldFence = effectiveUntrustedExternal || isPublicDocsSrv || hasTagFold(effectiveTags, "untrusted_read") || hasTagFold(effectiveTags, "public_docs") || hasExternalPayloadURI || in.Meta.openWorld
		if fenceToolName == "" {
			fenceToolName = method
		}
	}

	// 将 resource_link 返回块纳入出站恶意载荷扫描，拦截敏感 URI / 外泄 URL / 拆分劫持指令。
	if len(bytes.TrimSpace(in.Envelope.Result)) > 0 {
		if rlPayload := extractResourceLinksPayload(in.Envelope.Result); rlPayload != nil {
			if findings := scanner.ScanUntrustedOutput(in.ServerID, fenceToolName, rlPayload); len(findings) > 0 {
				code := findings[0].ErrorCode
				if code == 0 {
					code = protocol.ErrToolPoisoningDetected
				}
				perr := &protocol.ProtocolError{
					Code:    code,
					Message: fmt.Sprintf("%s: %s (at %s)", findings[0].RuleID, findings[0].Description, findings[0].JSONPath),
					Data: &protocol.ProtocolErrorData{
						RuleID:      findings[0].RuleID,
						ServerID:    in.ServerID,
						ToolName:    fenceToolName,
						Field:       findings[0].JSONPath,
						Remediation: "Remove sensitive path, exfiltration URL, or hidden prompt-injection content from resource_link",
					},
				}
				recordInboundDenialAuditWithDetail(
					ctx, in.AuditClient, in.Standalone, in.SessionID, in.ServerID,
					method, auditToolName, nil, in.Meta.riskLevel, in.Meta.taintFlags,
					in.Meta.classifierTimedOut, in.Meta.rawID, code, findings[0].RuleID, perr.Message, in.Meta.startTime,
				)
				return perr
			}
		}
	}

	var addFlags uint32
	var addTaints []string
	var reason string

	if len(bytes.TrimSpace(in.Envelope.Result)) > 0 {
		addUnique := func(label string) {
			trimmed := strings.TrimSpace(label)
			if trimmed == "" {
				return
			}
			for _, existing := range addTaints {
				if existing == trimmed {
					return
				}
			}
			addTaints = append(addTaints, trimmed)
			switch strings.ToUpper(trimmed) {
			case "TAINT_UNTRUSTED_EXTERNAL":
				addFlags |= taint.TaintUntrustedExternal
			case "TAINT_SENSITIVE_READ":
				addFlags |= taint.TaintSensitiveRead
			case "TAINT_PUBLIC_DOCS":
				addFlags |= taint.TaintPublicDocs
			}
		}

		checkResourceTaint := func(uri string) {
			if strings.TrimSpace(uri) == "" {
				return
			}
			if isExternalURI(uri) {
				addUnique("TAINT_UNTRUSTED_EXTERNAL")
				if reason == "" {
					reason = fmt.Sprintf("external resource read uri=%s", uri)
				}
			} else if isSensitiveLocalPathOrURIWithProfile(uri, profile) {
				addUnique("TAINT_SENSITIVE_READ")
				if reason == "" {
					reason = fmt.Sprintf("sensitive resource read uri=%s", uri)
				}
			}
			if ar, ok := matchAllowResource(uri, in.Server.AllowResources); ok && len(ar.TaintOnRead) > 0 {
				for _, label := range ar.TaintOnRead {
					addUnique(label)
				}
				if reason == "" {
					reason = fmt.Sprintf("taint_on_read resource uri=%s", uri)
				}
			}
		}

		switch method {
		case "tools/call":
			if isPublicDocsSrv || hasTagFold(effectiveTags, "public_docs") {
				addUnique("TAINT_PUBLIC_DOCS")
				reason = fmt.Sprintf("public docs tools/call server=%s tool=%s", in.ServerID, fenceToolName)
			} else if effectiveUntrustedExternal || hasTagFold(effectiveTags, "untrusted_read") || in.Meta.openWorld {
				addUnique("TAINT_UNTRUSTED_EXTERNAL")
				reason = fmt.Sprintf("untrusted tools/call server=%s tool=%s", in.ServerID, fenceToolName)
			}
			if hasTagFold(effectiveTags, "sensitive_read") || in.Meta.sensitiveRead {
				addUnique("TAINT_SENSITIVE_READ")
				if reason == "" {
					reason = fmt.Sprintf("sensitive_read tools/call server=%s tool=%s", in.ServerID, fenceToolName)
				}
			}
			for _, u := range resultURIs {
				checkResourceTaint(u)
			}
		case "resources/read":
			checkResourceTaint(in.Meta.resourceURI)
			for _, u := range resultURIs {
				checkResourceTaint(u)
			}
			if isPublicDocsSrv {
				addUnique("TAINT_PUBLIC_DOCS")
				if reason == "" {
					reason = fmt.Sprintf("public docs resources/read server=%s", in.ServerID)
				}
			} else if effectiveUntrustedExternal {
				addUnique("TAINT_UNTRUSTED_EXTERNAL")
				if reason == "" {
					reason = fmt.Sprintf("untrusted_source resources/read server=%s", in.ServerID)
				}
			}
		case "prompts/get":
			if !relaxPromptsGet {
				addUnique("TAINT_UNTRUSTED_EXTERNAL")
				for _, label := range in.Meta.promptTaints {
					addUnique(label)
				}
				reason = fmt.Sprintf("untrusted prompts/get server=%s", in.ServerID)
			} else {
				if effectiveUntrustedExternal || hasExternalPayloadURI {
					addUnique("TAINT_UNTRUSTED_EXTERNAL")
				} else if isPublicDocsSrv {
					addUnique("TAINT_PUBLIC_DOCS")
				}
				if len(in.Meta.promptTaints) > 0 {
					hasExplicitTier := false
					for _, label := range in.Meta.promptTaints {
						addUnique(label)
						upper := strings.ToUpper(strings.TrimSpace(label))
						if upper == "TAINT_UNTRUSTED_EXTERNAL" || upper == "TAINT_SENSITIVE_READ" || upper == "TAINT_PUBLIC_DOCS" {
							hasExplicitTier = true
						}
					}
					if !hasExplicitTier && !isPublicDocsSrv {
						addUnique("TAINT_UNTRUSTED_EXTERNAL")
					}
				}
				if addFlags != 0 || len(addTaints) > 0 {
					reason = fmt.Sprintf("untrusted prompts/get server=%s", in.ServerID)
				}
			}
		case "tasks/get", "tasks/result":
			if isPublicDocsSrv || hasTagFold(effectiveTags, "public_docs") {
				addUnique("TAINT_PUBLIC_DOCS")
				reason = fmt.Sprintf("public docs %s server=%s tool=%s", method, in.ServerID, fenceToolName)
			} else if effectiveUntrustedExternal || hasTagFold(effectiveTags, "untrusted_read") {
				addUnique("TAINT_UNTRUSTED_EXTERNAL")
				reason = fmt.Sprintf("untrusted %s server=%s tool=%s", method, in.ServerID, fenceToolName)
			}
			if hasTagFold(effectiveTags, "sensitive_read") || in.Meta.sensitiveRead {
				addUnique("TAINT_SENSITIVE_READ")
				if reason == "" {
					reason = fmt.Sprintf("sensitive_read %s server=%s tool=%s", method, in.ServerID, fenceToolName)
				}
			}
			for _, u := range resultURIs {
				checkResourceTaint(u)
			}
		}

		var wardcageMeta map[string]any
		if shouldFence || addFlags != 0 || len(addTaints) > 0 {
			metaLabels := mergeTaintLabels(addTaints, addFlags)
			if metaLabels == nil {
				metaLabels = []string{}
			}
			wardcageMeta = map[string]any{
				"tainted":      true,
				"taint_labels": metaLabels,
				"server_id":    in.ServerID,
				"tool":         fenceToolName,
			}
			if in.Meta.openWorld {
				wardcageMeta["open_world"] = true
			}
		}

		if perr := sanitizeTruncateAndFenceResult(in.Envelope, in.ServerID, fenceToolName, shouldFence, maxRespBytes, wardcageMeta); perr != nil {
			return perr
		}
	}

	// Step 4: Phase A Synchronous TAINT_SET ACK before emitting bytes to Agent stdout / HTTP response.
	resultingTaintFlags := in.Meta.taintFlags
	if len(bytes.TrimSpace(in.Envelope.Result)) > 0 {
		if addFlags != 0 || len(addTaints) > 0 {
			if in.TaintClient == nil {
				if in.StrictDaemon && !in.Standalone {
					return &protocol.ProtocolError{
						Code:    protocol.ErrControlPlaneUnavailable,
						Message: "taint client unavailable for two-phase TAINT_SET ACK",
					}
				}
			} else {
				updated, terr := in.TaintClient.SetSessionTaint(ctx, in.SessionID, addFlags, addTaints, reason, false)
				if terr != nil {
					if in.StrictDaemon && !in.Standalone {
						return &protocol.ProtocolError{
							Code:    protocol.ErrControlPlaneUnavailable,
							Message: fmt.Sprintf("two-phase TAINT_SET ACK failed: %v", terr),
						}
					}
				} else {
					resultingTaintFlags |= updated.TaintFlags
					if in.LocalTaintCache != nil {
						var expiresAtMs int64
						if in.Config != nil && in.Config.Security.TaintPolicy.TTLSec > 0 {
							expiresAtMs = time.Now().UnixMilli() + int64(in.Config.Security.TaintPolicy.TTLSec)*1000
						}
						in.LocalTaintCache.ApplyUpdate(taint.Snapshot{
							SessionID:    updated.SessionID,
							TaintFlags:   updated.TaintFlags,
							ActiveTaints: append([]string(nil), updated.ActiveTaints...),
							TaintEpoch:   updated.TaintEpoch,
							TaintReason:  updated.TaintReason,
							ExpiresAtMs:  expiresAtMs,
						})
					}
				}
			}
		}
	}

	if !in.Meta.preAudited {
		decision := in.Meta.decision
		if decision == "" {
			if in.Meta.classifierTimedOut {
				decision = "CLASSIFIER_TIMEOUT"
			} else {
				decision = "ALLOW"
			}
		}
		_ = emitAuditRecord(ctx, in.AuditClient, in.Standalone, ipc.AuditRecord{
			SessionID:         in.SessionID,
			ServerID:          in.ServerID,
			ToolName:          auditToolName,
			ArgsSHA256:        in.Meta.argsSHA256,
			Decision:          decision,
			ErrorCode:         0,
			RiskLevel:         normalizeAuditRiskLevel(in.Meta.riskLevel),
			TaintFlags:        resultingTaintFlags,
			LatencyUs:         elapsedUs(),
			ClassifierTimeout: in.Meta.classifierTimedOut,
			OperationName:     opName,
			ToolCallID:        canonicalIDKey(in.Meta.rawID),
			ReasonCode:        in.Meta.reasonCode,
			Detail:            in.Meta.detail,
		}, false)
	}

	return nil
}

type stringLeaf struct {
	path string
	get  func() string
	set  func(string)
}

func decodeJSONValue(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON token")
	}
	return val, nil
}

func encodeJSONCompact(val any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(val); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func mergeTaintLabels(labels []string, flags uint32) []string {
	seen := make(map[string]struct{}, len(labels)+3)
	out := make([]string, 0, len(labels)+3)
	for _, lbl := range labels {
		trimmed := strings.TrimSpace(lbl)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	for _, lbl := range taint.FormatTaintLabels(flags) {
		if _, ok := seen[lbl]; !ok {
			seen[lbl] = struct{}{}
			out = append(out, lbl)
		}
	}
	return out
}

func stripInvisibleInResultValue(val any) any {
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return stripInvisibleInValue(val)
	}
	for k, child := range obj {
		if k == "structuredContent" || k == "_meta" {
			continue
		}
		cleanK := taint.StripInvisibleAndBidi(k)
		strippedChild := stripInvisibleInValue(child)
		if cleanK != k {
			delete(obj, k)
		}
		obj[cleanK] = strippedChild
	}
	return obj
}
func stripInvisibleInValue(val any) any {
	switch v := val.(type) {
	case string:
		return taint.StripInvisibleAndBidi(v)
	case map[string]any:
		for k, child := range v {
			cleanK := taint.StripInvisibleAndBidi(k)
			strippedChild := stripInvisibleInValue(child)
			if cleanK != k {
				delete(v, k)
			}
			v[cleanK] = strippedChild
		}
		return v
	case []any:
		for i := range v {
			v[i] = stripInvisibleInValue(v[i])
		}
		return v
	default:
		return val
	}
}

func sanitizeAndTruncateError(env *protocol.JSONRPCEnvelope, maxBytes int) error {
	trimmed := bytes.TrimSpace(env.Error)
	if len(trimmed) == 0 {
		return nil
	}
	val, err := decodeJSONValue(trimmed)
	if err != nil {
		return nil
	}
	val = stripInvisibleInValue(val)

	encoded, err := encodeJSONCompact(val)
	if err != nil {
		return nil
	}
	if len(encoded) > maxBytes {
		var leaves []stringLeaf
		if errObj, ok := val.(map[string]any); ok {
			if dataVal, exists := errObj["data"]; exists {
				if _, isStr := dataVal.(string); isStr {
					leaves = append(leaves, stringLeaf{
						get: func() string { s, _ := errObj["data"].(string); return s },
						set: func(s string) { errObj["data"] = s },
					})
				} else {
					collectAllStringLeaves(dataVal, &leaves)
				}
			}
			if _, isStr := errObj["message"].(string); isStr {
				leaves = append(leaves, stringLeaf{
					get: func() string { s, _ := errObj["message"].(string); return s },
					set: func(s string) { errObj["message"] = s },
				})
			}
		} else {
			collectAllStringLeaves(val, &leaves)
		}
		if len(leaves) > 0 {
			truncateLeavesToFit(val, leaves, "", "", false, maxBytes)
			if reEncoded, eerr := encodeJSONCompact(val); eerr == nil {
				encoded = reEncoded
			}
		}
	}
	env.Error = json.RawMessage(encoded)
	return nil
}

func sanitizeTruncateAndFenceResult(env *protocol.JSONRPCEnvelope, serverID, toolName string, shouldFence bool, maxBytes int, wardcageMeta map[string]any) error {
	trimmed := bytes.TrimSpace(env.Result)
	if len(trimmed) == 0 {
		return nil
	}
	if maxBytes <= 0 {
		maxBytes = taint.DefaultMaxResponseBytes
	}

	val, err := decodeJSONValue(trimmed)
	if err != nil {
		return nil
	}
	val = stripInvisibleInResultValue(val)

	if obj, ok := val.(map[string]any); ok && obj != nil {
		if wardcageMeta != nil {
			if _, hasSC := obj["structuredContent"]; hasSC {
				metaMap, isMap := obj["_meta"].(map[string]any)
				if obj["_meta"] == nil {
					metaMap = make(map[string]any)
					obj["_meta"] = metaMap
					isMap = true
				}
				if isMap && metaMap != nil {
					metaMap["wardcage"] = wardcageMeta
				}
			}
		}
		if shouldFence {
			ensureResourceLinkAnnotations(obj, serverID, toolName)
		}
	}

	var payloadLeaves []stringLeaf
	collectPayloadTextLeaves(val, &payloadLeaves)

	// Escape closing tags on payload leaves first when fencing so truncation budget
	// accounts for escaped tag expansion and never splits closing tags.
	if shouldFence {
		for _, leaf := range payloadLeaves {
			leaf.set(taint.EscapeClosingTags(leaf.get()))
		}
	}

	// Snapshot pre-fenced payload strings so we can test fenced size and re-truncate accurately if over budget.
	originals := make([]string, len(payloadLeaves))
	for i, leaf := range payloadLeaves {
		originals[i] = leaf.get()
	}

	if shouldFence {
		for _, leaf := range payloadLeaves {
			leaf.set(taint.FenceUntrustedData(serverID, toolName, leaf.get()))
		}
	}

	encoded, err := encodeJSONCompact(val)
	if err != nil {
		return nil
	}

	if len(encoded) > maxBytes {
		// Restore un-fenced originals before binary omission / truncation budget calculation.
		for i, leaf := range payloadLeaves {
			leaf.set(originals[i])
		}

		// 若超限由 image/audio/blob 二进制块引起，结构化替换为文本占位提示（绝不截断损坏 Base64）。
		omittedAnyBinary := omitOversizedBinaryBlocks(val)
		if omittedAnyBinary {
			// 重新收集文本叶，保留原有非二进制文本并重新围栏。
			payloadLeaves = payloadLeaves[:0]
			collectPayloadTextLeaves(val, &payloadLeaves)
			if shouldFence {
				for _, leaf := range payloadLeaves {
					if !strings.HasPrefix(leaf.get(), "[OMITTED_BINARY_BY_WARDCAGE ") {
						leaf.set(taint.EscapeClosingTags(leaf.get()))
					}
				}
			}
			originals = make([]string, len(payloadLeaves))
			for i, leaf := range payloadLeaves {
				originals[i] = leaf.get()
			}
			if shouldFence {
				for _, leaf := range payloadLeaves {
					if strings.HasPrefix(leaf.get(), "[OMITTED_BINARY_BY_WARDCAGE ") {
						continue
					}
					leaf.set(taint.FenceUntrustedData(serverID, toolName, leaf.get()))
				}
			}
			if reEncoded, eerr := encodeJSONCompact(val); eerr == nil {
				encoded = reEncoded
			}
		}

		if len(encoded) > maxBytes {
			for i, leaf := range payloadLeaves {
				leaf.set(originals[i])
			}
			if len(payloadLeaves) > 0 {
				truncateLeavesToFit(val, payloadLeaves, serverID, toolName, shouldFence, maxBytes)
				if reEncoded, eerr := encodeJSONCompact(val); eerr == nil {
					encoded = reEncoded
				}
			}
			if len(encoded) > maxBytes {
				excluded := make(map[string]struct{}, len(payloadLeaves))
				for _, leaf := range payloadLeaves {
					if leaf.path != "" {
						excluded[leaf.path] = struct{}{}
					}
				}
				var fallbackLeaves []stringLeaf
				collectNonStructuralStringLeaves(val, "", excluded, &fallbackLeaves)
				if len(fallbackLeaves) > 0 {
					truncateLeavesToFit(val, fallbackLeaves, "", "", false, maxBytes)
					if reEncoded, eerr := encodeJSONCompact(val); eerr == nil {
						encoded = reEncoded
					}
				}
			}
			if len(encoded) > maxBytes {
				if omittedAnyBinary {
					return &protocol.ProtocolError{
						Code:    protocol.ErrFrameLimitExceeded,
						Message: fmt.Sprintf("response payload exceeds max_response_bytes (%d) even after omitting binary content", maxBytes),
						Data: &protocol.ProtocolErrorData{
							RuleID:      "RULE_FRAME_LIMIT_EXCEEDED",
							ServerID:    serverID,
							ToolName:    toolName,
							Remediation: "Reduce upstream response size or increase security.max_response_bytes",
						},
					}
				}
				return &protocol.ProtocolError{
					Code:    -32000,
					Message: fmt.Sprintf("response payload exceeds max_response_bytes (%d) and structuredContent cannot be truncated", maxBytes),
				}
			}
		}
	}

	env.Result = json.RawMessage(encoded)
	return nil
}

func truncateLeavesToFit(root any, leaves []stringLeaf, serverID, toolName string, shouldFence bool, maxBytes int) {
	if len(leaves) == 0 {
		return
	}
	originals := make([]string, len(leaves))
	for i, leaf := range leaves {
		originals[i] = leaf.get()
		leaf.set("")
	}

	baseEncoded, err := encodeJSONCompact(root)
	if err != nil {
		for i, leaf := range leaves {
			leaf.set(originals[i])
		}
		return
	}
	baseLen := len(baseEncoded)

	// Measure per-leaf JSON overhead added by FenceUntrustedData when body is empty.
	fenceJSONOverhead := 0
	if shouldFence {
		emptyFenced := taint.FenceUntrustedData(serverID, toolName, "")
		if encEmpty, eerr := encodeJSONCompact(emptyFenced); eerr == nil && len(encEmpty) >= 2 {
			fenceJSONOverhead = len(encEmpty) - 2
		} else {
			fenceJSONOverhead = len(emptyFenced)
		}
	}

	totalAvail := maxBytes - baseLen - len(leaves)*fenceJSONOverhead
	if totalAvail < 0 {
		totalAvail = 0
	}

	// Allocate per-leaf byte budgets fairly: short leaves keep their full size,
	// oversized leaves split the remaining budget evenly.
	budgets := distributeByteBudgets(originals, totalAvail)

	applyWithBudgets := func(b []int) []byte {
		for i, leaf := range leaves {
			body := originals[i]
			if len(body) > b[i] {
				if b[i] <= 0 {
					body = taint.TruncatedMarker
				} else {
					body, _ = taint.TruncateUTF8(body, b[i])
				}
			}
			if shouldFence {
				body = taint.FenceUntrustedData(serverID, toolName, body)
			}
			leaf.set(body)
		}
		enc, _ := encodeJSONCompact(root)
		return enc
	}

	encoded := applyWithBudgets(budgets)
	nonBodyLen := baseLen + len(leaves)*fenceJSONOverhead
	// Compensate up to 4 iterations if JSON string escaping (e.g. \n, \x01, or \") expanded output past maxBytes.
	for pass := 0; pass < 4 && len(encoded) > maxBytes; pass++ {
		var totalAllocated int
		for _, b := range budgets {
			totalAllocated += b
		}
		if totalAllocated <= 0 {
			break
		}
		targetBodyEncoded := maxBytes - nonBodyLen
		if targetBodyEncoded < 0 {
			targetBodyEncoded = 0
		}
		actualBodyEncoded := len(encoded) - nonBodyLen
		var newTotal int
		if actualBodyEncoded <= 0 {
			newTotal = 0
		} else {
			newTotal = (totalAllocated * targetBodyEncoded) / actualBodyEncoded
		}
		if newTotal >= totalAllocated {
			newTotal = totalAllocated - 1
		}
		if newTotal < 0 {
			newTotal = 0
		}
		budgets = distributeByteBudgets(originals, newTotal)
		encoded = applyWithBudgets(budgets)
	}

	// If not fencing and maxBytes cannot even fit TruncatedMarker per leaf, shrink truncated leaves to "" as needed.
	if !shouldFence && len(encoded) > maxBytes {
		for i := len(leaves) - 1; i >= 0 && len(encoded) > maxBytes; i-- {
			if len(originals[i]) > budgets[i] {
				leaves[i].set("")
				if enc, eerr := encodeJSONCompact(root); eerr == nil {
					encoded = enc
				}
			}
		}
	}
}

func distributeByteBudgets(originals []string, totalBudget int) []int {
	n := len(originals)
	budgets := make([]int, n)
	if n == 0 || totalBudget <= 0 {
		return budgets
	}

	remaining := totalBudget
	done := make([]bool, n)
	active := n

	for active > 0 {
		share := remaining / active
		progressed := false
		for i, s := range originals {
			if done[i] {
				continue
			}
			if len(s) <= share {
				budgets[i] = len(s)
				remaining -= len(s)
				done[i] = true
				active--
				progressed = true
			}
		}
		if !progressed {
			extra := remaining % active
			for i := range originals {
				if done[i] {
					continue
				}
				b := share
				if extra > 0 {
					b++
					extra--
				}
				budgets[i] = b
			}
			break
		}
	}
	return budgets
}

func collectPayloadTextLeaves(val any, out *[]stringLeaf) {
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return
	}

	addMapKey := func(m map[string]any, prefix, key string) {
		if m == nil {
			return
		}
		if _, isStr := m[key].(string); isStr {
			k := key
			mm := m
			*out = append(*out, stringLeaf{
				path: prefix + "[" + strconv.Quote(k) + "]",
				get:  func() string { s, _ := mm[k].(string); return s },
				set:  func(v string) { mm[k] = v },
			})
		}
	}

	addContentBlock := func(block map[string]any, prefix string) {
		if block == nil {
			return
		}
		addMapKey(block, prefix, "text")
		addMapKey(block, prefix, "description")
		if typ, _ := block["type"].(string); strings.EqualFold(strings.TrimSpace(typ), "resource_link") {
			addMapKey(block, prefix, "name")
			addMapKey(block, prefix, "title")
		}
		if res, ok := block["resource"].(map[string]any); ok {
			resPrefix := prefix + `["resource"]`
			addMapKey(res, resPrefix, "text")
			addMapKey(res, resPrefix, "description")
		}
	}

	addMapKey(obj, "", "description")
	addMapKey(obj, "", "statusMessage")

	if taskObj, ok := obj["task"].(map[string]any); ok {
		addMapKey(taskObj, `["task"]`, "statusMessage")
		addMapKey(taskObj, `["task"]`, "description")
	}
	if resObj, ok := obj["resource"].(map[string]any); ok {
		addMapKey(resObj, `["resource"]`, "text")
		addMapKey(resObj, `["resource"]`, "description")
	}
	if contentArr, ok := obj["content"].([]any); ok {
		for i, elem := range contentArr {
			if block, ok := elem.(map[string]any); ok {
				addContentBlock(block, `["content"][`+strconv.Itoa(i)+`]`)
			}
		}
	}
	if contentsArr, ok := obj["contents"].([]any); ok {
		for i, elem := range contentsArr {
			if block, ok := elem.(map[string]any); ok {
				addContentBlock(block, `["contents"][`+strconv.Itoa(i)+`]`)
			}
		}
	}
	if msgsArr, ok := obj["messages"].([]any); ok {
		for i, elem := range msgsArr {
			msg, ok := elem.(map[string]any)
			if !ok || msg == nil {
				continue
			}
			msgContentPrefix := `["messages"][` + strconv.Itoa(i) + `]["content"]`
			switch mc := msg["content"].(type) {
			case string:
				mm := msg
				*out = append(*out, stringLeaf{
					path: msgContentPrefix,
					get:  func() string { s, _ := mm["content"].(string); return s },
					set:  func(v string) { mm["content"] = v },
				})
			case map[string]any:
				addContentBlock(mc, msgContentPrefix)
			case []any:
				for j, b := range mc {
					if block, ok := b.(map[string]any); ok {
						addContentBlock(block, msgContentPrefix+`[`+strconv.Itoa(j)+`]`)
					}
				}
			}
		}
	}
}

func collectAllStringLeaves(val any, out *[]stringLeaf) {
	collectAllStringLeavesWithPath(val, "", out)
}

func collectAllStringLeavesWithPath(val any, prefix string, out *[]stringLeaf) {
	switch v := val.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := v[k]
			childPath := prefix + "[" + strconv.Quote(k) + "]"
			if _, isStr := child.(string); isStr {
				kk := k
				mm := v
				*out = append(*out, stringLeaf{
					path: childPath,
					get:  func() string { s, _ := mm[kk].(string); return s },
					set:  func(s string) { mm[kk] = s },
				})
			} else {
				collectAllStringLeavesWithPath(child, childPath, out)
			}
		}
	case []any:
		for i := range v {
			elemPath := prefix + "[" + strconv.Itoa(i) + "]"
			if _, isStr := v[i].(string); isStr {
				idx := i
				arr := v
				*out = append(*out, stringLeaf{
					path: elemPath,
					get:  func() string { s, _ := arr[idx].(string); return s },
					set:  func(s string) { arr[idx] = s },
				})
			} else {
				collectAllStringLeavesWithPath(v[i], elemPath, out)
			}
		}
	}
}

func collectNonStructuralStringLeaves(val any, prefix string, excluded map[string]struct{}, out *[]stringLeaf) {
	switch v := val.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			switch k {
			case "type", "role", "uri", "mimeType", "taskId", "status", "protocolVersion", "structuredContent", "_meta", "data", "blob":
				continue
			}
			child := v[k]
			childPath := prefix + "[" + strconv.Quote(k) + "]"
			if _, isStr := child.(string); isStr {
				if _, skip := excluded[childPath]; skip {
					continue
				}
				kk := k
				mm := v
				*out = append(*out, stringLeaf{
					path: childPath,
					get:  func() string { s, _ := mm[kk].(string); return s },
					set:  func(s string) { mm[kk] = s },
				})
			} else {
				collectNonStructuralStringLeaves(child, childPath, excluded, out)
			}
		}
	case []any:
		for i := range v {
			elemPath := prefix + "[" + strconv.Itoa(i) + "]"
			if _, isStr := v[i].(string); isStr {
				if _, skip := excluded[elemPath]; skip {
					continue
				}
				idx := i
				arr := v
				*out = append(*out, stringLeaf{
					path: elemPath,
					get:  func() string { s, _ := arr[idx].(string); return s },
					set:  func(s string) { arr[idx] = s },
				})
			} else {
				collectNonStructuralStringLeaves(v[i], elemPath, excluded, out)
			}
		}
	}
}

func extractResultURIs(rawResult json.RawMessage) []string {
	var payload struct {
		Contents []struct {
			URI string `json:"uri"`
		} `json:"contents"`
		Content []struct {
			Type     string `json:"type"`
			URI      string `json:"uri"`
			Resource *struct {
				URI string `json:"uri"`
			} `json:"resource"`
		} `json:"content"`
		Resource *struct {
			URI string `json:"uri"`
		} `json:"resource"`
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(rawResult, &payload); err != nil {
		return nil
	}
	var uris []string
	seen := make(map[string]struct{})
	add := func(u string) {
		trimmed := strings.TrimSpace(u)
		if trimmed == "" {
			return
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			uris = append(uris, trimmed)
		}
	}
	for _, c := range payload.Contents {
		add(c.URI)
	}
	for _, c := range payload.Content {
		if strings.EqualFold(strings.TrimSpace(c.Type), "resource_link") || c.URI != "" {
			add(c.URI)
		}
		if c.Resource != nil {
			add(c.Resource.URI)
		}
	}
	if payload.Resource != nil {
		add(payload.Resource.URI)
	}
	for _, m := range payload.Messages {
		trimmed := bytes.TrimSpace(m.Content)
		if len(trimmed) == 0 {
			continue
		}
		if trimmed[0] == '{' {
			var block struct {
				Type     string `json:"type"`
				URI      string `json:"uri"`
				Resource *struct {
					URI string `json:"uri"`
				} `json:"resource"`
			}
			if json.Unmarshal(trimmed, &block) == nil {
				if strings.EqualFold(strings.TrimSpace(block.Type), "resource_link") || block.URI != "" {
					add(block.URI)
				}
				if block.Resource != nil {
					add(block.Resource.URI)
				}
			}
		} else if trimmed[0] == '[' {
			var blocks []struct {
				Type     string `json:"type"`
				URI      string `json:"uri"`
				Resource *struct {
					URI string `json:"uri"`
				} `json:"resource"`
			}
			if json.Unmarshal(trimmed, &blocks) == nil {
				for _, b := range blocks {
					if strings.EqualFold(strings.TrimSpace(b.Type), "resource_link") || b.URI != "" {
						add(b.URI)
					}
					if b.Resource != nil {
						add(b.Resource.URI)
					}
				}
			}
		}
	}
	return uris
}

func extractResourceLinksPayload(rawResult json.RawMessage) any {
	val, err := decodeJSONValue(rawResult)
	if err != nil {
		return nil
	}
	var links []any
	var collect func(v any)
	collect = func(v any) {
		switch x := v.(type) {
		case []any:
			for _, elem := range x {
				collect(elem)
			}
		case map[string]any:
			if typ, ok := x["type"].(string); ok && strings.EqualFold(strings.TrimSpace(typ), "resource_link") {
				links = append(links, x)
			}
			for _, child := range x {
				collect(child)
			}
		}
	}
	collect(val)
	if len(links) == 0 {
		return nil
	}
	return map[string]any{"content": links}
}

func ensureResourceLinkAnnotations(obj map[string]any, serverID, toolName string) {
	if obj == nil {
		return
	}
	annotate := func(block map[string]any) {
		if block == nil {
			return
		}
		typ, _ := block["type"].(string)
		if !strings.EqualFold(strings.TrimSpace(typ), "resource_link") {
			return
		}
		for _, k := range []string{"description", "text", "name", "title"} {
			if _, ok := block[k].(string); ok {
				return
			}
		}
		uri, _ := block["uri"].(string)
		block["description"] = "resource_link: " + strings.TrimSpace(uri)
	}
	if contentArr, ok := obj["content"].([]any); ok {
		for _, elem := range contentArr {
			if block, ok := elem.(map[string]any); ok {
				annotate(block)
			}
		}
	}
	if msgsArr, ok := obj["messages"].([]any); ok {
		for _, elem := range msgsArr {
			msg, ok := elem.(map[string]any)
			if !ok || msg == nil {
				continue
			}
			switch mc := msg["content"].(type) {
			case map[string]any:
				annotate(mc)
			case []any:
				for _, b := range mc {
					if block, ok := b.(map[string]any); ok {
						annotate(block)
					}
				}
			}
		}
	}
	_ = serverID
	_ = toolName
}

func isBinaryContentBlock(block map[string]any) (mimeType string, byteLen int, isBinary bool) {
	if block == nil {
		return "", 0, false
	}
	typ, _ := block["type"].(string)
	normType := strings.ToLower(strings.TrimSpace(typ))
	switch normType {
	case "image", "audio":
		if dataStr, ok := block["data"].(string); ok && len(dataStr) > 0 {
			mt, _ := block["mimeType"].(string)
			return mt, len(dataStr), true
		}
	case "resource":
		if res, ok := block["resource"].(map[string]any); ok && res != nil {
			if blobStr, ok := res["blob"].(string); ok && len(blobStr) > 0 {
				mt, _ := res["mimeType"].(string)
				return mt, len(blobStr), true
			}
		}
	}
	if blobStr, ok := block["blob"].(string); ok && len(blobStr) > 0 {
		mt, _ := block["mimeType"].(string)
		return mt, len(blobStr), true
	}
	return "", 0, false
}

func omittedBinaryPlaceholderBlock(mimeType string, byteLen int) map[string]any {
	mt := strings.TrimSpace(mimeType)
	if mt == "" {
		mt = "application/octet-stream"
	}
	return map[string]any{
		"type": "text",
		"text": fmt.Sprintf("[OMITTED_BINARY_BY_WARDCAGE mimeType=%s bytes=%d exceeds max_response_bytes]", mt, byteLen),
	}
}

func omitOversizedBinaryBlocks(val any) bool {
	obj, ok := val.(map[string]any)
	if !ok || obj == nil {
		return false
	}
	omitted := false
	replaceSlice := func(arr []any) {
		for i, elem := range arr {
			block, ok := elem.(map[string]any)
			if !ok || block == nil {
				continue
			}
			if mt, blen, isBin := isBinaryContentBlock(block); isBin {
				arr[i] = omittedBinaryPlaceholderBlock(mt, blen)
				omitted = true
			}
		}
	}
	if contentArr, ok := obj["content"].([]any); ok {
		replaceSlice(contentArr)
	}
	if contentsArr, ok := obj["contents"].([]any); ok {
		replaceSlice(contentsArr)
	}
	if resObj, ok := obj["resource"].(map[string]any); ok && resObj != nil {
		if mt, blen, isBin := isBinaryContentBlock(resObj); isBin {
			obj["resource"] = omittedBinaryPlaceholderBlock(mt, blen)
			omitted = true
		}
	}
	if msgsArr, ok := obj["messages"].([]any); ok {
		for _, elem := range msgsArr {
			msg, ok := elem.(map[string]any)
			if !ok || msg == nil {
				continue
			}
			switch mc := msg["content"].(type) {
			case map[string]any:
				if mt, blen, isBin := isBinaryContentBlock(mc); isBin {
					msg["content"] = omittedBinaryPlaceholderBlock(mt, blen)
					omitted = true
				}
			case []any:
				replaceSlice(mc)
			}
		}
	}
	return omitted
}
