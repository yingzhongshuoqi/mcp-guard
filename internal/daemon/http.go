package daemon

import (
	"bytes"
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/observability"
	"github.com/yingzhongshuoqi/mcp-guard/internal/policy"
	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
	"github.com/yingzhongshuoqi/mcp-guard/internal/store"
)

const maxAPIRequestBodyBytes = 1024 * 1024

//go:embed static/index.html
var staticIndexHTML []byte

func (d *Daemon) httpHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Layer 1: Strict Host whitelist (127.0.0.1:<port> or localhost:<port>).
		if !d.isAllowedHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}

		// Layer 2: Strict Origin whitelist when Origin header is present.
		if origins := r.Header.Values("Origin"); len(origins) > 0 {
			if len(origins) != 1 || !d.isAllowedOrigin(origins[0]) {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}

		switch {
		case r.URL.Path == "/":
			d.handleIndex(w, r)

		case strings.HasPrefix(r.URL.Path, "/api/v1/"):
			d.handleAPIv1(w, r)

		case strings.HasPrefix(r.URL.Path, "/mcp/"):
			d.handleMCP(w, r)

		default:
			http.NotFound(w, r)
		}
	})
}

func (d *Daemon) isAllowedHost(hostHeader string) bool {
	if hostHeader == "" {
		return false
	}
	host, port, err := net.SplitHostPort(hostHeader)
	if err != nil {
		return false
	}
	if port != d.httpPort {
		return false
	}
	return host == "127.0.0.1" || strings.EqualFold(host, "localhost")
}

func (d *Daemon) isAllowedOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	_, ok := d.allowedOrigins[origin]
	return ok
}

func (d *Daemon) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(staticIndexHTML)
	}
}

func (d *Daemon) handleAPIv1(w http.ResponseWriter, r *http.Request) {
	// Layer 3: Reject ?token= query parameter and enforce Bearer token via constant-time compare.
	if r.URL.Query().Has("token") {
		http.Error(w, "query token parameter is forbidden", http.StatusUnauthorized)
		return
	}

	authHeader := r.Header.Get("Authorization")
	provided, ok := strings.CutPrefix(authHeader, "Bearer ")
	if !ok || len(provided) == 0 || subtle.ConstantTimeCompare([]byte(provided), d.tokenBytes) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// Layer 4: All POST /api/v1/* endpoints require Content-Type: application/json.
	if r.Method == http.MethodPost {
		ct := r.Header.Get("Content-Type")
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || mediaType != "application/json" {
			http.Error(w, "unsupported media type: expected application/json", http.StatusUnsupportedMediaType)
			return
		}
	}

	switch {
	case r.URL.Path == "/api/v1/health":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSONResponse(w, http.StatusOK, map[string]any{
			"status":           "ok",
			"killed":           d.IsKilled(),
			"active_pid_trees": d.activeTreeCount(),
		})

	case r.URL.Path == "/api/v1/metrics":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", observability.PrometheusContentType)
		w.WriteHeader(http.StatusOK)
		if m := d.Metrics(); m != nil {
			_, _ = io.WriteString(w, m.RenderPrometheus())
		}

	case r.URL.Path == "/api/v1/kill":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		terminated := d.TriggerKill("http_api_kill")
		writeJSONResponse(w, http.StatusOK, map[string]any{
			"status":           "killed",
			"terminated_trees": terminated,
		})

	case r.URL.Path == "/api/v1/pins":
		d.handleListPins(w, r)

	case strings.HasPrefix(r.URL.Path, "/api/v1/pins/"):
		d.handlePinAction(w, r)

	case r.URL.Path == "/api/v1/hitl/stream":
		d.handleHITLStream(w, r)

	case r.URL.Path == "/api/v1/hitl/pending":
		d.handleHITLPending(w, r)

	case strings.HasPrefix(r.URL.Path, "/api/v1/hitl/"):
		d.handleHITLDecision(w, r)

	case strings.HasPrefix(r.URL.Path, "/api/v1/sessions/"):
		d.handleSessionTaint(w, r)

	default:
		http.NotFound(w, r)
	}
}

func (d *Daemon) handleListPins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st := d.getStore()
	if st == nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": "pin store unavailable",
		})
		return
	}
	serverID := strings.TrimSpace(r.URL.Query().Get("server_id"))
	pins, err := st.ListToolPins(r.Context(), serverID)
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": fmt.Sprintf("list tool pins: %v", err),
		})
		return
	}
	if pins == nil {
		pins = []store.ToolPin{}
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"pins": pins,
	})
}

func (d *Daemon) handlePinAction(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/pins/")
	if !ok || !strings.HasSuffix(rest, "/trust") {
		http.NotFound(w, r)
		return
	}
	trimmed := strings.TrimSuffix(rest, "/trust")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 {
		http.NotFound(w, r)
		return
	}
	serverID := strings.TrimSpace(parts[0])
	toolName := strings.TrimSpace(parts[1])
	if serverID == "" || toolName == "" {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "server_id and tool_name are required",
		})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxAPIRequestBodyBytes+1))
	if err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "failed to read request body",
		})
		return
	}
	if len(rawBody) > maxAPIRequestBodyBytes {
		writeJSONResponse(w, http.StatusRequestEntityTooLarge, map[string]any{
			"error": "request body too large",
		})
		return
	}
	trimmedBody := bytes.TrimSpace(rawBody)
	if len(trimmedBody) == 0 || trimmedBody[0] != '{' {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "invalid json object body",
		})
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmedBody))
	if err := dec.Decode(&req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": fmt.Sprintf("invalid json body: %v", err),
		})
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "invalid trailing data in json body",
		})
		return
	}

	st := d.getStore()
	if st == nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": "pin store unavailable",
		})
		return
	}
	updated, err := st.TrustToolPins(r.Context(), serverID, toolName, req.Force)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrPinNotFound):
			writeJSONResponse(w, http.StatusNotFound, map[string]any{
				"error": err.Error(),
			})
		case errors.Is(err, store.ErrDriftBlockedRequiresForce):
			writeJSONResponse(w, http.StatusConflict, map[string]any{
				"error": err.Error(),
			})
		default:
			writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
				"error": fmt.Sprintf("trust tool pin: %v", err),
			})
		}
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"status":    "trusted",
		"server_id": serverID,
		"tool_name": toolName,
		"updated":   updated,
	})
}

func readStrictJSONObject(w http.ResponseWriter, r *http.Request, dst any) bool {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxAPIRequestBodyBytes+1))
	if err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "failed to read request body",
		})
		return false
	}
	if len(rawBody) > maxAPIRequestBodyBytes {
		writeJSONResponse(w, http.StatusRequestEntityTooLarge, map[string]any{
			"error": "request body too large",
		})
		return false
	}
	trimmedBody := bytes.TrimSpace(rawBody)
	if len(trimmedBody) == 0 || trimmedBody[0] != '{' {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "invalid json object body",
		})
		return false
	}
	if err := protocol.ValidateJSON(trimmedBody, protocol.DefaultMaxJSONDepth); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": err.Error(),
		})
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmedBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": fmt.Sprintf("invalid json body: %v", err),
		})
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "invalid trailing data in json body",
		})
		return false
	}
	return true
}

func parseLeaseScopeRaw(raw json.RawMessage) (map[string][]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] != '{' {
		return nil, errors.New("lease_scope must be a JSON object")
	}
	var rawMap map[string]any
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return nil, fmt.Errorf("invalid lease_scope json: %w", err)
	}
	if len(rawMap) == 0 {
		return nil, nil
	}
	out := make(map[string][]string, len(rawMap))
	for field, val := range rawMap {
		if strings.TrimSpace(field) == "" {
			return nil, errors.New("lease_scope field name cannot be empty")
		}
		switch typed := val.(type) {
		case string:
			if strings.TrimSpace(typed) == "" {
				return nil, fmt.Errorf("lease_scope[%q] cannot be empty", field)
			}
			out[field] = []string{typed}
		case []any:
			if len(typed) == 0 {
				return nil, fmt.Errorf("lease_scope[%q] array cannot be empty", field)
			}
			items := make([]string, 0, len(typed))
			for idx, elem := range typed {
				s, ok := elem.(string)
				if !ok || strings.TrimSpace(s) == "" {
					return nil, fmt.Errorf("lease_scope[%q][%d] must be a non-empty string", field, idx)
				}
				items = append(items, s)
			}
			out[field] = items
		default:
			return nil, fmt.Errorf("lease_scope[%q] must be a string or string array", field)
		}
	}
	return out, nil
}

func (d *Daemon) handleHITLStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, _ := w.(http.Flusher)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	initialCards, ch, unsub := d.hitl.Subscribe()
	defer unsub()

	_, _ = io.WriteString(w, ": connected\n\n")
	for _, card := range initialCards {
		data, err := json.Marshal(card)
		if err != nil {
			continue
		}
		_, _ = fmt.Fprintf(w, "event: hitl_request\ndata: %s\n\n", data)
	}
	if flusher != nil {
		flusher.Flush()
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case <-d.shutdownCh:
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Event, ev.Data)
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (d *Daemon) handleHITLPending(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	pending := d.hitl.PendingCards()
	if pending == nil {
		pending = []ipc.HITLCard{}
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"pending": pending,
	})
}

func (d *Daemon) handleHITLDecision(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/hitl/")
	if !ok || !strings.HasSuffix(rest, "/decision") {
		http.NotFound(w, r)
		return
	}
	approvalID := strings.TrimSuffix(rest, "/decision")
	if strings.Contains(approvalID, "/") {
		http.NotFound(w, r)
		return
	}
	approvalID = strings.TrimSpace(approvalID)
	if approvalID == "" {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "approval_id is required",
		})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Decision   string          `json:"decision"`
		MaxCalls   int             `json:"max_calls"`
		TTLSec     int             `json:"ttl_sec"`
		LeaseScope json.RawMessage `json:"lease_scope"`
	}
	if !readStrictJSONObject(w, r, &req) {
		return
	}

	switch req.Decision {
	case "approve_once", "approve_lease", "deny":
	default:
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": fmt.Sprintf("invalid decision %q: must be approve_once, approve_lease, or deny", req.Decision),
		})
		return
	}

	if req.Decision == "approve_lease" {
		if req.MaxCalls <= 0 {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "max_calls must be > 0 for approve_lease",
			})
			return
		}
		if req.TTLSec < 0 {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "ttl_sec must be >= 0 for approve_lease",
			})
			return
		}
		if req.TTLSec == 0 {
			req.TTLSec = defaultLeaseTTLSec
		}
	}

	parsedScope, err := parseLeaseScopeRaw(req.LeaseScope)
	if err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": err.Error(),
		})
		return
	}

	card, pendingEntry, found := d.hitl.beginResolve(approvalID)
	if !found {
		writeJSONResponse(w, http.StatusNotFound, map[string]any{
			"error": fmt.Sprintf("hitl approval %q not found or already resolved", approvalID),
		})
		return
	}

	// Ensure pendingEntry is released if we return early with 4xx/5xx.
	committed := false
	defer func() {
		if !committed {
			d.hitl.abortResolve(pendingEntry)
		}
	}()

	if req.Decision == "deny" {
		res := hitlWaitResult{
			Approved:          false,
			Decision:          "deny",
			EffectiveMaxCalls: 0,
		}
		if !d.hitl.commitResolve(approvalID, pendingEntry, res) {
			writeJSONResponse(w, http.StatusNotFound, map[string]any{
				"error": fmt.Sprintf("hitl approval %q already resolved", approvalID),
			})
			return
		}
		committed = true
		d.recordHITLAudit(card, store.DecisionHITLDeny, protocol.ErrHITLTimeoutOrRejected)
		writeJSONResponse(w, http.StatusOK, map[string]any{
			"approval_id":         approvalID,
			"decision":            "deny",
			"effective_decision":  "deny",
			"effective_max_calls": 0,
			"lease_created":       false,
		})
		return
	}

	// Tainted clamp: any tainted session forces single-use approval and creates zero leases.
	liveTaint := d.taint.Get(card.SessionID)
	isTainted := !card.AllowMultiCallLease || len(card.ActiveTaints) > 0 ||
		liveTaint.TaintFlags != 0 || len(liveTaint.ActiveTaints) > 0 || liveTaint.TaintEpoch > card.TaintEpoch
	if isTainted && (req.Decision == "approve_lease" || req.MaxCalls > 1) {
		res := hitlWaitResult{
			Approved:          true,
			Decision:          "approve_once",
			EffectiveMaxCalls: 1,
		}
		if !d.hitl.commitResolve(approvalID, pendingEntry, res) {
			writeJSONResponse(w, http.StatusNotFound, map[string]any{
				"error": fmt.Sprintf("hitl approval %q already resolved", approvalID),
			})
			return
		}
		committed = true
		d.recordHITLAudit(card, store.DecisionHITLApprove, 0)
		writeJSONResponse(w, http.StatusOK, map[string]any{
			"approval_id":           approvalID,
			"decision":              "approve_once",
			"effective_decision":    "approve_once",
			"effective_max_calls":   1,
			"lease_created":         false,
			"clamped_to_single_use": true,
		})
		return
	}

	if req.Decision == "approve_once" || (req.Decision == "approve_lease" && req.MaxCalls == 1) {
		effectiveDecision := req.Decision
		res := hitlWaitResult{
			Approved:          true,
			Decision:          effectiveDecision,
			EffectiveMaxCalls: 1,
		}
		if !d.hitl.commitResolve(approvalID, pendingEntry, res) {
			writeJSONResponse(w, http.StatusNotFound, map[string]any{
				"error": fmt.Sprintf("hitl approval %q already resolved", approvalID),
			})
			return
		}
		committed = true
		d.recordHITLAudit(card, store.DecisionHITLApprove, 0)
		respPayload := map[string]any{
			"approval_id":         approvalID,
			"decision":            effectiveDecision,
			"effective_decision":  effectiveDecision,
			"effective_max_calls": 1,
			"lease_created":       false,
		}
		if req.Decision == "approve_lease" {
			respPayload["remaining_calls"] = 0
		}
		writeJSONResponse(w, http.StatusOK, respPayload)
		return
	}

	// Untainted approve_lease with max_calls > 1:
	scopeMap := parsedScope
	if len(scopeMap) == 0 {
		if len(card.SuggestedLeaseScope) > 0 {
			scopeMap = cloneScopeMap(card.SuggestedLeaseScope)
		} else if len(card.NormalizedArgs.ResolvedPaths) > 0 {
			scopeMap = cloneScopeMap(card.NormalizedArgs.ResolvedPaths)
		} else {
			scopeMap = map[string][]string{}
		}
	}

	if err := d.validateLeaseScope(card, scopeMap); err != nil {
		writeJSONResponse(w, http.StatusForbidden, map[string]any{
			"error": err.Error(),
		})
		return
	}

	scopeDescJSON, argScopeHash, err := policy.CanonicalScopeDescriptor(scopeMap)
	if err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": err.Error(),
		})
		return
	}

	st := d.getStore()
	if st == nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": "lease store unavailable",
		})
		return
	}

	nowMs := time.Now().UnixMilli()
	expiresAt := nowMs + int64(req.TTLSec)*1000
	createdLease, err := st.CreateScopedLease(r.Context(), store.ScopedLease{
		SessionID:         card.SessionID,
		ServerID:          card.ServerID,
		ToolName:          card.ToolName,
		ArgScopeHash:      argScopeHash,
		ScopeDescJSON:     scopeDescJSON,
		TaintEpochAtIssue: card.TaintEpoch,
		RemainingCalls:    req.MaxCalls - 1,
		ExpiresAt:         expiresAt,
		CreatedAt:         nowMs,
	})
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": fmt.Sprintf("create scoped lease: %v", err),
		})
		return
	}

	res := hitlWaitResult{
		Approved:          true,
		Decision:          "approve_lease",
		EffectiveMaxCalls: req.MaxCalls,
		LeaseID:           createdLease.LeaseID,
		RemainingCalls:    createdLease.RemainingCalls,
	}
	if !d.hitl.commitResolve(approvalID, pendingEntry, res) {
		_, _ = st.RevokeSessionLeases(r.Context(), card.SessionID)
		writeJSONResponse(w, http.StatusNotFound, map[string]any{
			"error": fmt.Sprintf("hitl approval %q already resolved", approvalID),
		})
		return
	}
	committed = true
	d.recordHITLAudit(card, store.DecisionHITLApprove, 0)

	writeJSONResponse(w, http.StatusOK, map[string]any{
		"approval_id":         approvalID,
		"decision":            "approve_lease",
		"effective_decision":  "approve_lease",
		"effective_max_calls": req.MaxCalls,
		"lease_created":       true,
		"lease_id":            createdLease.LeaseID,
		"remaining_calls":     createdLease.RemainingCalls,
		"expires_at":          createdLease.ExpiresAt,
	})
}

func (d *Daemon) recordHITLAudit(card ipc.HITLCard, decision string, errCode int) {
	if d.getAuditWriter() == nil {
		return
	}
	risk := strings.TrimSpace(card.RiskLevel)
	if risk == "" {
		risk = "high"
	}
	liveTaint := d.taint.Get(card.SessionID)
	var latencyUs int64
	if card.CreatedAtMs > 0 {
		if delta := time.Now().UnixMilli() - card.CreatedAtMs; delta > 0 {
			latencyUs = delta * 1000
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, _, _ = d.RecordAudit(ctx, ipc.AuditRecord{
		TimestampUTC:  time.Now().UTC().Format(time.RFC3339Nano),
		SessionID:     card.SessionID,
		ServerID:      card.ServerID,
		ToolName:      card.ToolName,
		ArgsSHA256:    card.NormalizedArgs.ContentSHA256,
		Decision:      decision,
		ErrorCode:     errCode,
		RiskLevel:     risk,
		TaintFlags:    liveTaint.TaintFlags,
		LatencyUs:     latencyUs,
		OperationName: "hitl_decision",
		ToolCallID:    card.ApprovalID,
	}, true)
}

func (d *Daemon) handleSessionTaint(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/sessions/")
	if !ok {
		http.NotFound(w, r)
		return
	}

	var action string
	var sessionID string
	switch {
	case strings.HasSuffix(rest, "/clear-taint"):
		action = "clear"
		sessionID = strings.TrimSuffix(rest, "/clear-taint")
	case strings.HasSuffix(rest, "/taint"):
		action = "set"
		sessionID = strings.TrimSuffix(rest, "/taint")
	default:
		http.NotFound(w, r)
		return
	}

	if strings.Contains(sessionID, "/") {
		http.NotFound(w, r)
		return
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "session_id is required",
		})
		return
	}

	if action == "clear" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Reason  string `json:"reason"`
			Confirm bool   `json:"confirm"`
		}
		if !readStrictJSONObject(w, r, &req) {
			return
		}
		if !req.Confirm || strings.TrimSpace(req.Reason) == "" {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "clear-taint requires non-empty reason and confirm=true",
			})
			return
		}
		ts, err := d.SetSessionTaint(r.Context(), sessionID, 0, nil, req.Reason, true)
		if err != nil {
			writeJSONResponse(w, http.StatusServiceUnavailable, map[string]any{
				"error": err.Error(),
			})
			return
		}
		writeJSONResponse(w, http.StatusOK, ts)
		return
	}

	if r.Method == http.MethodGet {
		ts, err := d.GetSessionTaint(r.Context(), sessionID)
		if err != nil {
			writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
				"error": err.Error(),
			})
			return
		}
		writeJSONResponse(w, http.StatusOK, ts)
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		TaintFlags   uint32   `json:"taint_flags"`
		ActiveTaints []string `json:"active_taints"`
		Reason       string   `json:"reason"`
	}
	if !readStrictJSONObject(w, r, &req) {
		return
	}
	if req.TaintFlags == 0 && len(req.ActiveTaints) == 0 {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "taint requires taint_flags or active_taints",
		})
		return
	}
	ts, err := d.SetSessionTaint(r.Context(), sessionID, req.TaintFlags, req.ActiveTaints, req.Reason, false)
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": err.Error(),
		})
		return
	}
	writeJSONResponse(w, http.StatusOK, ts)
}

func (d *Daemon) handleMCP(w http.ResponseWriter, r *http.Request) {
	if d.IsKilled() {
		payload, err := protocol.MarshalErrorResponse(nil, protocol.ErrKillSwitchActive, "ERR_KILL_SWITCH_ACTIVE: global kill switch active")
		if err != nil {
			http.Error(w, "kill switch active", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(payload)
		return
	}
	if d.mcpHandler != nil {
		d.mcpHandler.ServeHTTP(w, r)
		return
	}
	http.NotFound(w, r)
}

func writeJSONResponse(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
