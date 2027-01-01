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
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/observability"
	"github.com/yingzhongshuoqi/wardcage/internal/oobe"
	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"github.com/yingzhongshuoqi/wardcage/internal/proxy"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

const maxAPIRequestBodyBytes = 1024 * 1024

//go:embed static/index.html
var staticIndexHTML []byte

func (d *Daemon) httpHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.inFlightHTTP.Add(1)
		d.touchActivity()
		defer func() {
			d.inFlightHTTP.Add(-1)
			d.touchActivity()
		}()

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

		// Layer 2b: Reject cross-site Sec-Fetch-Site when present.
		if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
			switch strings.ToLower(sfs) {
			case "same-origin", "same-site", "none":
			default:
				http.Error(w, "forbidden sec-fetch-site", http.StatusForbidden)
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
	return host == "127.0.0.1" || strings.EqualFold(host, "localhost") || host == "::1"
}

func (d *Daemon) isAllowedOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	d.cfgMu.RLock()
	_, ok := d.allowedOrigins[origin]
	d.cfgMu.RUnlock()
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

	case r.URL.Path == "/api/v1/oobe/overview":
		d.handleOOBEOverview(w, r)

	case r.URL.Path == "/api/v1/oobe/preview":
		d.handleOOBEPreview(w, r)

	case r.URL.Path == "/api/v1/oobe/apply":
		d.handleOOBEApply(w, r)

	case r.URL.Path == "/api/v1/oobe/rollback":
		d.handleOOBERollback(w, r)

	case r.URL.Path == "/api/v1/observations":
		d.handleObservations(w, r)

	case r.URL.Path == "/api/v1/policy/converge":
		d.handlePolicyConverge(w, r)

	case r.URL.Path == "/api/v1/audit":
		d.handleAuditQuery(w, r)

	case r.URL.Path == "/api/v1/audit/rotate":
		d.handleAuditRotate(w, r)

	case r.URL.Path == "/api/v1/top":
		d.handleTop(w, r)

	case r.URL.Path == "/api/v1/reload":
		d.handleReload(w, r)

	default:
		http.NotFound(w, r)
	}
}

func (d *Daemon) handleReload(w http.ResponseWriter, r *http.Request) {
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
	if trimmedBody := bytes.TrimSpace(rawBody); len(trimmedBody) > 0 {
		var bodyObj struct{}
		dec := json.NewDecoder(bytes.NewReader(trimmedBody))
		dec.DisallowUnknownFields()
		if trimmedBody[0] != '{' || dec.Decode(&bodyObj) != nil {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "invalid json object body",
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
	}

	if err := d.ReloadConfig(r.Context()); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "already closed") {
			status = http.StatusServiceUnavailable
		}
		writeJSONResponse(w, status, map[string]any{
			"error": err.Error(),
		})
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"status":   "reloaded",
		"reloaded": true,
	})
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
	records := toIPCPinRecords(pins)
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"pins": records,
	})
}

func (d *Daemon) handlePinAction(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/pins/")
	if !ok || !strings.HasSuffix(rest, "/trust") {
		http.NotFound(w, r)
		return
	}
	trimmed := strings.TrimSuffix(rest, "/trust")
	parts := strings.SplitN(trimmed, "/", 2)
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
	if strings.Contains(toolName, "/") &&
		!strings.HasPrefix(toolName, "resource:") &&
		!strings.HasPrefix(toolName, "resourceTemplate:") &&
		!strings.HasPrefix(toolName, "prompt:") {
		http.NotFound(w, r)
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
	if updated > 0 {
		d.NotifyPinTrusted(serverID, toolName)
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

	res, status, err := d.resolveHITL(r.Context(), approvalID, req.Decision, req.MaxCalls, req.TTLSec, parsedScope)
	if err != nil {
		writeJSONResponse(w, status, map[string]any{
			"error": err.Error(),
		})
		return
	}

	respPayload := map[string]any{
		"approval_id":         res.ApprovalID,
		"decision":            res.Decision,
		"effective_decision":  res.EffectiveDecision,
		"effective_max_calls": res.EffectiveMaxCalls,
		"lease_created":       res.LeaseCreated,
	}
	if res.ClampedToSingleUse {
		respPayload["clamped_to_single_use"] = true
	}
	if res.HasRemainingCalls {
		respPayload["remaining_calls"] = res.RemainingCalls
	}
	if res.LeaseCreated {
		respPayload["lease_id"] = res.LeaseID
		respPayload["expires_at"] = res.ExpiresAt
	}
	writeJSONResponse(w, http.StatusOK, respPayload)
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
	var authOK bool
	r, authOK = proxy.AuthorizeMCPRequest(w, r, d.getMCPAuthToken())
	if !authOK {
		return
	}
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

func (d *Daemon) handleOOBEOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ov, err := oobe.Overview(r.Context(), oobe.SetupOptions{
		StateDir: d.stateDir,
	})
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": fmt.Sprintf("oobe overview: %v", err),
		})
		return
	}
	type oobeOverviewResponse struct {
		*oobe.OverviewResult
		HTTPAddr       string `json:"http_addr"`
		ActivePIDTrees int    `json:"active_pid_trees"`
		DaemonPID      int    `json:"daemon_pid"`
		Killed         bool   `json:"killed"`
	}
	writeJSONResponse(w, http.StatusOK, oobeOverviewResponse{
		OverviewResult: ov,
		HTTPAddr:       d.HTTPAddr(),
		ActivePIDTrees: d.activeTreeCount(),
		DaemonPID:      os.Getpid(),
		Killed:         d.IsKilled(),
	})
}

func (d *Daemon) handleOOBEPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Clients     []string `json:"clients"`
		Profile     string   `json:"profile"`
		Mode        string   `json:"mode"`
		IncludeDiff *bool    `json:"include_diff"`
	}
	if !readStrictJSONObject(w, r, &req) {
		return
	}
	includeDiff := true
	if req.IncludeDiff != nil {
		includeDiff = *req.IncludeDiff
	}
	res, err := oobe.Preview(r.Context(), oobe.SetupOptions{
		StateDir:    d.stateDir,
		Clients:     req.Clients,
		Profile:     req.Profile,
		Mode:        req.Mode,
		IncludeDiff: includeDiff,
	})
	if err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(strings.ToLower(err.Error()), "invalid ") || strings.Contains(strings.ToLower(err.Error()), "unsupported ") {
			status = http.StatusBadRequest
		}
		writeJSONResponse(w, status, map[string]any{
			"error": err.Error(),
		})
		return
	}
	writeJSONResponse(w, http.StatusOK, res)
}

func (d *Daemon) handleOOBEApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Clients   []string `json:"clients"`
		Profile   string   `json:"profile"`
		Mode      string   `json:"mode"`
		Confirm   bool     `json:"confirm"`
		SkipProbe bool     `json:"skip_probe"`
	}
	if !readStrictJSONObject(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "oobe apply requires confirm=true",
		})
		return
	}
	res, err := oobe.Apply(r.Context(), oobe.SetupOptions{
		StateDir:    d.stateDir,
		Clients:     req.Clients,
		Profile:     req.Profile,
		Mode:        req.Mode,
		IncludeDiff: true,
		SkipDaemon:  true,
		SkipProbe:   req.SkipProbe,
		Confirm:     true,
	})
	if err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(strings.ToLower(err.Error()), "invalid ") || strings.Contains(strings.ToLower(err.Error()), "unsupported ") {
			status = http.StatusBadRequest
		}
		writeJSONResponse(w, status, map[string]any{
			"error": err.Error(),
		})
		return
	}
	type oobeApplyResponse struct {
		*oobe.ApplyResult
		Files []oobe.ClientChangeResult `json:"files"`
	}
	writeJSONResponse(w, http.StatusOK, oobeApplyResponse{
		ApplyResult: res,
		Files:       res.Changes,
	})
}

func (d *Daemon) handleOOBERollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TxID    string `json:"tx_id"`
		Confirm bool   `json:"confirm"`
		Force   bool   `json:"force"`
		DryRun  bool   `json:"dry_run"`
	}
	if !readStrictJSONObject(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "oobe rollback requires confirm=true",
		})
		return
	}
	res, err := oobe.Rollback(r.Context(), d.stateDir, req.TxID, req.DryRun, req.Force)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, scanner.ErrTxNotFound):
			status = http.StatusNotFound
		case errors.Is(err, scanner.ErrTxConflict):
			status = http.StatusConflict
		case strings.Contains(strings.ToLower(err.Error()), "invalid tx_id"):
			status = http.StatusBadRequest
		}
		writeJSONResponse(w, status, map[string]any{
			"error": err.Error(),
		})
		return
	}
	writeJSONResponse(w, http.StatusOK, res)
}

func (d *Daemon) handleObservations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st := d.getStore()
	if st == nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": "observation store unavailable",
		})
		return
	}
	serverID := strings.TrimSpace(r.URL.Query().Get("server_id"))
	var sinceUnixMs int64
	if rawSince := strings.TrimSpace(r.URL.Query().Get("since_unix_ms")); rawSince != "" {
		parsed, err := strconv.ParseInt(rawSince, 10, 64)
		if err != nil || parsed < 0 {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "invalid since_unix_ms query parameter",
			})
			return
		}
		sinceUnixMs = parsed
	}
	obs, err := st.ListObservations(r.Context(), serverID, sinceUnixMs)
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": fmt.Sprintf("list observations: %v", err),
		})
		return
	}
	suggestions := store.BuildSuggestedServerPolicies(obs)
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"observations": obs,
		"suggestions":  suggestions,
	})
}

func (d *Daemon) handlePolicyConverge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ConfigPath string `json:"config_path"`
		ServerID   string `json:"server_id"`
		Apply      bool   `json:"apply"`
	}
	if !readStrictJSONObject(w, r, &req) {
		return
	}

	st := d.getStore()
	if st == nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": "observation store unavailable",
		})
		return
	}

	configPath := strings.TrimSpace(req.ConfigPath)
	if configPath == "" {
		configPath = filepath.Join(d.stateDir, "managed.yaml")
	} else {
		configPath = filepath.Clean(configPath)
	}
	if abs, err := filepath.Abs(configPath); err == nil {
		configPath = filepath.Clean(abs)
	}
	ext := strings.ToLower(filepath.Ext(configPath))
	if ext != ".yaml" && ext != ".yml" {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "config_path must reference a .yaml or .yml file",
		})
		return
	}
	if !d.isAllowedConvergeConfigPath(configPath) {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "config_path must be within daemon state_dir",
		})
		return
	}

	origBytes, err := os.ReadFile(configPath)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, os.ErrNotExist) {
			status = http.StatusNotFound
		}
		writeJSONResponse(w, status, map[string]any{
			"error": fmt.Sprintf("read config %q: %v", configPath, err),
		})
		return
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": fmt.Sprintf("load config %q: %v", configPath, err),
		})
		return
	}

	serverFilter := strings.TrimSpace(req.ServerID)
	obs, err := st.ListObservations(r.Context(), serverFilter, 0)
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": fmt.Sprintf("list observations: %v", err),
		})
		return
	}
	suggestions := store.BuildSuggestedServerPolicies(obs)
	convergeConfigWithSuggestions(cfg, suggestions, serverFilter)
	if err := cfg.Validate(); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": fmt.Sprintf("validate converged config: %v", err),
		})
		return
	}

	newBytes, err := marshalConfigWithLeadingComments(origBytes, cfg)
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": fmt.Sprintf("marshal converged config: %v", err),
		})
		return
	}

	diff := scanner.BuildUnifiedPreviewDiff(configPath, string(origBytes), string(newBytes))
	changed := diff != ""

	var txID string
	applied := false
	if req.Apply && changed {
		manifest, txErr := scanner.ExecuteFileTransaction(d.stateDir, "policy-converge", configPath, []scanner.TxWriteFile{
			{
				Path:    configPath,
				NewData: newBytes,
				Perm:    0o600,
				Mode:    "policy_converge",
			},
		})
		if txErr != nil {
			writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
				"error": fmt.Sprintf("commit converged config: %v", txErr),
			})
			return
		}
		txID = manifest.TxID
		applied = true
	}

	writeJSONResponse(w, http.StatusOK, map[string]any{
		"applied":      applied,
		"changed":      changed,
		"config_path":  configPath,
		"tx_id":        txID,
		"unified_diff": diff,
		"suggestions":  suggestions,
	})
}

func (d *Daemon) isAllowedConvergeConfigPath(targetPath string) bool {
	stateRoot := filepath.Clean(d.stateDir)
	if abs, err := filepath.Abs(stateRoot); err == nil {
		stateRoot = filepath.Clean(abs)
	}
	targetClean := filepath.Clean(targetPath)
	if abs, err := filepath.Abs(targetClean); err == nil {
		targetClean = filepath.Clean(abs)
	}
	if !isStrictlyWithinDir(stateRoot, targetClean) {
		return false
	}

	realRoot, err := filepath.EvalSymlinks(stateRoot)
	if err != nil {
		return true
	}
	if realTarget, err := filepath.EvalSymlinks(targetClean); err == nil {
		return isStrictlyWithinDir(realRoot, realTarget)
	}
	if realParent, err := filepath.EvalSymlinks(filepath.Dir(targetClean)); err == nil {
		return isSameOrWithinDir(realRoot, realParent)
	}
	return true
}

func isStrictlyWithinDir(root, target string) bool {
	rel, ok := relPathWithinDir(root, target)
	if !ok {
		return false
	}
	return rel != "" && rel != "."
}

func isSameOrWithinDir(root, target string) bool {
	_, ok := relPathWithinDir(root, target)
	return ok
}

func relPathWithinDir(root, target string) (string, bool) {
	cleanRoot := filepath.Clean(root)
	cleanTarget := filepath.Clean(target)
	var rel string
	var err error
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(filepath.VolumeName(cleanRoot), filepath.VolumeName(cleanTarget)) {
			return "", false
		}
		rel, err = filepath.Rel(strings.ToLower(cleanRoot), strings.ToLower(cleanTarget))
	} else {
		rel, err = filepath.Rel(cleanRoot, cleanTarget)
	}
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return rel, true
}

func convergeConfigWithSuggestions(cfg *config.Config, suggestions []store.SuggestedServerPolicy, serverFilter string) {
	if cfg == nil {
		return
	}
	if cfg.Servers == nil {
		cfg.Servers = make(map[string]config.ServerConfig)
	}

	for _, sp := range suggestions {
		srv, exists := cfg.Servers[sp.ServerID]
		if !exists {
			srv = config.ServerConfig{
				Transport: "stdio",
				TimeoutMs: config.DefaultServerTimeoutMs,
			}
		}

		isLocal := sp.ServerKind == store.ServerKindLocalResource && config.IsLocalResourceServer(sp.ServerID, srv)
		toolIdx := make(map[string]int, len(srv.AllowTools))
		for i, t := range srv.AllowTools {
			toolIdx[t.Name] = i
		}

		for _, tp := range sp.Tools {
			if tp.Name == "" || tp.Name == "*" || strings.Contains(tp.Name, "*") {
				continue
			}
			var pathFields, pathPrefixes []string
			if isLocal {
				pathFields = append([]string(nil), tp.PathArgFields...)
				pathPrefixes = append([]string(nil), tp.PathPrefixes...)
			}
			if idx, ok := toolIdx[tp.Name]; ok {
				existing := srv.AllowTools[idx]
				if riskSeverityRank(tp.RiskLevel) > riskSeverityRank(existing.RiskLevel) {
					existing.RiskLevel = tp.RiskLevel
				}
				existing.Tags = mergeStringSlicesUnique(existing.Tags, tp.Tags)
				existing.RequireHitl = existing.RequireHitl || tp.RequireHitl
				if isLocal {
					existing.PathArgFields = mergeStringSlicesUnique(existing.PathArgFields, pathFields)
					existing.PathPrefixes = mergeStringSlicesUnique(existing.PathPrefixes, pathPrefixes)
				}
				srv.AllowTools[idx] = existing
			} else {
				toolIdx[tp.Name] = len(srv.AllowTools)
				srv.AllowTools = append(srv.AllowTools, config.AllowToolConfig{
					Name:          tp.Name,
					RiskLevel:     tp.RiskLevel,
					Tags:          mergeStringSlicesUnique(nil, tp.Tags),
					RequireHitl:   tp.RequireHitl,
					PathArgFields: pathFields,
					PathPrefixes:  pathPrefixes,
				})
			}
		}

		srv.TrustOnFirstUse = false
		srv.TrustOnFirstUseSet = true
		cfg.Servers[sp.ServerID] = srv
	}

	if len(suggestions) > 0 {
		allConverged := serverFilter == ""
		if !allConverged {
			allConverged = true
			for _, srv := range cfg.Servers {
				if srv.TrustOnFirstUse {
					allConverged = false
					break
				}
			}
		}
		if allConverged {
			tofu := false
			cfg.Security.Profile = "strict"
			cfg.Security.DefaultAction = config.DefaultActionDeny
			cfg.Security.TrustOnFirstUse = &tofu
		}
	}
}

func riskSeverityRank(risk string) int {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func mergeStringSlicesUnique(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" || seen[trimmed] {
				continue
			}
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

func marshalConfigWithLeadingComments(origBytes []byte, cfg *config.Config) ([]byte, error) {
	var yamlBuf bytes.Buffer
	enc := yaml.NewEncoder(&yamlBuf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}

	if len(bytes.TrimSpace(origBytes)) > 0 {
		var origDoc, newDoc yaml.Node
		if err := yaml.Unmarshal(origBytes, &origDoc); err == nil &&
			origDoc.Kind == yaml.DocumentNode && len(origDoc.Content) > 0 &&
			origDoc.Content[0].Kind == yaml.MappingNode {
			if err := yaml.Unmarshal(yamlBuf.Bytes(), &newDoc); err == nil &&
				newDoc.Kind == yaml.DocumentNode && len(newDoc.Content) > 0 &&
				newDoc.Content[0].Kind == yaml.MappingNode {
				mergeYAMLMappingNodes(origDoc.Content[0], newDoc.Content[0])
				var astBuf bytes.Buffer
				astEnc := yaml.NewEncoder(&astBuf)
				astEnc.SetIndent(2)
				if err := astEnc.Encode(&origDoc); err == nil {
					if err := astEnc.Close(); err == nil {
						return astBuf.Bytes(), nil
					}
				}
			}
		}
	}

	var header strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(string(origBytes), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			header.WriteString(line)
			header.WriteByte('\n')
			continue
		}
		break
	}

	if header.Len() == 0 {
		return yamlBuf.Bytes(), nil
	}
	var out bytes.Buffer
	out.WriteString(strings.TrimRight(header.String(), "\n"))
	out.WriteString("\n\n")
	out.Write(yamlBuf.Bytes())
	return out.Bytes(), nil
}

// mergeYAMLMappingNodes 将 newMap 中的字段变更合并到 origMap，就地保留段间注释与行内注释。
func mergeYAMLMappingNodes(origMap, newMap *yaml.Node) {
	if origMap == nil || newMap == nil || origMap.Kind != yaml.MappingNode || newMap.Kind != yaml.MappingNode {
		return
	}
	if len(newMap.Content) > 0 && origMap.Style&yaml.FlowStyle != 0 {
		origMap.Style &^= yaml.FlowStyle
	}
	origIndex := make(map[string]int, len(origMap.Content)/2)
	for i := 0; i+1 < len(origMap.Content); i += 2 {
		origIndex[origMap.Content[i].Value] = i
	}

	for i := 0; i+1 < len(newMap.Content); i += 2 {
		nk := newMap.Content[i]
		nv := newMap.Content[i+1]
		idx, ok := origIndex[nk.Value]
		if !ok {
			origIndex[nk.Value] = len(origMap.Content)
			origMap.Content = append(origMap.Content, cloneYAMLNode(nk), cloneYAMLNode(nv))
			continue
		}
		ov := origMap.Content[idx+1]
		mergeYAMLValueNode(ov, nv)
	}
}

func mergeYAMLValueNode(ov, nv *yaml.Node) {
	if ov == nil || nv == nil {
		return
	}
	switch {
	case ov.Kind == yaml.MappingNode && nv.Kind == yaml.MappingNode:
		mergeYAMLMappingNodes(ov, nv)
	case ov.Kind == yaml.SequenceNode && nv.Kind == yaml.SequenceNode:
		mergeYAMLSequenceNodes(ov, nv)
	case ov.Kind == yaml.ScalarNode && nv.Kind == yaml.ScalarNode:
		if ov.Tag != nv.Tag || ov.Value != nv.Value {
			ov.Tag = nv.Tag
			ov.Value = nv.Value
			ov.Style = nv.Style
		}
	default:
		head, line, foot := ov.HeadComment, ov.LineComment, ov.FootComment
		*ov = *cloneYAMLNode(nv)
		if ov.HeadComment == "" {
			ov.HeadComment = head
		}
		if ov.LineComment == "" {
			ov.LineComment = line
		}
		if ov.FootComment == "" {
			ov.FootComment = foot
		}
	}
}

func mergeYAMLSequenceNodes(origSeq, newSeq *yaml.Node) {
	if origSeq == nil || newSeq == nil {
		return
	}
	if len(newSeq.Content) > 0 && origSeq.Style&yaml.FlowStyle != 0 {
		origSeq.Style &^= yaml.FlowStyle
	}

	if idKey, ok := detectSequenceIdentityKey(newSeq); ok {
		origByID := make(map[string]*yaml.Node, len(origSeq.Content))
		for _, elem := range origSeq.Content {
			if elem.Kind == yaml.MappingNode {
				if idVal, hasID := mappingScalarValue(elem, idKey); hasID {
					origByID[idVal] = elem
				}
			}
		}
		merged := make([]*yaml.Node, 0, len(newSeq.Content))
		for _, ne := range newSeq.Content {
			if idVal, hasID := mappingScalarValue(ne, idKey); hasID {
				if oe, found := origByID[idVal]; found {
					cloned := cloneYAMLNode(oe)
					mergeYAMLMappingNodes(cloned, ne)
					merged = append(merged, cloned)
					continue
				}
			}
			merged = append(merged, cloneYAMLNode(ne))
		}
		origSeq.Content = merged
		return
	}

	origScalars := make(map[string]*yaml.Node, len(origSeq.Content))
	for _, elem := range origSeq.Content {
		if elem.Kind == yaml.ScalarNode {
			origScalars[elem.Value] = elem
		}
	}
	merged := make([]*yaml.Node, 0, len(newSeq.Content))
	for _, ne := range newSeq.Content {
		if ne.Kind == yaml.ScalarNode {
			if oe, found := origScalars[ne.Value]; found {
				merged = append(merged, cloneYAMLNode(oe))
				continue
			}
		}
		merged = append(merged, cloneYAMLNode(ne))
	}
	origSeq.Content = merged
}

func detectSequenceIdentityKey(seq *yaml.Node) (string, bool) {
	if seq == nil || len(seq.Content) == 0 {
		return "", false
	}
	for _, candidateKey := range []string{"name", "uri_prefix"} {
		allMatch := true
		for _, elem := range seq.Content {
			if elem.Kind != yaml.MappingNode {
				allMatch = false
				break
			}
			if _, ok := mappingScalarValue(elem, candidateKey); !ok {
				allMatch = false
				break
			}
		}
		if allMatch {
			return candidateKey, true
		}
	}
	return "", false
}

func mappingScalarValue(m *yaml.Node, key string) (string, bool) {
	if m == nil || m.Kind != yaml.MappingNode {
		return "", false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key && m.Content[i+1].Kind == yaml.ScalarNode {
			return m.Content[i+1].Value, true
		}
	}
	return "", false
}

func cloneYAMLNode(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	cp := *n
	if len(n.Content) > 0 {
		cp.Content = make([]*yaml.Node, len(n.Content))
		for i, child := range n.Content {
			cp.Content[i] = cloneYAMLNode(child)
		}
	}
	return &cp
}

func (d *Daemon) handleAuditQuery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st := d.getStore()
	if st == nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": "audit store unavailable",
		})
		return
	}

	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "json"
	}
	switch format {
	case "json", "jsonl", "csv":
	default:
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": fmt.Sprintf("invalid format %q: must be json, jsonl, or csv", format),
		})
		return
	}

	var filter store.AuditQueryFilter
	hasLimit := false
	hasFilterOrPaging := false

	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "invalid limit query parameter",
			})
			return
		}
		if parsed > 1000 {
			parsed = 1000
		}
		filter.Limit = parsed
		hasLimit = true
		hasFilterOrPaging = true
	} else if format == "json" {
		filter.Limit = 50
	}

	if rawOffset := strings.TrimSpace(q.Get("offset")); rawOffset != "" {
		parsed, err := strconv.Atoi(rawOffset)
		if err != nil || parsed < 0 {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "invalid offset query parameter",
			})
			return
		}
		filter.Offset = parsed
		hasFilterOrPaging = true
	}

	if rawAfter := strings.TrimSpace(q.Get("after_seq")); rawAfter != "" {
		parsed, err := strconv.ParseInt(rawAfter, 10, 64)
		if err != nil || parsed < 0 {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "invalid after_seq query parameter",
			})
			return
		}
		filter.AfterSeq = parsed
		hasFilterOrPaging = true
	}

	if rawBefore := strings.TrimSpace(q.Get("before_seq")); rawBefore != "" {
		parsed, err := strconv.ParseInt(rawBefore, 10, 64)
		if err != nil || parsed < 0 {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "invalid before_seq query parameter",
			})
			return
		}
		filter.BeforeSeq = parsed
		hasFilterOrPaging = true
	}

	if sid := strings.TrimSpace(q.Get("server_id")); sid != "" {
		filter.ServerID = sid
		hasFilterOrPaging = true
	}
	if sessID := strings.TrimSpace(q.Get("session_id")); sessID != "" {
		filter.SessionID = sessID
		hasFilterOrPaging = true
	}
	if dec := strings.TrimSpace(q.Get("decision")); dec != "" {
		filter.Decision = dec
		hasFilterOrPaging = true
	}
	if risk := strings.TrimSpace(q.Get("risk_level")); risk != "" {
		filter.RiskLevel = risk
		hasFilterOrPaging = true
	}
	if since := strings.TrimSpace(q.Get("since")); since != "" {
		filter.SinceUTC = since
		hasFilterOrPaging = true
	}
	if until := strings.TrimSpace(q.Get("until")); until != "" {
		filter.UntilUTC = until
		hasFilterOrPaging = true
	}

	switch format {
	case "csv":
		var buf bytes.Buffer
		if err := store.ExportAuditCSV(r.Context(), st, &buf, filter); err != nil {
			writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
				"error": fmt.Sprintf("export audit csv: %v", err),
			})
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="wardcage-audit.csv"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())

	case "jsonl":
		if !hasFilterOrPaging {
			var buf bytes.Buffer
			if _, err := store.ExportAuditJSONL(r.Context(), st, &buf); err != nil {
				writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
					"error": fmt.Sprintf("export audit jsonl: %v", err),
				})
				return
			}
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set("Content-Disposition", `attachment; filename="wardcage-audit.jsonl"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(buf.Bytes())
			return
		}

		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if hasLimit {
			res, err := store.QueryAudit(r.Context(), st, filter)
			if err != nil {
				writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
					"error": fmt.Sprintf("query audit jsonl: %v", err),
				})
				return
			}
			for _, rec := range res.Records {
				if err := enc.Encode(&rec); err != nil {
					writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
						"error": fmt.Sprintf("encode audit jsonl: %v", err),
					})
					return
				}
			}
		} else {
			curOffset := filter.Offset
			for {
				pageFilter := filter
				pageFilter.Limit = 500
				pageFilter.Offset = curOffset
				res, err := store.QueryAudit(r.Context(), st, pageFilter)
				if err != nil {
					writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
						"error": fmt.Sprintf("query audit jsonl: %v", err),
					})
					return
				}
				for _, rec := range res.Records {
					if err := enc.Encode(&rec); err != nil {
						writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
							"error": fmt.Sprintf("encode audit jsonl: %v", err),
						})
						return
					}
				}
				if !res.HasMore || len(res.Records) == 0 {
					break
				}
				curOffset += len(res.Records)
			}
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", `attachment; filename="wardcage-audit.jsonl"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())

	default:
		res, err := store.QueryAudit(r.Context(), st, filter)
		if err != nil {
			writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
				"error": fmt.Sprintf("query audit: %v", err),
			})
			return
		}
		writeJSONResponse(w, http.StatusOK, res)
	}
}

func (d *Daemon) handleAuditRotate(w http.ResponseWriter, r *http.Request) {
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

	var req struct {
		KeepRows int `json:"keep_rows"`
	}
	if trimmedBody := bytes.TrimSpace(rawBody); len(trimmedBody) > 0 {
		if trimmedBody[0] != '{' {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": "invalid json object body",
			})
			return
		}
		if err := protocol.ValidateJSON(trimmedBody, protocol.DefaultMaxJSONDepth); err != nil {
			writeJSONResponse(w, http.StatusBadRequest, map[string]any{
				"error": err.Error(),
			})
			return
		}
		dec := json.NewDecoder(bytes.NewReader(trimmedBody))
		dec.DisallowUnknownFields()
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
	}
	if req.KeepRows < 0 {
		writeJSONResponse(w, http.StatusBadRequest, map[string]any{
			"error": "keep_rows must be >= 0",
		})
		return
	}

	aw := d.getAuditWriter()
	if aw == nil {
		writeJSONResponse(w, http.StatusServiceUnavailable, map[string]any{
			"error": "audit writer unavailable",
		})
		return
	}

	seg, err := aw.Rotate(r.Context(), req.KeepRows)
	if err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, map[string]any{
			"error": fmt.Sprintf("rotate audit ledger: %v", err),
		})
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"rotated": seg != nil,
		"segment": seg,
	})
}

type topActiveTree struct {
	PID       int    `json:"pid"`
	PGID      int    `json:"pgid"`
	ServerID  string `json:"server_id"`
	SessionID string `json:"session_id"`
	UptimeSec int64  `json:"uptime_sec"`
}

func (d *Daemon) handleTop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	now := time.Now()
	d.mu.Lock()
	startedAt := d.startedAt
	version := d.version
	trees := make([]topActiveTree, 0, len(d.trees))
	for _, tr := range d.trees {
		var treeUptime int64
		if !tr.RegisteredAt.IsZero() {
			treeUptime = int64(now.Sub(tr.RegisteredAt).Seconds())
			if treeUptime < 0 {
				treeUptime = 0
			}
		}
		trees = append(trees, topActiveTree{
			PID:       tr.PID,
			PGID:      tr.PGID,
			ServerID:  tr.ServerID,
			SessionID: tr.SessionID,
			UptimeSec: treeUptime,
		})
	}
	d.mu.Unlock()

	slices.SortFunc(trees, func(a, b topActiveTree) int {
		if a.PID < b.PID {
			return -1
		}
		if a.PID > b.PID {
			return 1
		}
		return 0
	})

	var uptimeSec int64
	if !startedAt.IsZero() {
		uptimeSec = int64(now.Sub(startedAt).Seconds())
		if uptimeSec < 0 {
			uptimeSec = 0
		}
	}

	var pendingHITLCount int
	if d.hitl != nil {
		pendingHITLCount = len(d.hitl.PendingCards())
	}

	var activeTaintedSessions int
	if d.taint != nil {
		activeTaintedSessions = d.taint.ActiveTaintedCount(now.UnixMilli())
	}

	requestsByDecision := make(map[string]uint64)
	var requestsTotal uint64
	var taintBlocksTotal uint64
	var classifierTimeoutsTotal uint64
	if m := d.Metrics(); m != nil {
		snap := m.Snapshot()
		for k, count := range snap.Requests {
			requestsTotal += count
			requestsByDecision[k.Decision] += count
		}
		taintBlocksTotal = snap.TaintBlocks
		classifierTimeoutsTotal = snap.ClassifierTimeouts
	}

	writeJSONResponse(w, http.StatusOK, map[string]any{
		"daemon_pid":                os.Getpid(),
		"version":                   version,
		"uptime_sec":                uptimeSec,
		"killed":                    d.IsKilled(),
		"active_trees":              trees,
		"active_http_requests":      d.ActiveHTTPRequests(),
		"pending_hitl_count":        pendingHITLCount,
		"requests_total":            requestsTotal,
		"requests_by_decision":      requestsByDecision,
		"taint_blocks_total":        taintBlocksTotal,
		"classifier_timeouts_total": classifierTimeoutsTotal,
		"active_tainted_sessions":   activeTaintedSessions,
	})
}
