package daemon

import (
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"mime"
	"net"
	"net/http"
	"strings"

	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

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

	switch r.URL.Path {
	case "/api/v1/health":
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

	case "/api/v1/kill":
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

	default:
		http.NotFound(w, r)
	}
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
