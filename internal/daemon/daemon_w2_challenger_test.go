package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/mcp-guard/internal/ipc"
	"github.com/yingzhongshuoqi/mcp-guard/internal/scanner"
)

func TestDaemonW2Challenger_PinsAntiCSRFAndXSSSafety(t *testing.T) {
	stateDir := t.TempDir()
	d := startTestDaemon(t, Options{StateDir: stateDir})
	token := extractTokenFromLaunchURL(t, d.LaunchURL())
	baseURL := d.BaseURL()
	_, port, _ := net.SplitHostPort(d.HTTPAddr())
	validOrigin := "http://127.0.0.1:" + port

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Seed a DRIFT_BLOCKED pin whose diff contains raw HTML/script payload and Bidi runes.
	ps := d.PinStore()
	snap1 := `{"name":"tool_xss","description":"safe"}`
	snap2 := `{"name":"tool_xss","description":"<img src=x onerror=alert(1)>\u202e"}`
	if _, err := ps.VerifyBatch(ctx, "srv-xss", true, []scanner.PinVerifyInput{
		{ToolName: "tool_xss", PinHash: "h1", SchemaSnapshot: snap1},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.VerifyBatch(ctx, "srv-xss", false, []scanner.PinVerifyInput{
		{ToolName: "tool_xss", PinHash: "h2", SchemaSnapshot: snap2},
	}); err != nil {
		t.Fatal(err)
	}

	httpClient := &http.Client{Timeout: 3 * time.Second}

	// 1. GET /api/v1/pins security boundaries (?token=, missing Bearer, bad Origin, bad Host).
	secCases := []struct {
		name    string
		method  string
		url     string
		host    string
		headers map[string]string
		body    string
		want    int
	}{
		{"pins_query_token", http.MethodGet, baseURL + "/api/v1/pins?token=" + token, "", map[string]string{"Authorization": "Bearer " + token}, "", http.StatusUnauthorized},
		{"pins_missing_auth", http.MethodGet, baseURL + "/api/v1/pins", "", nil, "", http.StatusUnauthorized},
		{"pins_bad_origin", http.MethodGet, baseURL + "/api/v1/pins", "", map[string]string{"Authorization": "Bearer " + token, "Origin": "https://evil.example"}, "", http.StatusForbidden},
		{"pins_bad_host", http.MethodGet, baseURL + "/api/v1/pins", "evil.example:" + port, map[string]string{"Authorization": "Bearer " + token}, "", http.StatusForbidden},
		{"trust_wrong_ct", http.MethodPost, baseURL + "/api/v1/pins/srv-xss/tool_xss/trust", "", map[string]string{"Authorization": "Bearer " + token, "Origin": validOrigin, "Content-Type": "text/plain"}, `{"force":true}`, http.StatusUnsupportedMediaType},
		{"trust_no_force_conflict", http.MethodPost, baseURL + "/api/v1/pins/srv-xss/tool_xss/trust", "", map[string]string{"Authorization": "Bearer " + token, "Origin": validOrigin, "Content-Type": "application/json"}, `{"force":false}`, http.StatusConflict},
		{"trust_trailing_json", http.MethodPost, baseURL + "/api/v1/pins/srv-xss/tool_xss/trust", "", map[string]string{"Authorization": "Bearer " + token, "Origin": validOrigin, "Content-Type": "application/json"}, `{"force":true}{"x":1}`, http.StatusBadRequest},
	}
	for _, tc := range secCases {
		req, err := http.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		if tc.host != "" {
			req.Host = tc.host
		}
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		rb, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("%s: status=%d want=%d body=%s", tc.name, resp.StatusCode, tc.want, string(rb))
		}
	}

	// 2. Verify GET /api/v1/pins returns escaped Bidi in diff_summary and preserves raw HTML payload safely as JSON string
	// (which index.html renders strictly via textContent, never innerHTML).
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/pins?server_id=srv-xss", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/pins: %d %s", resp.StatusCode, string(body))
	}
	var parsed struct {
		Pins []ipc.PinRecord `json:"pins"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || len(parsed.Pins) != 1 {
		t.Fatalf("unmarshal pins: %v (%s)", err, string(body))
	}
	joined := strings.Join(parsed.Pins[0].DiffSummary, "\n")
	if strings.ContainsRune(joined, '\u202e') || !strings.Contains(joined, `\u202E`) {
		t.Fatalf("expected Bidi rune escaped in diff_summary, got %q", joined)
	}
}
