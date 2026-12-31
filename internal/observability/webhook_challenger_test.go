package observability

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type challengerStaticResolver struct {
	addrs map[string][]netip.Addr
}

func (r challengerStaticResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	if ips, ok := r.addrs[strings.ToLower(strings.TrimSpace(host))]; ok {
		return ips, nil
	}
	return nil, errors.New("host not found")
}

func TestAlertDispatcher_RealCheckRedirectBlocksLoopbackAndPrivate302(t *testing.T) {
	var localHits atomic.Int32
	localTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer localTarget.Close()

	resolver := challengerStaticResolver{
		addrs: map[string][]netip.Addr{
			"public.example": {netip.MustParseAddr("93.184.216.34")},
			"priv.example":   {netip.MustParseAddr("10.0.0.5")},
		},
	}

	for _, redirTarget := range []string{
		localTarget.URL + "/internal",
		"http://127.0.0.1/secret",
		"http://[::1]/secret",
		"http://169.254.169.254/latest/meta-data",
		"http://priv.example/internal",
	} {
		// Construct the production SSRF-hardened client from newWebhookHTTPClient,
		// keeping its REAL CheckRedirect intact while simulating the initial public.example 302 response.
		client, err := newWebhookHTTPClient(false, time.Second, nil, resolver)
		if err != nil {
			t.Fatalf("newWebhookHTTPClient: %v", err)
		}
		client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Hostname() == "public.example" {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{redirTarget}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    req,
				}, nil
			}
			t.Fatalf("redirect target %q bypassed CheckRedirect and reached Transport!", req.URL.String())
			return nil, errors.New("unexpected transport call")
		})

		m := NewMetrics()
		disp, err := NewAlertDispatcher(AlertDispatcherOptions{
			Enabled:      true,
			Endpoint:     "http://public.example/webhook",
			AllowPrivate: false,
			Metrics:      m,
			HTTPClient:   client,
			Resolver:     resolver,
		})
		if err != nil {
			t.Fatalf("NewAlertDispatcher(%s): %v", redirTarget, err)
		}
		if !disp.Enqueue(SecurityAlert{EventType: AlertEventKillSwitch, Severity: "CRITICAL"}) {
			t.Fatalf("Enqueue(%s) returned false", redirTarget)
		}
		if err := disp.Close(context.Background()); err != nil {
			t.Fatalf("Close(%s): %v", redirTarget, err)
		}
		if m.Snapshot().WebhookAlertsErrors != 1 || m.Snapshot().WebhookAlertsSent != 0 {
			t.Fatalf("target %q: expected 1 error & 0 sent, got %+v", redirTarget, m.Snapshot())
		}
	}

	if localHits.Load() != 0 {
		t.Fatalf("local target hit %d times via redirect bypass", localHits.Load())
	}
}
