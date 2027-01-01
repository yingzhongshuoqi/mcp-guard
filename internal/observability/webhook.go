package observability

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

const (
	// AlertEventKillSwitch is emitted when the daemon kill switch is triggered.
	AlertEventKillSwitch = "KILL_SWITCH"
	// AlertEventDriftBlocked is emitted when tool rug-pull drift is blocked.
	AlertEventDriftBlocked = "DRIFT_BLOCKED"
	// AlertEventPoisonDetected is emitted when tool poisoning / output injection is detected.
	AlertEventPoisonDetected = "POISON_DETECTED"
	// AlertEventSecretLeak is emitted when an outbound secret leak attempt is intercepted.
	AlertEventSecretLeak = "SECRET_LEAK_ATTEMPT"
	// AlertEventHITLRequired is emitted when an operation requires human-in-the-loop approval.
	AlertEventHITLRequired = "HITL_REQUIRED"

	// DefaultWebhookQueueCap is the bounded default capacity of the async webhook queue.
	DefaultWebhookQueueCap = 256
	// DefaultWebhookTimeout is the default HTTP request timeout for webhook delivery.
	DefaultWebhookTimeout = 5 * time.Second

	maxWebhookRedirects = 3
)

// SecurityAlert represents a structured SIEM/webhook security notification payload.
type SecurityAlert struct {
	EventType    string `json:"event_type"`
	TimestampUTC string `json:"timestamp_utc"`
	Severity     string `json:"severity"`
	ServerID     string `json:"server_id,omitempty"`
	SessionID    string `json:"session_id,omitempty"`
	ToolName     string `json:"tool_name,omitempty"`
	Decision     string `json:"decision,omitempty"`
	ErrorCode    int    `json:"error_code,omitempty"`
	TraceID      string `json:"trace_id,omitempty"`
	SpanID       string `json:"span_id,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// AlertDispatcherOptions configures an async SIEM/webhook AlertDispatcher.
type AlertDispatcherOptions struct {
	Enabled      bool
	Endpoint     string
	Events       []string
	Headers      map[string]string
	Secret       string
	Timeout      time.Duration
	AllowPrivate bool
	TLS          *OTLPTLSConfig
	QueueCap     int // <= 0 -> DefaultWebhookQueueCap (256)
	Metrics      *Metrics
	HTTPClient   *http.Client          // optional override (primarily for tests)
	Resolver     protocol.HostResolver // optional DNS resolver override for SSRF redirect checks
}

// AlertDispatcher delivers security alerts asynchronously over HTTP/HTTPS with SSRF protection,
// bounded queueing, optional custom headers/TLS, and optional HMAC-SHA256 signing.
type AlertDispatcher struct {
	enabled       bool
	endpoint      string
	allowedEvents map[string]bool
	headers       map[string]string
	secret        string
	timeout       time.Duration
	allowPrivate  bool
	metrics       *Metrics
	httpClient    *http.Client

	mu     sync.RWMutex
	closed bool
	queue  chan SecurityAlert

	baseCtx    context.Context
	baseCancel context.CancelFunc
	doneCh     chan struct{}
	closeOnce  sync.Once
}

// NewAlertDispatcher validates options and starts a bounded async webhook dispatcher if enabled.
func NewAlertDispatcher(opts AlertDispatcherOptions) (*AlertDispatcher, error) {
	metrics := opts.Metrics
	if metrics == nil {
		metrics = NewMetrics()
	}

	if !opts.Enabled {
		doneCh := make(chan struct{})
		close(doneCh)
		baseCtx, baseCancel := context.WithCancel(context.Background())
		return &AlertDispatcher{
			enabled:    false,
			metrics:    metrics,
			baseCtx:    baseCtx,
			baseCancel: baseCancel,
			doneCh:     doneCh,
		}, nil
	}

	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" {
		return nil, errors.New("webhook alert endpoint must not be empty when enabled")
	}
	if _, err := protocol.ValidateSSRFURLStatic(endpoint, opts.AllowPrivate); err != nil {
		return nil, err
	}

	allowedEvents := make(map[string]bool, 4)
	if len(opts.Events) == 0 {
		allowedEvents[AlertEventKillSwitch] = true
		allowedEvents[AlertEventDriftBlocked] = true
		allowedEvents[AlertEventPoisonDetected] = true
		allowedEvents[AlertEventSecretLeak] = true
	} else {
		for _, ev := range opts.Events {
			trimmed := strings.TrimSpace(ev)
			if trimmed == "" {
				continue
			}
			if !isKnownAlertEvent(trimmed) {
				return nil, fmt.Errorf("unknown webhook alert event %q", trimmed)
			}
			allowedEvents[trimmed] = true
		}
		if len(allowedEvents) == 0 {
			return nil, errors.New("webhook alert events list must contain at least one valid event")
		}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultWebhookTimeout
	}

	client := opts.HTTPClient
	if client == nil {
		var err error
		client, err = newWebhookHTTPClient(opts.AllowPrivate, timeout, opts.TLS, opts.Resolver)
		if err != nil {
			return nil, err
		}
	}

	var headers map[string]string
	if len(opts.Headers) > 0 {
		headers = make(map[string]string, len(opts.Headers))
		for k, v := range opts.Headers {
			trimmedKey := strings.TrimSpace(k)
			if trimmedKey == "" {
				continue
			}
			headers[trimmedKey] = v
		}
	}

	queueCap := opts.QueueCap
	if queueCap <= 0 {
		queueCap = DefaultWebhookQueueCap
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	d := &AlertDispatcher{
		enabled:       true,
		endpoint:      endpoint,
		allowedEvents: allowedEvents,
		headers:       headers,
		secret:        opts.Secret,
		timeout:       timeout,
		allowPrivate:  opts.AllowPrivate,
		metrics:       metrics,
		httpClient:    client,
		queue:         make(chan SecurityAlert, queueCap),
		baseCtx:       baseCtx,
		baseCancel:    baseCancel,
		doneCh:        make(chan struct{}),
	}

	go d.worker()
	return d, nil
}

// QueueCap returns the configured bounded queue capacity (0 if disabled).
func (d *AlertDispatcher) QueueCap() int {
	if d == nil || !d.enabled {
		return 0
	}
	return cap(d.queue)
}

// Enqueue queues alert for asynchronous delivery in O(1) non-blocking time.
// Returns false if disabled, closed, not subscribed to alert.EventType, or queue full (incrementing dropped metric).
func (d *AlertDispatcher) Enqueue(alert SecurityAlert) bool {
	if d == nil || !d.enabled {
		return false
	}
	if !d.allowedEvents[alert.EventType] {
		return false
	}
	if alert.TimestampUTC == "" {
		alert.TimestampUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return false
	}
	select {
	case d.queue <- alert:
		d.mu.RUnlock()
		return true
	default:
		d.mu.RUnlock()
		d.metrics.RecordWebhookAlertDropped()
		return false
	}
}

// Close closes the queue and drains pending alerts until completion or ctx cancellation.
func (d *AlertDispatcher) Close(ctx context.Context) error {
	if d == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		if d.queue != nil {
			close(d.queue)
		}
		d.mu.Unlock()
	})

	if !d.enabled {
		d.baseCancel()
		return nil
	}

	select {
	case <-d.doneCh:
		d.baseCancel()
		return nil
	case <-ctx.Done():
		d.baseCancel()
		select {
		case <-d.doneCh:
		case <-time.After(10 * time.Millisecond):
		}
		return ctx.Err()
	}
}

func (d *AlertDispatcher) worker() {
	defer close(d.doneCh)
	for alert := range d.queue {
		if d.baseCtx.Err() != nil {
			return
		}
		d.sendAlert(alert)
	}
}

func (d *AlertDispatcher) sendAlert(alert SecurityAlert) {
	body, err := json.Marshal(alert)
	if err != nil {
		d.metrics.RecordWebhookAlertError()
		return
	}

	reqCtx, cancel := context.WithTimeout(d.baseCtx, d.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, d.endpoint, bytes.NewReader(body))
	if err != nil {
		d.metrics.RecordWebhookAlertError()
		return
	}

	for k, v := range d.headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	if d.secret != "" {
		mac := hmac.New(sha256.New, []byte(d.secret))
		_, _ = mac.Write(body)
		req.Header.Set("X-WardCage-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		d.metrics.RecordWebhookAlertError()
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		d.metrics.RecordWebhookAlertError()
		return
	}
	d.metrics.RecordWebhookAlertSent()
}

func newWebhookHTTPClient(allowPrivate bool, timeout time.Duration, tlsCfgOpts *OTLPTLSConfig, resolver protocol.HostResolver) (*http.Client, error) {
	tlsCfg, err := BuildTLSConfig(tlsCfgOpts)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	if !allowPrivate {
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			host, _, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				host = address
			}
			ip, parseErr := netip.ParseAddr(host)
			if parseErr != nil {
				return &protocol.SSRFBlockedError{
					Target: address,
					Reason: "invalid resolved target IP",
				}
			}
			if protocol.IsBlockedSSRFIP(ip) {
				return &protocol.SSRFBlockedError{
					Target: address,
					Reason: fmt.Sprintf("resolved ip %s is in a blocked range", ip.Unmap()),
				}
			}
			return nil
		}
	}

	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxWebhookRedirects {
				return &protocol.SSRFBlockedError{
					Target: req.URL.String(),
					Reason: fmt.Sprintf("http redirects exceeded max (%d)", maxWebhookRedirects),
				}
			}
			if !allowPrivate {
				if strings.EqualFold(req.URL.Scheme, "http") {
					for _, prev := range via {
						if prev != nil && prev.URL != nil && strings.EqualFold(prev.URL.Scheme, "https") {
							return &protocol.SSRFBlockedError{
								Target: req.URL.String(),
								Reason: "http redirect downgrade from https to http is forbidden",
							}
						}
					}
				}
				if _, err := protocol.ValidateSSRFURL(req.Context(), req.URL.String(), false, resolver); err != nil {
					return err
				}
			} else {
				if _, err := protocol.ValidateSSRFURLStatic(req.URL.String(), true); err != nil {
					return err
				}
			}

			if len(via) > 0 && via[0] != nil && via[0].URL != nil &&
				!strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
				req.Header.Del("X-WardCage-Signature-256")
			}
			return nil
		},
	}, nil
}

func isKnownAlertEvent(ev string) bool {
	switch ev {
	case AlertEventKillSwitch, AlertEventDriftBlocked, AlertEventPoisonDetected, AlertEventSecretLeak, AlertEventHITLRequired:
		return true
	default:
		return false
	}
}
