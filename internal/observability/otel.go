package observability

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultRingBufferBytes is the default 4 MiB ring buffer capacity.
	DefaultRingBufferBytes = 4 * 1024 * 1024
	// MaxRingBufferBytes is the hard 8 MiB upper cap for the OTLP ring buffer.
	MaxRingBufferBytes = 8 * 1024 * 1024

	defaultFlushInterval = 100 * time.Millisecond
	defaultMaxBatchSize  = 64
	defaultHTTPTimeout   = 1 * time.Second
	initialBackoff       = 50 * time.Millisecond
	maxBackoff           = 1 * time.Second
	spanBaseBytes        = 256
)

var fallbackIDCounter atomic.Uint64

// NewTraceID returns a 32-character lowercase W3C TraceID generated with CSPRNG.
func NewTraceID() string {
	var b [16]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			v1 := fallbackIDCounter.Add(1)
			v2 := uint64(time.Now().UnixNano())
			for i := 0; i < 8; i++ {
				b[i] = byte(v1 >> (56 - i*8))
				b[8+i] = byte(v2 >> (56 - i*8))
			}
		}
		if !isAllZeroBytes(b[:]) {
			return hex.EncodeToString(b[:])
		}
	}
}

// NewSpanID returns a 16-character lowercase W3C SpanID generated with CSPRNG.
func NewSpanID() string {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			v := fallbackIDCounter.Add(1) ^ uint64(time.Now().UnixNano())
			for i := 0; i < 8; i++ {
				b[i] = byte(v >> (56 - i*8))
			}
		}
		if !isAllZeroBytes(b[:]) {
			return hex.EncodeToString(b[:])
		}
	}
}

// NormalizeTraceAndSpan validates 32-char lowercase hex traceID and 16-char lowercase hex spanID,
// generating fresh CSPRNG IDs for any missing, malformed, or all-zero input.
func NormalizeTraceAndSpan(traceID, spanID string) (string, string) {
	if !isValidLowerHexID(traceID, 32) {
		traceID = NewTraceID()
	}
	if !isValidLowerHexID(spanID, 16) {
		spanID = NewSpanID()
	}
	return traceID, spanID
}

func isAllZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func isValidLowerHexID(s string, expectedLen int) bool {
	if len(s) != expectedLen {
		return false
	}
	nonZero := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			if c != '0' {
				nonZero = true
			}
			continue
		}
		return false
	}
	return nonZero
}

// OtelSpan represents a single MCP-Guard GenAI telemetry span.
type OtelSpan struct {
	TraceID           string
	SpanID            string
	ParentSpanID      string
	Name              string
	StartTimeUnixNano int64
	EndTimeUnixNano   int64
	OperationName     string  // gen_ai.operation.name
	ToolName          string  // gen_ai.tool.name
	ToolCallID        string  // gen_ai.tool.call.id
	Decision          string  // mcp.guard.decision
	TaintFlags        uint32  // mcp.guard.taint_flags
	OverheadMs        float64 // mcp.guard.overhead_ms
	ClassifierTimeout bool    // mcp.guard.classifier_timeout
	ErrorCode         int     // mcp.guard.error_code
	ServerID          string  // mcp.guard.server_id
	SessionID         string  // mcp.guard.session_id
	EntryHash         string  // mcp.guard.audit_entry_hash (optional)
}

// OTLPOptions configures an OTLPExporter.
type OTLPOptions struct {
	Endpoint        string
	RingBufferBytes int // <= 0 -> 4 MiB; > 8 MiB -> clamped to 8 MiB
	Metrics         *Metrics
	HTTPClient      *http.Client // optional override
	FlushInterval   time.Duration
	MaxBatchSize    int
}

type queuedSpan struct {
	seq  uint64
	size int
	span OtelSpan
}

// OTLPExporter exports OTel GenAI spans over OTLP/HTTP JSON using a bounded fail-safe ring buffer.
type OTLPExporter struct {
	endpoint      string
	capBytes      int
	metrics       *Metrics
	httpClient    *http.Client
	flushInterval time.Duration
	maxBatchSize  int

	mu        sync.Mutex
	ring      []queuedSpan
	head      int
	count     int
	usedBytes int
	nextSeq   uint64
	closed    bool

	notifyCh   chan struct{}
	stopCh     chan struct{}
	doneCh     chan struct{}
	baseCtx    context.Context
	baseCancel context.CancelFunc
	closeOnce  sync.Once
}

// NewOTLPExporter creates an OTLPExporter and starts its background flush worker if Endpoint is non-empty.
func NewOTLPExporter(opts OTLPOptions) *OTLPExporter {
	capBytes := opts.RingBufferBytes
	if capBytes <= 0 {
		capBytes = DefaultRingBufferBytes
	} else if capBytes > MaxRingBufferBytes {
		capBytes = MaxRingBufferBytes
	}

	flushInterval := opts.FlushInterval
	if flushInterval <= 0 {
		flushInterval = defaultFlushInterval
	}

	maxBatch := opts.MaxBatchSize
	if maxBatch <= 0 {
		maxBatch = defaultMaxBatchSize
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: defaultHTTPTimeout,
		}
	}

	metrics := opts.Metrics
	if metrics == nil {
		metrics = NewMetrics()
	}

	var ring []queuedSpan
	if opts.Endpoint != "" {
		initCap := 64
		if maxPossible := capBytes/spanBaseBytes + 1; maxPossible < initCap {
			initCap = maxPossible
		}
		if initCap < 1 {
			initCap = 1
		}
		ring = make([]queuedSpan, initCap)
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	e := &OTLPExporter{
		endpoint:      opts.Endpoint,
		capBytes:      capBytes,
		metrics:       metrics,
		httpClient:    client,
		flushInterval: flushInterval,
		maxBatchSize:  maxBatch,
		ring:          ring,
		notifyCh:      make(chan struct{}, 1),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
		baseCtx:       baseCtx,
		baseCancel:    baseCancel,
	}

	if e.endpoint != "" {
		go e.run()
	} else {
		close(e.doneCh)
	}

	return e
}

// RingUsedBytes returns the current byte usage in the ring buffer.
func (e *OTLPExporter) RingUsedBytes() int {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	used := e.usedBytes
	e.mu.Unlock()
	return used
}

// RingCapBytes returns the configured bounded ring buffer capacity in bytes.
func (e *OTLPExporter) RingCapBytes() int {
	if e == nil {
		return 0
	}
	return e.capBytes
}

// Enqueue adds a span to the bounded ring buffer in O(1) non-blocking time.
// Returns false if the exporter is disabled, closed, or the single span exceeds RingCapBytes.
func (e *OTLPExporter) Enqueue(span OtelSpan) bool {
	if e == nil || e.endpoint == "" {
		return false
	}

	span.TraceID, span.SpanID = NormalizeTraceAndSpan(span.TraceID, span.SpanID)
	if span.Name == "" {
		span.Name = "mcp.guard.tool_call"
	}
	if span.EndTimeUnixNano < span.StartTimeUnixNano {
		span.EndTimeUnixNano = span.StartTimeUnixNano
	}

	size := estimateSpanBytes(span)

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return false
	}
	if size > e.capBytes {
		e.mu.Unlock()
		e.metrics.AddOtelDropped(1)
		return false
	}

	var evicted uint64
	for e.count > 0 && e.usedBytes+size > e.capBytes {
		e.popHeadLocked()
		evicted++
	}

	e.pushTailLocked(span, size)
	shouldNotify := e.count >= e.maxBatchSize
	e.mu.Unlock()

	if evicted > 0 {
		e.metrics.AddOtelDropped(evicted)
	}

	if shouldNotify {
		select {
		case e.notifyCh <- struct{}{}:
		default:
		}
	}
	return true
}

// Close signals the background worker to perform a bounded final flush honoring ctx.Done().
func (e *OTLPExporter) Close(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.closed = true
		e.mu.Unlock()
		close(e.stopCh)
	})

	if e.endpoint == "" {
		e.baseCancel()
		return nil
	}

	select {
	case <-e.doneCh:
		e.baseCancel()
		return nil
	case <-ctx.Done():
		e.baseCancel()
		// Allow worker a brief moment to unwind cleanly after context cancellation.
		select {
		case <-e.doneCh:
		case <-time.After(10 * time.Millisecond):
		}
		return ctx.Err()
	}
}

func (e *OTLPExporter) pushTailLocked(span OtelSpan, size int) {
	if e.count == len(e.ring) {
		newCap := len(e.ring) * 2
		if maxEntries := e.capBytes/spanBaseBytes + 1; newCap > maxEntries {
			newCap = maxEntries
		}
		if newCap <= len(e.ring) {
			newCap = len(e.ring) + 1
		}
		newRing := make([]queuedSpan, newCap)
		for i := 0; i < e.count; i++ {
			idx := (e.head + i) % len(e.ring)
			newRing[i] = e.ring[idx]
		}
		e.ring = newRing
		e.head = 0
	}

	e.nextSeq++
	tail := (e.head + e.count) % len(e.ring)
	e.ring[tail] = queuedSpan{
		seq:  e.nextSeq,
		size: size,
		span: span,
	}
	e.count++
	e.usedBytes += size
}

func (e *OTLPExporter) popHeadLocked() queuedSpan {
	item := e.ring[e.head]
	e.ring[e.head] = queuedSpan{}
	e.head = (e.head + 1) % len(e.ring)
	e.count--
	e.usedBytes -= item.size
	return item
}

func (e *OTLPExporter) peekBatch(max int) ([]queuedSpan, uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.count == 0 {
		return nil, 0
	}
	n := e.count
	if n > max {
		n = max
	}
	batch := make([]queuedSpan, n)
	for i := 0; i < n; i++ {
		idx := (e.head + i) % len(e.ring)
		batch[i] = e.ring[idx]
	}
	return batch, batch[n-1].seq
}

func (e *OTLPExporter) ackBatch(maxSeq uint64) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	var acked int
	for e.count > 0 && e.ring[e.head].seq <= maxSeq {
		e.popHeadLocked()
		acked++
	}
	return acked
}

func (e *OTLPExporter) run() {
	defer close(e.doneCh)

	ticker := time.NewTicker(e.flushInterval)
	defer ticker.Stop()

	var backoff time.Duration

	for {
		if backoff > 0 {
			timer := time.NewTimer(backoff)
			select {
			case <-e.stopCh:
				timer.Stop()
				e.finalFlush()
				return
			case <-timer.C:
			}
		} else {
			select {
			case <-e.stopCh:
				e.finalFlush()
				return
			case <-e.notifyCh:
			case <-ticker.C:
			}
		}

		for {
			if e.isStopping() {
				e.finalFlush()
				return
			}
			batch, maxSeq := e.peekBatch(e.maxBatchSize)
			if len(batch) == 0 {
				backoff = 0
				break
			}
			if err := e.sendBatch(batch); err != nil {
				e.metrics.IncOtelExportError()
				if backoff == 0 {
					backoff = initialBackoff
				} else {
					backoff *= 2
					if backoff > maxBackoff {
						backoff = maxBackoff
					}
				}
				break
			}
			e.ackBatch(maxSeq)
			e.metrics.AddOtelExported(uint64(len(batch)))
			backoff = 0
		}
	}
}

func (e *OTLPExporter) finalFlush() {
	for {
		if e.baseCtx.Err() != nil {
			return
		}
		batch, maxSeq := e.peekBatch(e.maxBatchSize)
		if len(batch) == 0 {
			return
		}
		if err := e.sendBatch(batch); err != nil {
			e.metrics.IncOtelExportError()
			return
		}
		e.ackBatch(maxSeq)
		e.metrics.AddOtelExported(uint64(len(batch)))
	}
}

func (e *OTLPExporter) isStopping() bool {
	select {
	case <-e.stopCh:
		return true
	default:
		return false
	}
}

func (e *OTLPExporter) sendBatch(batch []queuedSpan) error {
	payload := buildExportTraceRequest(batch)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(e.baseCtx, defaultHTTPTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("otlp http export failed with status " + strconv.Itoa(resp.StatusCode))
	}
	return nil
}

func estimateSpanBytes(s OtelSpan) int {
	return spanBaseBytes +
		len(s.TraceID) +
		len(s.SpanID) +
		len(s.ParentSpanID) +
		len(s.Name) +
		len(s.OperationName) +
		len(s.ToolName) +
		len(s.ToolCallID) +
		len(s.Decision) +
		len(s.ServerID) +
		len(s.SessionID) +
		len(s.EntryHash)
}

type otlpExportTraceServiceRequest struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes"`
}

type otlpScopeSpans struct {
	Scope otlpInstrumentationScope `json:"scope"`
	Spans []otlpSpan               `json:"spans"`
}

type otlpInstrumentationScope struct {
	Name string `json:"name"`
}

type otlpSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	ParentSpanID      string         `json:"parentSpanId,omitempty"`
	Name              string         `json:"name"`
	Kind              int            `json:"kind"`
	StartTimeUnixNano string         `json:"startTimeUnixNano"`
	EndTimeUnixNano   string         `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue `json:"attributes"`
	Status            otlpStatus     `json:"status"`
}

type otlpStatus struct {
	Code int `json:"code"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

type otlpAnyValue struct {
	StringValue *string  `json:"stringValue,omitempty"`
	BoolValue   *bool    `json:"boolValue,omitempty"`
	IntValue    *string  `json:"intValue,omitempty"`
	DoubleValue *float64 `json:"doubleValue,omitempty"`
}

func strAttr(key, val string) otlpKeyValue {
	return otlpKeyValue{
		Key:   key,
		Value: otlpAnyValue{StringValue: &val},
	}
}

func intAttr(key string, val int64) otlpKeyValue {
	s := strconv.FormatInt(val, 10)
	return otlpKeyValue{
		Key:   key,
		Value: otlpAnyValue{IntValue: &s},
	}
}

func floatAttr(key string, val float64) otlpKeyValue {
	return otlpKeyValue{
		Key:   key,
		Value: otlpAnyValue{DoubleValue: &val},
	}
}

func boolAttr(key string, val bool) otlpKeyValue {
	return otlpKeyValue{
		Key:   key,
		Value: otlpAnyValue{BoolValue: &val},
	}
}

func buildExportTraceRequest(batch []queuedSpan) otlpExportTraceServiceRequest {
	spans := make([]otlpSpan, 0, len(batch))
	for _, item := range batch {
		s := item.span
		attrs := make([]otlpKeyValue, 0, 11)
		attrs = append(attrs,
			strAttr("gen_ai.operation.name", s.OperationName),
			strAttr("gen_ai.tool.name", s.ToolName),
			strAttr("gen_ai.tool.call.id", s.ToolCallID),
			strAttr("mcp.guard.decision", s.Decision),
			intAttr("mcp.guard.taint_flags", int64(s.TaintFlags)),
			floatAttr("mcp.guard.overhead_ms", s.OverheadMs),
		)
		if s.ClassifierTimeout {
			attrs = append(attrs, boolAttr("mcp.guard.classifier_timeout", true))
		}
		attrs = append(attrs,
			intAttr("mcp.guard.error_code", int64(s.ErrorCode)),
			strAttr("mcp.guard.server_id", s.ServerID),
			strAttr("mcp.guard.session_id", s.SessionID),
		)
		if s.EntryHash != "" {
			attrs = append(attrs, strAttr("mcp.guard.audit_entry_hash", s.EntryHash))
		}

		statusCode := 1 // STATUS_CODE_OK
		if s.ErrorCode != 0 {
			statusCode = 2 // STATUS_CODE_ERROR
		}

		spans = append(spans, otlpSpan{
			TraceID:           s.TraceID,
			SpanID:            s.SpanID,
			ParentSpanID:      s.ParentSpanID,
			Name:              s.Name,
			Kind:              1, // SPAN_KIND_INTERNAL
			StartTimeUnixNano: strconv.FormatInt(s.StartTimeUnixNano, 10),
			EndTimeUnixNano:   strconv.FormatInt(s.EndTimeUnixNano, 10),
			Attributes:        attrs,
			Status:            otlpStatus{Code: statusCode},
		})
	}

	return otlpExportTraceServiceRequest{
		ResourceSpans: []otlpResourceSpans{
			{
				Resource: otlpResource{
					Attributes: []otlpKeyValue{
						strAttr("service.name", "mcp-guard"),
					},
				},
				ScopeSpans: []otlpScopeSpans{
					{
						Scope: otlpInstrumentationScope{
							Name: "github.com/yingzhongshuoqi/mcp-guard/internal/observability",
						},
						Spans: spans,
					},
				},
			},
		},
	}
}
