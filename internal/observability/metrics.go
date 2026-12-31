package observability

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// PrometheusContentType is the HTTP Content-Type header for Prometheus text exposition format 0.0.4.
const PrometheusContentType = "text/plain; version=0.0.4; charset=utf-8"

// RequestMetricKey identifies a labeled wardcage_requests_total counter series.
type RequestMetricKey struct {
	Decision  string
	RiskLevel string
}

// AuditWriteMetricKey identifies a labeled wardcage_audit_writes_total counter series.
type AuditWriteMetricKey struct {
	Mode   string
	Status string
}

// MetricsSnapshot is a point-in-time copy of all observability counters.
type MetricsSnapshot struct {
	Requests             map[RequestMetricKey]uint64
	AuditWrites          map[AuditWriteMetricKey]uint64
	OtelExportedSpans    uint64
	OtelDroppedSpans     uint64
	OtelExportErrors     uint64
	TaintBlocks          uint64
	ClassifierTimeouts   uint64
	WebhookAlertsSent    uint64
	WebhookAlertsDropped uint64
	WebhookAlertsErrors  uint64
}

// Metrics is a pure-Go thread-safe Prometheus counter registry.
type Metrics struct {
	mu          sync.RWMutex
	requests    map[RequestMetricKey]uint64
	auditWrites map[AuditWriteMetricKey]uint64

	otelExportedSpans    atomic.Uint64
	otelDroppedSpans     atomic.Uint64
	otelExportErrors     atomic.Uint64
	taintBlocks          atomic.Uint64
	classifierTimeouts   atomic.Uint64
	webhookAlertsSent    atomic.Uint64
	webhookAlertsDropped atomic.Uint64
	webhookAlertsErrors  atomic.Uint64
}

// NewMetrics creates an initialized Metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{
		requests:    make(map[RequestMetricKey]uint64),
		auditWrites: make(map[AuditWriteMetricKey]uint64),
	}
}

// IncRequest increments wardcage_requests_total for the given decision and risk_level.
func (m *Metrics) IncRequest(decision, riskLevel string) {
	if m == nil {
		return
	}
	key := RequestMetricKey{
		Decision:  decision,
		RiskLevel: riskLevel,
	}
	m.mu.Lock()
	m.requests[key]++
	m.mu.Unlock()
}

// IncAuditWrite increments wardcage_audit_writes_total for the given mode ("sync"|"async") and status ("ok"|"error").
func (m *Metrics) IncAuditWrite(mode, status string) {
	if m == nil {
		return
	}
	key := AuditWriteMetricKey{
		Mode:   mode,
		Status: status,
	}
	m.mu.Lock()
	m.auditWrites[key]++
	m.mu.Unlock()
}

// AddOtelExported adds n to wardcage_otel_exported_spans_total.
func (m *Metrics) AddOtelExported(n uint64) {
	if m == nil || n == 0 {
		return
	}
	m.otelExportedSpans.Add(n)
}

// AddOtelDropped adds n to wardcage_otel_dropped_spans_total.
func (m *Metrics) AddOtelDropped(n uint64) {
	if m == nil || n == 0 {
		return
	}
	m.otelDroppedSpans.Add(n)
}

// IncOtelExportError increments wardcage_otel_export_errors_total.
func (m *Metrics) IncOtelExportError() {
	if m == nil {
		return
	}
	m.otelExportErrors.Add(1)
}

// IncTaintBlock increments wardcage_taint_blocks_total.
func (m *Metrics) IncTaintBlock() {
	if m == nil {
		return
	}
	m.taintBlocks.Add(1)
}

// IncClassifierTimeout increments wardcage_classifier_timeouts_total.
func (m *Metrics) IncClassifierTimeout() {
	if m == nil {
		return
	}
	m.classifierTimeouts.Add(1)
}

// RecordWebhookAlertSent increments wardcage_webhook_alerts_sent_total.
func (m *Metrics) RecordWebhookAlertSent() {
	if m == nil {
		return
	}
	m.webhookAlertsSent.Add(1)
}

// RecordWebhookAlertDropped increments wardcage_webhook_alerts_dropped_total.
func (m *Metrics) RecordWebhookAlertDropped() {
	if m == nil {
		return
	}
	m.webhookAlertsDropped.Add(1)
}

// RecordWebhookAlertError increments wardcage_webhook_alerts_errors_total.
func (m *Metrics) RecordWebhookAlertError() {
	if m == nil {
		return
	}
	m.webhookAlertsErrors.Add(1)
}

// Snapshot returns a consistent copy of all counters.
func (m *Metrics) Snapshot() MetricsSnapshot {
	if m == nil {
		return MetricsSnapshot{
			Requests:    make(map[RequestMetricKey]uint64),
			AuditWrites: make(map[AuditWriteMetricKey]uint64),
		}
	}

	m.mu.RLock()
	reqs := make(map[RequestMetricKey]uint64, len(m.requests))
	for k, v := range m.requests {
		reqs[k] = v
	}
	audits := make(map[AuditWriteMetricKey]uint64, len(m.auditWrites))
	for k, v := range m.auditWrites {
		audits[k] = v
	}
	m.mu.RUnlock()

	return MetricsSnapshot{
		Requests:             reqs,
		AuditWrites:          audits,
		OtelExportedSpans:    m.otelExportedSpans.Load(),
		OtelDroppedSpans:     m.otelDroppedSpans.Load(),
		OtelExportErrors:     m.otelExportErrors.Load(),
		TaintBlocks:          m.taintBlocks.Load(),
		ClassifierTimeouts:   m.classifierTimeouts.Load(),
		WebhookAlertsSent:    m.webhookAlertsSent.Load(),
		WebhookAlertsDropped: m.webhookAlertsDropped.Load(),
		WebhookAlertsErrors:  m.webhookAlertsErrors.Load(),
	}
}

// RenderPrometheus renders all metrics in Prometheus text exposition format 0.0.4.
func (m *Metrics) RenderPrometheus() string {
	snap := m.Snapshot()
	var b strings.Builder

	// 1. wardcage_requests_total
	b.WriteString("# HELP wardcage_requests_total Total MCP requests evaluated by WardCage.\n")
	b.WriteString("# TYPE wardcage_requests_total counter\n")
	reqKeys := make([]RequestMetricKey, 0, len(snap.Requests))
	for k := range snap.Requests {
		reqKeys = append(reqKeys, k)
	}
	sort.Slice(reqKeys, func(i, j int) bool {
		if reqKeys[i].Decision != reqKeys[j].Decision {
			return reqKeys[i].Decision < reqKeys[j].Decision
		}
		return reqKeys[i].RiskLevel < reqKeys[j].RiskLevel
	})
	for _, k := range reqKeys {
		b.WriteString(`wardcage_requests_total{decision="`)
		b.WriteString(escapePromLabelValue(k.Decision))
		b.WriteString(`",risk_level="`)
		b.WriteString(escapePromLabelValue(k.RiskLevel))
		b.WriteString(`"} `)
		b.WriteString(strconv.FormatUint(snap.Requests[k], 10))
		b.WriteByte('\n')
	}

	// 2. wardcage_audit_writes_total
	b.WriteString("# HELP wardcage_audit_writes_total Total SQLite audit ledger write operations.\n")
	b.WriteString("# TYPE wardcage_audit_writes_total counter\n")
	auditKeys := make([]AuditWriteMetricKey, 0, len(snap.AuditWrites))
	for k := range snap.AuditWrites {
		auditKeys = append(auditKeys, k)
	}
	sort.Slice(auditKeys, func(i, j int) bool {
		if auditKeys[i].Mode != auditKeys[j].Mode {
			return auditKeys[i].Mode < auditKeys[j].Mode
		}
		return auditKeys[i].Status < auditKeys[j].Status
	})
	for _, k := range auditKeys {
		b.WriteString(`wardcage_audit_writes_total{mode="`)
		b.WriteString(escapePromLabelValue(k.Mode))
		b.WriteString(`",status="`)
		b.WriteString(escapePromLabelValue(k.Status))
		b.WriteString(`"} `)
		b.WriteString(strconv.FormatUint(snap.AuditWrites[k], 10))
		b.WriteByte('\n')
	}

	// 3. wardcage_otel_exported_spans_total
	writeScalarCounter(&b, "wardcage_otel_exported_spans_total",
		"Total OTLP spans successfully exported.", snap.OtelExportedSpans)

	// 4. wardcage_otel_dropped_spans_total
	writeScalarCounter(&b, "wardcage_otel_dropped_spans_total",
		"Total OTLP spans dropped due to ring buffer capacity or size limits.", snap.OtelDroppedSpans)

	// 5. wardcage_otel_export_errors_total
	writeScalarCounter(&b, "wardcage_otel_export_errors_total",
		"Total failed OTLP HTTP export attempts.", snap.OtelExportErrors)

	// 6. wardcage_taint_blocks_total
	writeScalarCounter(&b, "wardcage_taint_blocks_total",
		"Total tool calls blocked due to session taint policy.", snap.TaintBlocks)

	// 7. wardcage_classifier_timeouts_total
	writeScalarCounter(&b, "wardcage_classifier_timeouts_total",
		"Total secondary semantic classifier hook timeouts or errors.", snap.ClassifierTimeouts)

	// 8. wardcage_webhook_alerts_sent_total
	writeScalarCounter(&b, "wardcage_webhook_alerts_sent_total",
		"Total security alerts successfully delivered via webhook.", snap.WebhookAlertsSent)

	// 9. wardcage_webhook_alerts_dropped_total
	writeScalarCounter(&b, "wardcage_webhook_alerts_dropped_total",
		"Total security alerts dropped because the webhook queue was full.", snap.WebhookAlertsDropped)

	// 10. wardcage_webhook_alerts_errors_total
	writeScalarCounter(&b, "wardcage_webhook_alerts_errors_total",
		"Total failed webhook alert delivery attempts.", snap.WebhookAlertsErrors)

	return b.String()
}

func writeScalarCounter(b *strings.Builder, name, help string, val uint64) {
	b.WriteString("# HELP ")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(help)
	b.WriteByte('\n')
	b.WriteString("# TYPE ")
	b.WriteString(name)
	b.WriteString(" counter\n")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(strconv.FormatUint(val, 10))
	b.WriteByte('\n')
}

// escapePromLabelValue escapes \, ", and \n per Prometheus exposition format 0.0.4.
func escapePromLabelValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
