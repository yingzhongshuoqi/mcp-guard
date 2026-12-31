package protocol

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"time"
)

// TraceContext carries W3C Trace Context fields across proxy and daemon boundaries.
type TraceContext struct {
	TraceID string
	SpanID  string
	Sampled bool
}

type traceContextKey struct{}

var traceFallbackCounter atomic.Uint64

// NewTraceID returns a 32-character lowercase non-zero W3C TraceID generated with CSPRNG.
func NewTraceID() string {
	var b [16]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			v1 := traceFallbackCounter.Add(1)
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

// NewSpanID returns a 16-character lowercase non-zero W3C SpanID generated with CSPRNG.
func NewSpanID() string {
	var b [8]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			v := traceFallbackCounter.Add(1) ^ uint64(time.Now().UnixNano())
			for i := 0; i < 8; i++ {
				b[i] = byte(v >> (56 - i*8))
			}
		}
		if !isAllZeroBytes(b[:]) {
			return hex.EncodeToString(b[:])
		}
	}
}

// ParseTraceparent parses a W3C traceparent header ("00-<32hex>-<16hex>-<2hex>").
// Uppercase and lowercase hex digits are accepted and normalized to lowercase.
// All-zero trace IDs, all-zero span IDs, unsupported versions, and malformed values are rejected.
func ParseTraceparent(raw string) (traceID, spanID string, sampled bool, ok bool) {
	s := strings.TrimSpace(raw)
	// Exact W3C version 00 length: 2 + 1 + 32 + 1 + 16 + 1 + 2 = 55 bytes.
	if len(s) != 55 {
		return "", "", false, false
	}
	if s[0] != '0' || s[1] != '0' || s[2] != '-' || s[35] != '-' || s[52] != '-' {
		return "", "", false, false
	}

	tid, validTID := normalizeHexID(s[3:35])
	if !validTID {
		return "", "", false, false
	}
	sid, validSID := normalizeHexID(s[36:52])
	if !validSID {
		return "", "", false, false
	}

	hi, okHi := parseHexNibble(s[53])
	lo, okLo := parseHexNibble(s[54])
	if !okHi || !okLo {
		return "", "", false, false
	}
	flags := (hi << 4) | lo
	return tid, sid, (flags & 0x01) != 0, true
}

// FormatTraceparent formats traceID, spanID, and sampled flag as a W3C traceparent header.
// Invalid or all-zero IDs are replaced with fresh CSPRNG IDs so the returned header is always valid.
func FormatTraceparent(traceID, spanID string, sampled bool) string {
	tid, validTID := normalizeHexID(traceID)
	if !validTID || len(tid) != 32 {
		tid = NewTraceID()
	}
	sid, validSID := normalizeHexID(spanID)
	if !validSID || len(sid) != 16 {
		sid = NewSpanID()
	}
	flags := "00"
	if sampled {
		flags = "01"
	}
	return "00-" + tid + "-" + sid + "-" + flags
}

// WithTraceContext returns a copy of ctx carrying tc.
func WithTraceContext(ctx context.Context, tc TraceContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, traceContextKey{}, tc)
}

// TraceFromContext extracts TraceContext from ctx if present and non-empty.
func TraceFromContext(ctx context.Context) (TraceContext, bool) {
	if ctx == nil {
		return TraceContext{}, false
	}
	tc, ok := ctx.Value(traceContextKey{}).(TraceContext)
	if !ok || (tc.TraceID == "" && tc.SpanID == "") {
		return TraceContext{}, false
	}
	return tc, true
}

func isAllZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func normalizeHexID(s string) (string, bool) {
	if len(s) == 0 {
		return "", false
	}
	nonZero := false
	hasUpper := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			if c != '0' {
				nonZero = true
			}
		case c >= 'a' && c <= 'f':
			nonZero = true
		case c >= 'A' && c <= 'F':
			nonZero = true
			hasUpper = true
		default:
			return "", false
		}
	}
	if !nonZero {
		return "", false
	}
	if !hasUpper {
		return s, true
	}
	buf := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'F' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	return string(buf), true
}

func parseHexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
