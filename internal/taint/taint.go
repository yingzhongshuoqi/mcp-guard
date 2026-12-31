package taint

import (
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	TaintUntrustedExternal uint32 = 1 << 0
	TaintSensitiveRead     uint32 = 1 << 1
	TaintPublicDocs        uint32 = 1 << 2
	DefaultMaxResponseBytes       = 1048576 // 1 MiB
	TruncatedMarker               = "[TRUNCATED_BY_WARDCAGE]"
	UntrustedOpenPrefix           = "[MCP_UNTRUSTED_DATA "
	UntrustedCloseTag             = "[/MCP_UNTRUSTED_DATA]"
	EscapedCloseTag               = `[\u002fMCP_UNTRUSTED_DATA]`
)

// FormatTaintLabels returns canonical taint label strings for the given bitmask.
func FormatTaintLabels(flags uint32) []string {
	var labels []string
	if flags&TaintUntrustedExternal != 0 {
		labels = append(labels, "TAINT_UNTRUSTED_EXTERNAL")
	}
	if flags&TaintSensitiveRead != 0 {
		labels = append(labels, "TAINT_SENSITIVE_READ")
	}
	if flags&TaintPublicDocs != 0 {
		labels = append(labels, "TAINT_PUBLIC_DOCS")
	}
	return labels
}

// HasTaint reports whether flags contains all bits in target (when target != 0).
func HasTaint(flags uint32, target uint32) bool {
	if target == 0 {
		return false
	}
	return flags&target == target
}

// HasAnyBlockingTaint reports whether flags contains any high-impact taint
// (TAINT_UNTRUSTED_EXTERNAL or TAINT_SENSITIVE_READ) rather than only TAINT_PUBLIC_DOCS.
func HasAnyBlockingTaint(flags uint32) bool {
	return flags&(TaintUntrustedExternal|TaintSensitiveRead) != 0
}

// Snapshot captures a session's taint flags, labels, monotonic epoch, and optional expiry.
type Snapshot struct {
	SessionID    string   `json:"session_id"`
	TaintFlags   uint32   `json:"taint_flags"`
	ActiveTaints []string `json:"active_taints"`
	TaintEpoch   int64    `json:"taint_epoch"`
	TaintReason  string   `json:"taint_reason,omitempty"`
	ExpiresAtMs  int64    `json:"expires_at_ms,omitempty"`
}

// IsExpiredAt reports whether the snapshot has a non-zero ExpiresAtMs that has elapsed at nowMs.
func (s Snapshot) IsExpiredAt(nowMs int64) bool {
	return s.ExpiresAtMs > 0 && nowMs >= s.ExpiresAtMs
}

// IsTaintedAt reports whether the snapshot has active taint at nowMs.
func (s Snapshot) IsTaintedAt(nowMs int64) bool {
	if s.IsExpiredAt(nowMs) {
		return false
	}
	return s.TaintFlags != 0 || len(s.ActiveTaints) > 0
}

// HasTaint reports whether the snapshot's bitmask or labels match target.
func (s Snapshot) HasTaint(target uint32) bool {
	if HasTaint(s.TaintFlags, target) {
		return true
	}
	for _, label := range s.ActiveTaints {
		switch strings.ToUpper(strings.TrimSpace(label)) {
		case "TAINT_UNTRUSTED_EXTERNAL":
			if target&TaintUntrustedExternal != 0 {
				return true
			}
		case "TAINT_SENSITIVE_READ":
			if target&TaintSensitiveRead != 0 {
				return true
			}
		case "TAINT_PUBLIC_DOCS":
			if target&TaintPublicDocs != 0 {
				return true
			}
		}
	}
	return false
}

// HasAnyBlockingTaintAt reports whether the snapshot carries non-expired
// TAINT_UNTRUSTED_EXTERNAL or TAINT_SENSITIVE_READ taint at nowMs.
func (s Snapshot) HasAnyBlockingTaintAt(nowMs int64) bool {
	if s.IsExpiredAt(nowMs) {
		return false
	}
	if HasAnyBlockingTaint(s.TaintFlags) {
		return true
	}
	for _, label := range s.ActiveTaints {
		u := strings.ToUpper(strings.TrimSpace(label))
		if u == "TAINT_UNTRUSTED_EXTERNAL" || u == "TAINT_SENSITIVE_READ" {
			return true
		}
	}
	return false
}

func cloneSnapshot(st Snapshot) Snapshot {
	out := st
	if st.ActiveTaints != nil {
		out.ActiveTaints = append([]string(nil), st.ActiveTaints...)
	}
	return out
}

const (
	defaultTaintCacheEvictThreshold = 256
	defaultTaintCacheBoundedScan    = 64
)

// LocalTaintCache stores per-session taint snapshots guarded by a strict
// monotonic TaintEpoch invariant so stale out-of-order updates are rejected.
type LocalTaintCache struct {
	mu       sync.RWMutex
	ttl      time.Duration
	sessions map[string]Snapshot
}

// NewLocalTaintCache constructs an empty thread-safe LocalTaintCache.
func NewLocalTaintCache() *LocalTaintCache {
	return &LocalTaintCache{
		sessions: make(map[string]Snapshot),
	}
}

// SetTTL configures a default TTL applied to subsequent tainted updates that do
// not already specify ExpiresAtMs.
func (c *LocalTaintCache) SetTTL(ttl time.Duration) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.ttl = ttl
	c.mu.Unlock()
}

// EvictExpired removes all entries whose ExpiresAtMs has elapsed at nowMs and returns
// the number of removed entries.
func (c *LocalTaintCache) EvictExpired(nowMs int64) int {
	if c == nil {
		return 0
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evictExpiredBoundedLocked(nowMs, 0, "")
}

func (c *LocalTaintCache) evictExpiredBoundedLocked(nowMs int64, maxScan int, skipSessionID string) int {
	evicted := 0
	scanned := 0
	for k, st := range c.sessions {
		if maxScan > 0 && scanned >= maxScan {
			break
		}
		scanned++
		if k == skipSessionID {
			continue
		}
		if st.IsExpiredAt(nowMs) {
			delete(c.sessions, k)
			evicted++
		}
	}
	return evicted
}

func (c *LocalTaintCache) evictSingleIfExpired(sessionID string, expectedEpoch int64, nowMs int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, ok := c.sessions[sessionID]
	if ok && cur.TaintEpoch == expectedEpoch && cur.IsExpiredAt(nowMs) {
		delete(c.sessions, sessionID)
	}
}

// Get returns a deep-cloned Snapshot for sessionID if present.
func (c *LocalTaintCache) Get(sessionID string) (Snapshot, bool) {
	if c == nil || sessionID == "" {
		return Snapshot{}, false
	}
	c.mu.RLock()
	st, ok := c.sessions[sessionID]
	c.mu.RUnlock()
	if !ok {
		return Snapshot{}, false
	}
	return cloneSnapshot(st), true
}

// GetAt returns a deep-cloned Snapshot for sessionID if present and not expired at nowMs.
// Expired entries are lazily evicted on access.
func (c *LocalTaintCache) GetAt(sessionID string, nowMs int64) (Snapshot, bool) {
	if c == nil || sessionID == "" {
		return Snapshot{}, false
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	c.mu.RLock()
	st, ok := c.sessions[sessionID]
	c.mu.RUnlock()
	if !ok {
		return Snapshot{}, false
	}
	if st.IsExpiredAt(nowMs) {
		c.evictSingleIfExpired(sessionID, st.TaintEpoch, nowMs)
		return Snapshot{}, false
	}
	return cloneSnapshot(st), true
}

// IsTaintedAt reports whether sessionID has non-expired taint at nowMs.
// Expired entries are lazily evicted on access.
func (c *LocalTaintCache) IsTaintedAt(sessionID string, nowMs int64) bool {
	if c == nil || sessionID == "" {
		return false
	}
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	c.mu.RLock()
	st, ok := c.sessions[sessionID]
	c.mu.RUnlock()
	if !ok {
		return false
	}
	if st.IsExpiredAt(nowMs) {
		c.evictSingleIfExpired(sessionID, st.TaintEpoch, nowMs)
		return false
	}
	return st.IsTaintedAt(nowMs)
}

// ApplyUpdate applies st only when st.SessionID is non-empty and either the
// session is not yet cached or st.TaintEpoch > existing.TaintEpoch.
func (c *LocalTaintCache) ApplyUpdate(st Snapshot) bool {
	if c == nil || st.SessionID == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	existing, exists := c.sessions[st.SessionID]
	if exists && st.TaintEpoch <= existing.TaintEpoch {
		return false
	}
	nowMs := time.Now().UnixMilli()
	cloned := cloneSnapshot(st)
	if cloned.ExpiresAtMs == 0 && c.ttl > 0 && (cloned.TaintFlags != 0 || len(cloned.ActiveTaints) > 0) {
		cloned.ExpiresAtMs = nowMs + c.ttl.Milliseconds()
	}
	c.sessions[st.SessionID] = cloned
	if len(c.sessions) > defaultTaintCacheEvictThreshold {
		c.evictExpiredBoundedLocked(nowMs, defaultTaintCacheBoundedScan, st.SessionID)
	}
	return true
}

// IsDangerousInvisibleRune reports whether r is a hidden Unicode format,
// Bidi control, tag, variation selector, or invisible filler rune.
func IsDangerousInvisibleRune(r rune) bool {
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	if (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) {
		return true
	}
	switch r {
	case 0x034F, 0x180E, 0x3164:
		return true
	}
	return false
}

// StripInvisibleAndBidi removes dangerous invisible, Bidi, tag, and variation
// selector runes while preserving \n, \r, \t, spaces, and printable UTF-8 text.
func StripInvisibleAndBidi(s string) string {
	if s == "" {
		return s
	}
	hasDangerous := false
	for _, r := range s {
		if IsDangerousInvisibleRune(r) {
			hasDangerous = true
			break
		}
	}
	if !hasDangerous {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if IsDangerousInvisibleRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// TruncateUTF8 truncates s on a valid UTF-8 rune boundary so the result
// (including TruncatedMarker) does not exceed maxBytes when
// maxBytes >= len(TruncatedMarker).
func TruncateUTF8(s string, maxBytes int) (out string, truncated bool) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}
	if len(s) <= maxBytes {
		return s, false
	}
	if maxBytes < len(TruncatedMarker) {
		return TruncatedMarker, true
	}
	suffix := "\n" + TruncatedMarker
	if maxBytes <= len(TruncatedMarker)+1 {
		suffix = TruncatedMarker
	}
	cut := maxBytes - len(suffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	prefix := s[:cut]
	if !utf8.ValidString(prefix) {
		prefix = strings.ToValidUTF8(prefix, "")
	}
	return prefix + suffix, true
}

// SanitizeFenceAttr sanitizes server/tool attribute strings for untrusted data fences.
func SanitizeFenceAttr(s string) string {
	cleaned := StripInvisibleAndBidi(s)
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7F:
			continue
		case r == '"':
			b.WriteByte('\'')
		case r == '[':
			b.WriteByte('(')
		case r == ']':
			b.WriteByte(')')
		case r == '\\':
			b.WriteByte('/')
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

var closingTagPattern = regexp.MustCompile(`(?i)\[\s*/\s*MCP_UNTRUSTED_DATA(?:\s[^\]]*)?\]`)

func stripControlCharsExceptWhitespace(s string) string {
	hasControl := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F {
			hasControl = true
			break
		}
	}
	if !hasControl {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7F {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// EscapeClosingTags strips invisible/Bidi and C0 control chars first so
// obfuscated closing-tag variants collapse, then escapes all closing-tag
// variants to EscapedCloseTag.
func EscapeClosingTags(body string) string {
	cleaned := stripControlCharsExceptWhitespace(StripInvisibleAndBidi(body))
	return closingTagPattern.ReplaceAllString(cleaned, EscapedCloseTag)
}

// FenceUntrustedData wraps body in a structured untrusted-data boundary fence
// with sanitized server/tool attributes and escaped closing tags.
func FenceUntrustedData(serverID, toolName, body string) string {
	safeServer := SanitizeFenceAttr(serverID)
	safeTool := SanitizeFenceAttr(toolName)
	escapedBody := EscapeClosingTags(body)
	return UntrustedOpenPrefix + `server="` + safeServer + `" tool="` + safeTool + `"]` + "\n" + escapedBody + "\n" + UntrustedCloseTag
}
