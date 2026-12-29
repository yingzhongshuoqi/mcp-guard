package taint

import (
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	TaintUntrustedExternal uint32 = 1 << 0
	TaintSensitiveRead     uint32 = 1 << 1
	DefaultMaxResponseBytes       = 1048576 // 1 MiB
	TruncatedMarker               = "[TRUNCATED_BY_MCP_GUARD]"
	UntrustedOpenPrefix           = "[MCP_UNTRUSTED_DATA "
	UntrustedCloseTag             = "[/MCP_UNTRUSTED_DATA]"
	EscapedCloseTag               = `[\u002fMCP_UNTRUSTED_DATA]`
)

// Snapshot captures a session's taint flags, labels, and monotonic epoch.
type Snapshot struct {
	SessionID    string   `json:"session_id"`
	TaintFlags   uint32   `json:"taint_flags"`
	ActiveTaints []string `json:"active_taints"`
	TaintEpoch   int64    `json:"taint_epoch"`
	TaintReason  string   `json:"taint_reason,omitempty"`
}

func cloneSnapshot(st Snapshot) Snapshot {
	out := st
	if st.ActiveTaints != nil {
		out.ActiveTaints = append([]string(nil), st.ActiveTaints...)
	}
	return out
}

// LocalTaintCache stores per-session taint snapshots guarded by a strict
// monotonic TaintEpoch invariant so stale out-of-order updates are rejected.
type LocalTaintCache struct {
	mu       sync.RWMutex
	sessions map[string]Snapshot
}

// NewLocalTaintCache constructs an empty thread-safe LocalTaintCache.
func NewLocalTaintCache() *LocalTaintCache {
	return &LocalTaintCache{
		sessions: make(map[string]Snapshot),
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
	c.sessions[st.SessionID] = cloneSnapshot(st)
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
