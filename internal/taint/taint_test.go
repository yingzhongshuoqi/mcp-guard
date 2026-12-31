package taint

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestLocalTaintCacheMonotonicEpochAndDeepClone(t *testing.T) {
	cache := NewLocalTaintCache()

	if _, ok := cache.Get("sess-1"); ok {
		t.Fatal("expected cache miss on empty cache")
	}
	if cache.ApplyUpdate(Snapshot{SessionID: "", TaintEpoch: 1}) {
		t.Fatal("expected empty SessionID update to be ignored")
	}

	inTags := []string{"TAINT_UNTRUSTED_EXTERNAL"}
	if !cache.ApplyUpdate(Snapshot{
		SessionID:    "sess-1",
		TaintFlags:   TaintUntrustedExternal,
		ActiveTaints: inTags,
		TaintEpoch:   1,
		TaintReason:  "read issue",
	}) {
		t.Fatal("expected initial update epoch=1 to succeed")
	}
	// Mutating caller slice must not affect cache.
	inTags[0] = "MUTATED"

	got, ok := cache.Get("sess-1")
	if !ok {
		t.Fatal("expected cache hit for sess-1")
	}
	if got.TaintEpoch != 1 || got.TaintFlags != TaintUntrustedExternal || len(got.ActiveTaints) != 1 || got.ActiveTaints[0] != "TAINT_UNTRUSTED_EXTERNAL" {
		t.Fatalf("unexpected cached snapshot: %+v", got)
	}
	// Mutating returned slice must not affect cache.
	got.ActiveTaints[0] = "MUTATED_GET"
	gotAgain, _ := cache.Get("sess-1")
	if gotAgain.ActiveTaints[0] != "TAINT_UNTRUSTED_EXTERNAL" {
		t.Fatalf("expected Get to return deep clone, got %+v", gotAgain)
	}

	// Stale and equal epoch updates must be rejected.
	if cache.ApplyUpdate(Snapshot{SessionID: "sess-1", TaintEpoch: 0}) {
		t.Fatal("expected stale epoch=0 update to be rejected")
	}
	if cache.ApplyUpdate(Snapshot{SessionID: "sess-1", TaintEpoch: 1, TaintFlags: 0}) {
		t.Fatal("expected equal epoch=1 update to be rejected")
	}
	gotAfterStale, _ := cache.Get("sess-1")
	if gotAfterStale.TaintEpoch != 1 || gotAfterStale.TaintFlags != TaintUntrustedExternal {
		t.Fatalf("stale update corrupted cache: %+v", gotAfterStale)
	}

	// Strictly newer epoch must succeed.
	if !cache.ApplyUpdate(Snapshot{
		SessionID:    "sess-1",
		TaintFlags:   0,
		ActiveTaints: []string{},
		TaintEpoch:   2,
		TaintReason:  "operator cleared",
	}) {
		t.Fatal("expected newer epoch=2 update to succeed")
	}
	gotCleared, _ := cache.Get("sess-1")
	if gotCleared.TaintEpoch != 2 || gotCleared.TaintFlags != 0 || len(gotCleared.ActiveTaints) != 0 {
		t.Fatalf("unexpected cleared snapshot: %+v", gotCleared)
	}
}

func TestLocalTaintCacheConcurrentEpochRace(t *testing.T) {
	cache := NewLocalTaintCache()
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for e := int64(1); e <= 100; e++ {
				cache.ApplyUpdate(Snapshot{
					SessionID:    "race-sess",
					TaintFlags:   TaintUntrustedExternal,
					ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL"},
					TaintEpoch:   e,
				})
				// Stale zero-epoch noise interleaved
				cache.ApplyUpdate(Snapshot{
					SessionID:  "race-sess",
					TaintFlags: 0,
					TaintEpoch: 0,
				})
				_, _ = cache.Get("race-sess")
			}
		}(g)
	}
	wg.Wait()

	final, ok := cache.Get("race-sess")
	if !ok {
		t.Fatal("expected race-sess in cache")
	}
	if final.TaintEpoch != 100 {
		t.Fatalf("expected final epoch=100, got %d", final.TaintEpoch)
	}
}

func TestStripInvisibleAndBidi(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "preserves whitespace and utf8",
			input: "hello\tworld\nline2\r\n中文 🚀",
			want:  "hello\tworld\nline2\r\n中文 🚀",
		},
		{
			name:  "strips Cf ZWSP ZWJ ZWNJ BOM Bidi",
			input: "a\u200bb\u200cc\u200dd\ufeffe\u202af\u202eg\u2066h\u2069i\u2060j\u061ck\u200el\u200fm",
			want:  "abcdefghijklm",
		},
		{
			name:  "strips unicode tags block",
			input: "safe\U000E0001\U000E0069\U000E007Ftext",
			want:  "safetext",
		},
		{
			name:  "strips variation selectors and fillers",
			input: "x\uFE00\uFE0F\U000E0100\U000E01EF\u034F\u180E\u3164y",
			want:  "xy",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := StripInvisibleAndBidi(tc.input)
			if got != tc.want {
				t.Fatalf("StripInvisibleAndBidi(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestTruncateUTF8(t *testing.T) {
	// Under limit -> untouched.
	out, trunc := TruncateUTF8("hello", 100)
	if trunc || out != "hello" {
		t.Fatalf("unexpected non-truncated result: out=%q trunc=%v", out, trunc)
	}

	// Multi-byte rune boundary check: "中" is 3 bytes, "🚀" is 4 bytes.
	payload := strings.Repeat("中", 20) + strings.Repeat("🚀", 10)
	maxBytes := len(TruncatedMarker) + 1 + 11 // 11 bytes leaves 3 full "中" (9 bytes), splits 4th "中"
	out, trunc = TruncateUTF8(payload, maxBytes)
	if !trunc {
		t.Fatal("expected truncation")
	}
	if !utf8.ValidString(out) {
		t.Fatalf("truncated output is not valid UTF-8: %q", out)
	}
	if len(out) > maxBytes {
		t.Fatalf("len(out)=%d exceeds maxBytes=%d", len(out), maxBytes)
	}
	if !strings.HasSuffix(out, TruncatedMarker) {
		t.Fatalf("expected suffix %q, got %q", TruncatedMarker, out)
	}
	if !strings.HasPrefix(out, "中中中\n") {
		t.Fatalf("expected 3 full runes before marker, got %q", out)
	}

	// Exact marker boundary.
	out, trunc = TruncateUTF8(payload, len(TruncatedMarker))
	if !trunc || out != TruncatedMarker || len(out) != len(TruncatedMarker) {
		t.Fatalf("unexpected exact-marker boundary result: out=%q trunc=%v", out, trunc)
	}

	// Tiny maxBytes smaller than marker still returns marker and valid UTF-8.
	out, trunc = TruncateUTF8(payload, 5)
	if !trunc || out != TruncatedMarker {
		t.Fatalf("unexpected tiny-maxBytes result: out=%q trunc=%v", out, trunc)
	}

	// Default maxBytes when <= 0.
	big := strings.Repeat("a", DefaultMaxResponseBytes+128)
	out, trunc = TruncateUTF8(big, 0)
	if !trunc || len(out) > DefaultMaxResponseBytes || !strings.HasSuffix(out, TruncatedMarker) {
		t.Fatalf("unexpected default maxBytes truncation: len=%d trunc=%v", len(out), trunc)
	}
}

func TestFenceUntrustedDataAndEscapeClosingTags(t *testing.T) {
	variants := []string{
		"[/MCP_UNTRUSTED_DATA]",
		"[/mcp_untrusted_data]",
		"[ / MCP_UNTRUSTED_DATA ]",
		"[\t/\nMCP_UNTRUSTED_DATA extra=\"1\"]",
		"[\u200b/MCP\u202e_UNTRUSTED_DATA]",
		"[\U000E0020/\uFE0F\u034FMCP_UNTRUSTED_DATA\u2066]",
		"[/\x00MCP_UNTRUSTED_DATA]",
		"[/\x7fMCP_UNTRUSTED_DATA]",
	}

	for i, v := range variants {
		t.Run(fmt.Sprintf("variant_%d", i), func(t *testing.T) {
			body := "prefix " + v + " suffix\nINJECTED_COMMAND"
			fenced := FenceUntrustedData("git\"hub\n[1]\\x", "get\t_issue\"[2]", body)

			if !strings.HasPrefix(fenced, `[MCP_UNTRUSTED_DATA server="git'hub (1)/x" tool="get _issue'(2)"]`+"\n") {
				t.Fatalf("unexpected fence header: %q", fenced)
			}
			if !strings.HasSuffix(fenced, "\n[/MCP_UNTRUSTED_DATA]") {
				t.Fatalf("unexpected fence footer: %q", fenced)
			}
			// Strip the single trailing closing tag and ensure ZERO raw closing tags remain inside body.
			inner := strings.TrimSuffix(fenced, "\n[/MCP_UNTRUSTED_DATA]")
			if strings.Contains(strings.ToLower(inner), "[/mcp_untrusted_data") {
				t.Fatalf("un-escaped closing tag found inside inner fenced body: %q", inner)
			}
			if !strings.Contains(inner, EscapedCloseTag) {
				t.Fatalf("expected %q in inner body, got %q", EscapedCloseTag, inner)
			}
		})
	}
}

func TestPhase2B_ThreeTierTaintAndTTL(t *testing.T) {
	if TaintUntrustedExternal != 1<<0 || TaintSensitiveRead != 1<<1 || TaintPublicDocs != 1<<2 {
		t.Fatalf("unexpected taint bitmasks: ext=%d sens=%d docs=%d", TaintUntrustedExternal, TaintSensitiveRead, TaintPublicDocs)
	}

	labels := FormatTaintLabels(TaintUntrustedExternal | TaintPublicDocs)
	wantLabels := []string{"TAINT_UNTRUSTED_EXTERNAL", "TAINT_PUBLIC_DOCS"}
	if !slices.Equal(labels, wantLabels) {
		t.Fatalf("FormatTaintLabels = %v, want %v", labels, wantLabels)
	}

	if !HasTaint(TaintUntrustedExternal|TaintPublicDocs, TaintPublicDocs) {
		t.Fatal("HasTaint should match TaintPublicDocs")
	}
	if HasTaint(TaintPublicDocs, TaintUntrustedExternal) {
		t.Fatal("HasTaint should not match unset bit")
	}
	if HasAnyBlockingTaint(TaintPublicDocs) {
		t.Fatal("TAINT_PUBLIC_DOCS alone must not be a blocking taint")
	}
	if !HasAnyBlockingTaint(TaintSensitiveRead) || !HasAnyBlockingTaint(TaintUntrustedExternal) {
		t.Fatal("TAINT_SENSITIVE_READ and TAINT_UNTRUSTED_EXTERNAL must be blocking taints")
	}

	nowMs := time.Now().UnixMilli()
	snap := Snapshot{
		SessionID:    "s-ttl",
		TaintFlags:   TaintPublicDocs,
		ActiveTaints: []string{"TAINT_PUBLIC_DOCS"},
		TaintEpoch:   1,
		ExpiresAtMs:  nowMs + 5000,
	}
	if !snap.IsTaintedAt(nowMs) || snap.HasAnyBlockingTaintAt(nowMs) {
		t.Fatalf("unexpected pre-expiry state: tainted=%v blocking=%v", snap.IsTaintedAt(nowMs), snap.HasAnyBlockingTaintAt(nowMs))
	}
	if snap.IsTaintedAt(nowMs + 5000) {
		t.Fatal("expected snapshot to expire at ExpiresAtMs")
	}

	cache := NewLocalTaintCache()
	cache.SetTTL(2 * time.Second)
	if !cache.ApplyUpdate(Snapshot{
		SessionID:    "s-cache-ttl",
		TaintFlags:   TaintUntrustedExternal,
		ActiveTaints: []string{"TAINT_UNTRUSTED_EXTERNAL"},
		TaintEpoch:   1,
	}) {
		t.Fatal("expected ApplyUpdate to succeed")
	}
	stored, ok := cache.Get("s-cache-ttl")
	if !ok || stored.ExpiresAtMs <= 0 {
		t.Fatalf("expected ExpiresAtMs to be auto-populated by SetTTL, got %+v", stored)
	}
	if !cache.IsTaintedAt("s-cache-ttl", stored.ExpiresAtMs-1) {
		t.Fatal("expected cache tainted before ExpiresAtMs")
	}
	if cache.IsTaintedAt("s-cache-ttl", stored.ExpiresAtMs) {
		t.Fatal("expected cache untainted at ExpiresAtMs")
	}
	if _, ok := cache.GetAt("s-cache-ttl", stored.ExpiresAtMs); ok {
		t.Fatal("expected GetAt miss after expiry")
	}
}

func TestLocalTaintCacheEvictExpiredAndBoundedEviction(t *testing.T) {
	cache := NewLocalTaintCache()
	nowMs := time.Now().UnixMilli()

	// 1. Explicit EvictExpired removes only expired entries and preserves non-expired & no-TTL entries.
	cache.ApplyUpdate(Snapshot{
		SessionID:   "expired-1",
		TaintFlags:  TaintUntrustedExternal,
		TaintEpoch:  1,
		ExpiresAtMs: nowMs - 10,
	})
	cache.ApplyUpdate(Snapshot{
		SessionID:   "expired-2",
		TaintFlags:  TaintSensitiveRead,
		TaintEpoch:  1,
		ExpiresAtMs: nowMs,
	})
	cache.ApplyUpdate(Snapshot{
		SessionID:   "active-1",
		TaintFlags:  TaintUntrustedExternal,
		TaintEpoch:  1,
		ExpiresAtMs: nowMs + 60_000,
	})
	cache.ApplyUpdate(Snapshot{
		SessionID:   "persistent-no-ttl",
		TaintFlags:  TaintPublicDocs,
		TaintEpoch:  1,
		ExpiresAtMs: 0,
	})

	evicted := cache.EvictExpired(nowMs)
	if evicted != 2 {
		t.Fatalf("EvictExpired = %d, want 2", evicted)
	}
	if _, ok := cache.Get("expired-1"); ok {
		t.Fatal("expired-1 should be evicted")
	}
	if _, ok := cache.Get("expired-2"); ok {
		t.Fatal("expired-2 should be evicted")
	}
	if _, ok := cache.Get("active-1"); !ok {
		t.Fatal("active-1 should remain")
	}
	if _, ok := cache.Get("persistent-no-ttl"); !ok {
		t.Fatal("persistent-no-ttl should remain")
	}

	// 2. Lazy eviction on access (GetAt / IsTaintedAt) deletes expired entry from backing map.
	cache.ApplyUpdate(Snapshot{
		SessionID:   "lazy-get",
		TaintFlags:  TaintUntrustedExternal,
		TaintEpoch:  1,
		ExpiresAtMs: nowMs + 500,
	})
	cache.ApplyUpdate(Snapshot{
		SessionID:   "lazy-tainted",
		TaintFlags:  TaintSensitiveRead,
		TaintEpoch:  1,
		ExpiresAtMs: nowMs + 500,
	})
	if _, ok := cache.GetAt("lazy-get", nowMs+500); ok {
		t.Fatal("expected GetAt miss on expired entry")
	}
	if _, ok := cache.Get("lazy-get"); ok {
		t.Fatal("expected lazy-get to be evicted from map on GetAt expiry")
	}
	if cache.IsTaintedAt("lazy-tainted", nowMs+500) {
		t.Fatal("expected IsTaintedAt false on expired entry")
	}
	if _, ok := cache.Get("lazy-tainted"); ok {
		t.Fatal("expected lazy-tainted to be evicted from map on IsTaintedAt expiry")
	}

	// 3. Bounded sweep on ApplyUpdate when cache grows beyond threshold.
	largeCache := NewLocalTaintCache()
	for i := 0; i < defaultTaintCacheEvictThreshold+20; i++ {
		largeCache.ApplyUpdate(Snapshot{
			SessionID:   fmt.Sprintf("stale-%d", i),
			TaintFlags:  TaintUntrustedExternal,
			TaintEpoch:  1,
			ExpiresAtMs: nowMs - 1000,
		})
	}
	if !largeCache.ApplyUpdate(Snapshot{
		SessionID:   "fresh-entry",
		TaintFlags:  TaintUntrustedExternal,
		TaintEpoch:  1,
		ExpiresAtMs: nowMs + 60_000,
	}) {
		t.Fatal("expected fresh-entry ApplyUpdate to succeed")
	}
	if _, ok := largeCache.Get("fresh-entry"); !ok {
		t.Fatal("fresh-entry must remain in cache")
	}
	if gotLen := len(largeCache.sessions); gotLen >= defaultTaintCacheEvictThreshold+20 {
		t.Fatalf("expected bounded eviction to shrink cache, got len=%d", gotLen)
	}
}
