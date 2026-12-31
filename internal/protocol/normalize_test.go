package protocol

import (
	"testing"
)

func TestNormalizeNFKC(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: ""},
		{name: "ascii_passthrough", input: "/workspace/src/main.go?a=1+2", want: "/workspace/src/main.go?a=1+2"},
		{name: "fullwidth_traversal", input: "．．／．．／etc／passwd", want: "../../etc/passwd"},
		{name: "fullwidth_percent", input: "％２ｅ％２ｅ／secret", want: "%2e%2e/secret"},
		{name: "ligatures", input: "ﬁle ﬃ ﬂ ﬀ ﬅ", want: "file ffi fl ff st"},
		{name: "superscript_and_symbols", input: "x² ① ℌ₂O ℃ ㎐", want: "x2 1 H2O °C Hz"},
		{name: "combining_composition", input: "e\u0301 a\u0300 n\u0303", want: "é à ñ"},
		{name: "canonical_reordering_and_composition", input: "a\u0301\u0327", want: "á\u0327"},
		{name: "canonical_reordering_equivalent", input: "a\u0327\u0301", want: "á\u0327"},
		{name: "double_composition_vietnamese", input: "o\u031B\u0301", want: "ớ"},
		{name: "non_starter_at_start", input: "\u0301a\u0301", want: "\u0301á"},
		{name: "composition_exclusion_stays_decomposed", input: "\u0958 \u2ADC", want: "\u0915\u093C \u2ADD\u0338"},
		{name: "hangul_lv_composition", input: "\u1100\u1161", want: "가"},
		{name: "hangul_lvt_composition", input: "\u1100\u1161\u11A8", want: "각"},
		{name: "hangul_lv_plus_t", input: "\uAC00\u11A8", want: "각"},
		{name: "hangul_compat_jamo", input: "\u3131\u314F", want: "가"},
		{name: "hangul_blocked_by_combining", input: "\u1100\u0301\u1161", want: "\u1100\u0301\u1161"},
		{name: "cjk_preserved", input: "你好世界 🚀", want: "你好世界 🚀"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NormalizeNFKC(tc.input)
			if got != tc.want {
				t.Fatalf("NormalizeNFKC(%q) = %q (%x), want %q (%x)", tc.input, got, []rune(got), tc.want, []rune(tc.want))
			}
		})
	}
}

func TestStripInvisibleCf(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: ""},
		{name: "ascii_passthrough", input: "abc/def\t\n", want: "abc/def\t\n"},
		{name: "cf_and_bidi", input: ".\u200b.\u200c/\u202eenv\ufeff\u2066\u2069\u00ad", want: "../env"},
		{name: "tag_block", input: "a\U000E0001\U000E0069\U000E007Fb", want: "ab"},
		{name: "variation_selectors_and_fillers", input: "x\uFE00\uFE0F\U000E0100\U000E01EF\u034F\u180E\u3164y", want: "xy"},
		{name: "normal_utf8_untouched", input: "中文路径/café.txt", want: "中文路径/café.txt"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := StripInvisibleCf(tc.input)
			if got != tc.want {
				t.Fatalf("StripInvisibleCf(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestSafeURLDecode(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		maxDepth int
		want     string
	}{
		{name: "no_percent", input: "plain+path/file.txt", maxDepth: 3, want: "plain+path/file.txt"},
		{name: "single_layer", input: "%2e%2e%2fetc%2fpasswd", maxDepth: 3, want: "../etc/passwd"},
		{name: "double_layer", input: "%252e%252e%252f", maxDepth: 3, want: "../"},
		{name: "triple_layer_default", input: "%25252e%25252e%25252f", maxDepth: 0, want: "../"},
		{name: "clamped_to_5", input: "%25252525252e", maxDepth: 99, want: "%2e"},
		{name: "preserves_literal_plus", input: "c++%2fsrc+1", maxDepth: 3, want: "c++/src+1"},
		{name: "malformed_percent_literal", input: "100%_done_%ZZ_%2_%2g_%", maxDepth: 3, want: "100%_done_%ZZ_%2_%2g_%"},
		{name: "mixed_valid_and_malformed", input: "a%ZZb%2ec%2", maxDepth: 3, want: "a%ZZb.c%2"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := SafeURLDecode(tc.input, tc.maxDepth)
			if got != tc.want {
				t.Fatalf("SafeURLDecode(%q, %d) = %q, want %q", tc.input, tc.maxDepth, got, tc.want)
			}
		})
	}
}

func TestNormalizeViews(t *testing.T) {
	// Doubly-encoded fullwidth + invisible characters collapse in NormalizeDetectionView
	obfuscated := "％252e\u200b％252e％2f%ef%bc%8e%ef%bc%8e%ef%bc%8f\U000E0020etc/passwd"
	if got := NormalizeDetectionView(obfuscated); got != "../../etc/passwd" {
		t.Fatalf("NormalizeDetectionView(%q) = %q, want %q", obfuscated, got, "../../etc/passwd")
	}

	// NormalizeNFKCStripCf preserves literal percent-encoded filenames while stripping invisible/fullwidth
	literal := "sub/q1_%2e%2e_summary\u200b.md"
	if got := NormalizeNFKCStripCf(literal); got != "sub/q1_%2e%2e_summary.md" {
		t.Fatalf("NormalizeNFKCStripCf(%q) = %q, want %q", literal, got, "sub/q1_%2e%2e_summary.md")
	}
	if got := NormalizeNFKCStripCf("．．／a\uFE0Fb"); got != "../ab" {
		t.Fatalf("NormalizeNFKCStripCf fullwidth+VS = %q, want ../ab", got)
	}
}

func TestNormalizeASCIIZeroAllocFastPath(t *testing.T) {
	ascii := "/workspace/project/src/main.go"
	if n := testing.AllocsPerRun(100, func() {
		if NormalizeNFKC(ascii) != ascii {
			t.Fatal("unexpected mismatch")
		}
		if StripInvisibleCf(ascii) != ascii {
			t.Fatal("unexpected mismatch")
		}
		if SafeURLDecode(ascii, 3) != ascii {
			t.Fatal("unexpected mismatch")
		}
		if NormalizeNFKCStripCf(ascii) != ascii {
			t.Fatal("unexpected mismatch")
		}
		if NormalizeDetectionView(ascii) != ascii {
			t.Fatal("unexpected mismatch")
		}
	}); n != 0 {
		t.Fatalf("expected 0 allocations on ASCII fast path, got %v", n)
	}
}
