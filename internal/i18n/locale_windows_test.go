//go:build windows

package i18n

import "testing"

func TestLangFromWin32LangID(t *testing.T) {
	tests := []struct {
		id   uint16
		want Lang
	}{
		{id: 0x0804, want: ZH}, // zh-CN
		{id: 0x0404, want: ZH}, // zh-TW
		{id: 0x0C04, want: ZH}, // zh-HK
		{id: 0x0409, want: EN}, // en-US
		{id: 0x0809, want: EN}, // en-GB
		{id: 0x0411, want: EN}, // ja-JP -> fallback EN
	}
	for _, tc := range tests {
		if got := langFromWin32LangID(tc.id); got != tc.want {
			t.Fatalf("langFromWin32LangID(0x%04x) = %q, want %q", tc.id, got, tc.want)
		}
	}
}
