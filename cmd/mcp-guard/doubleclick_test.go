package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func withDoubleClickHooks(
	t *testing.T,
	detect func() bool,
	ensure func(context.Context) (string, func(), error),
	openBrowser func(string) error,
	waitEnter func(io.Reader) error,
) {
	t.Helper()
	origDetect := detectExplorerDoubleClickFn
	origEnsure := ensureDoubleClickConsoleFn
	origOpen := openBrowserFn
	origWait := waitEnterFn
	t.Cleanup(func() {
		detectExplorerDoubleClickFn = origDetect
		ensureDoubleClickConsoleFn = origEnsure
		openBrowserFn = origOpen
		waitEnterFn = origWait
	})
	if detect != nil {
		detectExplorerDoubleClickFn = detect
	}
	if ensure != nil {
		ensureDoubleClickConsoleFn = ensure
	}
	if openBrowser != nil {
		openBrowserFn = openBrowser
	}
	if waitEnter != nil {
		waitEnterFn = waitEnter
	}
}

func TestDoubleClickHappyPathBilingualAndCleanup(t *testing.T) {
	tests := []struct {
		name       string
		envLang    string
		wantPrompt string
		wantBox    string
	}{
		{
			name:       "zh",
			envLang:    "zh",
			wantPrompt: "按回车键退出",
			wantBox:    "30 秒快速上手命令",
		},
		{
			name:       "en",
			envLang:    "en",
			wantPrompt: "Press Enter to exit",
			wantBox:    "30-second quickstart commands",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MCP_GUARD_LANG", tc.envLang)

			var (
				openedURL string
				waited    bool
				cleanedUp bool
			)
			const fakeURL = "http://127.0.0.1:8787/#token=test-memory-token-123456"

			withDoubleClickHooks(
				t,
				func() bool { return true },
				func(context.Context) (string, func(), error) {
					return fakeURL, func() { cleanedUp = true }, nil
				},
				func(u string) error {
					openedURL = u
					return nil
				},
				func(r io.Reader) error {
					waited = true
					return defaultWaitEnter(r)
				},
			)

			var out, errBuf bytes.Buffer
			code := runWithContext(context.Background(), nil, strings.NewReader("\n"), &out, &errBuf)
			if code != 0 {
				t.Fatalf("expected exit 0 in double-click mode, got %d (stderr=%q)", code, errBuf.String())
			}
			if errBuf.Len() != 0 {
				t.Fatalf("expected empty stderr, got %q", errBuf.String())
			}
			if openedURL != fakeURL {
				t.Fatalf("openBrowserFn got %q, want %q", openedURL, fakeURL)
			}
			if !waited {
				t.Fatalf("expected waitEnterFn to be invoked before returning")
			}
			if !cleanedUp {
				t.Fatalf("expected daemon cleanup callback to run on exit")
			}

			got := out.String()
			for _, needle := range []string{tc.wantBox, tc.wantPrompt, fakeURL, "mcp-guard init", "mcp-guard scan", "mcp-guard ui"} {
				if !strings.Contains(got, needle) {
					t.Fatalf("stdout missing %q:\n%s", needle, got)
				}
			}
		})
	}
}

func TestDoubleClickFallbacksNeverCrash(t *testing.T) {
	t.Run("browser launch error prints manual URL", func(t *testing.T) {
		t.Setenv("MCP_GUARD_LANG", "en")
		const fakeURL = "http://127.0.0.1:8787/#token=fallback-token"
		waited := false

		withDoubleClickHooks(
			t,
			func() bool { return true },
			func(context.Context) (string, func(), error) { return fakeURL, nil, nil },
			func(string) error { return errors.New("no browser associated") },
			func(r io.Reader) error {
				waited = true
				return defaultWaitEnter(r)
			},
		)

		var out, errBuf bytes.Buffer
		code := runWithContext(context.Background(), nil, strings.NewReader("\n"), &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if !waited {
			t.Fatalf("expected waitEnterFn to be invoked")
		}
		if !strings.Contains(out.String(), fakeURL) || !strings.Contains(out.String(), "no browser associated") {
			t.Fatalf("expected fallback URL and error hint, got:\n%s", out.String())
		}
	})

	t.Run("daemon unavailable prints terminal instructions", func(t *testing.T) {
		t.Setenv("MCP_GUARD_LANG", "zh")
		browserCalled := false
		waited := false

		withDoubleClickHooks(
			t,
			func() bool { return true },
			func(context.Context) (string, func(), error) { return "", nil, errors.New("port busy") },
			func(string) error {
				browserCalled = true
				return nil
			},
			func(r io.Reader) error {
				waited = true
				return defaultWaitEnter(r)
			},
		)

		var out, errBuf bytes.Buffer
		code := runWithContext(context.Background(), nil, strings.NewReader("\n"), &out, &errBuf)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d", code)
		}
		if browserCalled {
			t.Fatalf("openBrowserFn must not be called when daemon startup failed")
		}
		if !waited {
			t.Fatalf("expected waitEnterFn to be invoked")
		}
		if !strings.Contains(out.String(), "port busy") || !strings.Contains(out.String(), "mcp-guard daemon") {
			t.Fatalf("expected fallback guidance, got:\n%s", out.String())
		}
	})
}

func TestNonDoubleClickPreservesNoArgsUsageExit2(t *testing.T) {
	t.Setenv("MCP_GUARD_LANG", "en")
	withDoubleClickHooks(
		t,
		func() bool { return false },
		func(context.Context) (string, func(), error) {
			t.Fatalf("ensureDoubleClickConsoleFn must not be called in normal terminal mode")
			return "", nil, nil
		},
		func(string) error {
			t.Fatalf("openBrowserFn must not be called in normal terminal mode")
			return nil
		},
		func(io.Reader) error {
			t.Fatalf("waitEnterFn must not be called in normal terminal mode")
			return nil
		},
	)

	var out, errBuf bytes.Buffer
	code := runWithContext(context.Background(), nil, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 when not double-clicked, got %d", code)
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "Usage:") {
		t.Fatalf("expected usage on stderr, got %q", errBuf.String())
	}
}
