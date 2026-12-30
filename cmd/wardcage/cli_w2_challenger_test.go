package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestWave2Challenger_HookOversizedAndMalformedStdin(t *testing.T) {
	// Oversized (> 4 MiB) stdin JSON -> MUST exit 2 with zero stdout.
	oversized := `{"hook_event_name":"PreToolUse","tool_name":"mcp__fs__read_file","tool_input":{"data":"` +
		strings.Repeat("a", 4*1024*1024+100) + `"}}`
	var out, errBuf bytes.Buffer
	code := run([]string{"hook", "claude-code", "--event", "PreToolUse"}, strings.NewReader(oversized), &out, &errBuf)
	if code != 2 {
		t.Fatalf("oversized stdin expected exit 2, got %d (stderr=%q)", code, errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("oversized stdin expected empty stdout, got %q", out.String())
	}

	// Trailing garbage after valid JSON object -> MUST exit 2 with zero stdout.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"hook", "cursor", "--event", "beforeMCPExecution"},
		strings.NewReader(`{"tool_name":"read_file"}{"extra":1}`), &out, &errBuf)
	if code != 2 || out.Len() != 0 {
		t.Fatalf("trailing JSON expected exit 2 and empty stdout, got code=%d out=%q", code, out.String())
	}
}
