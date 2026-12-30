package scanner

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestJSONCSpan_LosslessPreservationAndRoundTrip(t *testing.T) {
	// Include UTF-8 BOM, CRLF line endings, // line comments, /* */ block comments,
	// trailing commas, tabs/spaces indentation, key ordering, URL strings with //,
	// and all 5 supported server containers (mcpServers, servers, mcp_servers, mcp, projects.*.mcpServers).
	orig := "\xEF\xBB\xBF{\r\n" +
		"  // Header comment preserved byte-for-byte\r\n" +
		"  \"customTopKey\": \"keep-order-1\",\r\n" +
		"  \"mcpServers\": {\r\n" +
		"    /* Block comment before fs */\r\n" +
		"    \"fs\": {\r\n" +
		"\t  \"env\": {\"MODE\": \"ro\"},\r\n" +
		"\t  \"command\": \"npx\", // inline comment after command\r\n" +
		"\t  \"args\": [\r\n" +
		"\t    \"-y\",\r\n" +
		"\t    \"@modelcontextprotocol/server-filesystem\",\r\n" +
		"\t    \"/ws\", // trailing comma inside args\r\n" +
		"\t  ],\r\n" +
		"    },\r\n" +
		"    \"cmd_only\": {\r\n" +
		"      \"command\": \"uvx\" // no args and no trailing comma\r\n" +
		"    },\r\n" +
		"    \"remote_ag\": {\r\n" +
		"      \"serverUrl\": \"https://antigravity.example.com/mcp\", // keep URL intact\r\n" +
		"    },\r\n" +
		"  },\r\n" +
		"  \"servers\": {\r\n" +
		"    \"vsc_srv\": {\r\n" +
		"      \"command\": \"node\",\r\n" +
		"      \"args\": [\"srv.js\"],\r\n" +
		"    },\r\n" +
		"  },\r\n" +
		"  \"mcp_servers\": {\r\n" +
		"    \"ms_srv\": {\"command\": \"python\"}\r\n" +
		"  },\r\n" +
		"  \"mcp\": {\r\n" +
		"    \"oc_arr\": {\r\n" +
		"      \"type\": \"local\",\r\n" +
		"      \"command\": [\"npx\", \"-y\", \"pkg\"], // array command\r\n" +
		"      \"environment\": {\r\n" +
		"        \"SAFE\": \"1\",\r\n" +
		"      },\r\n" +
		"    },\r\n" +
		"  },\r\n" +
		"  \"projects\": {\r\n" +
		"    \"/repo/app\": {\r\n" +
		"      \"mcpServers\": {\r\n" +
		"        \"proj_git\": {\r\n" +
		"          \"command\": \"uvx\",\r\n" +
		"          \"args\": [\"mcp-server-git\"],\r\n" +
		"        },\r\n" +
		"      },\r\n" +
		"    },\r\n" +
		"  },\r\n" +
		"  \"zLastKey\": true, // final comment\r\n" +
		"}\r\n"

	cfgPath := filepath.Join(t.TempDir(), "opencode.jsonc")
	absWardCfg := filepath.Join(t.TempDir(), "wardcage.yaml")

	wrapped, res, err := transformJSONCLossless(cfgPath, "jsonc", []byte(orig), true, "wardcage", absWardCfg)
	if err != nil {
		t.Fatalf("transformJSONCLossless(wrap): %v", err)
	}
	if !res.Changed {
		t.Fatal("expected Changed=true")
	}
	if len(res.WrappedServers) != 6 {
		t.Fatalf("expected 6 wrapped servers, got %v", res.WrappedServers)
	}
	if len(res.SkippedServers) != 1 || res.SkippedServers[0] != "remote_ag" {
		t.Fatalf("expected remote_ag skipped, got %v", res.SkippedServers)
	}

	encodedWardCfg, err := marshalJSONNoEscape(absWardCfg)
	if err != nil {
		t.Fatalf("marshalJSONNoEscape(absWardCfg): %v", err)
	}

	wrappedStr := string(wrapped)
	// Verify BOM, CRLF, comments, key order, and unrelated sections survived byte-for-byte.
	if !bytes.HasPrefix(wrapped, []byte("\xEF\xBB\xBF")) {
		t.Fatal("UTF-8 BOM was stripped")
	}
	for _, needle := range []string{
		"// Header comment preserved byte-for-byte\r\n",
		"/* Block comment before fs */\r\n",
		"// inline comment after command\r\n",
		"// no args and no trailing comma\r\n",
		"// keep URL intact\r\n",
		"// array command\r\n",
		"// final comment\r\n",
		"\"customTopKey\": \"keep-order-1\",\r\n",
		"\"zLastKey\": true, // final comment\r\n",
		encodedWardCfg,
	} {
		if !strings.Contains(wrappedStr, needle) {
			t.Fatalf("wrapped JSONC lost preserved segment %q:\n%s", needle, wrappedStr)
		}
	}

	// Key order check: customTopKey before mcpServers before servers before zLastKey.
	idxTop := strings.Index(wrappedStr, `"customTopKey"`)
	idxMCP := strings.Index(wrappedStr, `"mcpServers"`)
	idxSrv := strings.Index(wrappedStr, `"servers"`)
	idxZ := strings.Index(wrappedStr, `"zLastKey"`)
	if !(idxTop < idxMCP && idxMCP < idxSrv && idxSrv < idxZ) {
		t.Fatalf("key order changed: %d %d %d %d", idxTop, idxMCP, idxSrv, idxZ)
	}

	// Verify command-only single-line server got args inserted cleanly.
	if !strings.Contains(wrappedStr, `"ms_srv": {"command": "wardcage", "args": [`) {
		t.Fatalf("single-line command-only wrap malformed:\n%s", wrappedStr)
	}

	// Idempotent second wrap must make 0 changes and return identical bytes.
	wrapped2, res2, err := transformJSONCLossless(cfgPath, "jsonc", wrapped, true, "wardcage", absWardCfg)
	if err != nil {
		t.Fatalf("transformJSONCLossless(wrap2): %v", err)
	}
	if res2.Changed || !bytes.Equal(wrapped, wrapped2) {
		t.Fatalf("second wrap not idempotent: changed=%v", res2.Changed)
	}

	// Unwrap round-trip restores all 6 servers while still keeping all comments & CRLF!
	unwrapped, ures, err := transformJSONCLossless(cfgPath, "jsonc", wrapped, false, "", "")
	if err != nil {
		t.Fatalf("transformJSONCLossless(unwrap): %v", err)
	}
	if !ures.Changed || len(ures.UnwrappedServers) != 6 {
		t.Fatalf("expected 6 unwrapped servers, got %+v", ures)
	}
	unwrappedStr := string(unwrapped)
	for _, needle := range []string{
		"// Header comment preserved byte-for-byte\r\n",
		"/* Block comment before fs */\r\n",
		"// inline comment after command\r\n",
		"// no args and no trailing comma\r\n",
		"// final comment\r\n",
		`"ms_srv": {"command": "python"}`,
	} {
		if !strings.Contains(unwrappedStr, needle) {
			t.Fatalf("unwrapped JSONC lost preserved segment %q:\n%s", needle, unwrappedStr)
		}
	}
	if strings.Contains(unwrappedStr, `"wardcage"`) || strings.Contains(unwrappedStr, `"--server-id"`) {
		t.Fatalf("unwrapped JSONC still contains wrapper tokens:\n%s", unwrappedStr)
	}
}

func TestJSONCSpan_StrictJSONCommaCleanupAndErrors(t *testing.T) {
	// Strict JSON without trailing commas: wrapping command-only server adds args,
	// and unwrapping removes args AND cleans the comma after command so json.Valid stays true!
	strictJSON := `{
  "mcpServers": {
    "cmd_only": {
      "command": "uvx"
    },
    "inline_only": {"command": "node"}
  }
}
`
	cfgPath := filepath.Join(t.TempDir(), "claude.json")
	wrapped, res, err := transformJSONCLossless(cfgPath, "json", []byte(strictJSON), true, "wardcage", "")
	if err != nil {
		t.Fatalf("wrap strict JSON: %v", err)
	}
	if !res.Changed || !json.Valid(wrapped) {
		t.Fatalf("wrapped strict JSON invalid:\n%s", string(wrapped))
	}

	unwrapped, ures, err := transformJSONCLossless(cfgPath, "json", wrapped, false, "", "")
	if err != nil {
		t.Fatalf("unwrap strict JSON: %v", err)
	}
	if !ures.Changed || !json.Valid(unwrapped) {
		t.Fatalf("unwrapped strict JSON failed json.Valid (likely dangling comma):\n%s", string(unwrapped))
	}
	if strings.Contains(string(unwrapped), `"args"`) {
		t.Fatalf("expected args line removed on unwrap:\n%s", string(unwrapped))
	}

	// Unterminated block comment must fail cleanly.
	bad := []byte(`{"mcpServers":{"a":{"command":"node"}} /* unterminated`)
	if _, _, err := transformJSONCLossless(cfgPath, "jsonc", bad, true, "wardcage", ""); err == nil {
		t.Fatal("expected error for unterminated block comment")
	}
}
