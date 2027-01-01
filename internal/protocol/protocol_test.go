package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

func TestErrorConstantsAndMarshalErrorResponse(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"ErrInvalidRequest", ErrInvalidRequest, -32600},
		{"ErrFrameLimitExceeded", ErrFrameLimitExceeded, -32002},
		{"ErrRugPullDetected", ErrRugPullDetected, -32010},
		{"ErrToolPoisoningDetected", ErrToolPoisoningDetected, -32011},
		{"ErrPolicyDenied", ErrPolicyDenied, -32012},
		{"ErrHITLTimeoutOrRejected", ErrHITLTimeoutOrRejected, -32013},
		{"ErrKillSwitchActive", ErrKillSwitchActive, -32014},
		{"ErrPathTraversalOrSymlink", ErrPathTraversalOrSymlink, -32015},
		{"ErrTaintFlowBlocked", ErrTaintFlowBlocked, -32016},
		{"ErrSSRFBlocked", ErrSSRFBlocked, -32017},
		{"ErrToolShadowingOrConflict", ErrToolShadowingOrConflict, -32018},
		{"ErrAuditLedgerUnavailable", ErrAuditLedgerUnavailable, -32019},
		{"ErrControlPlaneUnavailable", ErrControlPlaneUnavailable, -32020},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Fatalf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}

	pe := &ProtocolError{Code: ErrSSRFBlocked, Message: "blocked <127.0.0.1> & private"}
	wrapped := errors.Join(errors.New("outer"), pe)
	extracted, ok := AsProtocolError(wrapped)
	if !ok || extracted.Code != ErrSSRFBlocked || extracted.ErrorCode() != ErrSSRFBlocked {
		t.Fatalf("AsProtocolError failed: got (%v, %v)", extracted, ok)
	}
	if !strings.Contains(pe.Error(), "-32017") {
		t.Fatalf("unexpected Error() string: %q", pe.Error())
	}

	// Single-line, non-HTML-escaped error response with numeric id.
	out, err := MarshalErrorResponse(json.RawMessage(" 42 "), ErrPolicyDenied, "denied <tag> & more")
	if err != nil {
		t.Fatalf("MarshalErrorResponse failed: %v", err)
	}
	if bytes.Contains(out, []byte("\n")) {
		t.Fatalf("expected single-line JSON, got %q", out)
	}
	if bytes.Contains(out, []byte(`\u003c`)) || !bytes.Contains(out, []byte("<tag> & more")) {
		t.Fatalf("HTML escaping should be disabled, got %q", out)
	}
	want := `{"jsonrpc":"2.0","id":42,"error":{"code":-32012,"message":"denied <tag> & more"}}`
	if string(out) != want {
		t.Fatalf("got %s, want %s", out, want)
	}

	// Empty or invalid id falls back to null.
	for _, rawID := range []json.RawMessage{nil, []byte("   "), []byte("{bad")} {
		outNull, err := MarshalErrorResponse(rawID, ErrInvalidRequest, "bad")
		if err != nil {
			t.Fatalf("MarshalErrorResponse(%q) failed: %v", rawID, err)
		}
		if !bytes.Contains(outNull, []byte(`"id":null`)) {
			t.Fatalf("expected null id for %q, got %s", rawID, outNull)
		}
	}
}

func TestEnvelopeLosslessRoundTrip(t *testing.T) {
	input := `{
  "jsonrpc": "2.0",
  "id": "req-1",
  "method": "tools/call",
  "params": {"name": "echo", "arguments": {"html": "<script>&</script>"}},
  "_meta": {"progressToken": "tok-1"},
  "structuredContent": {"ok": true, "count": 9007199254740993},
  "outputSchema": {"type": "object"},
  "execution": {"mode": "async"},
  "tasks": [{"id": "t1"}],
  "annotations": {"audience": ["user"], "priority": 1}
}`

	var env JSONRPCEnvelope
	if err := json.Unmarshal([]byte(input), &env); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if !env.HasValidVersion() || !env.IsRequest() || env.IsNotification() || env.IsResponse() {
		t.Fatalf("unexpected envelope predicates: valid=%v req=%v notif=%v resp=%v",
			env.HasValidVersion(), env.IsRequest(), env.IsNotification(), env.IsResponse())
	}

	for _, key := range []string{"_meta", "structuredContent", "outputSchema", "execution", "tasks", "annotations"} {
		if _, ok := env.Extra[key]; !ok {
			t.Fatalf("missing unknown top-level field %q in Extra", key)
		}
	}

	out, err := env.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON failed: %v", err)
	}
	if bytes.Contains(out, []byte("\n")) {
		t.Fatalf("expected compact single-line output, got %s", out)
	}
	if bytes.Contains(out, []byte(`\u003c`)) || !bytes.Contains(out, []byte("<script>&</script>")) {
		t.Fatalf("unexpected HTML escaping in output: %s", out)
	}
	if !bytes.Contains(out, []byte("9007199254740993")) {
		t.Fatalf("64-bit integer precision lost in output: %s", out)
	}

	// Verify json.NewEncoder with SetEscapeHTML(false) also preserves <, >, & losslessly.
	var encBuf bytes.Buffer
	enc := json.NewEncoder(&encBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(env); err != nil {
		t.Fatalf("Encoder.Encode failed: %v", err)
	}
	encOut := bytes.TrimSuffix(encBuf.Bytes(), []byte("\n"))
	if bytes.Contains(encOut, []byte(`\u003c`)) || !bytes.Contains(encOut, []byte("<script>&</script>")) {
		t.Fatalf("unexpected HTML escaping in Encoder output: %s", encOut)
	}

	// Re-unmarshal and verify all fields preserved.
	var env2 JSONRPCEnvelope
	if err := json.Unmarshal(out, &env2); err != nil {
		t.Fatalf("second Unmarshal failed: %v", err)
	}
	for _, key := range []string{"_meta", "structuredContent", "outputSchema", "execution", "tasks", "annotations"} {
		var wantBuf bytes.Buffer
		if err := json.Compact(&wantBuf, env.Extra[key]); err != nil {
			t.Fatalf("Compact failed for %q: %v", key, err)
		}
		if !bytes.Equal(wantBuf.Bytes(), env2.Extra[key]) {
			t.Fatalf("field %q mismatch: %s vs %s", key, wantBuf.Bytes(), env2.Extra[key])
		}
	}

	// Notification vs null id vs response.
	var notif JSONRPCEnvelope
	if err := json.Unmarshal([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), &notif); err != nil {
		t.Fatalf("notif unmarshal failed: %v", err)
	}
	if !notif.IsNotification() || notif.IsRequest() || notif.IsResponse() {
		t.Fatalf("unexpected notification classification")
	}

	var nullID JSONRPCEnvelope
	if err := json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":null,"method":"ping"}`), &nullID); err != nil {
		t.Fatalf("null id unmarshal failed: %v", err)
	}
	if nullID.IsNotification() || !nullID.IsRequest() {
		t.Fatalf("id:null should be distinct from omitted id")
	}

	var resp JSONRPCEnvelope
	if err := json.Unmarshal([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`), &resp); err != nil {
		t.Fatalf("resp unmarshal failed: %v", err)
	}
	if !resp.IsResponse() || resp.IsRequest() || resp.IsNotification() {
		t.Fatalf("unexpected response classification")
	}
}

func TestValidateJSONDuplicateKeysAndDepth(t *testing.T) {
	// Duplicate keys at top level, nested object, and inside array items.
	dupCases := []struct {
		name string
		raw  string
	}{
		{"top-level", `{"a":1,"a":2}`},
		{"nested-object", `{"a":{"b":{"c":1,"c":2}}}`},
		{"inside-array", `{"items":[{"x":1},{"y":1,"y":2}]}`},
	}
	for _, tc := range dupCases {
		err := ValidateJSON([]byte(tc.raw), DefaultMaxJSONDepth)
		pe, ok := AsProtocolError(err)
		if !ok || pe.Code != ErrInvalidRequest {
			t.Fatalf("%s: got err=%v, want code %d", tc.name, err, ErrInvalidRequest)
		}
	}

	// Same key across sibling objects is valid.
	validSiblings := `{"items":[{"id":1,"nested":{"id":2}},{"id":3}]}`
	if err := ValidateJSON([]byte(validSiblings), DefaultMaxJSONDepth); err != nil {
		t.Fatalf("sibling objects with same key name should be valid, got %v", err)
	}

	// Malformed / empty / trailing data -> -32600.
	badInputs := []string{
		"",
		"   \n ",
		`{"a":`,
		`{"a":1}{"b":2}`,
		`{"a":1} trailing`,
		`[1, 2`,
	}
	for _, raw := range badInputs {
		err := ValidateJSON([]byte(raw), DefaultMaxJSONDepth)
		pe, ok := AsProtocolError(err)
		if !ok || pe.Code != ErrInvalidRequest {
			t.Fatalf("bad input %q: got err=%v, want code %d", raw, err, ErrInvalidRequest)
		}
	}

	// Depth exactly 64 succeeds; depth 65 fails with -32002.
	makeNested := func(depth int) []byte {
		var buf bytes.Buffer
		for i := 0; i < depth; i++ {
			buf.WriteString(`{"a":`)
		}
		buf.WriteString("1")
		for i := 0; i < depth; i++ {
			buf.WriteByte('}')
		}
		return buf.Bytes()
	}

	if err := ValidateJSON(makeNested(64), 64); err != nil {
		t.Fatalf("depth 64 should succeed, got %v", err)
	}
	err65 := ValidateJSON(makeNested(65), 64)
	pe65, ok := AsProtocolError(err65)
	if !ok || pe65.Code != ErrFrameLimitExceeded {
		t.Fatalf("depth 65: got err=%v, want code %d", err65, ErrFrameLimitExceeded)
	}

	// 10,000-level nested JSON must return -32002 with zero panic.
	err10k := ValidateJSON(makeNested(10000), 64)
	pe10k, ok := AsProtocolError(err10k)
	if !ok || pe10k.Code != ErrFrameLimitExceeded {
		t.Fatalf("depth 10000: got err=%v, want code %d", err10k, ErrFrameLimitExceeded)
	}

	// Array depth 65 also rejected with -32002.
	var arrBuf bytes.Buffer
	for i := 0; i < 65; i++ {
		arrBuf.WriteByte('[')
	}
	arrBuf.WriteByte('1')
	for i := 0; i < 65; i++ {
		arrBuf.WriteByte(']')
	}
	errArr := ValidateJSON(arrBuf.Bytes(), 64)
	peArr, ok := AsProtocolError(errArr)
	if !ok || peArr.Code != ErrFrameLimitExceeded {
		t.Fatalf("array depth 65: got err=%v, want code %d", errArr, ErrFrameLimitExceeded)
	}

	// CanonicalizeJSON removes whitespace, preserves numbers & HTML chars, rejects duplicates.
	canon, err := CanonicalizeJSON([]byte("{\n  \"n\": 9007199254740993,\n  \"s\": \"a<b>c&d\"\n}"), 64)
	if err != nil {
		t.Fatalf("CanonicalizeJSON failed: %v", err)
	}
	if bytes.Contains(canon, []byte("\n")) || !bytes.Contains(canon, []byte("a<b>c&d")) || !bytes.Contains(canon, []byte("9007199254740993")) {
		t.Fatalf("unexpected canonical JSON: %s", canon)
	}
	if _, err := CanonicalizeJSON([]byte(`{"k":1,"k":2}`), 64); err == nil {
		t.Fatalf("CanonicalizeJSON must reject duplicate keys")
	}
}

func TestVersionMatrixAndParseFrame(t *testing.T) {
	supported := []string{Version20241105, Version20250326, Version20250618, Version20251125}
	for _, v := range supported {
		if !IsSupportedVersion(v) {
			t.Fatalf("expected %s to be supported", v)
		}
	}
	if IsSupportedVersion("2023-01-01") || IsSupportedVersion("") {
		t.Fatalf("unsupported version reported as supported")
	}

	if !AllowsBatch(Version20241105) || !AllowsBatch(Version20250326) {
		t.Fatalf("2024-11-05 and 2025-03-26 should allow batch")
	}
	if AllowsBatch(Version20250618) || AllowsBatch(Version20251125) || AllowsBatch("") || AllowsBatch("unknown") {
		t.Fatalf("2025-06-18+ and unknown versions must reject batch")
	}

	batchPayload := []byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]`)

	// Allowed on 2024-11-05 & 2025-03-26.
	for _, v := range []string{Version20241105, Version20250326} {
		items, isBatch, err := ParseFrame(batchPayload, v, 64)
		if err != nil || !isBatch || len(items) != 2 {
			t.Fatalf("ParseFrame(%s) failed: items=%d isBatch=%v err=%v", v, len(items), isBatch, err)
		}
	}

	// Rejected on 2025-06-18 & 2025-11-25 with -32600.
	for _, v := range []string{Version20250618, Version20251125} {
		_, _, err := ParseFrame(batchPayload, v, 64)
		pe, ok := AsProtocolError(err)
		if !ok || pe.Code != ErrInvalidRequest {
			t.Fatalf("ParseFrame(%s) batch: got err=%v, want -32600", v, err)
		}
	}

	// Empty batch [] rejected even on 2024-11-05.
	_, _, err := ParseFrame([]byte(`[]`), Version20241105, 64)
	if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrInvalidRequest {
		t.Fatalf("empty batch should fail with -32600, got %v", err)
	}

	// Non-object batch element rejected.
	_, _, err = ParseFrame([]byte(`[123]`), Version20241105, 64)
	if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrInvalidRequest {
		t.Fatalf("non-object batch item should fail with -32600, got %v", err)
	}

	// Duplicate key inside batch item rejected.
	_, _, err = ParseFrame([]byte(`[{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}]`), Version20241105, 64)
	if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrInvalidRequest {
		t.Fatalf("duplicate key in batch item should fail with -32600, got %v", err)
	}

	// Single object parsed cleanly without negotiated version (e.g., initial initialize).
	items, isBatch, err := ParseFrame([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`), "", 64)
	if err != nil || isBatch || len(items) != 1 {
		t.Fatalf("single object parse failed: items=%d isBatch=%v err=%v", len(items), isBatch, err)
	}
}

func TestDualOrthogonalStateMachine(t *testing.T) {
	sm := NewSessionStateMachine()
	if sm.SessionState() != SessionStateInit || sm.ToolCatalogState() != ToolCatalogUnverified {
		t.Fatalf("unexpected initial states: %s / %s", sm.SessionState(), sm.ToolCatalogState())
	}

	// Before initialize, tools/call & resources/list denied (-32012), ping allowed.
	if err := sm.CheckRequestAllowed("ping"); err != nil {
		t.Fatalf("ping should be allowed in INIT: %v", err)
	}
	if pe, ok := AsProtocolError(sm.CheckRequestAllowed("resources/list")); !ok || pe.Code != ErrPolicyDenied {
		t.Fatalf("resources/list in INIT should fail with -32012")
	}

	// INIT -> INITIALIZING -> ACTIVE.
	if err := sm.OnInitializeRequest(); err != nil {
		t.Fatalf("OnInitializeRequest failed: %v", err)
	}
	if sm.SessionState() != SessionStateInitializing {
		t.Fatalf("want INITIALIZING, got %s", sm.SessionState())
	}
	sm.SetNegotiatedVersion(Version20250618)
	if sm.NegotiatedVersion() != Version20250618 {
		t.Fatalf("unexpected negotiated version: %s", sm.NegotiatedVersion())
	}

	// Duplicate initialize rejected with -32600.
	if pe, ok := AsProtocolError(sm.OnInitializeRequest()); !ok || pe.Code != ErrInvalidRequest {
		t.Fatalf("second initialize should fail with -32600")
	}

	if err := sm.OnInitializedNotification(); err != nil {
		t.Fatalf("OnInitializedNotification failed: %v", err)
	}
	if sm.SessionState() != SessionStateActive || sm.ToolCatalogState() != ToolCatalogUnverified {
		t.Fatalf("unexpected state after initialized: %s / %s", sm.SessionState(), sm.ToolCatalogState())
	}

	// Orthogonal: resources/list and prompts/list allowed in ACTIVE even when UNVERIFIED.
	for _, m := range []string{"resources/list", "prompts/list", "tools/list"} {
		if err := sm.CheckRequestAllowed(m); err != nil {
			t.Fatalf("%s should be allowed in ACTIVE+UNVERIFIED, got %v", m, err)
		}
	}

	// tools/call blocked when UNVERIFIED (-32012).
	if pe, ok := AsProtocolError(sm.CheckRequestAllowed("tools/call")); !ok || pe.Code != ErrPolicyDenied {
		t.Fatalf("tools/call in UNVERIFIED should fail with -32012")
	}

	// Validate tools/list via DefaultM0CatalogValidator -> PIN_VERIFIED.
	v := DefaultM0CatalogValidator{}
	if err := v.ValidateToolsList(context.Background(), "srv1", json.RawMessage(`{"tools":[{"name":"echo"}]}`)); err != nil {
		t.Fatalf("DefaultM0CatalogValidator failed on valid payload: %v", err)
	}
	if err := v.ValidateToolsList(context.Background(), "srv1", json.RawMessage(`{"tools":"not-array"}`)); err == nil {
		t.Fatalf("DefaultM0CatalogValidator should reject non-array tools")
	}

	sm.OnToolsListValidated(nil)
	if sm.ToolCatalogState() != ToolCatalogPinVerified {
		t.Fatalf("want PIN_VERIFIED, got %s", sm.ToolCatalogState())
	}
	if err := sm.CheckRequestAllowed("tools/call"); err != nil {
		t.Fatalf("tools/call should be allowed when ACTIVE+PIN_VERIFIED, got %v", err)
	}

	// notifications/tools/list_changed -> STALE_REVALIDATING blocks tools/call (-32012).
	sm.OnToolsListChanged()
	if sm.ToolCatalogState() != ToolCatalogStaleRevalidating {
		t.Fatalf("want STALE_REVALIDATING, got %s", sm.ToolCatalogState())
	}
	if pe, ok := AsProtocolError(sm.CheckRequestAllowed("tools/call")); !ok || pe.Code != ErrPolicyDenied {
		t.Fatalf("tools/call in STALE_REVALIDATING should fail with -32012")
	}
	if err := sm.CheckRequestAllowed("resources/list"); err != nil {
		t.Fatalf("resources/list should stay allowed in STALE_REVALIDATING: %v", err)
	}

	// Validation failure -> DRIFT_BLOCKED (-32010).
	sm.OnToolsListValidated(errors.New("rug pull"))
	if sm.ToolCatalogState() != ToolCatalogDriftBlocked {
		t.Fatalf("want DRIFT_BLOCKED, got %s", sm.ToolCatalogState())
	}
	if pe, ok := AsProtocolError(sm.CheckRequestAllowed("tools/call")); !ok || pe.Code != ErrRugPullDetected {
		t.Fatalf("tools/call in DRIFT_BLOCKED should fail with -32010")
	}

	// Re-verify catalog back to PIN_VERIFIED, then test SUSPENDED_HITL <-> ACTIVE.
	sm.OnToolsListValidated(nil)
	if err := sm.SetSuspendedHITL(); err != nil {
		t.Fatalf("SetSuspendedHITL failed: %v", err)
	}
	if sm.SessionState() != SessionStateSuspendedHITL {
		t.Fatalf("want SUSPENDED_HITL, got %s", sm.SessionState())
	}
	if err := sm.CheckRequestAllowed("ping"); err != nil {
		t.Fatalf("ping should remain allowed in SUSPENDED_HITL: %v", err)
	}
	if pe, ok := AsProtocolError(sm.CheckRequestAllowed("tools/call")); !ok || pe.Code != ErrHITLTimeoutOrRejected {
		t.Fatalf("tools/call in SUSPENDED_HITL should fail with -32013")
	}
	if err := sm.ResumeFromHITL(); err != nil {
		t.Fatalf("ResumeFromHITL failed: %v", err)
	}
	if err := sm.CheckRequestAllowed("tools/call"); err != nil {
		t.Fatalf("tools/call after ResumeFromHITL failed: %v", err)
	}

	// Kill & Close precedence.
	sm.Kill()
	if sm.SessionState() != SessionStateKilled {
		t.Fatalf("want KILLED, got %s", sm.SessionState())
	}
	for _, m := range []string{"ping", "tools/call", "resources/list"} {
		if pe, ok := AsProtocolError(sm.CheckRequestAllowed(m)); !ok || pe.Code != ErrKillSwitchActive {
			t.Fatalf("method %s in KILLED should fail with -32014", m)
		}
	}
	sm.Close()
	if sm.SessionState() != SessionStateKilled {
		t.Fatalf("Close() must not overwrite KILLED")
	}

	sm2 := NewSessionStateMachine()
	sm2.Close()
	if sm2.SessionState() != SessionStateClosed {
		t.Fatalf("want CLOSED, got %s", sm2.SessionState())
	}
	if pe, ok := AsProtocolError(sm2.CheckRequestAllowed("ping")); !ok || pe.Code != ErrPolicyDenied {
		t.Fatalf("ping in CLOSED should fail with -32012")
	}

	// Explicit SetToolCatalogState transitions.
	sm3 := NewSessionStateMachine()
	_ = sm3.OnInitializeRequest()
	_ = sm3.OnInitializedNotification()
	sm3.SetToolCatalogState(ToolCatalogPinVerified)
	if err := sm3.CheckRequestAllowed("tools/call"); err != nil {
		t.Fatalf("tools/call should pass after SetToolCatalogState(PIN_VERIFIED): %v", err)
	}
	sm3.SetToolCatalogState(ToolCatalogUnverified)
	if pe, ok := AsProtocolError(sm3.CheckRequestAllowed("tools/call")); !ok || pe.Code != ErrPolicyDenied {
		t.Fatalf("tools/call should fail with -32012 after SetToolCatalogState(UNVERIFIED)")
	}
	sm3.SetToolCatalogState(ToolCatalogDriftBlocked)
	if pe, ok := AsProtocolError(sm3.CheckRequestAllowed("tools/call")); !ok || pe.Code != ErrRugPullDetected {
		t.Fatalf("tools/call should fail with -32010 after SetToolCatalogState(DRIFT_BLOCKED)")
	}
}

func TestSessionStateMachineConcurrentRace(t *testing.T) {
	sm := NewSessionStateMachine()
	_ = sm.OnInitializeRequest()
	_ = sm.OnInitializedNotification()
	sm.OnToolsListValidated(nil)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = sm.CheckRequestAllowed("tools/call")
				_ = sm.CheckRequestAllowed("resources/list")
				_ = sm.CheckRequestAllowed("ping")
				_ = sm.SessionState().String()
				_ = sm.ToolCatalogState().String()
				_ = sm.CatalogEpoch()
				sm.SetNegotiatedVersion(Version20251125)
				_ = sm.NegotiatedVersion()
				if idx%3 == 0 {
					sm.OnToolsListChanged()
				} else {
					sm.OnToolsListValidated(nil)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestCatalogEpochAndSetToolCatalogStateIfEpoch(t *testing.T) {
	sm := NewSessionStateMachine()
	_ = sm.OnInitializeRequest()
	_ = sm.OnInitializedNotification()

	if got := sm.CatalogEpoch(); got != 0 {
		t.Fatalf("initial CatalogEpoch = %d, want 0", got)
	}

	// Notification while UNVERIFIED increments epoch and preserves UNVERIFIED.
	sm.OnToolsListChanged()
	if got := sm.CatalogEpoch(); got != 1 {
		t.Fatalf("CatalogEpoch after OnToolsListChanged in UNVERIFIED = %d, want 1", got)
	}
	if sm.ToolCatalogState() != ToolCatalogUnverified {
		t.Fatalf("ToolCatalogState = %s, want UNVERIFIED", sm.ToolCatalogState())
	}

	// Matching epoch succeeds in promoting to PIN_VERIFIED.
	epoch := sm.CatalogEpoch()
	if !sm.SetToolCatalogStateIfEpoch(ToolCatalogPinVerified, epoch) {
		t.Fatal("SetToolCatalogStateIfEpoch with matching epoch returned false")
	}
	if sm.ToolCatalogState() != ToolCatalogPinVerified {
		t.Fatalf("ToolCatalogState = %s, want PIN_VERIFIED", sm.ToolCatalogState())
	}

	// First list_changed -> STALE_REVALIDATING and epoch=2.
	sm.OnToolsListChanged()
	if sm.ToolCatalogState() != ToolCatalogStaleRevalidating || sm.CatalogEpoch() != 2 {
		t.Fatalf("got state=%s epoch=%d, want STALE_REVALIDATING epoch=2", sm.ToolCatalogState(), sm.CatalogEpoch())
	}

	// Second list_changed while already STALE_REVALIDATING still bumps epoch=3.
	inFlightEpoch := sm.CatalogEpoch()
	sm.OnToolsListChanged()
	if sm.CatalogEpoch() != 3 || sm.ToolCatalogState() != ToolCatalogStaleRevalidating {
		t.Fatalf("got state=%s epoch=%d, want STALE_REVALIDATING epoch=3", sm.ToolCatalogState(), sm.CatalogEpoch())
	}

	// Stale-epoch promotion to PIN_VERIFIED is rejected and keeps STALE_REVALIDATING.
	if sm.SetToolCatalogStateIfEpoch(ToolCatalogPinVerified, inFlightEpoch) {
		t.Fatal("stale-epoch SetToolCatalogStateIfEpoch(PIN_VERIFIED) must return false")
	}
	if sm.ToolCatalogState() != ToolCatalogStaleRevalidating {
		t.Fatalf("state after stale-epoch rejection = %s, want STALE_REVALIDATING", sm.ToolCatalogState())
	}

	// Stale-epoch UNVERIFIED update is also rejected without overwriting STALE_REVALIDATING.
	if sm.SetToolCatalogStateIfEpoch(ToolCatalogUnverified, inFlightEpoch) {
		t.Fatal("stale-epoch SetToolCatalogStateIfEpoch(UNVERIFIED) must return false")
	}
	if sm.ToolCatalogState() != ToolCatalogStaleRevalidating {
		t.Fatalf("state after stale UNVERIFIED rejection = %s, want STALE_REVALIDATING", sm.ToolCatalogState())
	}

	// Matching epoch=3 succeeds.
	if !sm.SetToolCatalogStateIfEpoch(ToolCatalogPinVerified, 3) {
		t.Fatal("matching epoch=3 promotion must succeed")
	}

	// Once DRIFT_BLOCKED, OnToolsListChanged must not bump epoch and SetToolCatalogStateIfEpoch must return false.
	sm.OnToolsListValidated(errors.New("drift"))
	driftEpoch := sm.CatalogEpoch()
	sm.OnToolsListChanged()
	if sm.CatalogEpoch() != driftEpoch {
		t.Fatalf("epoch changed while DRIFT_BLOCKED: got %d, want %d", sm.CatalogEpoch(), driftEpoch)
	}
	if sm.SetToolCatalogStateIfEpoch(ToolCatalogPinVerified, driftEpoch) {
		t.Fatal("SetToolCatalogStateIfEpoch must return false when DRIFT_BLOCKED")
	}
	if sm.ToolCatalogState() != ToolCatalogDriftBlocked {
		t.Fatalf("ToolCatalogState = %s, want DRIFT_BLOCKED", sm.ToolCatalogState())
	}
}

func TestHITLSuspensionRefCountingAndTerminalPreservation(t *testing.T) {
	sm := NewSessionStateMachine()
	if err := sm.OnInitializeRequest(); err != nil {
		t.Fatalf("OnInitializeRequest: %v", err)
	}
	if err := sm.OnInitializedNotification(); err != nil {
		t.Fatalf("OnInitializedNotification: %v", err)
	}
	sm.OnToolsListValidated(nil)

	// Cannot SetSuspendedHITL before ACTIVE.
	initSM := NewSessionStateMachine()
	if pe, ok := AsProtocolError(initSM.SetSuspendedHITL()); !ok || pe.Code != ErrInvalidRequest {
		t.Fatalf("SetSuspendedHITL in INIT should fail with -32600, got %v", initSM.SetSuspendedHITL())
	}

	// Sequential ref-counting: two concurrent HITL suspensions keep SUSPENDED_HITL until both resume.
	if err := sm.SetSuspendedHITL(); err != nil {
		t.Fatalf("first SetSuspendedHITL: %v", err)
	}
	if err := sm.SetSuspendedHITL(); err != nil {
		t.Fatalf("second SetSuspendedHITL: %v", err)
	}
	if sm.SessionState() != SessionStateSuspendedHITL {
		t.Fatalf("state = %s, want SUSPENDED_HITL", sm.SessionState())
	}

	// First resume keeps SUSPENDED_HITL because 1 HITL is still pending.
	if err := sm.ResumeFromHITL(); err != nil {
		t.Fatalf("first ResumeFromHITL: %v", err)
	}
	if sm.SessionState() != SessionStateSuspendedHITL {
		t.Fatalf("state after 1st resume = %s, want SUSPENDED_HITL", sm.SessionState())
	}
	if pe, ok := AsProtocolError(sm.CheckRequestAllowed("tools/call")); !ok || pe.Code != ErrHITLTimeoutOrRejected {
		t.Fatalf("tools/call while 2nd HITL still pending should fail with -32013")
	}

	// Second resume transitions back to ACTIVE.
	if err := sm.ResumeFromHITL(); err != nil {
		t.Fatalf("second ResumeFromHITL: %v", err)
	}
	if sm.SessionState() != SessionStateActive {
		t.Fatalf("state after 2nd resume = %s, want ACTIVE", sm.SessionState())
	}
	if err := sm.CheckRequestAllowed("tools/call"); err != nil {
		t.Fatalf("tools/call after final resume failed: %v", err)
	}

	// Extra ResumeFromHITL in ACTIVE returns -32600.
	if pe, ok := AsProtocolError(sm.ResumeFromHITL()); !ok || pe.Code != ErrInvalidRequest {
		t.Fatalf("ResumeFromHITL in ACTIVE should fail with -32600")
	}

	// Concurrent HITL suspend/resume stress test.
	const goroutines = 32
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sm.SetSuspendedHITL(); err != nil {
				errs <- err
				return
			}
			if err := sm.ResumeFromHITL(); err != nil {
				errs <- err
				return
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent HITL ref-count error: %v", err)
	}
	if sm.SessionState() != SessionStateActive {
		t.Fatalf("state after balanced concurrent HITL = %s, want ACTIVE", sm.SessionState())
	}

	// Kill during SUSPENDED_HITL preserves KILLED across deferred ResumeFromHITL.
	if err := sm.SetSuspendedHITL(); err != nil {
		t.Fatalf("SetSuspendedHITL before Kill: %v", err)
	}
	sm.Kill()
	if pe, ok := AsProtocolError(sm.ResumeFromHITL()); !ok || pe.Code != ErrKillSwitchActive {
		t.Fatalf("ResumeFromHITL after Kill should return -32014, got %v", sm.ResumeFromHITL())
	}
	if sm.SessionState() != SessionStateKilled {
		t.Fatalf("state after Kill+Resume = %s, want KILLED", sm.SessionState())
	}

	// Close during SUSPENDED_HITL preserves CLOSED across deferred ResumeFromHITL.
	smClose := NewSessionStateMachine()
	_ = smClose.OnInitializeRequest()
	_ = smClose.OnInitializedNotification()
	_ = smClose.SetSuspendedHITL()
	smClose.Close()
	if pe, ok := AsProtocolError(smClose.ResumeFromHITL()); !ok || pe.Code != ErrPolicyDenied {
		t.Fatalf("ResumeFromHITL after Close should return -32012, got %v", smClose.ResumeFromHITL())
	}
	if smClose.SessionState() != SessionStateClosed {
		t.Fatalf("state after Close+Resume = %s, want CLOSED", smClose.SessionState())
	}
}

func TestJSONRPCEnvelope_MarshalJSON_EscapingAndRoundTrip(t *testing.T) {
	// Include control chars, quotes/backslash, HTML chars < & >, U+2028/U+2029,
	// multibyte UTF-8, and invalid UTF-8 bytes in Method, Extra key, and Extra value.
	specialMethod := "tools/call\x00\x01\b\f\n\r\t\x1b\"\\<>&\u2028\u2029中文\xff\x80"
	env := JSONRPCEnvelope{
		JSONRPC: "2.0",
		ID:      json.RawMessage("  7  "),
		Method:  specialMethod,
		Params:  json.RawMessage("{\n  \"k\": 1,\n  \"s\": \"a b\"\n}"),
		Extra: map[string]json.RawMessage{
			"k\b\f\n\u2028<>&\xff": json.RawMessage(`"v"`),
			"empty_ws":              json.RawMessage("   \t\n "),
		},
	}

	out, err := env.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON failed: %v", err)
	}
	if !json.Valid(out) {
		t.Fatalf("MarshalJSON produced invalid JSON: %s", out)
	}
	if bytes.Contains(out, []byte("\n")) {
		t.Fatalf("expected single-line JSON, got: %s", out)
	}

	outStr := string(out)
	// Verify RFC 8259 escapes & SetEscapeHTML(false) semantics.
	for _, mustContain := range []string{
		`\u0000`, `\u0001`, `\b`, `\f`, `\n`, `\r`, `\t`, `\u001b`, `\"`, `\\`,
		`<>&`, `\u2028`, `\u2029`, `中文`, `\ufffd`,
	} {
		if !strings.Contains(outStr, mustContain) {
			t.Fatalf("MarshalJSON output missing %q: %s", mustContain, outStr)
		}
	}
	for _, forbidden := range []string{`\u003c`, `\u003e`, `\u0026`, `\a`, `\v`, `\x1b`, `\'`} {
		if strings.Contains(outStr, forbidden) {
			t.Fatalf("MarshalJSON output must not contain %q: %s", forbidden, outStr)
		}
	}
	if strings.Contains(outStr, "empty_ws") {
		t.Fatalf("whitespace-only RawMessage should be omitted: %s", outStr)
	}

	// Verify round-trip equivalence with encoding/json (SetEscapeHTML(false)).
	var gotDecoded map[string]any
	if err := json.Unmarshal(out, &gotDecoded); err != nil {
		t.Fatalf("json.Unmarshal(MarshalJSON) failed: %v", err)
	}

	var refBuf bytes.Buffer
	refEnc := json.NewEncoder(&refBuf)
	refEnc.SetEscapeHTML(false)
	refObj := map[string]any{
		"jsonrpc": "2.0",
		"id":      7,
		"method":  specialMethod,
		"params":  map[string]any{"k": 1, "s": "a b"},
		"k\b\f\n\u2028<>&\ufffd": "v",
	}
	if err := refEnc.Encode(refObj); err != nil {
		t.Fatalf("refEnc.Encode failed: %v", err)
	}
	var wantDecoded map[string]any
	if err := json.Unmarshal(refBuf.Bytes(), &wantDecoded); err != nil {
		t.Fatalf("json.Unmarshal(ref) failed: %v", err)
	}

	gotMethod, _ := gotDecoded["method"].(string)
	wantMethod, _ := wantDecoded["method"].(string)
	if gotMethod != wantMethod {
		t.Fatalf("round-trip method mismatch:\ngot:  %q\nwant: %q", gotMethod, wantMethod)
	}
	if gotDecoded["k\b\f\n\u2028<>&\ufffd"] != "v" {
		t.Fatalf("round-trip extra key mismatch: %#v", gotDecoded)
	}

	// Invalid RawMessage must fail MarshalJSON rather than silently emitting corrupt JSON.
	badEnv := JSONRPCEnvelope{JSONRPC: "2.0", Params: json.RawMessage(`{invalid`)}
	if _, err := badEnv.MarshalJSON(); err == nil {
		t.Fatal("expected MarshalJSON error for invalid Params RawMessage")
	}
}

func TestCanonicalizeJSON_SinglePassEdgeCases(t *testing.T) {
	// Empty / whitespace-only -> -32600.
	for _, raw := range [][]byte{nil, []byte(""), []byte("  \t\n ")} {
		_, err := CanonicalizeJSON(raw, 64)
		if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrInvalidRequest {
			t.Fatalf("CanonicalizeJSON(%q) = %v, want -32600", raw, err)
		}
	}

	// Duplicate keys at root, nested object, array element, and with null value -> -32600.
	for _, raw := range []string{
		`{"a":1,"a":2}`,
		`{"a":null,"a":1}`,
		`{"outer":{"x":1,"x":2}}`,
		`{"arr":[{"k":1},{"k":1,"k":2}]}`,
	} {
		_, err := CanonicalizeJSON([]byte(raw), 64)
		if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrInvalidRequest {
			t.Fatalf("CanonicalizeJSON(%s) = %v, want -32600", raw, err)
		}
	}

	// Trailing tokens -> -32600.
	for _, raw := range []string{
		`{"a":1}{"b":2}`,
		`{"a":1} 123`,
		`[1] trailing`,
	} {
		_, err := CanonicalizeJSON([]byte(raw), 64)
		if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrInvalidRequest {
			t.Fatalf("CanonicalizeJSON(%s) = %v, want -32600", raw, err)
		}
	}

	// MaxDepth boundary (exact 4 succeeds, 5 fails with -32002, 10000 fails without stack overflow).
	makeNested := func(depth int) []byte {
		var b bytes.Buffer
		for i := 0; i < depth; i++ {
			b.WriteString(`{"n":`)
		}
		b.WriteString("1")
		for i := 0; i < depth; i++ {
			b.WriteByte('}')
		}
		return b.Bytes()
	}
	if got, err := CanonicalizeJSON(makeNested(4), 4); err != nil || string(got) != `{"n":{"n":{"n":{"n":1}}}}` {
		t.Fatalf("depth 4 failed: got=%s err=%v", got, err)
	}
	if _, err := CanonicalizeJSON(makeNested(5), 4); err == nil {
		if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrFrameLimitExceeded {
			t.Fatalf("depth 5 want -32002, got %v", err)
		}
	} else if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrFrameLimitExceeded {
		t.Fatalf("depth 5 want -32002, got %v", err)
	}
	if _, err := CanonicalizeJSON(makeNested(10000), 64); err == nil {
		t.Fatal("depth 10000 should fail")
	} else if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrFrameLimitExceeded {
		t.Fatalf("depth 10000 want -32002, got %v", err)
	}

	// Empty containers, scalars, key sorting, < >& unescaped, json.Number fidelity.
	cases := []struct {
		in   string
		want string
	}{
		{`{  }`, `{}`},
		{`[  ]`, `[]`},
		{`null`, `null`},
		{`9007199254740993`, `9007199254740993`},
		{`{ "z": [], "a": {}, "m": "x<y>&z", "n": 9007199254740993 }`, `{"a":{},"m":"x<y>&z","n":9007199254740993,"z":[]}`},
	}
	for _, tc := range cases {
		got, err := CanonicalizeJSON([]byte(tc.in), 64)
		if err != nil {
			t.Fatalf("CanonicalizeJSON(%s) failed: %v", tc.in, err)
		}
		if string(got) != tc.want {
			t.Fatalf("CanonicalizeJSON(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

type stubSSRFResolver struct {
	addrs []netip.Addr
	err   error
}

func (r stubSSRFResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return r.addrs, r.err
}

func TestM1A_ProtocolErrorDataAndMarshalWithData(t *testing.T) {
	data := &ProtocolErrorData{
		RuleID:      "RULE_TAINT_BLOCKED",
		ServerID:    "github",
		ToolName:    "push_file",
		TaintReason: "TAINT_UNTRUSTED_EXTERNAL",
		Remediation: "Clear taint or request HITL approval",
	}
	pe := &ProtocolError{
		Code:    ErrTaintFlowBlocked,
		Message: "tainted flow <blocked> & denied",
		Data:    data,
	}
	if pe.ErrorCode() != ErrTaintFlowBlocked {
		t.Fatalf("ErrorCode() = %d, want %d", pe.ErrorCode(), ErrTaintFlowBlocked)
	}

	out, err := MarshalErrorResponseWithData(json.RawMessage(`"req-7"`), pe.Code, pe.Message, pe.Data)
	if err != nil {
		t.Fatalf("MarshalErrorResponseWithData failed: %v", err)
	}
	if bytes.Contains(out, []byte("\n")) {
		t.Fatalf("expected single-line JSON, got %q", out)
	}
	if bytes.Contains(out, []byte(`\u003c`)) || !bytes.Contains(out, []byte("<blocked> & denied")) {
		t.Fatalf("HTML escaping should be disabled, got %q", out)
	}

	var decoded struct {
		JSONRPC string `json:"jsonrpc"`
		ID      string `json:"id"`
		Error   struct {
			Code    int                `json:"code"`
			Message string             `json:"message"`
			Data    *ProtocolErrorData `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if decoded.Error.Data == nil || decoded.Error.Data.RuleID != "RULE_TAINT_BLOCKED" || decoded.Error.Data.ServerID != "github" {
		t.Fatalf("unexpected decoded Error.Data: %+v", decoded.Error.Data)
	}
	if strings.Contains(string(out), `"field"`) {
		t.Fatalf("expected empty Field omitted via omitempty, got %s", out)
	}

	// Typed nil *ProtocolErrorData should be omitted cleanly.
	var nilData *ProtocolErrorData
	outNil, err := MarshalErrorResponseWithData(nil, ErrPolicyDenied, "denied", nilData)
	if err != nil {
		t.Fatalf("MarshalErrorResponseWithData(nilData) failed: %v", err)
	}
	if strings.Contains(string(outNil), `"data"`) {
		t.Fatalf("expected nil data omitted, got %s", outNil)
	}
}

func TestM1A_SessionStateInitializingGuidance(t *testing.T) {
	sm := NewSessionStateMachine()
	if err := sm.OnInitializeRequest(); err != nil {
		t.Fatalf("OnInitializeRequest failed: %v", err)
	}

	for _, method := range []string{"tools/call", "tools/list", "resources/read", "prompts/get"} {
		err := sm.CheckRequestAllowed(method)
		pe, ok := AsProtocolError(err)
		if !ok || pe.Code != ErrPolicyDenied {
			t.Fatalf("%s in INITIALIZING: got err=%v, want -32012", method, err)
		}
		if !strings.Contains(pe.Message, "notifications/initialized") || !strings.Contains(pe.Message, method) {
			t.Fatalf("%s in INITIALIZING: message %q should guide client to send notifications/initialized", method, pe.Message)
		}
	}

	// ping, notifications/cancelled, and notifications/initialized remain permitted in INITIALIZING.
	for _, allowed := range []string{"ping", "notifications/cancelled", "notifications/initialized"} {
		if err := sm.CheckRequestAllowed(allowed); err != nil {
			t.Fatalf("%s should be allowed in INITIALIZING, got %v", allowed, err)
		}
	}
}

func TestM1A_SSRFOptionsCIDRHostAndCloudMetadata(t *testing.T) {
	ctx := context.Background()

	// 1. AllowedCIDRs permits private IP and ::ffff: mapped IP, while blocking non-matching private IPs.
	optsCIDR := SSRFOptions{
		AllowedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.20.0.0/16"),
			netip.MustParsePrefix("127.0.0.1/32"),
		},
	}
	for _, allowed := range []string{"10.20.1.5", "::ffff:10.20.1.5", "127.0.0.1", "::ffff:127.0.0.1"} {
		if IsBlockedSSRFIPWithOptions(netip.MustParseAddr(allowed), optsCIDR) {
			t.Fatalf("expected %s allowed by AllowedCIDRs", allowed)
		}
	}
	for _, blocked := range []string{"10.21.0.1", "192.168.1.1", "169.254.169.254", "100.100.100.200", "fd00:ec2::254"} {
		if !IsBlockedSSRFIPWithOptions(netip.MustParseAddr(blocked), optsCIDR) {
			t.Fatalf("expected %s blocked under optsCIDR", blocked)
		}
	}

	// 2. AllowPrivate == true still blocks cloud metadata ranges unless explicitly in AllowedCIDRs.
	optsPrivate := SSRFOptions{AllowPrivate: true}
	for _, allowed := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.1.2", "::1"} {
		if IsBlockedSSRFIPWithOptions(netip.MustParseAddr(allowed), optsPrivate) {
			t.Fatalf("expected non-metadata private IP %s allowed with AllowPrivate=true", allowed)
		}
	}
	for _, meta := range []string{
		"169.254.169.254",
		"169.254.0.1",
		"::ffff:169.254.169.254",
		"100.100.100.200",
		"::ffff:100.100.100.200",
		"fd00:ec2::254",
		"64:ff9b::169.254.169.254",
	} {
		if !IsBlockedSSRFIPWithOptions(netip.MustParseAddr(meta), optsPrivate) {
			t.Fatalf("expected cloud metadata IP %s blocked even when AllowPrivate=true", meta)
		}
	}
	for _, metaURL := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://2852039166/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
	} {
		if err := ValidateSSRFURLStaticWithOptions(metaURL, optsPrivate); !IsSSRFError(err) {
			t.Fatalf("expected static SSRF block for metadata URL %q with AllowPrivate=true, got %v", metaURL, err)
		}
	}

	// Explicit metadata CIDR in AllowedCIDRs permits that exact metadata endpoint.
	optsExplicitMeta := SSRFOptions{
		AllowPrivate: true,
		AllowedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("169.254.169.254/32"),
			netip.MustParsePrefix("100.100.100.200/32"),
			netip.MustParsePrefix("fd00:ec2::254/128"),
		},
	}
	for _, meta := range []string{"169.254.169.254", "100.100.100.200", "fd00:ec2::254"} {
		if IsBlockedSSRFIPWithOptions(netip.MustParseAddr(meta), optsExplicitMeta) {
			t.Fatalf("expected explicit metadata CIDR to permit %s", meta)
		}
	}
	if !IsBlockedSSRFIPWithOptions(netip.MustParseAddr("169.254.1.1"), optsExplicitMeta) {
		t.Fatal("non-listed 169.254.1.1 must remain blocked")
	}

	// 3. AllowedHosts & DNS resolution via offline stubResolver.
	optsHost := SSRFOptions{
		AllowedHosts: []string{"mcp.internal", "localhost", "*.evil.internal"},
	}
	if err := ValidateSSRFURLStaticWithOptions("http://localhost:8080/mcp", optsHost); err != nil {
		t.Fatalf("expected localhost allowed via AllowedHosts, got %v", err)
	}
	if err := ValidateSSRFURLStaticWithOptions("http://sub.evil.internal/mcp", optsHost); err != nil {
		t.Fatalf("static host syntax check passed; DNS should fail or block if private")
	}
	addrs, err := ValidateSSRFURLWithOptions(ctx, "https://mcp.internal/v1", optsHost, stubSSRFResolver{
		addrs: []netip.Addr{netip.MustParseAddr("10.1.2.3")},
	})
	if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("10.1.2.3") {
		t.Fatalf("expected mcp.internal -> 10.1.2.3 allowed, got (%v, %v)", addrs, err)
	}
	// AllowedHost resolving to cloud metadata must still be blocked.
	if _, err := ValidateSSRFURLWithOptions(ctx, "https://mcp.internal/v1", optsHost, stubSSRFResolver{
		addrs: []netip.Addr{netip.MustParseAddr("169.254.169.254")},
	}); !IsSSRFError(err) {
		t.Fatalf("expected metadata DNS resolution blocked even for AllowedHost, got %v", err)
	}
	// Wildcard AllowedHosts entry must NOT match sub.evil.internal.
	if _, err := ValidateSSRFURLWithOptions(ctx, "https://sub.evil.internal/v1", optsHost, stubSSRFResolver{
		addrs: []netip.Addr{netip.MustParseAddr("10.1.2.3")},
	}); !IsSSRFError(err) {
		t.Fatalf("expected wildcard AllowedHosts entry ignored, got %v", err)
	}
	// AllowPrivate=true with explicit resolver still blocks cloud metadata DNS resolution.
	if _, err := ValidateSSRFURLWithOptions(ctx, "https://rebind.example/v1", optsPrivate, stubSSRFResolver{
		addrs: []netip.Addr{netip.MustParseAddr("100.100.100.200")},
	}); !IsSSRFError(err) {
		t.Fatalf("expected metadata DNS resolution blocked even with AllowPrivate=true, got %v", err)
	}
}
