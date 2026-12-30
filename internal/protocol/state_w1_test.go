package protocol

import "testing"

func TestWave1CheckRequestAllowedResourcesPromptsAndHITLCancel(t *testing.T) {
	// 1. Pure resource/prompt session (ToolCatalogUnverified) allows resources/read & prompts/get in ACTIVE.
	sm := NewSessionStateMachine()
	if err := sm.CheckRequestAllowed("resources/read"); err == nil {
		t.Fatal("expected resources/read to fail before ACTIVE")
	}
	if err := sm.CheckRequestAllowed("prompts/get"); err == nil {
		t.Fatal("expected prompts/get to fail before ACTIVE")
	}
	if err := sm.CheckRequestAllowed("notifications/cancelled"); err == nil {
		t.Fatal("expected notifications/cancelled to fail in INIT")
	}

	if err := sm.OnInitializeRequest(); err != nil {
		t.Fatalf("OnInitializeRequest: %v", err)
	}
	if err := sm.CheckRequestAllowed("notifications/cancelled"); err != nil {
		t.Fatalf("notifications/cancelled should be allowed in INITIALIZING, got: %v", err)
	}
	if err := sm.OnInitializedNotification(); err != nil {
		t.Fatalf("OnInitializedNotification: %v", err)
	}

	if sm.ToolCatalogState() != ToolCatalogUnverified {
		t.Fatalf("expected UNVERIFIED before tools/list, got %s", sm.ToolCatalogState())
	}
	if err := sm.CheckRequestAllowed("resources/read"); err != nil {
		t.Fatalf("pure resource session should allow resources/read in UNVERIFIED, got: %v", err)
	}
	if err := sm.CheckRequestAllowed("prompts/get"); err != nil {
		t.Fatalf("pure prompt session should allow prompts/get in UNVERIFIED, got: %v", err)
	}

	// 2. While SUSPENDED_HITL, notifications/cancelled is permitted, whereas tools/call,
	//    resources/read, and prompts/get are blocked with ErrHITLTimeoutOrRejected (-32013).
	if err := sm.SetSuspendedHITL(); err != nil {
		t.Fatalf("SetSuspendedHITL: %v", err)
	}
	if err := sm.CheckRequestAllowed("notifications/cancelled"); err != nil {
		t.Fatalf("notifications/cancelled must be allowed in SUSPENDED_HITL, got: %v", err)
	}
	for _, blocked := range []string{"tools/call", "resources/read", "prompts/get"} {
		err := sm.CheckRequestAllowed(blocked)
		pe, ok := AsProtocolError(err)
		if !ok || pe.Code != ErrHITLTimeoutOrRejected {
			t.Fatalf("%s during SUSPENDED_HITL: got (%v, %v), want ErrHITLTimeoutOrRejected", blocked, err, ok)
		}
	}
	if err := sm.ResumeFromHITL(); err != nil {
		t.Fatalf("ResumeFromHITL: %v", err)
	}

	// 3. When ToolCatalogDriftBlocked, BOTH resources/read and prompts/get MUST fail with -32010 (ErrRugPullDetected).
	sm.SetToolCatalogState(ToolCatalogDriftBlocked)
	for _, m := range []string{"tools/call", "resources/read", "prompts/get"} {
		err := sm.CheckRequestAllowed(m)
		pe, ok := AsProtocolError(err)
		if !ok || pe.Code != ErrRugPullDetected {
			t.Fatalf("%s under DRIFT_BLOCKED: got (%v, %v), want ErrRugPullDetected (-32010)", m, err, ok)
		}
	}

	// 4. Terminal states (KILLED / CLOSED) still reject notifications/cancelled.
	sm.Kill()
	if err := sm.CheckRequestAllowed("notifications/cancelled"); err == nil {
		t.Fatal("expected notifications/cancelled to fail in KILLED")
	} else if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrKillSwitchActive {
		t.Fatalf("expected ErrKillSwitchActive, got %v", err)
	}

	sm2 := NewSessionStateMachine()
	_ = sm2.OnInitializeRequest()
	_ = sm2.OnInitializedNotification()
	sm2.Close()
	if err := sm2.CheckRequestAllowed("notifications/cancelled"); err == nil {
		t.Fatal("expected notifications/cancelled to fail in CLOSED")
	} else if pe, ok := AsProtocolError(err); !ok || pe.Code != ErrPolicyDenied {
		t.Fatalf("expected ErrPolicyDenied, got %v", err)
	}
}
