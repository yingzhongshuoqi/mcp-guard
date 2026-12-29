package policy

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestEvaluateClassifierNilAndVerdicts(t *testing.T) {
	in := ClassifyInput{
		ServerID:  "fs",
		SessionID: "s1",
		ToolName:  "read_file",
		RiskLevel: "low",
		Arguments: json.RawMessage(`{"path":"/tmp/a"}`),
	}

	if out := EvaluateClassifier(context.Background(), nil, 150, in); !out.Allowed || out.TimedOut || out.EscalateToHITL {
		t.Fatalf("expected nil hook to allow cleanly, got %+v", out)
	}

	allowHook := ClassifierHookFunc(func(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error) {
		return ClassifyVerdict{Allow: true, Reason: "benign"}, nil
	})
	if out := EvaluateClassifier(context.Background(), allowHook, 150, in); !out.Allowed || out.TimedOut || out.Reason != "benign" {
		t.Fatalf("unexpected allow outcome: %+v", out)
	}

	denyHook := ClassifierHookFunc(func(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error) {
		return ClassifyVerdict{Allow: false, Reason: "prompt injection detected"}, nil
	})
	out := EvaluateClassifier(context.Background(), denyHook, 150, in)
	if out.Allowed || out.EscalateToHITL || out.TimedOut || out.Reason != "prompt injection detected" {
		t.Fatalf("unexpected deny outcome: %+v", out)
	}
}

func TestEvaluateClassifierWallClockTimeout(t *testing.T) {
	// Hook ignores ctx.Done() and sleeps 300ms; 150ms deadline must still return promptly.
	slowCh := make(chan struct{})
	defer close(slowCh)
	slowHook := ClassifierHookFunc(func(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error) {
		select {
		case <-time.After(300 * time.Millisecond):
		case <-slowCh:
		}
		return ClassifyVerdict{Allow: true}, nil
	})

	start := time.Now()
	lowOut := EvaluateClassifier(context.Background(), slowHook, 0, ClassifyInput{
		ToolName:  "search",
		RiskLevel: "low",
	})
	elapsed := time.Since(start)
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("EvaluateClassifier did not enforce 150ms wall-clock timeout: elapsed=%v", elapsed)
	}
	if !lowOut.Allowed || !lowOut.TimedOut || lowOut.EscalateToHITL || lowOut.AuditDecision != "CLASSIFIER_TIMEOUT" {
		t.Fatalf("unexpected low-risk timeout outcome: %+v", lowOut)
	}

	for _, risk := range []string{"medium", "high", "critical", " HIGH "} {
		out := EvaluateClassifier(context.Background(), slowHook, 50, ClassifyInput{
			ToolName:  "exec_cmd",
			RiskLevel: risk,
		})
		if out.Allowed || !out.TimedOut || !out.EscalateToHITL {
			t.Fatalf("risk=%q timeout must escalate to HITL and never allow: %+v", risk, out)
		}
	}
}

func TestEvaluateClassifierErrors(t *testing.T) {
	errHook := ClassifierHookFunc(func(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error) {
		return ClassifyVerdict{}, errors.New("classifier backend down")
	})

	lowOut := EvaluateClassifier(context.Background(), errHook, 150, ClassifyInput{RiskLevel: ""})
	if !lowOut.Allowed || !lowOut.TimedOut || lowOut.EscalateToHITL || lowOut.AuditDecision != "CLASSIFIER_TIMEOUT" || lowOut.Err == nil {
		t.Fatalf("unexpected empty/low-risk error outcome: %+v", lowOut)
	}

	highOut := EvaluateClassifier(context.Background(), errHook, 150, ClassifyInput{RiskLevel: "high"})
	if highOut.Allowed || !highOut.TimedOut || !highOut.EscalateToHITL || highOut.Err == nil {
		t.Fatalf("unexpected high-risk error outcome: %+v", highOut)
	}
}
