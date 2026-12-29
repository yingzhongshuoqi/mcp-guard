package policy

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

const defaultClassifierTimeout = 150 * time.Millisecond

// ClassifyInput is passed to an optional secondary ClassifierHook after static policy checks pass.
type ClassifyInput struct {
	ServerID  string          `json:"server_id"`
	SessionID string          `json:"session_id"`
	ToolName  string          `json:"tool_name"`
	RiskLevel string          `json:"risk_level"`
	Tags      []string        `json:"tags"`
	Arguments json.RawMessage `json:"arguments"`
}

// ClassifyVerdict represents the decision returned by a ClassifierHook.
type ClassifyVerdict struct {
	Allow  bool   `json:"allow"`
	Reason string `json:"reason,omitempty"`
}

// ClassifierHook evaluates a tool invocation with an external/secondary classifier.
type ClassifierHook interface {
	Classify(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error)
}

// ClassifierHookFunc adapts a plain function to ClassifierHook.
type ClassifierHookFunc func(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error)

// Classify implements ClassifierHook.
func (f ClassifierHookFunc) Classify(ctx context.Context, in ClassifyInput) (ClassifyVerdict, error) {
	return f(ctx, in)
}

// ClassifierOutcome describes the proxy routing outcome after evaluating ClassifierHook.
type ClassifierOutcome struct {
	Allowed        bool
	TimedOut       bool
	Err            error
	Reason         string
	EscalateToHITL bool
	AuditDecision  string // "CLASSIFIER_TIMEOUT" on low-risk timeout/error
}

type classifierCallResult struct {
	verdict ClassifyVerdict
	err     error
}

// EvaluateClassifier executes hook with a strict wall-clock deadline of timeoutMs
// (defaulting to 150ms when timeoutMs <= 0). Even if hook ignores ctx.Done(),
// EvaluateClassifier returns promptly on timeout.
func EvaluateClassifier(ctx context.Context, hook ClassifierHook, timeoutMs int, in ClassifyInput) ClassifierOutcome {
	if hook == nil {
		return ClassifierOutcome{Allowed: true}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = defaultClassifierTimeout
	}

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resCh := make(chan classifierCallResult, 1)
	go func() {
		verdict, err := hook.Classify(cctx, in)
		resCh <- classifierCallResult{verdict: verdict, err: err}
	}()

	select {
	case res := <-resCh:
		if res.err == nil {
			if !res.verdict.Allow {
				return ClassifierOutcome{
					Allowed: false,
					Reason:  res.verdict.Reason,
				}
			}
			return ClassifierOutcome{
				Allowed: true,
				Reason:  res.verdict.Reason,
			}
		}
		return classifierFallbackOutcome(in.RiskLevel, res.err)
	case <-cctx.Done():
		return classifierFallbackOutcome(in.RiskLevel, cctx.Err())
	}
}

func classifierFallbackOutcome(riskLevel string, err error) ClassifierOutcome {
	risk := strings.ToLower(strings.TrimSpace(riskLevel))
	if risk == "medium" || risk == "high" || risk == "critical" {
		return ClassifierOutcome{
			Allowed:        false,
			TimedOut:       true,
			Err:            err,
			EscalateToHITL: true,
		}
	}
	return ClassifierOutcome{
		Allowed:        true,
		TimedOut:       true,
		Err:            err,
		EscalateToHITL: false,
		AuditDecision:  "CLASSIFIER_TIMEOUT",
	}
}
