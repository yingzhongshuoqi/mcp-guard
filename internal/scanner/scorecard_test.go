package scanner

import (
	"strings"
	"testing"
)

func TestSecurityCard_GradingScaleAndTrifecta(t *testing.T) {
	cases := []struct {
		name      string
		report    *ConfigScanReport
		wantGrade string
		wantScore int
	}{
		{
			name:      "nil report yields A+",
			report:    nil,
			wantGrade: "A+",
			wantScore: 0,
		},
		{
			name: "zero findings yields A+",
			report: &ConfigScanReport{
				RiskScore: 0,
				Summary:   ConfigScanSummary{FilesScanned: 2, TotalFindings: 0},
			},
			wantGrade: "A+",
			wantScore: 0,
		},
		{
			name: "score 1..15 without critical yields A",
			report: &ConfigScanReport{
				RiskScore: 10,
				Findings: []ConfigFinding{
					{Severity: "LOW", RuleID: ConfigRuleUnwrappedServer, ServerName: "s1", FilePath: "/tmp/a.json"},
					{Severity: "LOW", RuleID: ConfigRuleUnwrappedServer, ServerName: "s2", FilePath: "/tmp/a.json"},
				},
				Summary: ConfigScanSummary{TotalFindings: 2, Low: 2},
			},
			wantGrade: "A",
			wantScore: 10,
		},
		{
			name: "score 16..34 without critical yields B",
			report: &ConfigScanReport{
				RiskScore: 20,
				Findings: []ConfigFinding{
					{Severity: SeverityMedium, RuleID: ConfigRuleUnwrappedServer, ServerName: "s1", FilePath: "/tmp/a.json"},
				},
				Summary: ConfigScanSummary{TotalFindings: 1, Medium: 1},
			},
			wantGrade: "B",
			wantScore: 20,
		},
		{
			name: "score 35..54 without critical yields C",
			report: &ConfigScanReport{
				RiskScore: 40,
				Findings: []ConfigFinding{
					{Severity: SeverityMedium, RuleID: ConfigRuleUnwrappedServer, ServerName: "s1", FilePath: "/tmp/a.json"},
					{Severity: SeverityMedium, RuleID: ConfigRuleUnwrappedServer, ServerName: "s2", FilePath: "/tmp/a.json"},
				},
				Summary: ConfigScanSummary{TotalFindings: 2, Medium: 2},
			},
			wantGrade: "C",
			wantScore: 40,
		},
		{
			name: "score 55..74 without critical yields D",
			report: &ConfigScanReport{
				RiskScore: 60,
				Findings: []ConfigFinding{
					{Severity: SeverityHigh, RuleID: ConfigRuleBroadRootMount, ServerName: "fs", FilePath: "/tmp/a.json"},
					{Severity: SeverityHigh, RuleID: ConfigRuleBroadRootMount, ServerName: "fs2", FilePath: "/tmp/a.json"},
				},
				Summary: ConfigScanSummary{TotalFindings: 2, High: 2},
			},
			wantGrade: "D",
			wantScore: 60,
		},
		{
			name: "score >= 75 without critical yields F",
			report: &ConfigScanReport{
				RiskScore: 80,
				Findings: []ConfigFinding{
					{Severity: SeverityHigh, RuleID: ConfigRuleBroadRootMount, ServerName: "fs", FilePath: "/tmp/a.json"},
					{Severity: SeverityHigh, RuleID: ConfigRuleBroadRootMount, ServerName: "fs2", FilePath: "/tmp/a.json"},
					{Severity: SeverityMedium, RuleID: ConfigRuleUnwrappedServer, ServerName: "fs", FilePath: "/tmp/a.json"},
				},
				Summary: ConfigScanSummary{TotalFindings: 3, High: 2, Medium: 1},
			},
			wantGrade: "F",
			wantScore: 80,
		},
		{
			name: "any critical finding yields F even if score < 75",
			report: &ConfigScanReport{
				RiskScore: 50,
				Findings: []ConfigFinding{
					{Severity: SeverityCritical, RuleID: ConfigRulePlaintextSecret, ServerName: "gh", FilePath: "/tmp/a.json"},
				},
				Summary: ConfigScanSummary{TotalFindings: 1, Critical: 1},
			},
			wantGrade: "F",
			wantScore: 50,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			card := BuildSecurityCard(tc.report, []string{"claude", "cursor"})
			if card.Grade != tc.wantGrade {
				t.Fatalf("got grade %q, want %q (score=%d)", card.Grade, tc.wantGrade, card.Score)
			}
			if card.Score != tc.wantScore {
				t.Fatalf("got score %d, want %d", card.Score, tc.wantScore)
			}
		})
	}

	// Lethal Trifecta status propagation
	trifectaRep := &ConfigScanReport{
		RiskScore: 90,
		Findings: []ConfigFinding{
			{Severity: SeverityCritical, RuleID: ConfigRuleLethalTrifecta, ServerName: "fs, github, shell", FilePath: "/Users/alice/.cursor/mcp.json"},
			{Severity: SeverityMedium, RuleID: ConfigRuleUnwrappedServer, ServerName: "fs", FilePath: "/Users/alice/.cursor/mcp.json"},
		},
		LethalTrifecta: &LethalTrifectaSummary{
			Detected:                true,
			PrivateDataServers:      []string{"fs"},
			UntrustedContentServers: []string{"github"},
			ExfilSinkServers:        []string{"shell"},
		},
	}
	card := BuildSecurityCard(trifectaRep, []string{"cursor"})
	if !card.LethalTrifecta {
		t.Fatal("expected card.LethalTrifecta=true")
	}
	if card.Grade != "F" {
		t.Fatalf("expected grade F on Lethal Trifecta, got %q", card.Grade)
	}
	if !strings.Contains(card.ShareSummary, "EXPOSED") {
		t.Fatalf("expected ShareSummary to contain EXPOSED, got %q", card.ShareSummary)
	}
}

func TestSecurityCard_BilingualAndANSIvsPlain(t *testing.T) {
	rep := &ConfigScanReport{
		RiskScore: 50,
		Findings: []ConfigFinding{
			{Severity: SeverityHigh, RuleID: ConfigRuleBroadRootMount, ServerName: "fs", FilePath: "/tmp/mcp.json"},
			{Severity: SeverityMedium, RuleID: ConfigRuleUnwrappedServer, ServerName: "fs", FilePath: "/tmp/mcp.json"},
		},
		Summary: ConfigScanSummary{TotalFindings: 2, High: 1, Medium: 1},
	}
	card := BuildSecurityCard(rep, []string{"claude", "cursor", "codex"})

	enPlain := FormatSecurityCard(card, "en", false)
	if strings.Contains(enPlain, "\x1b[") {
		t.Fatalf("plain mode must not contain ANSI escape sequences:\n%s", enPlain)
	}
	for _, want := range []string{
		"WardCage",
		"Grade C (50/100)",
		"Claude Code",
		"Cursor",
		"Codex",
		"SAFE",
		"npx wardcage scan",
		"wardcage setup",
	} {
		if !strings.Contains(enPlain, want) {
			t.Fatalf("English plain card missing %q:\n%s", want, enPlain)
		}
	}

	enColor := FormatSecurityCard(card, "en", true)
	if !strings.Contains(enColor, "\x1b[") {
		t.Fatalf("color mode should include ANSI escape sequences:\n%s", enColor)
	}

	zhPlain := FormatSecurityCard(card, "zh", false)
	if strings.Contains(zhPlain, "\x1b[") {
		t.Fatalf("zh plain mode must not contain ANSI escape sequences:\n%s", zhPlain)
	}
	for _, want := range []string{
		"安全体检卡",
		"评级 C (50/100)",
		"安全 (SAFE)",
		"npx wardcage scan",
		"wardcage setup",
	} {
		if !strings.Contains(zhPlain, want) {
			t.Fatalf("Chinese plain card missing %q:\n%s", want, zhPlain)
		}
	}
}

func TestSecurityCard_ZeroLeakRedaction(t *testing.T) {
	fakeGH := "ghp_" + "SecretLeak1234567890"
	fakeOAI := "sk-proj-" + "SecretLeak1234567890"
	unixPath := "/Users/alice/.cursor/mcp.json"
	winPath := `C:\Users\bob\AppData\Roaming\Claude\claude_desktop_config.json`

	rep := &ConfigScanReport{
		ScannedFiles: []string{unixPath, winPath},
		RiskScore:    100,
		RiskLevel:    "CRITICAL",
		Findings: []ConfigFinding{
			{
				FilePath:    unixPath,
				Format:      "json",
				ServerName:  "alice-secret-github",
				RuleID:      ConfigRulePlaintextSecret,
				Severity:    SeverityCritical,
				Description: "Plaintext secret in GITHUB_TOKEN",
				Excerpt:     "GITHUB_TOKEN=" + fakeGH,
				Remediation: "Use env:GITHUB_TOKEN",
			},
			{
				FilePath:    winPath,
				Format:      "json",
				ServerName:  "bob-private-fs",
				RuleID:      ConfigRuleBroadRootMount,
				Severity:    SeverityHigh,
				Description: "Broad root mount",
				Excerpt:     `C:\Users\bob`,
				Remediation: "Restrict root",
			},
			{
				FilePath:    winPath,
				Format:      "json",
				ServerName:  "bob-openai-srv",
				RuleID:      ConfigRuleUnwrappedServer,
				Severity:    SeverityMedium,
				Description: "Unwrapped",
				Excerpt:     "npx server --token=" + fakeOAI,
				Remediation: "wardcage wrap",
			},
			{
				FilePath:   unixPath,
				Format:     "json",
				ServerName: "alice-secret-github, bob-private-fs",
				RuleID:     ConfigRuleLethalTrifecta,
				Severity:   SeverityCritical,
				Excerpt:    "private=[bob-private-fs]",
			},
		},
		Summary: ConfigScanSummary{
			FilesScanned:  2,
			TotalFindings: 4,
			Critical:      2,
			High:          1,
			Medium:        1,
		},
		LethalTrifecta: &LethalTrifectaSummary{
			Detected:                true,
			PrivateDataServers:      []string{"bob-private-fs"},
			UntrustedContentServers: []string{"alice-secret-github"},
			ExfilSinkServers:        []string{"alice-secret-github"},
		},
	}

	// Pass even raw paths in clients slice to verify sanitization strips paths/usernames.
	card := BuildSecurityCard(rep, []string{unixPath, winPath})
	outputs := []string{
		card.ShareSummary,
		strings.Join(card.DetectedClients, ","),
		FormatSecurityCard(card, "en", false),
		FormatSecurityCard(card, "en", true),
		FormatSecurityCard(card, "zh", false),
		FormatSecurityCard(card, "zh", true),
	}

	forbiddenSubstrings := []string{
		"alice",
		"bob",
		"/Users/",
		`C:\Users\`,
		"mcp.json",
		"claude_desktop_config.json",
		fakeGH,
		fakeOAI,
		"ghp_",
		"sk-proj-",
		"alice-secret-github",
		"bob-private-fs",
		"bob-openai-srv",
		"--token=",
	}

	for _, out := range outputs {
		for _, bad := range forbiddenSubstrings {
			if strings.Contains(out, bad) {
				t.Fatalf("security card leaked forbidden substring %q in output:\n%s", bad, out)
			}
		}
	}

	// Ensure sanitized clients still resolved cleanly to Cursor and Claude Code.
	joinedClients := strings.Join(card.DetectedClients, ",")
	if !strings.Contains(joinedClients, "Cursor") || !strings.Contains(joinedClients, "Claude") {
		t.Fatalf("expected sanitized client names Cursor and Claude, got %v", card.DetectedClients)
	}
}
