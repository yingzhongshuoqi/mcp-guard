package scanner

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// SecurityCard is a 100%-redacted, shareable summary of a ConfigScanReport.
// It intentionally excludes file paths, OS usernames, secret excerpts, server names,
// and custom CLI arguments so it can be safely shared in terminals and screenshots.
type SecurityCard struct {
	Grade            string   `json:"grade"`
	Score            int      `json:"score"`
	DetectedClients  []string `json:"detected_clients"`
	ServerCount      int      `json:"server_count"`
	CriticalCount    int      `json:"critical_count"`
	HighCount        int      `json:"high_count"`
	MediumCount      int      `json:"medium_count"`
	LowCount         int      `json:"low_count"`
	PlaintextSecrets int      `json:"plaintext_secrets"`
	WideRoots        int      `json:"wide_roots"`
	UnwrappedServers int      `json:"unwrapped_servers"`
	LethalTrifecta   bool     `json:"lethal_trifecta"`
	ShareSummary     string   `json:"share_summary"`
}

// BuildSecurityCard constructs a redacted SecurityCard from report and detected client names.
func BuildSecurityCard(report *ConfigScanReport, clients []string) *SecurityCard {
	card := &SecurityCard{
		Grade:           "A+",
		DetectedClients: make([]string, 0),
	}

	if report != nil {
		var (
			crit, high, med, low int
			secrets, roots       int
			unwrapped            int
			trifecta             bool
		)
		serverKeys := make(map[string]struct{})
		trifectaServers := make(map[string]struct{})

		for _, f := range report.Findings {
			switch strings.ToUpper(strings.TrimSpace(f.Severity)) {
			case SeverityCritical:
				crit++
			case SeverityHigh:
				high++
			case SeverityMedium:
				med++
			default:
				low++
			}

			switch f.RuleID {
			case ConfigRulePlaintextSecret:
				secrets++
				if f.ServerName != "" && !strings.HasPrefix(f.ServerName, "inputs[") {
					serverKeys[f.FilePath+"\x00"+f.ServerName] = struct{}{}
				}
			case ConfigRuleBroadRootMount:
				roots++
				if f.ServerName != "" {
					serverKeys[f.FilePath+"\x00"+f.ServerName] = struct{}{}
				}
			case ConfigRuleUnwrappedServer:
				unwrapped++
				if f.ServerName != "" {
					serverKeys[f.FilePath+"\x00"+f.ServerName] = struct{}{}
				}
			case ConfigRuleLethalTrifecta:
				trifecta = true
				for _, part := range strings.Split(f.ServerName, ",") {
					if name := strings.TrimSpace(part); name != "" {
						trifectaServers[name] = struct{}{}
					}
				}
			}
		}

		// Support hand-constructed reports that populate Summary without Findings.
		if len(report.Findings) == 0 {
			crit = report.Summary.Critical
			high = report.Summary.High
			med = report.Summary.Medium
			low = report.Summary.Low
		}

		if report.LethalTrifecta != nil && report.LethalTrifecta.Detected {
			trifecta = true
			for _, s := range report.LethalTrifecta.PrivateDataServers {
				if name := strings.TrimSpace(s); name != "" {
					trifectaServers[name] = struct{}{}
				}
			}
			for _, s := range report.LethalTrifecta.UntrustedContentServers {
				if name := strings.TrimSpace(s); name != "" {
					trifectaServers[name] = struct{}{}
				}
			}
			for _, s := range report.LethalTrifecta.ExfilSinkServers {
				if name := strings.TrimSpace(s); name != "" {
					trifectaServers[name] = struct{}{}
				}
			}
		}

		serverCount := len(serverKeys)
		if unwrapped > serverCount {
			serverCount = unwrapped
		}
		if len(trifectaServers) > serverCount {
			serverCount = len(trifectaServers)
		}

		totalFindings := crit + high + med + low
		if report.Summary.TotalFindings > totalFindings {
			totalFindings = report.Summary.TotalFindings
		}

		score := report.RiskScore
		if score == 0 && totalFindings > 0 {
			score = crit*50 + high*30 + med*20 + low*5
		}
		if score < 0 {
			score = 0
		}
		if score > 100 {
			score = 100
		}

		card.Score = score
		card.ServerCount = serverCount
		card.CriticalCount = crit
		card.HighCount = high
		card.MediumCount = med
		card.LowCount = low
		card.PlaintextSecrets = secrets
		card.WideRoots = roots
		card.UnwrappedServers = unwrapped
		card.LethalTrifecta = trifecta
		card.Grade = computeCardGrade(score, crit, totalFindings)
	}

	if len(clients) > 0 {
		card.DetectedClients = sanitizeCardClients(clients)
	} else if report != nil && len(report.ScannedFiles) > 0 {
		inferred := make([]string, 0, len(report.ScannedFiles))
		for _, p := range report.ScannedFiles {
			if c := inferClientFromPath(p); c != "" && c != "unknown" {
				inferred = append(inferred, c)
			}
		}
		card.DetectedClients = sanitizeCardClients(inferred)
	}

	card.ShareSummary = buildCardShareSummary(card)
	return card
}

func computeCardGrade(score, criticalCount, totalFindings int) string {
	switch {
	case totalFindings == 0 && score == 0:
		return "A+"
	case criticalCount > 0 || score >= 75:
		return "F"
	case score >= 55:
		return "D"
	case score >= 35:
		return "C"
	case score >= 16:
		return "B"
	default:
		return "A"
	}
}

func sanitizeCardClients(clients []string) []string {
	out := make([]string, 0, len(clients))
	seen := make(map[string]struct{}, len(clients))
	for _, raw := range clients {
		label := safeClientDisplayName(raw)
		if label == "" {
			continue
		}
		key := strings.ToLower(label)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, label)
	}
	return out
}

func safeClientDisplayName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	// Never pass through anything resembling a path, user directory, or credential.
	if strings.ContainsAny(trimmed, `/\:@=`) {
		inferred := inferClientFromPath(trimmed)
		if inferred == "" || inferred == "unknown" {
			return ""
		}
		trimmed = inferred
	}
	switch strings.ToLower(trimmed) {
	case "unknown":
		return ""
	case "claude", "claude-code", "claude code":
		return "Claude Code"
	case "claude-desktop", "claude desktop":
		return "Claude Desktop"
	case "cursor":
		return "Cursor"
	case "vscode", "vs code", "copilot":
		return "VS Code"
	case "windsurf", "devin":
		return "Windsurf"
	case "codex", "codex cli":
		return "Codex"
	case "opencode":
		return "OpenCode"
	case "antigravity":
		return "Antigravity"
	case "hermes":
		return "Hermes"
	default:
		return trimmed
	}
}

func buildCardShareSummary(card *SecurityCard) string {
	clientsText := "none"
	if len(card.DetectedClients) > 0 {
		clientsText = strings.Join(card.DetectedClients, ", ")
	}
	trifectaText := "SAFE"
	if card.LethalTrifecta {
		trifectaText = "EXPOSED"
	}
	return fmt.Sprintf(
		"WardCage Security Card: Grade %s (%d/100) | Clients: %s | Findings: %dC %dH %dM %dL | Lethal Trifecta: %s | npx wardcage scan",
		card.Grade,
		card.Score,
		clientsText,
		card.CriticalCount,
		card.HighCount,
		card.MediumCount,
		card.LowCount,
		trifectaText,
	)
}

// FormatSecurityCard renders a redacted terminal SecurityCard in English ("en") or
// Simplified Chinese ("zh"), with optional ANSI color escapes.
func FormatSecurityCard(card *SecurityCard, lang string, color bool) string {
	if card == nil {
		card = BuildSecurityCard(nil, nil)
	}

	isZH := strings.HasPrefix(strings.ToLower(strings.TrimSpace(lang)), "zh")
	safeClients := sanitizeCardClients(card.DetectedClients)

	const innerWidth = 64
	borderTop := "┌" + strings.Repeat("─", innerWidth) + "┐"
	borderMid := "├" + strings.Repeat("─", innerWidth) + "┤"
	borderBot := "└" + strings.Repeat("─", innerWidth) + "┘"

	style := func(code, s string) string {
		if !color || s == "" {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}

	gradeColor := "32;1" // green bold
	switch card.Grade {
	case "B":
		gradeColor = "36;1"
	case "C", "D":
		gradeColor = "33;1"
	case "F":
		gradeColor = "31;1"
	}

	trifectaText := "SAFE"
	trifectaColor := "32;1"
	if isZH {
		trifectaText = "安全 (SAFE)"
	}
	if card.LethalTrifecta {
		trifectaColor = "31;1"
		trifectaText = "EXPOSED (Private + Untrusted + Exfil)"
		if isZH {
			trifectaText = "暴露 (EXPOSED · 隐私+不可信+外泄)"
		}
	}

	clientsStr := "(none detected)"
	if isZH {
		clientsStr = "(未检测到客户端)"
	}
	if len(safeClients) > 0 {
		clientsStr = strings.Join(safeClients, " · ")
	}

	var b strings.Builder
	writeBoxLine := func(content string) {
		padded := padDisplayRight(" "+content, innerWidth)
		b.WriteString(style("2", "│"))
		b.WriteString(padded)
		b.WriteString(style("2", "│"))
		b.WriteByte('\n')
	}

	b.WriteString(style("2", borderTop))
	b.WriteByte('\n')

	if isZH {
		title := style("1;37", "WardCage · MCP 安全体检卡")
		badge := style(gradeColor, fmt.Sprintf("评级 %s (%d/100)", card.Grade, card.Score))
		writeBoxLine(composeSplitLine(title, badge, innerWidth-2))
	} else {
		title := style("1;37", "WardCage · MCP Security Card")
		badge := style(gradeColor, fmt.Sprintf("Grade %s (%d/100)", card.Grade, card.Score))
		writeBoxLine(composeSplitLine(title, badge, innerWidth-2))
	}

	b.WriteString(style("2", borderMid))
	b.WriteByte('\n')

	clientLines := wrapCardField(clientsStr, innerWidth-14)
	if isZH {
		writeBoxLine(fmt.Sprintf("%-10s %s", "客户端  :", clientLines[0]))
		for _, cont := range clientLines[1:] {
			writeBoxLine(fmt.Sprintf("%-10s %s", "", cont))
		}
		writeBoxLine(fmt.Sprintf("服务规模 : %d 项涉险/未包装 · %d 个未接入防护", card.ServerCount, card.UnwrappedServers))
		writeBoxLine(fmt.Sprintf("风险分布 : %s · %s · %d 中危 · %d 低危",
			colorCount(card.CriticalCount, "严重", "31;1", color),
			colorCount(card.HighCount, "高危", "33;1", color),
			card.MediumCount,
			card.LowCount,
		))
		writeBoxLine(fmt.Sprintf("核心暴露 : %d 明文密钥 · %d 宽目录挂载 · %d 未包装",
			card.PlaintextSecrets, card.WideRoots, card.UnwrappedServers))
		writeBoxLine(fmt.Sprintf("致命三联 : %s", style(trifectaColor, trifectaText)))
	} else {
		writeBoxLine(fmt.Sprintf("%-10s %s", "Clients  :", clientLines[0]))
		for _, cont := range clientLines[1:] {
			writeBoxLine(fmt.Sprintf("%-10s %s", "", cont))
		}
		writeBoxLine(fmt.Sprintf("Servers  : %d tracked · %d unwrapped", card.ServerCount, card.UnwrappedServers))
		writeBoxLine(fmt.Sprintf("Findings : %s · %s · %d MEDIUM · %d LOW",
			colorCount(card.CriticalCount, "CRITICAL", "31;1", color),
			colorCount(card.HighCount, "HIGH", "33;1", color),
			card.MediumCount,
			card.LowCount,
		))
		writeBoxLine(fmt.Sprintf("Exposure : %d secrets · %d wide roots · %d unwrapped",
			card.PlaintextSecrets, card.WideRoots, card.UnwrappedServers))
		writeBoxLine(fmt.Sprintf("Trifecta : %s", style(trifectaColor, trifectaText)))
	}

	b.WriteString(style("2", borderMid))
	b.WriteByte('\n')

	if isZH {
		writeBoxLine(style("2", "运行: npx wardcage scan   |   一键防护: wardcage setup"))
	} else {
		writeBoxLine(style("2", "Run: npx wardcage scan    |   Protect: wardcage setup"))
	}

	b.WriteString(style("2", borderBot))
	b.WriteByte('\n')
	return b.String()
}

func colorCount(n int, label, code string, color bool) string {
	txt := fmt.Sprintf("%d %s", n, label)
	if !color || n == 0 {
		return txt
	}
	return "\x1b[" + code + "m" + txt + "\x1b[0m"
}

func composeSplitLine(left, right string, targetWidth int) string {
	lw := visibleDisplayWidth(left)
	rw := visibleDisplayWidth(right)
	gap := targetWidth - lw - rw
	if gap < 1 {
		gap = 1
	}
	return left + strings.Repeat(" ", gap) + right
}

func wrapCardField(text string, maxWidth int) []string {
	if maxWidth <= 10 || visibleDisplayWidth(text) <= maxWidth {
		return []string{text}
	}
	parts := strings.Split(text, " · ")
	if len(parts) <= 1 {
		return []string{truncateDisplay(text, maxWidth)}
	}
	var lines []string
	cur := parts[0]
	for _, p := range parts[1:] {
		cand := cur + " · " + p
		if visibleDisplayWidth(cand) <= maxWidth {
			cur = cand
		} else {
			lines = append(lines, cur)
			cur = p
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func truncateDisplay(s string, maxWidth int) string {
	if visibleDisplayWidth(s) <= maxWidth {
		return s
	}
	var b strings.Builder
	w := 0
	for _, r := range s {
		rw := runeDisplayWidth(r)
		if w+rw+3 > maxWidth {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
		w += rw
	}
	return b.String()
}

func padDisplayRight(s string, targetWidth int) string {
	w := visibleDisplayWidth(s)
	if w >= targetWidth {
		return s
	}
	return s + strings.Repeat(" ", targetWidth-w)
}

func visibleDisplayWidth(s string) int {
	w := 0
	inEsc := false
	for i := 0; i < len(s); {
		if s[i] == '\x1b' {
			inEsc = true
			i++
			continue
		}
		if inEsc {
			if (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z') {
				inEsc = false
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		w += runeDisplayWidth(r)
		i += size
	}
	return w
}

func runeDisplayWidth(r rune) int {
	switch {
	case r < 0x20 || r == 0x7f:
		return 0
	case (r >= 0x1100 && r <= 0x115F) ||
		(r >= 0x2E80 && r <= 0xA4CF) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE19) ||
		(r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6):
		return 2
	default:
		return 1
	}
}
