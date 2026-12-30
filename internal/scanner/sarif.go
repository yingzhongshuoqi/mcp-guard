package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const sarifSchemaURI = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string                   `json:"id"`
	Name                 string                   `json:"name"`
	ShortDescription     sarifText                `json:"shortDescription"`
	FullDescription      sarifText                `json:"fullDescription"`
	DefaultConfiguration sarifRuleDefaultConfig   `json:"defaultConfiguration"`
	Properties           map[string]any           `json:"properties,omitempty"`
}

type sarifRuleDefaultConfig struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

func defaultSARIFRules() []sarifRule {
	return []sarifRule{
		{
			ID:               ConfigRulePlaintextSecret,
			Name:             "PlaintextSecretInMCPConfig",
			ShortDescription: sarifText{Text: "Plaintext secret or credential detected in MCP client configuration"},
			FullDescription:  sarifText{Text: "Static credentials in client MCP config files can be exfiltrated by local agents or accidental commits. Migrate secrets to env:VAR references or mcp-guard injected_secrets."},
			DefaultConfiguration: sarifRuleDefaultConfig{
				Level: "error",
			},
			Properties: map[string]any{
				"security-severity": "9.5",
			},
		},
		{
			ID:               ConfigRuleBroadRootMount,
			Name:             "BroadFilesystemRootMount",
			ShortDescription: sarifText{Text: "Broad filesystem root or home directory exposed to MCP server"},
			FullDescription:  sarifText{Text: "Mounting /, C:\\, or the user home directory exposes SSH keys, cloud credentials, and system files to untrusted tool calls. Restrict paths to a specific workspace root."},
			DefaultConfiguration: sarifRuleDefaultConfig{
				Level: "error",
			},
			Properties: map[string]any{
				"security-severity": "7.5",
			},
		},
		{
			ID:               ConfigRuleUnwrappedServer,
			Name:             "UnwrappedMCPServer",
			ShortDescription: sarifText{Text: "MCP server executes directly without mcp-guard zero-trust proxy"},
			FullDescription:  sarifText{Text: "Unwrapped MCP servers bypass deterministic policy evaluation, path canonicalization, tool pinning, and secret redaction."},
			DefaultConfiguration: sarifRuleDefaultConfig{
				Level: "warning",
			},
			Properties: map[string]any{
				"security-severity": "5.5",
			},
		},
		{
			ID:               ConfigRuleLethalTrifecta,
			Name:             "LethalTrifectaCompositionRisk",
			ShortDescription: sarifText{Text: "Lethal Trifecta cross-server composition risk detected"},
			FullDescription:  sarifText{Text: "Unwrapped servers combine private/sensitive data access, untrusted external content ingestion, and exfiltration or execution sinks, enabling prompt-injection data exfiltration chains."},
			DefaultConfiguration: sarifRuleDefaultConfig{
				Level: "error",
			},
			Properties: map[string]any{
				"security-severity": "9.8",
			},
		},
	}
}

func sarifLevelForSeverity(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// FormatReportSARIF serializes a ConfigScanReport as OASIS SARIF 2.1.0 JSON.
func FormatReportSARIF(r *ConfigScanReport, toolVersion string) ([]byte, error) {
	if r == nil {
		return nil, errors.New("config scan: nil report")
	}
	ver := strings.TrimSpace(toolVersion)
	if ver == "" {
		ver = "0.2.1"
	}

	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		msg := fmt.Sprintf("[%s] %s", f.ServerName, f.Description)
		if strings.TrimSpace(f.Remediation) != "" {
			msg = fmt.Sprintf("%s — %s", msg, f.Remediation)
		}

		res := sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevelForSeverity(f.Severity),
			Message: sarifText{Text: msg},
			Properties: map[string]any{
				"severity":    f.Severity,
				"server_name": f.ServerName,
				"format":      f.Format,
				"excerpt":     f.Excerpt,
			},
		}
		if strings.TrimSpace(f.FilePath) != "" {
			res.Locations = []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{
							URI: filepath.ToSlash(f.FilePath),
						},
					},
				},
			}
		}
		results = append(results, res)
	}

	doc := sarifLog{
		Schema:  sarifSchemaURI,
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "mcp-guard",
						Version:        ver,
						InformationURI: "https://github.com/yingzhongshuoqi/mcp-guard",
						Rules:          defaultSARIFRules(),
					},
				},
				Results: results,
			},
		},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
