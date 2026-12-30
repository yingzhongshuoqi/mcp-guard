package policy

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

// HITLNormalizedArgs carries sanitized, deterministic argument metadata for an
// out-of-band HITL approval card without natural-language persuaders or raw content.
type HITLNormalizedArgs struct {
	ResolvedPaths map[string][]string `json:"resolved_paths,omitempty"`
	ContentBytes  *int                `json:"content_bytes,omitempty"`
	ContentSHA256 string              `json:"content_sha256,omitempty"`
	SafeSummary   map[string]string   `json:"safe_summary,omitempty"`
}

// HITLCard is the anti-ASI09 structured approval payload pushed to the out-of-band
// Web console and Decision API.
type HITLCard struct {
	ApprovalID          string              `json:"approval_id"`
	SessionID           string              `json:"session_id"`
	ServerID            string              `json:"server_id"`
	ToolName            string              `json:"tool_name"`
	RiskLevel           string              `json:"risk_level"`
	ActiveTaints        []string            `json:"active_taints"`
	TaintEpoch          int64               `json:"taint_epoch"`
	TaintReason         string              `json:"taint_reason,omitempty"`
	AllowMultiCallLease bool                `json:"allow_multi_call_lease"`
	NormalizedArgs      HITLNormalizedArgs  `json:"normalized_args"`
	SuggestedLeaseScope map[string][]string `json:"suggested_lease_scope"`
	CreatedAtMs         int64               `json:"created_at_ms"`
	ExpiresAtMs         int64               `json:"expires_at_ms"`
}

// HITLCardInput supplies the inputs for constructing a sanitized HITLCard.
type HITLCardInput struct {
	ApprovalID    string
	SessionID     string
	ServerID      string
	ToolName      string
	RiskLevel     string
	Taint         TaintState
	PathArgFields []string
	ResolvedPaths map[string][]string
	Arguments     json.RawMessage
	TTLSec        int
	NowMs         int64
}

type canonicalScopeDoc struct {
	Fields map[string][]string `json:"fields"`
}

func normalizeDriveLetter(p string) string {
	if len(p) >= 2 && p[1] == ':' && p[0] >= 'a' && p[0] <= 'z' {
		return strings.ToUpper(p[:1]) + p[1:]
	}
	return p
}

// ExtractPathFields extracts all declared required path fields (supporting string and []string)
// from a JSON object of tool arguments, sorted lexicographically by field name.
// Empty string path values are rejected with -32015; missing or ill-typed fields
// are rejected with -32012.
func ExtractPathFields(pathArgFields []string, arguments json.RawMessage) (map[string][]string, error) {
	return ExtractPathFieldsWithOptional(pathArgFields, nil, arguments)
}

// ExtractPathFieldsWithOptional extracts declared required and optional path fields
// (supporting string and []string) from a JSON object of tool arguments, sorted
// lexicographically by field name. Missing or null optional fields are omitted without error;
// present optional fields are validated as strictly as required fields (-32015 on empty,
// -32012 on invalid type).
func ExtractPathFieldsWithOptional(requiredFields, optionalFields []string, arguments json.RawMessage) (map[string][]string, error) {
	if len(requiredFields) == 0 && len(optionalFields) == 0 {
		return map[string][]string{}, nil
	}

	reqSet := make(map[string]bool, len(requiredFields))
	fieldSet := make(map[string]struct{}, len(requiredFields)+len(optionalFields))
	for _, f := range requiredFields {
		if strings.TrimSpace(f) == "" {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "path_arg_fields contains an empty field name",
			}
		}
		reqSet[f] = true
		fieldSet[f] = struct{}{}
	}
	for _, f := range optionalFields {
		if strings.TrimSpace(f) == "" {
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "optional_path_arg_fields contains an empty field name",
			}
		}
		fieldSet[f] = struct{}{}
	}

	sortedFields := make([]string, 0, len(fieldSet))
	for f := range fieldSet {
		sortedFields = append(sortedFields, f)
	}
	sort.Strings(sortedFields)

	val, err := decodeArgumentsWithNumber(arguments)
	if err != nil {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: fmt.Sprintf("invalid tool arguments JSON: %v", err),
		}
	}
	argsMap, ok := val.(map[string]any)
	if !ok || argsMap == nil {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrPolicyDenied,
			Message: "tool arguments must be a JSON object",
		}
	}

	out := make(map[string][]string, len(sortedFields))
	for _, field := range sortedFields {
		rawVal, exists := argsMap[field]
		if !exists || rawVal == nil {
			if reqSet[field] {
				return nil, &protocol.ProtocolError{
					Code:    protocol.ErrPolicyDenied,
					Message: fmt.Sprintf("missing required path argument %q", field),
				}
			}
			continue
		}

		switch typed := rawVal.(type) {
		case string:
			if strings.TrimSpace(typed) == "" {
				return nil, &protocol.ProtocolError{
					Code:    protocol.ErrPathTraversalOrSymlink,
					Message: fmt.Sprintf("path argument %q cannot be empty", field),
				}
			}
			out[field] = []string{typed}
		case []any:
			if len(typed) == 0 {
				return nil, &protocol.ProtocolError{
					Code:    protocol.ErrPathTraversalOrSymlink,
					Message: fmt.Sprintf("path argument array %q cannot be empty", field),
				}
			}
			paths := make([]string, 0, len(typed))
			for idx, elem := range typed {
				s, isStr := elem.(string)
				if !isStr {
					return nil, &protocol.ProtocolError{
						Code:    protocol.ErrPolicyDenied,
						Message: fmt.Sprintf("path argument %q[%d] must be a string", field, idx),
					}
				}
				if strings.TrimSpace(s) == "" {
					return nil, &protocol.ProtocolError{
						Code:    protocol.ErrPathTraversalOrSymlink,
						Message: fmt.Sprintf("path argument %q[%d] cannot be empty", field, idx),
					}
				}
				paths = append(paths, s)
			}
			out[field] = paths
		default:
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: fmt.Sprintf("path argument %q must be a string or string array", field),
			}
		}
	}
	return out, nil
}

// CheckSegmentBoundary verifies that target lies strictly within root along path
// segment boundaries (blocking prefix collisions like /workspace/app_secrets/.env vs /workspace/app).
func CheckSegmentBoundary(root, target string) error {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(target) == "" {
		return &protocol.ProtocolError{
			Code:    protocol.ErrPathTraversalOrSymlink,
			Message: "empty root or target path in segment boundary check",
		}
	}

	cleanRoot := normalizeDriveLetter(filepath.Clean(normalizeDriveLetter(root)))
	cleanTarget := normalizeDriveLetter(filepath.Clean(normalizeDriveLetter(target)))

	if runtime.GOOS == "windows" {
		rootVol := filepath.VolumeName(cleanRoot)
		targetVol := filepath.VolumeName(cleanTarget)
		if !strings.EqualFold(rootVol, targetVol) {
			return &protocol.ProtocolError{
				Code:    protocol.ErrPathTraversalOrSymlink,
				Message: fmt.Sprintf("path %q escapes volume of root %q", target, root),
			}
		}
		rel, err := filepath.Rel(strings.ToLower(cleanRoot), strings.ToLower(cleanTarget))
		if err != nil {
			return &protocol.ProtocolError{
				Code:    protocol.ErrPathTraversalOrSymlink,
				Message: fmt.Sprintf("path %q is outside root %q: %v", target, root, err),
			}
		}
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return &protocol.ProtocolError{
				Code:    protocol.ErrPathTraversalOrSymlink,
				Message: fmt.Sprintf("path %q escapes segment boundary of root %q", target, root),
			}
		}
		return nil
	}

	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil {
		return &protocol.ProtocolError{
			Code:    protocol.ErrPathTraversalOrSymlink,
			Message: fmt.Sprintf("path %q is outside root %q: %v", target, root, err),
		}
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return &protocol.ProtocolError{
			Code:    protocol.ErrPathTraversalOrSymlink,
			Message: fmt.Sprintf("path %q escapes segment boundary of root %q", target, root),
		}
	}
	return nil
}

// CanonicalScopeDescriptor normalizes a multi-path field map into a deterministic
// JSON descriptor (`{"fields":{...}}`) and its lowercase hex SHA-256 digest.
func CanonicalScopeDescriptor(fields map[string][]string) (scopeDescJSON string, argScopeHash string, err error) {
	normFields := make(map[string][]string, len(fields))
	for field, paths := range fields {
		if strings.TrimSpace(field) == "" {
			return "", "", &protocol.ProtocolError{
				Code:    protocol.ErrPolicyDenied,
				Message: "canonical scope field name cannot be empty",
			}
		}
		if len(paths) == 0 {
			return "", "", &protocol.ProtocolError{
				Code:    protocol.ErrPathTraversalOrSymlink,
				Message: fmt.Sprintf("canonical scope field %q cannot have empty path list", field),
			}
		}
		normPaths := make([]string, 0, len(paths))
		for idx, p := range paths {
			if p == "" || strings.TrimSpace(p) == "" {
				return "", "", &protocol.ProtocolError{
					Code:    protocol.ErrPathTraversalOrSymlink,
					Message: fmt.Sprintf("canonical scope field %q[%d] cannot be empty", field, idx),
				}
			}
			clean := filepath.ToSlash(filepath.Clean(normalizeDriveLetter(p)))
			normPaths = append(normPaths, clean)
		}
		normFields[field] = normPaths
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(canonicalScopeDoc{Fields: normFields}); err != nil {
		return "", "", fmt.Errorf("encode canonical scope descriptor: %w", err)
	}
	scopeDescJSON = string(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	sum := sha256.Sum256([]byte(scopeDescJSON))
	argScopeHash = hex.EncodeToString(sum[:])
	return scopeDescJSON, argScopeHash, nil
}

// MatchesLeaseScope checks whether every field in callPaths matches the corresponding
// field in leaseScopeJSON (with exact key-set parity) and every path is segment-contained
// within at least one scope entry for that field.
func MatchesLeaseScope(leaseScopeJSON string, callPaths map[string][]string) bool {
	var doc canonicalScopeDoc
	if err := json.Unmarshal([]byte(leaseScopeJSON), &doc); err != nil || doc.Fields == nil {
		return false
	}
	if len(callPaths) != len(doc.Fields) {
		return false
	}
	for field, paths := range callPaths {
		scopeEntries, ok := doc.Fields[field]
		if !ok || len(scopeEntries) == 0 || len(paths) == 0 {
			return false
		}
		for _, target := range paths {
			if strings.TrimSpace(target) == "" {
				return false
			}
			cleanTarget := filepath.Clean(normalizeDriveLetter(target))
			contained := false
			for _, root := range scopeEntries {
				if strings.TrimSpace(root) == "" {
					continue
				}
				if err := CheckSegmentBoundary(root, cleanTarget); err == nil {
					contained = true
					break
				}
			}
			if !contained {
				return false
			}
		}
	}
	return true
}

func isVariationSelector(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}

// SanitizeCardString strips control characters (\r, \n, \t, < 0x20, 0x7F, C1),
// Unicode Cf format characters, and Variation Selectors, then collapses runs of
// 2+ consecutive whitespace characters into a single ASCII space.
func SanitizeCardString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	prevSpace := false

	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || r == 0x7F || unicode.IsControl(r) {
			continue
		}
		if unicode.Is(unicode.Cf, r) || isVariationSelector(r) {
			continue
		}
		if r == ' ' || unicode.IsSpace(r) {
			if prevSpace {
				continue
			}
			prevSpace = true
			b.WriteByte(' ')
			continue
		}
		prevSpace = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func isStrippedASI09Key(key string) bool {
	trimmed := strings.TrimSpace(key)
	if strings.HasPrefix(trimmed, "_") {
		return true
	}
	switch strings.ToLower(trimmed) {
	case "description", "reason", "explanation", "justification":
		return true
	default:
		return false
	}
}

func isForbiddenSummaryKey(rawKey, cleanKey string) bool {
	compact := strings.ReplaceAll(cleanKey, " ", "")
	return isStrippedASI09Key(rawKey) || isStrippedASI09Key(cleanKey) || isStrippedASI09Key(compact)
}

func isContentKey(rawKey, cleanKey string) bool {
	compact := strings.ReplaceAll(cleanKey, " ", "")
	return strings.EqualFold(strings.TrimSpace(rawKey), "content") ||
		strings.EqualFold(cleanKey, "content") ||
		strings.EqualFold(compact, "content")
}

func sanitizeNestedSummaryValue(v any, depth int) (any, bool) {
	if depth > 16 {
		return nil, false
	}
	switch tv := v.(type) {
	case string:
		s := SanitizeCardString(tv)
		if s == "" {
			return nil, false
		}
		return s, true
	case json.Number:
		s := SanitizeCardString(tv.String())
		if s == "" {
			return nil, false
		}
		return s, true
	case bool:
		return tv, true
	case map[string]any:
		if len(tv) == 0 {
			return nil, false
		}
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		out := make(map[string]any)
		for _, k := range keys {
			cleanKey := SanitizeCardString(k)
			if cleanKey == "" || isForbiddenSummaryKey(k, cleanKey) || isContentKey(k, cleanKey) {
				continue
			}
			sanitizedChild, ok := sanitizeNestedSummaryValue(tv[k], depth+1)
			if !ok {
				continue
			}
			out[cleanKey] = sanitizedChild
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	case []any:
		if len(tv) == 0 {
			return nil, false
		}
		out := make([]any, 0, len(tv))
		for _, elem := range tv {
			sanitizedElem, ok := sanitizeNestedSummaryValue(elem, depth+1)
			if !ok {
				continue
			}
			out = append(out, sanitizedElem)
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	default:
		return nil, false
	}
}

func generateApprovalID() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("hitl_%d", time.Now().UnixNano())
	}
	return "hitl_" + hex.EncodeToString(raw[:])
}

// BuildSanitizedHITLCard constructs an anti-ASI09 out-of-band approval card by
// stripping tool descriptions, _reason/reason/explanation/justification/_* fields,
// control/invisible characters, and raw content bodies, while enforcing
// allow_multi_call_lease=false whenever taint is active.
func BuildSanitizedHITLCard(in HITLCardInput) HITLCard {
	nowMs := in.NowMs
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	ttlSec := in.TTLSec
	if ttlSec <= 0 {
		ttlSec = 60
	}
	approvalID := strings.TrimSpace(in.ApprovalID)
	if approvalID == "" {
		approvalID = generateApprovalID()
	}

	activeTaints := ActiveTaintNames(in.Taint)
	tainted := in.Taint.IsTainted() || len(activeTaints) > 0

	// Resolve and sanitize path arguments.
	rawPaths := in.ResolvedPaths
	if rawPaths == nil && len(in.PathArgFields) > 0 {
		if extracted, err := ExtractPathFields(in.PathArgFields, in.Arguments); err == nil {
			rawPaths = extracted
		}
	}

	var sanitizedPaths map[string][]string
	if len(rawPaths) > 0 {
		sanitizedPaths = make(map[string][]string, len(rawPaths))
		for k, vals := range rawPaths {
			sk := SanitizeCardString(k)
			if sk == "" {
				continue
			}
			cleanVals := make([]string, 0, len(vals))
			for _, p := range vals {
				norm := filepath.ToSlash(filepath.Clean(normalizeDriveLetter(p)))
				sp := SanitizeCardString(norm)
				if sp != "" {
					cleanVals = append(cleanVals, sp)
				}
			}
			if len(cleanVals) > 0 {
				sanitizedPaths[sk] = cleanVals
			}
		}
		if len(sanitizedPaths) == 0 {
			sanitizedPaths = nil
		}
	}

	normArgs := HITLNormalizedArgs{
		ResolvedPaths: sanitizedPaths,
	}

	// Parse arguments to extract content metadata (bytes + sha256) and safe scalar summary,
	// stripping all persuader keys and raw content.
	if val, err := decodeArgumentsWithNumber(in.Arguments); err == nil {
		if argsMap, ok := val.(map[string]any); ok && len(argsMap) > 0 {
			keys := make([]string, 0, len(argsMap))
			for k := range argsMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)

			var safeSummary map[string]string
			for _, k := range keys {
				cleanKey := SanitizeCardString(k)
				if cleanKey == "" || isForbiddenSummaryKey(k, cleanKey) {
					continue
				}
				v := argsMap[k]
				if isContentKey(k, cleanKey) {
					if contentStr, isStr := v.(string); isStr {
						n := len(contentStr)
						sum := sha256.Sum256([]byte(contentStr))
						normArgs.ContentBytes = &n
						normArgs.ContentSHA256 = hex.EncodeToString(sum[:])
					}
					continue
				}
				if _, isPathField := sanitizedPaths[cleanKey]; isPathField {
					continue
				}
				var summaryVal string
				switch tv := v.(type) {
				case string:
					summaryVal = SanitizeCardString(tv)
				case json.Number:
					summaryVal = SanitizeCardString(tv.String())
				case bool:
					if tv {
						summaryVal = "true"
					} else {
						summaryVal = "false"
					}
				case map[string]any, []any:
					sanitizedNested, ok := sanitizeNestedSummaryValue(tv, 0)
					if !ok {
						continue
					}
					var nb bytes.Buffer
					enc := json.NewEncoder(&nb)
					enc.SetEscapeHTML(false)
					if err := enc.Encode(sanitizedNested); err == nil {
						summaryVal = SanitizeCardString(string(bytes.TrimSuffix(nb.Bytes(), []byte("\n"))))
					}
				default:
					continue
				}
				if summaryVal == "" {
					continue
				}
				if len(summaryVal) > 256 {
					summaryVal = summaryVal[:256]
				}
				if safeSummary == nil {
					safeSummary = make(map[string]string)
				}
				safeSummary[cleanKey] = summaryVal
			}
			normArgs.SafeSummary = safeSummary
		}
	}

	var suggestedScope map[string][]string
	if !tainted && len(sanitizedPaths) > 0 {
		suggestedScope = make(map[string][]string, len(sanitizedPaths))
		for k, vals := range sanitizedPaths {
			suggestedScope[k] = append([]string(nil), vals...)
		}
	}

	return HITLCard{
		ApprovalID:          approvalID,
		SessionID:           SanitizeCardString(in.SessionID),
		ServerID:            SanitizeCardString(in.ServerID),
		ToolName:            SanitizeCardString(in.ToolName),
		RiskLevel:           SanitizeCardString(in.RiskLevel),
		ActiveTaints:        activeTaints,
		TaintEpoch:          in.Taint.TaintEpoch,
		TaintReason:         SanitizeCardString(in.Taint.TaintReason),
		AllowMultiCallLease: !tainted,
		NormalizedArgs:      normArgs,
		SuggestedLeaseScope: suggestedScope,
		CreatedAtMs:         nowMs,
		ExpiresAtMs:         nowMs + int64(ttlSec)*1000,
	}
}
