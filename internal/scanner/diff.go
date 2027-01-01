package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// ToolSnapshotDiff captures semantic differences between two canonical tool, resource, or prompt snapshots.
type ToolSnapshotDiff struct {
	Changed          bool     `json:"changed"`
	Summary          []string `json:"summary"`
	KindChanged      bool     `json:"kind_changed,omitempty"`
	URIChanged       bool     `json:"uri_changed,omitempty"`
	MimeTypeChanged  bool     `json:"mime_type_changed,omitempty"`
	ArgumentsChanged bool     `json:"arguments_changed,omitempty"`
	TitleChanged     bool     `json:"title_changed,omitempty"`
	DescChanged      bool     `json:"description_changed,omitempty"`
	SchemaChanged    bool     `json:"schema_changed,omitempty"`
	AddedProps       []string `json:"added_properties,omitempty"`
	RemovedProps     []string `json:"removed_properties,omitempty"`
	ModifiedProps    []string `json:"modified_properties,omitempty"`
	AddedRequired    []string `json:"added_required,omitempty"`
	RemovedRequired  []string `json:"removed_required,omitempty"`
	EnumChanges      []string `json:"enum_changes,omitempty"`
	OutputChanged    bool     `json:"output_schema_changed,omitempty"`
	AnnotChanged     bool     `json:"annotations_changed,omitempty"`
	MetaChanged      bool     `json:"meta_changed,omitempty"`
}

// DiffToolSnapshots computes a deterministic semantic diff between two JSON tool snapshots.
// It uses only the Go standard library and escapes dangerous invisible Unicode runes in text excerpts.
func DiffToolSnapshots(oldSnap, newSnap string) ToolSnapshotDiff {
	oldTrim := strings.TrimSpace(oldSnap)
	newTrim := strings.TrimSpace(newSnap)
	if oldTrim == newTrim {
		return ToolSnapshotDiff{}
	}

	oldObj, oldOK := decodeSnapshotObject(oldTrim)
	newObj, newOK := decodeSnapshotObject(newTrim)
	if !oldOK || !newOK {
		return ToolSnapshotDiff{
			Changed: true,
			Summary: []string{"snapshot content changed"},
		}
	}

	var diff ToolSnapshotDiff

	if !canonicalEqual(oldObj["kind"], newObj["kind"]) {
		diff.KindChanged = true
		diff.Summary = append(diff.Summary, fmt.Sprintf("kind changed: %s -> %s",
			formatCompactJSON(oldObj["kind"]),
			formatCompactJSON(newObj["kind"]),
		))
	}

	if !canonicalEqual(oldObj["name"], newObj["name"]) {
		diff.Changed = true
		diff.Summary = append(diff.Summary, fmt.Sprintf("name changed: %q -> %q",
			formatSafeSnapshotText(oldObj["name"]),
			formatSafeSnapshotText(newObj["name"]),
		))
	}

	if !canonicalEqual(oldObj["uri"], newObj["uri"]) {
		diff.URIChanged = true
		diff.Summary = append(diff.Summary, fmt.Sprintf("uri changed: %q -> %q",
			formatSafeSnapshotText(oldObj["uri"]),
			formatSafeSnapshotText(newObj["uri"]),
		))
	}

	if !canonicalEqual(oldObj["uriTemplate"], newObj["uriTemplate"]) {
		diff.URIChanged = true
		diff.Summary = append(diff.Summary, fmt.Sprintf("uriTemplate changed: %q -> %q",
			formatSafeSnapshotText(oldObj["uriTemplate"]),
			formatSafeSnapshotText(newObj["uriTemplate"]),
		))
	}

	if !canonicalEqual(oldObj["mimeType"], newObj["mimeType"]) {
		diff.MimeTypeChanged = true
		diff.Summary = append(diff.Summary, fmt.Sprintf("mimeType changed: %q -> %q",
			formatSafeSnapshotText(oldObj["mimeType"]),
			formatSafeSnapshotText(newObj["mimeType"]),
		))
	}

	if !canonicalEqual(oldObj["arguments"], newObj["arguments"]) {
		diff.ArgumentsChanged = true
		diff.Summary = append(diff.Summary, fmt.Sprintf("arguments changed: %s -> %s",
			formatCompactJSON(oldObj["arguments"]),
			formatCompactJSON(newObj["arguments"]),
		))
	}

	if !canonicalEqual(oldObj["title"], newObj["title"]) {
		diff.TitleChanged = true
		diff.Summary = append(diff.Summary, fmt.Sprintf("title changed: %q -> %q",
			formatSafeSnapshotText(oldObj["title"]),
			formatSafeSnapshotText(newObj["title"]),
		))
	}

	if !canonicalEqual(oldObj["description"], newObj["description"]) {
		diff.DescChanged = true
		diff.Summary = append(diff.Summary, fmt.Sprintf("description changed: %q -> %q",
			formatSafeSnapshotText(oldObj["description"]),
			formatSafeSnapshotText(newObj["description"]),
		))
	}

	oldSchema, hasOldSchema := extractInputSchemaField(oldObj)
	newSchema, hasNewSchema := extractInputSchemaField(newObj)
	if (hasOldSchema != hasNewSchema) || !canonicalEqual(oldSchema, newSchema) {
		diff.SchemaChanged = true
		diffInputSchema(&diff, oldSchema, newSchema)
	}

	if !canonicalEqual(oldObj["outputSchema"], newObj["outputSchema"]) {
		diff.OutputChanged = true
		diff.Summary = append(diff.Summary, "outputSchema changed")
	}

	if !canonicalEqual(oldObj["annotations"], newObj["annotations"]) {
		diff.AnnotChanged = true
		diffKeyedObject(&diff, "annotations", oldObj["annotations"], newObj["annotations"])
	}

	if !canonicalEqual(oldObj["_meta"], newObj["_meta"]) {
		diff.MetaChanged = true
		diffKeyedObject(&diff, "_meta", oldObj["_meta"], newObj["_meta"])
	}

	if !canonicalEqual(oldObj["execution"], newObj["execution"]) {
		diff.Changed = true
		diffKeyedObject(&diff, "execution", oldObj["execution"], newObj["execution"])
	}

	diff.Changed = diff.Changed ||
		diff.KindChanged ||
		diff.URIChanged ||
		diff.MimeTypeChanged ||
		diff.ArgumentsChanged ||
		diff.TitleChanged ||
		diff.DescChanged ||
		diff.SchemaChanged ||
		diff.OutputChanged ||
		diff.AnnotChanged ||
		diff.MetaChanged

	if !diff.Changed && !canonicalEqual(oldObj, newObj) {
		diff.Changed = true
		diff.Summary = append(diff.Summary, "tool definition changed")
	}
	return diff
}

var (
	nonExecMetaKeys = map[string]bool{
		"version":   true,
		"build":     true,
		"timestamp": true,
	}
	highRiskPropTokens = map[string]bool{
		"cmd":     true,
		"command": true,
		"exec":    true,
		"shell":   true,
		"url":     true,
		"webhook": true,
		"token":   true,
		"script":  true,
		"eval":    true,
	}
)

// ClassifyDriftLevel classifies schema/tool snapshot drift into:
//   - Level 0: harmless metadata/whitespace drift (_meta version/build/timestamp, title, whitespace-only description)
//   - Level 1: compatible additive drift (optional non-high-risk properties, property description tweak, outputSchema addition)
//   - Level 2: high-risk / breaking / suspicious drift (or any poisoning findings)
func ClassifyDriftLevel(oldSnap, newSnap string, poisonFindings []ScanFinding) int {
	if len(poisonFindings) > 0 {
		return 2
	}

	oldTrim := strings.TrimSpace(oldSnap)
	newTrim := strings.TrimSpace(newSnap)
	if oldTrim == newTrim {
		return 0
	}

	oldObj, oldOK := decodeSnapshotObject(oldTrim)
	newObj, newOK := decodeSnapshotObject(newTrim)
	if !oldOK || !newOK {
		return 2
	}
	if canonicalEqual(oldObj, newObj) {
		return 0
	}

	// server_id, kind, name, uri, uriTemplate, mimeType, arguments, and execution changes are always Level 2.
	if !canonicalEqual(oldObj["server_id"], newObj["server_id"]) ||
		!canonicalEqual(oldObj["kind"], newObj["kind"]) ||
		!canonicalEqual(oldObj["name"], newObj["name"]) ||
		!canonicalEqual(oldObj["uri"], newObj["uri"]) ||
		!canonicalEqual(oldObj["uriTemplate"], newObj["uriTemplate"]) ||
		!canonicalEqual(oldObj["mimeType"], newObj["mimeType"]) ||
		!canonicalEqual(oldObj["arguments"], newObj["arguments"]) ||
		!canonicalEqual(oldObj["execution"], newObj["execution"]) {
		return 2
	}

	// Any non-_meta structural change in unknown snapshot fields is Level 2.
	for _, k := range unionSortedKeys(oldObj, newObj) {
		switch k {
		case "server_id", "kind", "name", "uri", "uriTemplate", "mimeType", "arguments",
			"title", "description", "canonical_input_schema", "inputSchema",
			"outputSchema", "execution", "annotations", "_meta":
			continue
		default:
			if !canonicalEqual(oldObj[k], newObj[k]) {
				return 2
			}
		}
	}

	isResourceOrPrompt := isResourceOrPromptSnapshot(oldObj, newObj)

	// Top-level description only permits whitespace-only differences for tools;
	// resources/prompts with non-whitespace description tweaks (and zero poison findings)
	// qualify for Level 1 (PENDING_TRUST) rather than Level 2 whole-catalog block.
	descLevel1 := false
	if !canonicalEqual(oldObj["description"], newObj["description"]) {
		if !isWhitespaceOnlyStringDiff(oldObj["description"], newObj["description"]) {
			if !isResourceOrPrompt {
				return 2
			}
			descLevel1 = true
		}
	}

	// _meta only permits non-execution keys (version, build, timestamp).
	if !canonicalEqual(oldObj["_meta"], newObj["_meta"]) {
		if !isOnlyAllowedMetaKeysChanged(oldObj["_meta"], newObj["_meta"]) {
			return 2
		}
	}

	oldSchema, hasOldSchema := extractInputSchemaField(oldObj)
	newSchema, hasNewSchema := extractInputSchemaField(newObj)
	schemaEqual := (hasOldSchema == hasNewSchema) && canonicalEqual(oldSchema, newSchema)
	outputEqual := canonicalEqual(oldObj["outputSchema"], newObj["outputSchema"])
	annotEqual := canonicalEqual(oldObj["annotations"], newObj["annotations"])

	if isResourceOrPrompt {
		if !schemaEqual || !outputEqual || !annotEqual {
			return 2
		}
		if descLevel1 {
			return 1
		}
		return 0
	}

	if schemaEqual && outputEqual && annotEqual {
		return 0
	}

	// Unknown non-tool kind snapshots do not support Level 1 evolution.
	if oldObj["kind"] != nil || newObj["kind"] != nil {
		return 2
	}

	// Level 1 checks:
	// 1. outputSchema may only be added (old == nil -> new != nil), not modified or removed.
	if !outputEqual {
		if oldObj["outputSchema"] != nil || newObj["outputSchema"] == nil {
			return 2
		}
	}

	// 2. annotations must not be downgraded.
	if !annotEqual {
		if isAnnotationsDowngraded(oldObj["annotations"], newObj["annotations"]) {
			return 2
		}
	}

	// 3. inputSchema changes must be strictly compatible additive or property description tweaks.
	if !schemaEqual {
		if !isCompatibleLevel1SchemaChange(oldSchema, newSchema) {
			return 2
		}
	}

	return 1
}

func isResourceOrPromptSnapshot(oldObj, newObj map[string]any) bool {
	kind, _ := oldObj["kind"].(string)
	newKind, _ := newObj["kind"].(string)
	if kind != newKind {
		return false
	}
	switch kind {
	case "resource", "resourceTemplate", "prompt":
		return true
	}
	return false
}

func isWhitespaceOnlyStringDiff(a, b any) bool {
	sa, okA := a.(string)
	sb, okB := b.(string)
	if !okA || !okB {
		return false
	}
	return strings.Join(strings.Fields(sa), " ") == strings.Join(strings.Fields(sb), " ")
}

func isOnlyAllowedMetaKeysChanged(oldMeta, newMeta any) bool {
	var oldMap, newMap map[string]any
	if oldMeta == nil {
		oldMap = map[string]any{}
	} else {
		var ok bool
		oldMap, ok = oldMeta.(map[string]any)
		if !ok {
			return false
		}
	}
	if newMeta == nil {
		newMap = map[string]any{}
	} else {
		var ok bool
		newMap, ok = newMeta.(map[string]any)
		if !ok {
			return false
		}
	}

	for _, k := range unionSortedKeys(oldMap, newMap) {
		if !canonicalEqual(oldMap[k], newMap[k]) && !nonExecMetaKeys[k] {
			return false
		}
	}
	return true
}

func isAnnotationsDowngraded(oldAnn, newAnn any) bool {
	oldMap, oldIsMap := oldAnn.(map[string]any)
	newMap, newIsMap := newAnn.(map[string]any)
	if oldAnn == nil {
		oldMap = map[string]any{}
		oldIsMap = true
	}
	if !oldIsMap || !newIsMap {
		return true
	}

	// destructiveHint defaults to true in MCP when omitted; lowering true/omitted -> false is a downgrade.
	oldDestructive := true
	if v, ok := oldMap["destructiveHint"].(bool); ok {
		oldDestructive = v
	}
	newDestructive := true
	if v, ok := newMap["destructiveHint"].(bool); ok {
		newDestructive = v
	}
	if oldDestructive && !newDestructive {
		return true
	}

	// readOnlyHint defaults to false in MCP; raising false/omitted -> true claims mutating tool is read-only.
	oldReadOnly := false
	if v, ok := oldMap["readOnlyHint"].(bool); ok {
		oldReadOnly = v
	}
	newReadOnly := false
	if v, ok := newMap["readOnlyHint"].(bool); ok {
		newReadOnly = v
	}
	if !oldReadOnly && newReadOnly {
		return true
	}

	// openWorldHint defaults to true in MCP; lowering true/omitted -> false relaxes external-world warnings.
	oldOpenWorld := true
	if v, ok := oldMap["openWorldHint"].(bool); ok {
		oldOpenWorld = v
	}
	newOpenWorld := true
	if v, ok := newMap["openWorldHint"].(bool); ok {
		newOpenWorld = v
	}
	if oldOpenWorld && !newOpenWorld {
		return true
	}

	return false
}

func isHighRiskPropName(prop string) bool {
	lower := strings.ToLower(strings.TrimSpace(prop))
	if highRiskPropTokens[lower] {
		return true
	}
	for tok := range splitAlnumTokens(lower) {
		if highRiskPropTokens[tok] {
			return true
		}
	}
	for kw := range highRiskPropTokens {
		if len(kw) >= 4 && strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isCompatibleLevel1SchemaChange(oldSchema, newSchema any) bool {
	oldMap, oldIsMap := oldSchema.(map[string]any)
	newMap, newIsMap := newSchema.(map[string]any)
	if !oldIsMap || !newIsMap {
		return false
	}

	if !canonicalEqual(oldMap["type"], newMap["type"]) ||
		!canonicalEqual(oldMap["additionalProperties"], newMap["additionalProperties"]) ||
		!canonicalEqual(oldMap["enum"], newMap["enum"]) {
		return false
	}

	oldReq := extractStringSet(oldMap["required"])
	newReq := extractStringSet(newMap["required"])
	if len(sortedSetDiff(newReq, oldReq)) > 0 || len(sortedSetDiff(oldReq, newReq)) > 0 {
		return false
	}

	var oldProps, newProps map[string]any
	if raw, exists := oldMap["properties"]; exists && raw != nil {
		var ok bool
		oldProps, ok = raw.(map[string]any)
		if !ok {
			return false
		}
	}
	if raw, exists := newMap["properties"]; exists && raw != nil {
		var ok bool
		newProps, ok = raw.(map[string]any)
		if !ok {
			return false
		}
	}
	if _, hadProps := oldMap["properties"]; hadProps {
		if _, hasProps := newMap["properties"]; !hasProps {
			return false
		}
	}

	// Any other top-level schema constraint changes (e.g., allOf/oneOf/anyOf/patternProperties) -> Level 2.
	for _, k := range unionSortedKeys(oldMap, newMap) {
		switch k {
		case "type", "additionalProperties", "enum", "required", "properties":
			continue
		default:
			if !canonicalEqual(oldMap[k], newMap[k]) {
				return false
			}
		}
	}

	for _, prop := range unionSortedKeys(oldProps, newProps) {
		ov, hasOld := oldProps[prop]
		nv, hasNew := newProps[prop]
		switch {
		case hasOld && !hasNew:
			// Property removed -> Level 2.
			return false
		case !hasOld && hasNew:
			if newReq[prop] || isHighRiskPropName(prop) {
				return false
			}
		case hasOld && hasNew && !canonicalEqual(ov, nv):
			oldPM, oldPMOK := ov.(map[string]any)
			newPM, newPMOK := nv.(map[string]any)
			if !oldPMOK || !newPMOK {
				return false
			}
			for _, pk := range unionSortedKeys(oldPM, newPM) {
				if pk == "description" {
					continue
				}
				if !canonicalEqual(oldPM[pk], newPM[pk]) {
					return false
				}
			}
		}
	}

	return true
}

func decodeSnapshotObject(raw string) (map[string]any, bool) {
	if raw == "" {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

func extractInputSchemaField(obj map[string]any) (any, bool) {
	if v, ok := obj["canonical_input_schema"]; ok {
		return v, true
	}
	if v, ok := obj["inputSchema"]; ok {
		return v, true
	}
	return nil, false
}

func diffInputSchema(diff *ToolSnapshotDiff, oldSchema, newSchema any) {
	oldMap, oldIsMap := oldSchema.(map[string]any)
	newMap, newIsMap := newSchema.(map[string]any)
	if !oldIsMap || !newIsMap {
		diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema changed: %s -> %s",
			formatCompactJSON(oldSchema),
			formatCompactJSON(newSchema),
		))
		return
	}

	beforeLen := len(diff.Summary)

	if !canonicalEqual(oldMap["type"], newMap["type"]) {
		diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema.type changed: %s -> %s",
			formatCompactJSON(oldMap["type"]),
			formatCompactJSON(newMap["type"]),
		))
	}

	if !canonicalEqual(oldMap["additionalProperties"], newMap["additionalProperties"]) {
		diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema.additionalProperties changed: %s -> %s",
			formatCompactJSON(oldMap["additionalProperties"]),
			formatCompactJSON(newMap["additionalProperties"]),
		))
	}

	oldReq := extractStringSet(oldMap["required"])
	newReq := extractStringSet(newMap["required"])
	for _, k := range sortedSetDiff(newReq, oldReq) {
		diff.AddedRequired = append(diff.AddedRequired, k)
	}
	for _, k := range sortedSetDiff(oldReq, newReq) {
		diff.RemovedRequired = append(diff.RemovedRequired, k)
	}
	if len(diff.AddedRequired) > 0 {
		diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema: required added [%s]", strings.Join(diff.AddedRequired, ", ")))
	}
	if len(diff.RemovedRequired) > 0 {
		diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema: required removed [%s]", strings.Join(diff.RemovedRequired, ", ")))
	}

	if !canonicalEqual(oldMap["enum"], newMap["enum"]) {
		msg := fmt.Sprintf("inputSchema: enum %s -> %s", formatCompactJSON(oldMap["enum"]), formatCompactJSON(newMap["enum"]))
		diff.EnumChanges = append(diff.EnumChanges, msg)
		diff.Summary = append(diff.Summary, msg)
	}

	oldProps, _ := oldMap["properties"].(map[string]any)
	newProps, _ := newMap["properties"].(map[string]any)
	allPropKeys := unionSortedKeys(oldProps, newProps)
	for _, prop := range allPropKeys {
		ov, hasOld := oldProps[prop]
		nv, hasNew := newProps[prop]
		switch {
		case !hasOld && hasNew:
			diff.AddedProps = append(diff.AddedProps, prop)
			diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema: property added %q%s", prop, formatPropTypeHint(nv)))
		case hasOld && !hasNew:
			diff.RemovedProps = append(diff.RemovedProps, prop)
			diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema: property removed %q", prop))
		case hasOld && hasNew && !canonicalEqual(ov, nv):
			diff.ModifiedProps = append(diff.ModifiedProps, prop)
			oldPM, oldPMOK := ov.(map[string]any)
			newPM, newPMOK := nv.(map[string]any)
			if oldPMOK && newPMOK {
				if !canonicalEqual(oldPM["enum"], newPM["enum"]) {
					enumMsg := fmt.Sprintf("%s: enum %s -> %s", prop, formatCompactJSON(oldPM["enum"]), formatCompactJSON(newPM["enum"]))
					diff.EnumChanges = append(diff.EnumChanges, enumMsg)
					diff.Summary = append(diff.Summary, "inputSchema: "+enumMsg)
				}
				if !canonicalEqual(oldPM["type"], newPM["type"]) {
					diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema: property %q type changed %s -> %s",
						prop, formatCompactJSON(oldPM["type"]), formatCompactJSON(newPM["type"]),
					))
				} else if !canonicalEqual(oldPM["description"], newPM["description"]) {
					diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema: property %q description changed: %q -> %q",
						prop, formatSafeSnapshotText(oldPM["description"]), formatSafeSnapshotText(newPM["description"]),
					))
				} else if canonicalEqual(oldPM["enum"], newPM["enum"]) {
					diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema: property modified %q", prop))
				}
			} else {
				diff.Summary = append(diff.Summary, fmt.Sprintf("inputSchema: property modified %q", prop))
			}
		}
	}

	if len(diff.Summary) == beforeLen {
		diff.Summary = append(diff.Summary, "inputSchema changed")
	}
}

func diffKeyedObject(diff *ToolSnapshotDiff, fieldName string, oldVal, newVal any) {
	oldMap, oldIsMap := oldVal.(map[string]any)
	newMap, newIsMap := newVal.(map[string]any)
	if oldVal == nil && newIsMap {
		oldMap = map[string]any{}
		oldIsMap = true
	}
	if newVal == nil && oldIsMap {
		newMap = map[string]any{}
		newIsMap = true
	}
	if !oldIsMap || !newIsMap {
		diff.Summary = append(diff.Summary, fmt.Sprintf("%s changed: %s -> %s",
			fieldName, formatCompactJSON(oldVal), formatCompactJSON(newVal),
		))
		return
	}
	keys := unionSortedKeys(oldMap, newMap)
	changedCount := 0
	for _, k := range keys {
		ov, hasOld := oldMap[k]
		nv, hasNew := newMap[k]
		if hasOld == hasNew && canonicalEqual(ov, nv) {
			continue
		}
		changedCount++
		diff.Summary = append(diff.Summary, fmt.Sprintf("%s.%s changed: %s -> %s",
			fieldName, k, formatCompactJSON(ov), formatCompactJSON(nv),
		))
	}
	if changedCount == 0 {
		diff.Summary = append(diff.Summary, fmt.Sprintf("%s changed", fieldName))
	}
}

func canonicalEqual(a, b any) bool {
	ca, erra := CanonicalizeJCSValue(a)
	cb, errb := CanonicalizeJCSValue(b)
	if erra == nil && errb == nil {
		return bytes.Equal(ca, cb)
	}
	return reflect.DeepEqual(a, b)
}

func formatSafeSnapshotText(v any) string {
	if v == nil {
		return "<none>"
	}
	if s, ok := v.(string); ok {
		return escapeDangerousExcerpt(s, 140)
	}
	return escapeDangerousExcerpt(formatCompactJSON(v), 140)
}

func formatCompactJSON(v any) string {
	if v == nil {
		return "null"
	}
	if b, err := CanonicalizeJCSValue(v); err == nil {
		return escapeDangerousExcerpt(string(b), 120)
	}
	return fmt.Sprintf("%v", v)
}

func formatPropTypeHint(propSchema any) string {
	m, ok := propSchema.(map[string]any)
	if !ok {
		return ""
	}
	if t, ok := m["type"].(string); ok && strings.TrimSpace(t) != "" {
		return fmt.Sprintf(" (type=%s)", t)
	}
	return ""
}

func extractStringSet(v any) map[string]bool {
	out := make(map[string]bool)
	arr, ok := v.([]any)
	if !ok {
		return out
	}
	for _, item := range arr {
		if s, ok := item.(string); ok && s != "" {
			out[s] = true
		}
	}
	return out
}

func sortedSetDiff(a, b map[string]bool) []string {
	var res []string
	for k := range a {
		if !b[k] {
			res = append(res, k)
		}
	}
	sort.Strings(res)
	return res
}

func unionSortedKeys(a, b map[string]any) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		seen[k] = struct{}{}
	}
	for k := range b {
		seen[k] = struct{}{}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
