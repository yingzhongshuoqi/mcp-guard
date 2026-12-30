package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// ToolSnapshotDiff captures semantic differences between two canonical tool schema snapshots.
type ToolSnapshotDiff struct {
	Changed         bool     `json:"changed"`
	Summary         []string `json:"summary"`
	TitleChanged    bool     `json:"title_changed,omitempty"`
	DescChanged     bool     `json:"description_changed,omitempty"`
	SchemaChanged   bool     `json:"schema_changed,omitempty"`
	AddedProps      []string `json:"added_properties,omitempty"`
	RemovedProps    []string `json:"removed_properties,omitempty"`
	ModifiedProps   []string `json:"modified_properties,omitempty"`
	AddedRequired   []string `json:"added_required,omitempty"`
	RemovedRequired []string `json:"removed_required,omitempty"`
	EnumChanges     []string `json:"enum_changes,omitempty"`
	OutputChanged   bool     `json:"output_schema_changed,omitempty"`
	AnnotChanged    bool     `json:"annotations_changed,omitempty"`
	MetaChanged     bool     `json:"meta_changed,omitempty"`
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
