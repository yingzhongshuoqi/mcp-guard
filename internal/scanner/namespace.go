package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
)

// TargetTool identifies the upstream server and raw unprefixed tool name for an exposed tool.
type TargetTool struct {
	ServerID string
	RawName  string
}

// ValidateToolNameASCII enforces the strict ASCII whitelist ^[a-zA-Z0-9_.-]+$ on tool names
// to block Unicode homoglyph spoofing (e.g., Cyrillic U+0435) with -32018.
func ValidateToolNameASCII(name string) error {
	if name == "" {
		return &protocol.ProtocolError{
			Code:    protocol.ErrToolShadowingOrConflict,
			Message: "tool name cannot be empty",
		}
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		valid := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '-'
		if !valid {
			return &protocol.ProtocolError{
				Code:    protocol.ErrToolShadowingOrConflict,
				Message: fmt.Sprintf("tool name %q contains disallowed non-ASCII or special character", name),
			}
		}
	}
	return nil
}

// NamespaceMapper maintains per-session bidirectional tool name mappings and detects
// case-folding collisions within a server and across servers in the same session.
type NamespaceMapper struct {
	mu              sync.RWMutex
	exposedToTarget map[string]TargetTool
	lowerExposed    map[string]TargetTool
	rawToExposed    map[TargetTool]string
}

// NewNamespaceMapper creates an empty per-session NamespaceMapper.
func NewNamespaceMapper() *NamespaceMapper {
	return &NamespaceMapper{
		exposedToTarget: make(map[string]TargetTool),
		lowerExposed:    make(map[string]TargetTool),
		rawToExposed:    make(map[TargetTool]string),
	}
}

// RewriteToolsList validates tool names (ASCII whitelist & lowercase collision checks),
// updates the mapper for serverID, and rewrites tools[i].name to <server_id>__<raw_name>
// when prefixEnabled && serverID != "" while preserving all other JSON fields losslessly.
func (m *NamespaceMapper) RewriteToolsList(serverID string, result json.RawMessage, prefixEnabled bool) (json.RawMessage, error) {
	return m.RewriteToolsListPage(serverID, result, prefixEnabled, false)
}

// RewriteToolsListPage validates tool names and updates the mapper for a single tools/list page.
// When mergeWithExisting is true, previously mapped tools on other pages of the same serverID
// are preserved instead of clearing the server mapping before committing.
func (m *NamespaceMapper) RewriteToolsListPage(serverID string, result json.RawMessage, prefixEnabled bool, mergeWithExisting bool) (json.RawMessage, error) {
	if len(bytes.TrimSpace(result)) == 0 {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "tools/list result cannot be empty",
		}
	}

	var resultObj map[string]json.RawMessage
	if err := json.Unmarshal(result, &resultObj); err != nil || resultObj == nil {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "tools/list result must be a JSON object",
		}
	}

	toolsRaw, hasTools := resultObj["tools"]
	if !hasTools {
		// No tools array -> clear previous tools only when replacing full catalog.
		if !mergeWithExisting {
			m.mu.Lock()
			m.deleteServerLocked(serverID)
			m.mu.Unlock()
		}
		return append([]byte(nil), result...), nil
	}

	var toolItems []json.RawMessage
	if err := json.Unmarshal(toolsRaw, &toolItems); err != nil || toolItems == nil {
		return nil, &protocol.ProtocolError{
			Code:    protocol.ErrInvalidRequest,
			Message: "tools/list result.tools must be a JSON array",
		}
	}

	type pendingEntry struct {
		rawName string
		exposed string
		obj     map[string]json.RawMessage
	}

	pending := make([]pendingEntry, 0, len(toolItems))
	seenLowerRaw := make(map[string]string, len(toolItems))
	seenLowerExposed := make(map[string]string, len(toolItems))

	m.mu.RLock()
	for i, itemRaw := range toolItems {
		var toolObj map[string]json.RawMessage
		if err := json.Unmarshal(itemRaw, &toolObj); err != nil || toolObj == nil {
			m.mu.RUnlock()
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidRequest,
				Message: fmt.Sprintf("tools/list tools[%d] must be a JSON object", i),
			}
		}

		nameRaw, ok := toolObj["name"]
		if !ok {
			m.mu.RUnlock()
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidRequest,
				Message: fmt.Sprintf("tools/list tools[%d] missing name", i),
			}
		}
		var rawName string
		if err := json.Unmarshal(nameRaw, &rawName); err != nil {
			m.mu.RUnlock()
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrInvalidRequest,
				Message: fmt.Sprintf("tools/list tools[%d].name must be a string", i),
			}
		}

		if err := ValidateToolNameASCII(rawName); err != nil {
			m.mu.RUnlock()
			return nil, err
		}

		lowerRaw := strings.ToLower(rawName)
		if prev, dup := seenLowerRaw[lowerRaw]; dup {
			m.mu.RUnlock()
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrToolShadowingOrConflict,
				Message: fmt.Sprintf("duplicate or case-colliding tool name %q and %q on server %q", prev, rawName, serverID),
			}
		}
		seenLowerRaw[lowerRaw] = rawName

		exposed := rawName
		if prefixEnabled && serverID != "" {
			exposed = serverID + "__" + rawName
		}

		lowerExposed := strings.ToLower(exposed)
		if prev, dup := seenLowerExposed[lowerExposed]; dup {
			m.mu.RUnlock()
			return nil, &protocol.ProtocolError{
				Code:    protocol.ErrToolShadowingOrConflict,
				Message: fmt.Sprintf("exposed tool name collision between %q and %q", prev, exposed),
			}
		}
		seenLowerExposed[lowerExposed] = exposed

		if existing, exists := m.lowerExposed[lowerExposed]; exists {
			if existing.ServerID != serverID {
				m.mu.RUnlock()
				return nil, &protocol.ProtocolError{
					Code:    protocol.ErrToolShadowingOrConflict,
					Message: fmt.Sprintf("cross-server tool name collision on %q (existing server %q, new server %q)", exposed, existing.ServerID, serverID),
				}
			}
			if mergeWithExisting && existing.RawName != rawName {
				m.mu.RUnlock()
				return nil, &protocol.ProtocolError{
					Code:    protocol.ErrToolShadowingOrConflict,
					Message: fmt.Sprintf("duplicate or case-colliding tool name %q and %q on server %q", existing.RawName, rawName, serverID),
				}
			}
		}

		pending = append(pending, pendingEntry{
			rawName: rawName,
			exposed: exposed,
			obj:     toolObj,
		})
	}
	m.mu.RUnlock()

	rewrittenItems := make([]json.RawMessage, 0, len(pending))
	for _, entry := range pending {
		nameBytes, err := marshalNoEscape(entry.exposed)
		if err != nil {
			return nil, err
		}
		entry.obj["name"] = nameBytes
		itemBytes, err := marshalNoEscape(entry.obj)
		if err != nil {
			return nil, err
		}
		rewrittenItems = append(rewrittenItems, itemBytes)
	}

	toolsBytes, err := marshalNoEscape(rewrittenItems)
	if err != nil {
		return nil, err
	}
	resultObj["tools"] = toolsBytes

	outBytes, err := marshalNoEscape(resultObj)
	if err != nil {
		return nil, err
	}

	// Atomically commit new server mappings only after validation and marshaling succeed.
	m.mu.Lock()
	if !mergeWithExisting {
		m.deleteServerLocked(serverID)
	}
	for _, entry := range pending {
		target := TargetTool{ServerID: serverID, RawName: entry.rawName}
		if mergeWithExisting {
			if oldExp, ok := m.rawToExposed[target]; ok && oldExp != entry.exposed {
				delete(m.exposedToTarget, oldExp)
				delete(m.lowerExposed, strings.ToLower(oldExp))
			}
		}
		m.exposedToTarget[entry.exposed] = target
		m.lowerExposed[strings.ToLower(entry.exposed)] = target
		m.rawToExposed[target] = entry.exposed
	}
	m.mu.Unlock()

	return outBytes, nil
}

// Resolve maps an exposed tool name back to its raw upstream tool name, verifying
// that the registered target belongs to serverID.
func (m *NamespaceMapper) Resolve(serverID, exposedName string) (string, bool) {
	if m == nil {
		return "", false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	target, ok := m.exposedToTarget[exposedName]
	if !ok {
		return "", false
	}
	if target.ServerID != serverID {
		return "", false
	}
	return target.RawName, true
}

// ResolveAny maps an exposed tool name to its TargetTool across any registered server in this session.
func (m *NamespaceMapper) ResolveAny(exposedName string) (TargetTool, bool) {
	if m == nil {
		return TargetTool{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	target, ok := m.exposedToTarget[exposedName]
	return target, ok
}

// ExposedName returns the mapped exposed name for a given serverID and rawName.
func (m *NamespaceMapper) ExposedName(serverID, rawName string) (string, bool) {
	if m == nil {
		return "", false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	exp, ok := m.rawToExposed[TargetTool{ServerID: serverID, RawName: rawName}]
	return exp, ok
}

func (m *NamespaceMapper) deleteServerLocked(serverID string) {
	for exposed, target := range m.exposedToTarget {
		if target.ServerID == serverID {
			delete(m.exposedToTarget, exposed)
			delete(m.lowerExposed, strings.ToLower(exposed))
			delete(m.rawToExposed, target)
		}
	}
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
