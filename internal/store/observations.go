package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	ServerKindLocalResource = "local_resource"
	ServerKindRemoteAPI     = "remote_api"
	ServerKindUnknown       = "unknown"
)

const policyObservationsDDL = `
CREATE TABLE IF NOT EXISTS policy_observations (
    server_id           TEXT NOT NULL,
    tool_name           TEXT NOT NULL,
    arg_shape           TEXT NOT NULL,
    server_kind         TEXT NOT NULL DEFAULT 'unknown',
    hit_count           INTEGER NOT NULL DEFAULT 1,
    last_decision       TEXT NOT NULL,
    inferred_risk       TEXT NOT NULL,
    inferred_tags_json  TEXT NOT NULL DEFAULT '[]',
    arg_keys_json       TEXT NOT NULL DEFAULT '[]',
    path_roots_json     TEXT NOT NULL DEFAULT '[]',
    annotations_json    TEXT NOT NULL DEFAULT '{}',
    first_seen_at       INTEGER NOT NULL,
    last_seen_at        INTEGER NOT NULL,
    PRIMARY KEY (server_id, tool_name, arg_shape)
);
CREATE INDEX IF NOT EXISTS idx_obs_server_last_seen ON policy_observations(server_id, last_seen_at);`

// ObservationInput describes a single runtime tool call observation to upsert.
type ObservationInput struct {
	ServerID        string   `json:"server_id"`
	ToolName        string   `json:"tool_name"`
	ArgShape        string   `json:"arg_shape"`
	ServerKind      string   `json:"server_kind"`
	LastDecision    string   `json:"last_decision"`
	InferredRisk    string   `json:"inferred_risk"`
	InferredTags    []string `json:"inferred_tags,omitempty"`
	ArgKeys         []string `json:"arg_keys,omitempty"`
	PathRoots       []string `json:"path_roots,omitempty"`
	AnnotationsJSON string   `json:"annotations_json,omitempty"`
}

// ObservationRecord represents a persisted row in policy_observations.
type ObservationRecord struct {
	ServerID        string   `json:"server_id"`
	ToolName        string   `json:"tool_name"`
	ArgShape        string   `json:"arg_shape"`
	ServerKind      string   `json:"server_kind"`
	HitCount        int64    `json:"hit_count"`
	LastDecision    string   `json:"last_decision"`
	InferredRisk    string   `json:"inferred_risk"`
	InferredTags    []string `json:"inferred_tags,omitempty"`
	ArgKeys         []string `json:"arg_keys,omitempty"`
	PathRoots       []string `json:"path_roots,omitempty"`
	AnnotationsJSON string   `json:"annotations_json,omitempty"`
	FirstSeenAt     int64    `json:"first_seen_at"`
	LastSeenAt      int64    `json:"last_seen_at"`
}

// SuggestedToolPolicy describes a deduplicated least-privilege allow_tools suggestion.
type SuggestedToolPolicy struct {
	Name          string   `json:"name"`
	RiskLevel     string   `json:"risk_level"`
	Tags          []string `json:"tags,omitempty"`
	RequireHitl   bool     `json:"require_hitl,omitempty"`
	PathArgFields []string `json:"path_arg_fields,omitempty"`
	PathPrefixes  []string `json:"path_prefixes,omitempty"`
	HitCount      int64    `json:"hit_count"`
}

// SuggestedServerPolicy groups least-privilege tool suggestions under a single server.
type SuggestedServerPolicy struct {
	ServerID   string                `json:"server_id"`
	ServerKind string                `json:"server_kind"`
	Tools      []SuggestedToolPolicy `json:"tools"`
}

func normalizeServerKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case ServerKindLocalResource:
		return ServerKindLocalResource
	case ServerKindRemoteAPI:
		return ServerKindRemoteAPI
	default:
		return ServerKindUnknown
	}
}

func normalizeObservedRisk(risk string) string {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	default:
		return "low"
	}
}

func riskRank(risk string) int {
	switch normalizeObservedRisk(risk) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func mergeUniqueSorted(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			if _, ok := seen[trimmed]; !ok {
				seen[trimmed] = struct{}{}
				out = append(out, trimmed)
			}
		}
	}
	slices.Sort(out)
	return out
}

func marshalStringSliceJSON(items []string) string {
	cleaned := mergeUniqueSorted(items, nil)
	if len(cleaned) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(cleaned)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func unmarshalStringSliceJSON(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" || trimmed == "null" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil
	}
	return mergeUniqueSorted(out, nil)
}

// RecordObservation idempotently inserts or aggregates a runtime tool observation
// inside a BEGIN IMMEDIATE transaction.
func (s *Store) RecordObservation(ctx context.Context, obs ObservationInput) error {
	if s == nil || s.db == nil {
		return errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	serverID := strings.TrimSpace(obs.ServerID)
	toolName := strings.TrimSpace(obs.ToolName)
	argShape := strings.TrimSpace(obs.ArgShape)
	if serverID == "" {
		return errors.New("store: observation server_id cannot be empty")
	}
	if toolName == "" {
		return errors.New("store: observation tool_name cannot be empty")
	}
	if argShape == "" {
		argShape = "none"
	}

	serverKind := normalizeServerKind(obs.ServerKind)
	decision := strings.TrimSpace(obs.LastDecision)
	if decision == "" {
		decision = "ALLOW"
	}
	risk := normalizeObservedRisk(obs.InferredRisk)
	annJSON := strings.TrimSpace(obs.AnnotationsJSON)
	if annJSON == "" || !json.Valid([]byte(annJSON)) {
		annJSON = "{}"
	}

	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := time.Now().UnixMilli()

		var (
			existingKind string
			existingHits int64
			existingRisk string
			existingTags string
			existingKeys string
			existingRoot string
			existingAnn  string
		)
		row := conn.QueryRowContext(
			ctx,
			`SELECT server_kind, hit_count, inferred_risk, inferred_tags_json, arg_keys_json, path_roots_json, annotations_json
			 FROM policy_observations
			 WHERE server_id = ? AND tool_name = ? AND arg_shape = ?`,
			serverID, toolName, argShape,
		)
		err := row.Scan(&existingKind, &existingHits, &existingRisk, &existingTags, &existingKeys, &existingRoot, &existingAnn)
		if errors.Is(err, sql.ErrNoRows) {
			tagsJSON := marshalStringSliceJSON(obs.InferredTags)
			keysJSON := marshalStringSliceJSON(obs.ArgKeys)
			rootsJSON := marshalStringSliceJSON(obs.PathRoots)
			if _, ierr := conn.ExecContext(
				ctx,
				`INSERT INTO policy_observations (
				     server_id, tool_name, arg_shape, server_kind, hit_count,
				     last_decision, inferred_risk, inferred_tags_json, arg_keys_json,
				     path_roots_json, annotations_json, first_seen_at, last_seen_at
				 ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)`,
				serverID, toolName, argShape, serverKind,
				decision, risk, tagsJSON, keysJSON,
				rootsJSON, annJSON, now, now,
			); ierr != nil {
				return fmt.Errorf("store: insert policy_observation (%s/%s): %w", serverID, toolName, ierr)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("store: query policy_observation (%s/%s): %w", serverID, toolName, err)
		}

		mergedKind := normalizeServerKind(existingKind)
		if serverKind != ServerKindUnknown {
			mergedKind = serverKind
		}
		mergedRisk := normalizeObservedRisk(existingRisk)
		if riskRank(risk) > riskRank(mergedRisk) {
			mergedRisk = risk
		}
		mergedTags := marshalStringSliceJSON(mergeUniqueSorted(unmarshalStringSliceJSON(existingTags), obs.InferredTags))
		mergedKeys := marshalStringSliceJSON(mergeUniqueSorted(unmarshalStringSliceJSON(existingKeys), obs.ArgKeys))
		mergedRoots := marshalStringSliceJSON(mergeUniqueSorted(unmarshalStringSliceJSON(existingRoot), obs.PathRoots))
		mergedAnn := existingAnn
		if annJSON != "{}" {
			mergedAnn = annJSON
		}
		if strings.TrimSpace(mergedAnn) == "" {
			mergedAnn = "{}"
		}

		if _, uerr := conn.ExecContext(
			ctx,
			`UPDATE policy_observations
			 SET server_kind = ?,
			     hit_count = ?,
			     last_decision = ?,
			     inferred_risk = ?,
			     inferred_tags_json = ?,
			     arg_keys_json = ?,
			     path_roots_json = ?,
			     annotations_json = ?,
			     last_seen_at = ?
			 WHERE server_id = ? AND tool_name = ? AND arg_shape = ?`,
			mergedKind, existingHits+1, decision, mergedRisk,
			mergedTags, mergedKeys, mergedRoots, mergedAnn, now,
			serverID, toolName, argShape,
		); uerr != nil {
			return fmt.Errorf("store: update policy_observation (%s/%s): %w", serverID, toolName, uerr)
		}
		return nil
	})
}

func (s *Store) hasObservationsTable(ctx context.Context) (bool, error) {
	rdb := s.readDB()
	if rdb == nil {
		return false, errors.New("store: nil store")
	}
	var name string
	err := rdb.QueryRowContext(
		ctx,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'policy_observations'`,
	).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: check policy_observations table: %w", err)
	}
	return name == "policy_observations", nil
}

// ListObservations returns persisted observations filtered by optional serverID
// and optional sinceUnixMs (rows with last_seen_at >= sinceUnixMs).
func (s *Store) ListObservations(ctx context.Context, serverID string, sinceUnixMs int64) ([]ObservationRecord, error) {
	rdb := s.readDB()
	if rdb == nil {
		return nil, errors.New("store: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	exists, err := s.hasObservationsTable(ctx)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []ObservationRecord{}, nil
	}

	serverID = strings.TrimSpace(serverID)
	var (
		rows *sql.Rows
		qerr error
	)
	switch {
	case serverID != "" && sinceUnixMs > 0:
		rows, qerr = rdb.QueryContext(
			ctx,
			`SELECT server_id, tool_name, arg_shape, server_kind, hit_count,
			        last_decision, inferred_risk, inferred_tags_json, arg_keys_json,
			        path_roots_json, annotations_json, first_seen_at, last_seen_at
			 FROM policy_observations
			 WHERE server_id = ? AND last_seen_at >= ?
			 ORDER BY server_id ASC, last_seen_at DESC, tool_name ASC, arg_shape ASC`,
			serverID, sinceUnixMs,
		)
	case serverID != "":
		rows, qerr = rdb.QueryContext(
			ctx,
			`SELECT server_id, tool_name, arg_shape, server_kind, hit_count,
			        last_decision, inferred_risk, inferred_tags_json, arg_keys_json,
			        path_roots_json, annotations_json, first_seen_at, last_seen_at
			 FROM policy_observations
			 WHERE server_id = ?
			 ORDER BY server_id ASC, last_seen_at DESC, tool_name ASC, arg_shape ASC`,
			serverID,
		)
	case sinceUnixMs > 0:
		rows, qerr = rdb.QueryContext(
			ctx,
			`SELECT server_id, tool_name, arg_shape, server_kind, hit_count,
			        last_decision, inferred_risk, inferred_tags_json, arg_keys_json,
			        path_roots_json, annotations_json, first_seen_at, last_seen_at
			 FROM policy_observations
			 WHERE last_seen_at >= ?
			 ORDER BY server_id ASC, last_seen_at DESC, tool_name ASC, arg_shape ASC`,
			sinceUnixMs,
		)
	default:
		rows, qerr = rdb.QueryContext(
			ctx,
			`SELECT server_id, tool_name, arg_shape, server_kind, hit_count,
			        last_decision, inferred_risk, inferred_tags_json, arg_keys_json,
			        path_roots_json, annotations_json, first_seen_at, last_seen_at
			 FROM policy_observations
			 ORDER BY server_id ASC, last_seen_at DESC, tool_name ASC, arg_shape ASC`,
		)
	}
	if qerr != nil {
		return nil, fmt.Errorf("store: list policy_observations: %w", qerr)
	}
	defer func() { _ = rows.Close() }()

	out := make([]ObservationRecord, 0)
	for rows.Next() {
		var (
			rec       ObservationRecord
			tagsJSON  string
			keysJSON  string
			rootsJSON string
		)
		if err := rows.Scan(
			&rec.ServerID, &rec.ToolName, &rec.ArgShape, &rec.ServerKind, &rec.HitCount,
			&rec.LastDecision, &rec.InferredRisk, &tagsJSON, &keysJSON,
			&rootsJSON, &rec.AnnotationsJSON, &rec.FirstSeenAt, &rec.LastSeenAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan policy_observation: %w", err)
		}
		rec.InferredTags = unmarshalStringSliceJSON(tagsJSON)
		rec.ArgKeys = unmarshalStringSliceJSON(keysJSON)
		rec.PathRoots = unmarshalStringSliceJSON(rootsJSON)
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate policy_observations: %w", err)
	}
	return out, nil
}

var candidatePathArgKeys = map[string]bool{
	"path":        true,
	"file_path":   true,
	"filepath":    true,
	"file":        true,
	"dir":         true,
	"directory":   true,
	"root":        true,
	"cwd":         true,
	"source":      true,
	"destination": true,
	"dest":        true,
	"target":      true,
	"repo_path":   true,
}

func hasDestructiveAnnotation(annJSON string) bool {
	trimmed := strings.TrimSpace(annJSON)
	if trimmed == "" || trimmed == "{}" {
		return false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return false
	}
	if v, ok := m["destructiveHint"].(bool); ok && v {
		return true
	}
	if v, ok := m["destructive_hint"].(bool); ok && v {
		return true
	}
	return false
}

// SuggestServerPolicies aggregates persisted observations into deduplicated,
// least-privilege allow_tools suggestions without wildcards and strictly
// restricting path_arg_fields/path_prefixes to local_resource servers.
func (s *Store) SuggestServerPolicies(ctx context.Context, serverID string, sinceUnixMs int64) ([]SuggestedServerPolicy, error) {
	obs, err := s.ListObservations(ctx, serverID, sinceUnixMs)
	if err != nil {
		return nil, err
	}
	return BuildSuggestedServerPolicies(obs), nil
}

// BuildSuggestedServerPolicies converts observation records into least-privilege
// per-server allow_tools recommendations.
func BuildSuggestedServerPolicies(obs []ObservationRecord) []SuggestedServerPolicy {
	type toolAgg struct {
		risk        string
		tags        []string
		argKeys     []string
		pathRoots   []string
		destructive bool
		hitCount    int64
	}
	type serverAgg struct {
		kind  string
		tools map[string]*toolAgg
	}

	servers := make(map[string]*serverAgg)
	for _, rec := range obs {
		sid := strings.TrimSpace(rec.ServerID)
		toolName := strings.TrimSpace(rec.ToolName)
		if sid == "" || toolName == "" || toolName == "*" || strings.Contains(toolName, "*") {
			continue
		}
		sa, ok := servers[sid]
		if !ok {
			sa = &serverAgg{
				kind:  normalizeServerKind(rec.ServerKind),
				tools: make(map[string]*toolAgg),
			}
			servers[sid] = sa
		} else if kind := normalizeServerKind(rec.ServerKind); kind != ServerKindUnknown {
			if sa.kind == ServerKindUnknown || kind == ServerKindRemoteAPI {
				sa.kind = kind
			}
		}

		ta, ok := sa.tools[toolName]
		if !ok {
			ta = &toolAgg{risk: "low"}
			sa.tools[toolName] = ta
		}
		ta.hitCount += rec.HitCount
		if riskRank(rec.InferredRisk) > riskRank(ta.risk) {
			ta.risk = normalizeObservedRisk(rec.InferredRisk)
		}
		ta.tags = mergeUniqueSorted(ta.tags, rec.InferredTags)
		ta.argKeys = mergeUniqueSorted(ta.argKeys, rec.ArgKeys)
		ta.pathRoots = mergeUniqueSorted(ta.pathRoots, rec.PathRoots)
		if hasDestructiveAnnotation(rec.AnnotationsJSON) {
			ta.destructive = true
		}
	}

	serverIDs := make([]string, 0, len(servers))
	for sid := range servers {
		serverIDs = append(serverIDs, sid)
	}
	slices.Sort(serverIDs)

	out := make([]SuggestedServerPolicy, 0, len(serverIDs))
	for _, sid := range serverIDs {
		sa := servers[sid]
		toolNames := make([]string, 0, len(sa.tools))
		for tn := range sa.tools {
			toolNames = append(toolNames, tn)
		}
		slices.Sort(toolNames)

		tools := make([]SuggestedToolPolicy, 0, len(toolNames))
		for _, tn := range toolNames {
			ta := sa.tools[tn]
			reqHitl := ta.risk == "high" || ta.risk == "critical" || ta.destructive
			var pathFields, pathPrefixes []string
			if sa.kind == ServerKindLocalResource && len(ta.pathRoots) > 0 {
				for _, k := range ta.argKeys {
					if candidatePathArgKeys[strings.ToLower(strings.TrimSpace(k))] {
						pathFields = append(pathFields, k)
					}
				}
				if len(pathFields) > 0 {
					pathPrefixes = append([]string(nil), ta.pathRoots...)
				}
			}
			tools = append(tools, SuggestedToolPolicy{
				Name:          tn,
				RiskLevel:     ta.risk,
				Tags:          ta.tags,
				RequireHitl:   reqHitl,
				PathArgFields: pathFields,
				PathPrefixes:  pathPrefixes,
				HitCount:      ta.hitCount,
			})
		}

		out = append(out, SuggestedServerPolicy{
			ServerID:   sid,
			ServerKind: sa.kind,
			Tools:      tools,
		})
	}
	return out
}
