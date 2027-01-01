package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

func runAuditQueryCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage audit query [flags] (alias: wardcage logs [flags])"
	globalOpts := CLIGlobalOptsFromContext(ctx)
	fs := flag.NewFlagSet("audit query", flag.ContinueOnError)
	var (
		serverID       string
		sessionID      string
		decision       string
		riskLevel      string
		sinceFlag      string
		limitFlag      int
		offsetFlag     int
		followFlag     bool
		followShort    bool
		dbPathFlag     string
		stateDirFlag   string
		configPath     string
		jsonFlag       bool
		langFlag       string
		nonInteractive bool
	)
	fs.StringVar(&serverID, "server-id", "", "Filter records by server_id")
	fs.StringVar(&sessionID, "session-id", "", "Filter records by session_id")
	fs.StringVar(&decision, "decision", "", "Filter records by decision (e.g. ALLOW, DENY, HITL_APPROVE, HITL_DENY, KILL)")
	fs.StringVar(&riskLevel, "risk-level", "", "Filter records by risk level (low, medium, high, critical)")
	fs.StringVar(&sinceFlag, "since", "", "Filter records since relative duration (e.g. 1h, 30m) or RFC3339 timestamp")
	fs.IntVar(&limitFlag, "limit", 20, "Maximum number of audit records to return")
	fs.IntVar(&offsetFlag, "offset", 0, "Offset for paginated audit query")
	fs.BoolVar(&followFlag, "follow", false, "Continuously tail new audit records until interrupted")
	fs.BoolVar(&followShort, "f", false, "Shorthand for --follow")
	fs.StringVar(&dbPathFlag, "db", "", "Path to SQLite audit ledger database (bypasses daemon IPC)")
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.BoolVar(&jsonFlag, "json", false, "Emit Agent Machine Contract JSON envelope (or NDJSON in --follow)")
	fs.StringVar(&langFlag, "lang", globalOpts.Lang, "Output language: zh or en (defaults to WARDCAGE_LANG or OS locale)")
	fs.BoolVar(&nonInteractive, "non-interactive", globalOpts.NonInteractive, "Disable TTY prompts and ANSI formatting")

	wantJSON := argsWantJSON(args)
	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		if code == 2 && wantJSON {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "audit query",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{"invalid CLI flags for wardcage audit query"},
			})
		}
		return code
	}
	if fs.NArg() > 0 {
		msg := fmt.Sprintf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
		fmt.Fprintf(stderr, "wardcage audit query: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "audit query",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	lang, lerr := i18n.Resolve(langFlag)
	if lerr != nil {
		fmt.Fprintf(stderr, "wardcage audit query: %v\n", lerr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "audit query",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{lerr.Error()},
			})
		}
		return 2
	}
	if limitFlag <= 0 {
		msg := fmt.Sprintf("invalid --limit %d (must be > 0)", limitFlag)
		fmt.Fprintf(stderr, "wardcage audit query: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "audit query",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	if offsetFlag < 0 {
		msg := fmt.Sprintf("invalid --offset %d (must be >= 0)", offsetFlag)
		fmt.Fprintf(stderr, "wardcage audit query: %s\n", msg)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "audit query",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{msg},
			})
		}
		return 2
	}
	_ = nonInteractive

	sinceUTC, serr := parseAuditSinceFlag(sinceFlag)
	if serr != nil {
		fmt.Fprintf(stderr, "wardcage audit query: %v\n", serr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "audit query",
				OK:       false,
				ExitCode: 2,
				Errors:   []string{serr.Error()},
			})
		}
		return 2
	}

	follow := followFlag || followShort

	cfg, _, cfgErr := loadConfigOrDefault(configPath, stateDirFlag)
	if cfgErr != nil && strings.TrimSpace(dbPathFlag) == "" {
		fmt.Fprintf(stderr, "wardcage audit query: %v\n", cfgErr)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "audit query",
				OK:       false,
				ExitCode: 1,
				Errors:   []string{cfgErr.Error()},
			})
		}
		return 1
	}

	var stateDir string
	if strings.TrimSpace(dbPathFlag) == "" {
		var sdErr error
		stateDir, sdErr = resolveEffectiveStateDir(stateDirFlag, cfg)
		if sdErr != nil {
			fmt.Fprintf(stderr, "wardcage audit query: %v\n", sdErr)
			if jsonFlag {
				_ = writeAgentEnvelope(stdout, agentEnvelope{
					Command:  "audit query",
					OK:       false,
					ExitCode: 1,
					Errors:   []string{sdErr.Error()},
				})
			}
			return 1
		}
	}

	baseFilter := ipc.AuditQueryFilter{
		Limit:     limitFlag,
		Offset:    offsetFlag,
		ServerID:  strings.TrimSpace(serverID),
		SessionID: strings.TrimSpace(sessionID),
		Decision:  strings.ToUpper(strings.TrimSpace(decision)),
		RiskLevel: strings.ToLower(strings.TrimSpace(riskLevel)),
		SinceUTC:  sinceUTC,
	}

	if follow {
		return runAuditFollowLoop(ctx, baseFilter, dbPathFlag, stateDirFlag, configPath, stateDir, jsonFlag, lang, stdout, stderr)
	}

	res, source, err := executeAuditQueryOnce(ctx, baseFilter, dbPathFlag, stateDirFlag, configPath, stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage audit query: %v\n", err)
		if jsonFlag {
			_ = writeAgentEnvelope(stdout, agentEnvelope{
				Command:  "audit query",
				OK:       false,
				ExitCode: 1,
				Daemon:   collectDaemonStatus(ctx, stateDir),
				Errors:   []string{err.Error()},
			})
		}
		return 1
	}

	if jsonFlag {
		env := agentEnvelope{
			Command:  "audit query",
			OK:       true,
			ExitCode: 0,
			Daemon:   collectDaemonStatus(ctx, stateDir),
			Data: map[string]any{
				"source":   source,
				"records":  res.Records,
				"total":    res.Total,
				"limit":    res.Limit,
				"offset":   res.Offset,
				"has_more": res.HasMore,
			},
		}
		if err := writeAgentEnvelope(stdout, env); err != nil {
			fmt.Fprintf(stderr, "wardcage audit query: encode json: %v\n", err)
			return 1
		}
		return 0
	}

	printAuditQueryHuman(stdout, res, source, lang)
	return 0
}

func runAuditFollowLoop(
	ctx context.Context,
	baseFilter ipc.AuditQueryFilter,
	dbPathFlag, stateDirFlag, configPath, stateDir string,
	jsonFlag bool,
	lang i18n.Lang,
	stdout, stderr io.Writer,
) int {
	if ctx == nil {
		ctx = context.Background()
	}

	var lastSeq int64
	initial, _, err := executeAuditQueryOnce(ctx, baseFilter, dbPathFlag, stateDirFlag, configPath, stateDir)
	if err != nil {
		if ctx.Err() != nil {
			return 0
		}
		fmt.Fprintf(stderr, "wardcage audit query: %v\n", err)
		return 1
	}

	// 初始快照按 Seq 升序输出，符合 logs --follow 尾部跟踪阅读习惯。
	ordered := reverseAuditRecords(initial.Records)
	for _, rec := range ordered {
		if rec.Seq > lastSeq {
			lastSeq = rec.Seq
		}
		if err := emitFollowAuditRecord(stdout, rec, jsonFlag); err != nil {
			fmt.Fprintf(stderr, "wardcage audit query: write output: %v\n", err)
			return 1
		}
	}

	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			pollFilter := baseFilter
			pollFilter.Offset = 0
			pollFilter.AfterSeq = lastSeq
			if pollFilter.Limit < 100 {
				pollFilter.Limit = 100
			}
			nextRes, _, qerr := executeAuditQueryOnce(ctx, pollFilter, dbPathFlag, stateDirFlag, configPath, stateDir)
			if qerr != nil {
				if ctx.Err() != nil {
					return 0
				}
				// 轮询期间若 Daemon 短暂不可用或库尚未就绪，记录告警但保持优雅等待退出。
				_ = lang
				continue
			}
			asc := reverseAuditRecords(nextRes.Records)
			for _, rec := range asc {
				if rec.Seq <= lastSeq {
					continue
				}
				lastSeq = rec.Seq
				if err := emitFollowAuditRecord(stdout, rec, jsonFlag); err != nil {
					fmt.Fprintf(stderr, "wardcage audit query: write output: %v\n", err)
					return 1
				}
			}
		}
	}
}

func emitFollowAuditRecord(w io.Writer, rec store.AuditRecord, jsonFlag bool) error {
	if jsonFlag {
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, scrubControlToken(string(raw)))
		return err
	}
	_, err := fmt.Fprintln(w, formatSingleAuditLine(rec))
	return err
}

func reverseAuditRecords(in []store.AuditRecord) []store.AuditRecord {
	if len(in) == 0 {
		return nil
	}
	out := make([]store.AuditRecord, len(in))
	for i := range in {
		out[i] = in[len(in)-1-i]
	}
	// 若源顺序已升序则确保严格按 Seq 升序输出
	for i := 1; i < len(out); i++ {
		if out[i].Seq < out[i-1].Seq {
			copy(out, in)
			break
		}
	}
	return out
}

func executeAuditQueryOnce(
	ctx context.Context,
	filter ipc.AuditQueryFilter,
	dbPathFlag, stateDirFlag, configPath, stateDir string,
) (store.AuditQueryResult, string, error) {
	if strings.TrimSpace(dbPathFlag) == "" && strings.TrimSpace(stateDir) != "" {
		dialCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		client, err := ipc.Dial(dialCtx, stateDir)
		if err == nil {
			resp, qerr := client.QueryAudit(dialCtx, filter)
			_ = client.Close()
			cancel()
			if qerr == nil && resp != nil {
				recs := make([]store.AuditRecord, len(resp.AuditRecords))
				for i, r := range resp.AuditRecords {
					recs[i] = store.AuditRecord{
						Seq:          r.Seq,
						TimestampUTC: r.TimestampUTC,
						TraceID:      r.TraceID,
						SpanID:       r.SpanID,
						SessionID:    r.SessionID,
						ServerID:     r.ServerID,
						ToolName:     r.ToolName,
						ArgsSHA256:   r.ArgsSHA256,
						Decision:     r.Decision,
						ErrorCode:    r.ErrorCode,
						RiskLevel:    r.RiskLevel,
						TaintFlags:   r.TaintFlags,
						LatencyUs:    r.LatencyUs,
						ReasonCode:   r.ReasonCode,
						Detail:       r.Detail,
					}
				}
				return store.AuditQueryResult{
					Records: recs,
					Total:   resp.AuditTotal,
					Limit:   filter.Limit,
					Offset:  filter.Offset,
					HasMore: resp.AuditHasMore,
				}, "ipc", nil
			}
			if qerr != nil && !errors.Is(qerr, ipc.ErrUnavailable) {
				// 当 Daemon 在线但未挂载 audit store 时仍可退化到只读直读；其它结构化错误优先回退或返回。
				var re *ipc.RemoteError
				if !errors.As(qerr, &re) || re.Code != ipc.CodeAuditUnavailable {
					return store.AuditQueryResult{}, "ipc", qerr
				}
			}
		} else {
			cancel()
		}
	}

	dbPath, err := resolveAuditDBPath(dbPathFlag, stateDirFlag, configPath)
	if err != nil {
		return store.AuditQueryResult{}, "sqlite", err
	}
	if _, serr := os.Stat(dbPath); errors.Is(serr, os.ErrNotExist) {
		return store.AuditQueryResult{
			Records: []store.AuditRecord{},
			Limit:   filter.Limit,
			Offset:  filter.Offset,
		}, "sqlite", nil
	}
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return store.AuditQueryResult{}, "sqlite", err
	}
	defer func() { _ = st.Close() }()

	res, err := store.QueryAudit(ctx, st, store.AuditQueryFilter{
		Limit:     filter.Limit,
		Offset:    filter.Offset,
		AfterSeq:  filter.AfterSeq,
		ServerID:  filter.ServerID,
		SessionID: filter.SessionID,
		Decision:  filter.Decision,
		RiskLevel: filter.RiskLevel,
		SinceUTC:  filter.SinceUTC,
		UntilUTC:  filter.UntilUTC,
	})
	if err != nil {
		return store.AuditQueryResult{}, "sqlite", err
	}
	if res.Records == nil {
		res.Records = []store.AuditRecord{}
	}
	return res, "sqlite", nil
}

func parseAuditSinceFlag(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if dur, err := time.ParseDuration(trimmed); err == nil {
		if dur < 0 {
			return "", fmt.Errorf("invalid --since duration %q (must be >= 0)", raw)
		}
		return time.Now().UTC().Add(-dur).Format(time.RFC3339Nano), nil
	}
	if ts, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		return ts.UTC().Format(time.RFC3339Nano), nil
	}
	if ts, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return ts.UTC().Format(time.RFC3339Nano), nil
	}
	return "", fmt.Errorf("invalid --since %q (expected duration like 1h/30m or RFC3339 timestamp)", raw)
}

func printAuditQueryHuman(w io.Writer, res store.AuditQueryResult, source string, lang i18n.Lang) {
	if len(res.Records) == 0 {
		if lang == i18n.ZH {
			fmt.Fprintf(w, "未查询到匹配的审计记录 (source=%s, total=%d)。\n", source, res.Total)
		} else {
			fmt.Fprintf(w, "No matching audit records found (source=%s, total=%d).\n", source, res.Total)
		}
		return
	}

	if lang == i18n.ZH {
		fmt.Fprintf(w, "审计日志查询结果 (source=%s, total=%d, showing=%d, offset=%d, has_more=%v):\n",
			source, res.Total, len(res.Records), res.Offset, res.HasMore)
	} else {
		fmt.Fprintf(w, "Audit query results (source=%s, total=%d, showing=%d, offset=%d, has_more=%v):\n",
			source, res.Total, len(res.Records), res.Offset, res.HasMore)
	}

	for _, rec := range res.Records {
		fmt.Fprintln(w, formatSingleAuditLine(rec))
	}
}

func formatSingleAuditLine(rec store.AuditRecord) string {
	var b strings.Builder
	fmt.Fprintf(&b, "#%d %s %-11s risk=%-8s server=%s tool=%s session=%s",
		rec.Seq, rec.TimestampUTC, rec.Decision, rec.RiskLevel, rec.ServerID, rec.ToolName, rec.SessionID)
	if rec.ErrorCode != 0 {
		fmt.Fprintf(&b, " err=%d", rec.ErrorCode)
	}
	if strings.TrimSpace(rec.ReasonCode) != "" {
		fmt.Fprintf(&b, " reason=%s", rec.ReasonCode)
	}
	if strings.TrimSpace(rec.Detail) != "" {
		fmt.Fprintf(&b, " detail=%q", scrubControlToken(rec.Detail))
	}
	return b.String()
}
