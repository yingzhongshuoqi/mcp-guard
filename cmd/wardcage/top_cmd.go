package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/i18n"
	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
)

type topActiveTree struct {
	PID       int    `json:"pid"`
	PGID      int    `json:"pgid"`
	ServerID  string `json:"server_id"`
	SessionID string `json:"session_id"`
	UptimeSec int64  `json:"uptime_sec"`
}

type topSnapshot struct {
	DaemonPID               int               `json:"daemon_pid"`
	Version                 string            `json:"version"`
	UptimeSec               int64             `json:"uptime_sec"`
	Killed                  bool              `json:"killed"`
	ActiveTrees             []topActiveTree   `json:"active_trees"`
	ActiveHTTPRequests      int64             `json:"active_http_requests"`
	PendingHITLCount        int               `json:"pending_hitl_count"`
	RequestsTotal           uint64            `json:"requests_total"`
	RequestsByDecision      map[string]uint64 `json:"requests_by_decision"`
	TaintBlocksTotal        uint64            `json:"taint_blocks_total"`
	ClassifierTimeoutsTotal uint64            `json:"classifier_timeouts_total"`
	ActiveTaintedSessions   int               `json:"active_tainted_sessions"`
}

type topJSONFrame struct {
	topSnapshot
	RPS float64 `json:"rps"`
}

func runTop(ctx context.Context, args []string, defaultLangFlag string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usageHeader = "Usage: wardcage top [--state-dir <dir>] [--config <yaml>] [--interval 1s] [--once] [--json] [--lang zh|en]"
	fs := flag.NewFlagSet("top", flag.ContinueOnError)
	var (
		stateDirFlag string
		configPath   string
		interval     time.Duration
		onceFlag     bool
		jsonFlag     bool
		langFlag     string
	)
	fs.StringVar(&stateDirFlag, "state-dir", "", "Override runtime state directory")
	fs.StringVar(&configPath, "config", "", "Path to wardcage.yaml configuration file")
	fs.DurationVar(&interval, "interval", time.Second, "Refresh interval (e.g. 1s, 500ms)")
	fs.BoolVar(&onceFlag, "once", false, "Render a single snapshot and exit")
	fs.BoolVar(&jsonFlag, "json", false, "Emit JSON snapshot (or NDJSON stream without --once)")
	fs.StringVar(&langFlag, "lang", defaultLangFlag, "Display language: zh or en (defaults to WARDCAGE_LANG or OS locale)")

	_, code, ok := parseSubcommandFlags(fs, args, usageHeader, stdout, stderr)
	if !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "wardcage top: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if interval <= 0 {
		fmt.Fprintf(stderr, "wardcage top: invalid --interval %s (must be > 0)\n", interval)
		return 2
	}

	lang, err := i18n.Resolve(langFlag)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage top: %v\n", err)
		fmt.Fprint(stderr, formatUsage(usageHeader, fs))
		return 2
	}

	if ctx == nil {
		ctx = context.Background()
	}

	tracker := newCompatNoticeTracker(stderr)
	cfg, _, cfgErr := loadConfigOrDefaultWithTracker(configPath, stateDirFlag, tracker)
	if cfgErr != nil {
		fmt.Fprintf(stderr, "wardcage top: %v\n", cfgErr)
		return 1
	}

	stateDir, err := resolveEffectiveStateDirWithTracker(stateDirFlag, cfg, tracker)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage top: %v\n", err)
		return 1
	}

	baseURL, token, err := dialTopEndpoint(ctx, stateDir)
	if err != nil {
		fmt.Fprintf(stderr, "wardcage top: %v\n", err)
		return 1
	}

	httpClient := &http.Client{Timeout: 3 * time.Second}
	topURL := baseURL + "/api/v1/top"

	loopCtx, loopCancel := context.WithCancel(ctx)
	defer loopCancel()

	if !onceFlag && stdin != nil {
		go watchTopQuitInput(loopCtx, stdin, loopCancel)
	}

	isTTY := isWriterTTY(stdout)
	useColor := isTTY && os.Getenv("NO_COLOR") == ""

	var (
		hasPrev      bool
		prevReqTotal uint64
		prevAt       time.Time
	)

	renderOnce := func() error {
		reqCtx, reqCancel := context.WithTimeout(loopCtx, 3*time.Second)
		snap, ferr := fetchTopSnapshot(reqCtx, httpClient, topURL, token)
		reqCancel()
		if ferr != nil {
			return ferr
		}

		now := time.Now()
		var rps float64
		if hasPrev && snap.RequestsTotal >= prevReqTotal {
			if dt := now.Sub(prevAt).Seconds(); dt > 0 {
				rps = float64(snap.RequestsTotal-prevReqTotal) / dt
			}
		}
		hasPrev = true
		prevReqTotal = snap.RequestsTotal
		prevAt = now

		if jsonFlag {
			frame := topJSONFrame{
				topSnapshot: *snap,
				RPS:         rps,
			}
			raw, merr := json.Marshal(frame)
			if merr != nil {
				return merr
			}
			_, werr := fmt.Fprintln(stdout, string(raw))
			return werr
		}

		rendered := renderTopDashboard(snap, rps, hasPrev && prevAt == now, lang, useColor, !onceFlag && isTTY, now)
		_, werr := io.WriteString(stdout, rendered)
		return werr
	}

	if err := renderOnce(); err != nil {
		if loopCtx.Err() != nil {
			return 0
		}
		fmt.Fprintf(stderr, "wardcage top: %v\n", err)
		return 1
	}
	if onceFlag {
		return 0
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-loopCtx.Done():
			return 0
		case <-ticker.C:
			if err := renderOnce(); err != nil {
				if loopCtx.Err() != nil {
					return 0
				}
				fmt.Fprintf(stderr, "wardcage top: %v\n", err)
				return 1
			}
		}
	}
}

func dialTopEndpoint(ctx context.Context, stateDir string) (baseURL string, token string, err error) {
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client, err := ipc.Dial(dialCtx, stateDir)
	if err != nil {
		return "", "", fmt.Errorf("connect daemon: %w", err)
	}
	defer func() { _ = client.Close() }()

	launchURL, err := client.GetUILaunchURL(dialCtx)
	if err != nil {
		return "", "", fmt.Errorf("get daemon UI launch URL: %w", err)
	}
	return parseTopLaunchURL(launchURL)
}

func parseTopLaunchURL(raw string) (baseURL string, token string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", fmt.Errorf("parse daemon launch URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", errors.New("invalid daemon launch URL scheme or host")
	}

	frag := strings.TrimSpace(u.Fragment)
	if val, ok := strings.CutPrefix(frag, "token="); ok {
		token = val
	} else if q, qerr := url.ParseQuery(frag); qerr == nil {
		token = q.Get("token")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", "", errors.New("daemon launch URL missing control token")
	}
	return u.Scheme + "://" + u.Host, token, nil
}

func fetchTopSnapshot(ctx context.Context, client *http.Client, topURL, token string) (*topSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, topURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /api/v1/top returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var snap topSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return nil, fmt.Errorf("decode /api/v1/top response: %w", err)
	}
	return &snap, nil
}

func watchTopQuitInput(ctx context.Context, stdin io.Reader, cancel context.CancelFunc) {
	buf := make([]byte, 64)
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := stdin.Read(buf)
		if n > 0 {
			for _, b := range buf[:n] {
				if b == 'q' || b == 'Q' || b == 0x03 {
					cancel()
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func renderTopDashboard(snap *topSnapshot, rps float64, _ bool, lang i18n.Lang, color bool, clearScreen bool, now time.Time) string {
	var b strings.Builder
	if clearScreen {
		b.WriteString("\x1b[2J\x1b[H")
	}

	style := func(code, s string) string {
		if !color || s == "" {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}

	isZH := lang == i18n.ZH

	statusText := style("32;1", "RUNNING")
	if snap.Killed {
		statusText = style("31;1", "KILLED")
	}

	uptimeText := formatTopDuration(snap.UptimeSec)

	if isZH {
		fmt.Fprintf(&b, "%s  [%s]  Daemon PID=%d  版本=%s  运行时长=%s  状态=%s\n",
			style("1;36", "WardCage Top"),
			now.Format("15:04:05"),
			snap.DaemonPID,
			snap.Version,
			uptimeText,
			statusText,
		)
		fmt.Fprintf(&b, "吞吐与请求: RPS=%.2f/s | 活跃HTTP=%d | 总请求=%d | 待审批HITL=%d\n",
			rps, snap.ActiveHTTPRequests, snap.RequestsTotal, snap.PendingHITLCount)
		fmt.Fprintf(&b, "安全拦截  : 污点拦截=%d | 分类器超时=%d | 活跃污点会话=%d\n",
			snap.TaintBlocksTotal, snap.ClassifierTimeoutsTotal, snap.ActiveTaintedSessions)
	} else {
		fmt.Fprintf(&b, "%s  [%s]  Daemon PID=%d  version=%s  uptime=%s  status=%s\n",
			style("1;36", "WardCage Top"),
			now.Format("15:04:05"),
			snap.DaemonPID,
			snap.Version,
			uptimeText,
			statusText,
		)
		fmt.Fprintf(&b, "Throughput: RPS=%.2f/s | active_http=%d | requests_total=%d | pending_hitl=%d\n",
			rps, snap.ActiveHTTPRequests, snap.RequestsTotal, snap.PendingHITLCount)
		fmt.Fprintf(&b, "Security  : taint_blocks=%d | classifier_timeouts=%d | tainted_sessions=%d\n",
			snap.TaintBlocksTotal, snap.ClassifierTimeoutsTotal, snap.ActiveTaintedSessions)
	}

	if len(snap.RequestsByDecision) > 0 {
		keys := make([]string, 0, len(snap.RequestsByDecision))
		for k := range snap.RequestsByDecision {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, snap.RequestsByDecision[k]))
		}
		if isZH {
			fmt.Fprintf(&b, "决策分布  : %s\n", strings.Join(parts, "  "))
		} else {
			fmt.Fprintf(&b, "Decisions : %s\n", strings.Join(parts, "  "))
		}
	}

	b.WriteByte('\n')
	if isZH {
		fmt.Fprintf(&b, "%-8s %-8s %-18s %-28s %s\n", "PID", "PGID", "SERVER_ID", "SESSION_ID", "UPTIME")
	} else {
		fmt.Fprintf(&b, "%-8s %-8s %-18s %-28s %s\n", "PID", "PGID", "SERVER_ID", "SESSION_ID", "UPTIME")
	}
	b.WriteString(strings.Repeat("-", 78))
	b.WriteByte('\n')

	if len(snap.ActiveTrees) == 0 {
		if isZH {
			b.WriteString("  (当前无活跃受管 MCP Server 进程树)\n")
		} else {
			b.WriteString("  (no active managed MCP server PID trees)\n")
		}
	} else {
		for _, tr := range snap.ActiveTrees {
			sess := tr.SessionID
			if len(sess) > 26 {
				sess = sess[:23] + "..."
			}
			srv := tr.ServerID
			if len(srv) > 16 {
				srv = srv[:13] + "..."
			}
			fmt.Fprintf(&b, "%-8d %-8d %-18s %-28s %s\n",
				tr.PID, tr.PGID, srv, sess, formatTopDuration(tr.UptimeSec))
		}
	}

	if clearScreen {
		b.WriteByte('\n')
		if isZH {
			b.WriteString(style("2", "按 q 或 Ctrl+C 退出"))
		} else {
			b.WriteString(style("2", "Press q or Ctrl+C to quit"))
		}
		b.WriteByte('\n')
	}

	return b.String()
}

func formatTopDuration(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	d := time.Duration(sec) * time.Second
	h := int(d / time.Hour)
	m := int((d % time.Hour) / time.Minute)
	s := int((d % time.Minute) / time.Second)
	if h > 0 {
		return fmt.Sprintf("%dh%02dm%02ds", h, m, s)
	}
	if m > 0 {
		return fmt.Sprintf("%dm%02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}
