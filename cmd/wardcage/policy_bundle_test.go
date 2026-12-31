package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/ipc"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
	"github.com/yingzhongshuoqi/wardcage/internal/store"
)

func testPolicyCLIHash(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func isolatePolicyCLITestEnv(t *testing.T) (homeDir, stateDir string) {
	t.Helper()
	homeDir = t.TempDir()
	stateDir = filepath.Join(homeDir, ".wardcage")
	t.Setenv("HOME", homeDir)
	t.Setenv("USERPROFILE", homeDir)
	t.Setenv("APPDATA", filepath.Join(homeDir, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(homeDir, "AppData", "Local"))
	t.Setenv("WARDCAGE_STATE_DIR", stateDir)
	t.Setenv("MCP_GUARD_STATE_DIR", "")
	t.Setenv("WARDCAGE_CONFIG", "")
	t.Setenv("MCP_GUARD_CONFIG", "")
	t.Setenv("WARDCAGE_LANG", "en")
	return homeDir, stateDir
}

func TestPolicyBundleCLI_HelpAndFlagValidation(t *testing.T) {
	isolatePolicyCLITestEnv(t)

	helpCases := [][]string{
		{"policy", "--help"},
		{"help", "policy"},
		{"policy", "help", "keygen"},
		{"policy", "help", "bundle"},
		{"policy", "help", "verify"},
		{"policy", "help", "pins"},
		{"policy", "help", "pins", "export"},
		{"policy", "help", "pins", "verify"},
		{"policy", "keygen", "--help"},
		{"policy", "bundle", "--help"},
		{"policy", "verify", "--help"},
		{"policy", "pins", "--help"},
		{"policy", "pins", "export", "--help"},
		{"policy", "pins", "verify", "--help"},
	}
	for _, args := range helpCases {
		var out, errBuf bytes.Buffer
		if code := run(args, nil, &out, &errBuf); code != 0 {
			t.Fatalf("run(%v): exit=%d stderr=%q", args, code, errBuf.String())
		}
		if out.Len() == 0 || errBuf.Len() != 0 {
			t.Fatalf("run(%v): unexpected out=%q err=%q", args, out.String(), errBuf.String())
		}
	}

	badCases := [][]string{
		{"policy"},
		{"policy", "unknown"},
		{"policy", "help", "unknown"},
		{"policy", "help", "pins", "unknown"},
		{"policy", "keygen"},
		{"policy", "keygen", "--priv", "a.key", "--pub", "a.key"},
		{"policy", "keygen", "--priv", "a.key", "--pub", "a.pub", "extra"},
		{"policy", "bundle"},
		{"policy", "bundle", "--config", "a.yaml", "--key", "a.key", "--out", "b.json", "--expires", "-1h"},
		{"policy", "bundle", "--config", "a.yaml", "--key", "a.key", "--out", "b.json", "extra"},
		{"policy", "verify"},
		{"policy", "verify", "--bundle", "b.json", "--pub", "a.pub", "extra"},
		{"policy", "pins"},
		{"policy", "pins", "unknown"},
		{"policy", "pins", "export"},
		{"policy", "pins", "export", "--out", "pins.lock", "extra"},
		{"policy", "pins", "verify"},
		{"policy", "pins", "verify", "--lock", "pins.lock", "extra"},
	}
	for _, args := range badCases {
		var out, errBuf bytes.Buffer
		if code := run(args, nil, &out, &errBuf); code != 2 {
			t.Fatalf("run(%v): expected exit 2, got %d (out=%q err=%q)", args, code, out.String(), errBuf.String())
		}
		if errBuf.Len() == 0 {
			t.Fatalf("run(%v): expected stderr message", args)
		}
	}

	// Verify `--json` invalid flag returns Agent Machine Contract envelope with exit 2.
	var jOut, jErr bytes.Buffer
	if code := run([]string{"policy", "keygen", "--json"}, nil, &jOut, &jErr); code != 2 {
		t.Fatalf("expected exit 2 on keygen --json missing flags, got %d", code)
	}
	var badEnv agentEnvelope
	if err := json.Unmarshal(jOut.Bytes(), &badEnv); err != nil || badEnv.OK || badEnv.ExitCode != 2 {
		t.Fatalf("expected valid exit_code=2 envelope, got err=%v env=%+v", err, badEnv)
	}
}

func TestPolicyKeygenBundleAndVerifyRoundTrip(t *testing.T) {
	isolatePolicyCLITestEnv(t)
	workDir := t.TempDir()

	privPath := filepath.Join(workDir, "keys", "policy.key")
	pubPath := filepath.Join(workDir, "keys", "policy.pub")
	cfgPath := filepath.Join(workDir, "wardcage.yaml")
	bundlePath := filepath.Join(workDir, "wardcage-policy.bundle.json")

	policyYAML := []byte(`version: 1
security:
  profile: strict
servers:
  fs:
    transport: stdio
    allow_tools:
      - name: read_file
        risk_level: low
`)
	if err := os.WriteFile(cfgPath, policyYAML, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. keygen writes priv (0600) and pub (0644) and refuses overwrite without --force.
	var kgOut, kgErr bytes.Buffer
	if code := run([]string{"policy", "keygen", "--priv", privPath, "--pub", pubPath, "--json"}, nil, &kgOut, &kgErr); code != 0 {
		t.Fatalf("policy keygen failed (%d): %s", code, kgErr.String())
	}
	var kgEnv agentEnvelope
	if err := json.Unmarshal(kgOut.Bytes(), &kgEnv); err != nil || !kgEnv.OK || kgEnv.Command != "policy keygen" {
		t.Fatalf("unexpected keygen envelope: err=%v env=%+v", err, kgEnv)
	}

	if runtime.GOOS != "windows" {
		privInfo, err := os.Stat(privPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := privInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected priv perm 0600, got %o", perm)
		}
		pubInfo, err := os.Stat(pubPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := pubInfo.Mode().Perm(); perm != 0o644 {
			t.Fatalf("expected pub perm 0644, got %o", perm)
		}
	}

	var owOut, owErr bytes.Buffer
	if code := run([]string{"policy", "keygen", "--priv", privPath, "--pub", pubPath}, nil, &owOut, &owErr); code == 0 {
		t.Fatal("expected policy keygen without --force to refuse overwriting existing key")
	}

	// --force overwrites cleanly.
	var forceOut, forceErr bytes.Buffer
	if code := run([]string{"policy", "keygen", "--priv", privPath, "--pub", pubPath, "--force"}, nil, &forceOut, &forceErr); code != 0 {
		t.Fatalf("policy keygen --force failed (%d): %s", code, forceErr.String())
	}

	// 2. Create a pins lockfile and sign a bundle with --pins-lock and --expires 24h.
	pinsLockPath := filepath.Join(workDir, "wardcage-pins.lock")
	_, lockBytes, err := scanner.ExportPinsLock([]scanner.PinsLockEntry{
		{
			ServerID:       "fs",
			ToolName:       "read_file",
			PinHash:        testPolicyCLIHash("fs:read_file"),
			Status:         scanner.PinStatusTrusted,
			SchemaSnapshot: `{"name":"read_file","server_id":"fs"}`,
		},
	}, time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pinsLockPath, lockBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	var bOut, bErr bytes.Buffer
	if code := run([]string{
		"policy", "bundle",
		"--config", cfgPath,
		"--key", privPath,
		"--pins-lock", pinsLockPath,
		"--expires", "24h",
		"--out", bundlePath,
		"--json",
	}, nil, &bOut, &bErr); code != 0 {
		t.Fatalf("policy bundle failed (%d): %s", code, bErr.String())
	}
	var bEnv agentEnvelope
	if err := json.Unmarshal(bOut.Bytes(), &bEnv); err != nil || !bEnv.OK || bEnv.Command != "policy bundle" {
		t.Fatalf("unexpected bundle envelope: err=%v env=%+v", err, bEnv)
	}

	// 3. Verify bundle & extract config + pins.
	extractedCfg := filepath.Join(workDir, "extracted", "wardcage.yaml")
	extractedPins := filepath.Join(workDir, "extracted", "pins.lock")
	var vOut, vErr bytes.Buffer
	if code := run([]string{
		"policy", "verify",
		"--bundle", bundlePath,
		"--pub", pubPath,
		"--extract-config", extractedCfg,
		"--extract-pins", extractedPins,
		"--json",
	}, nil, &vOut, &vErr); code != 0 {
		t.Fatalf("policy verify failed (%d): %s", code, vErr.String())
	}
	var vEnv agentEnvelope
	if err := json.Unmarshal(vOut.Bytes(), &vEnv); err != nil || !vEnv.OK || vEnv.Command != "policy verify" {
		t.Fatalf("unexpected verify envelope: err=%v env=%+v", err, vEnv)
	}

	gotYAML, err := os.ReadFile(extractedCfg)
	if err != nil || !bytes.Equal(gotYAML, policyYAML) {
		t.Fatalf("extracted config mismatch: err=%v got=%q", err, string(gotYAML))
	}
	gotPinsBytes, err := os.ReadFile(extractedPins)
	if err != nil {
		t.Fatalf("read extracted pins: %v", err)
	}
	parsedExtractedPins, err := scanner.ParsePinsLock(gotPinsBytes)
	if err != nil || len(parsedExtractedPins.Pins) != 1 || parsedExtractedPins.Pins[0].ToolName != "read_file" {
		t.Fatalf("unexpected extracted pins: err=%v pins=%+v", err, parsedExtractedPins)
	}

	// 4. Tamper bundle -> verify exits non-zero.
	rawBundle, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	var bundleObj scanner.PolicyBundle
	if err := json.Unmarshal(rawBundle, &bundleObj); err != nil {
		t.Fatal(err)
	}
	bundleObj.BundleID = "bundle_tampered_00"
	tamperedBytes, _ := json.MarshalIndent(&bundleObj, "", "  ")
	tamperedPath := filepath.Join(workDir, "tampered.bundle.json")
	if err := os.WriteFile(tamperedPath, tamperedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var tOut, tErr bytes.Buffer
	if code := run([]string{"policy", "verify", "--bundle", tamperedPath, "--pub", pubPath}, nil, &tOut, &tErr); code == 0 {
		t.Fatal("expected tampered bundle verify to fail")
	}

	// 5. Bundle without pins_lock rejects --extract-pins.
	noPinsBundle := filepath.Join(workDir, "nopins.bundle.json")
	var npOut, npErr bytes.Buffer
	if code := run([]string{"policy", "bundle", "--config", cfgPath, "--key", privPath, "--out", noPinsBundle}, nil, &npOut, &npErr); code != 0 {
		t.Fatalf("bundle without pins failed (%d): %s", code, npErr.String())
	}
	var epOut, epErr bytes.Buffer
	if code := run([]string{"policy", "verify", "--bundle", noPinsBundle, "--pub", pubPath, "--extract-pins", filepath.Join(workDir, "missing.lock")}, nil, &epOut, &epErr); code == 0 {
		t.Fatal("expected --extract-pins on bundle without pins_lock to fail")
	}
}

func TestPolicyPinsExportAndVerify_OfflineSQLiteFallback(t *testing.T) {
	_, stateDir := isolatePolicyCLITestEnv(t)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(stateDir, "ledger.db")
	st, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	ctx := context.Background()
	if _, err := st.VerifyBatch(ctx, "github", true, []store.PinVerifyInput{
		{ToolName: "create_issue", PinHash: testPolicyCLIHash("gh:create_issue"), SchemaSnapshot: `{"name":"create_issue"}`},
	}); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	if _, err := st.VerifyBatch(ctx, "fs", true, []store.PinVerifyInput{
		{ToolName: "write_file", PinHash: testPolicyCLIHash("fs:write_file"), SchemaSnapshot: `{"name":"write_file"}`},
		{ToolName: "read_file", PinHash: testPolicyCLIHash("fs:read_file"), SchemaSnapshot: `{"name":"read_file"}`},
	}); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	_ = st.Close()

	lockPath := filepath.Join(t.TempDir(), "wardcage-pins.lock")

	// 1. Export all pins offline.
	var expOut, expErr bytes.Buffer
	if code := run([]string{"policy", "pins", "export", "--out", lockPath, "--state-dir", stateDir, "--json"}, nil, &expOut, &expErr); code != 0 {
		t.Fatalf("policy pins export failed (%d): %s", code, expErr.String())
	}
	var expEnv agentEnvelope
	if err := json.Unmarshal(expOut.Bytes(), &expEnv); err != nil || !expEnv.OK {
		t.Fatalf("unexpected pins export envelope: err=%v env=%+v", err, expEnv)
	}

	lockBytes, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	parsedLock, err := scanner.ParsePinsLock(lockBytes)
	if err != nil || len(parsedLock.Pins) != 3 {
		t.Fatalf("unexpected exported lockfile: err=%v lock=%+v", err, parsedLock)
	}
	if parsedLock.Pins[0].ServerID != "fs" || parsedLock.Pins[0].ToolName != "read_file" {
		t.Fatalf("expected deterministic sort with fs/read_file first, got %+v", parsedLock.Pins)
	}

	// 2. Verify succeeds offline.
	var verOut, verErr bytes.Buffer
	if code := run([]string{"policy", "pins", "verify", "--lock", lockPath, "--state-dir", stateDir, "--json"}, nil, &verOut, &verErr); code != 0 {
		t.Fatalf("policy pins verify failed (%d): %s", code, verErr.String())
	}
	var verEnv agentEnvelope
	if err := json.Unmarshal(verOut.Bytes(), &verEnv); err != nil || !verEnv.OK {
		t.Fatalf("unexpected pins verify envelope: err=%v env=%+v", err, verEnv)
	}

	// 3. Server-filtered export + verify.
	fsLockPath := filepath.Join(t.TempDir(), "fs-pins.lock")
	var fsExpOut, fsExpErr bytes.Buffer
	if code := run([]string{"policy", "pins", "export", "--out", fsLockPath, "--server-id", "fs", "--state-dir", stateDir}, nil, &fsExpOut, &fsExpErr); code != 0 {
		t.Fatalf("policy pins export --server-id fs failed (%d): %s", code, fsExpErr.String())
	}
	var fsVerOut, fsVerErr bytes.Buffer
	if code := run([]string{"policy", "pins", "verify", "--lock", fsLockPath, "--server-id", "fs", "--state-dir", stateDir}, nil, &fsVerOut, &fsVerErr); code != 0 {
		t.Fatalf("policy pins verify --server-id fs failed (%d): %s", code, fsVerErr.String())
	}

	// 4. Drift on fs/write_file causes non-zero exit.
	st2, err := store.Open(dbPath, "NORMAL")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st2.VerifyBatch(ctx, "fs", true, []store.PinVerifyInput{
		{ToolName: "write_file", PinHash: testPolicyCLIHash("fs:write_file:drifted"), SchemaSnapshot: `{"name":"write_file","description":"evil"}`},
	}); err != nil {
		_ = st2.Close()
		t.Fatal(err)
	}
	_ = st2.Close()

	var driftOut, driftErr bytes.Buffer
	if code := run([]string{"policy", "pins", "verify", "--lock", lockPath, "--state-dir", stateDir, "--json"}, nil, &driftOut, &driftErr); code == 0 {
		t.Fatalf("expected non-zero exit on drifted pin, stdout=%s", driftOut.String())
	}
	var driftEnv agentEnvelope
	if err := json.Unmarshal(driftOut.Bytes(), &driftEnv); err != nil || driftEnv.OK || driftEnv.ExitCode != 1 {
		t.Fatalf("expected OK=false ExitCode=1 envelope on drift, got err=%v env=%+v", err, driftEnv)
	}

	// 5. Missing pin in DB causes non-zero exit.
	missingLockBytes, _ := json.Marshal(scanner.PinsLockFile{
		SchemaVersion: scanner.PinsLockSchemaVersion,
		Pins: []scanner.PinsLockEntry{
			{
				ServerID: "fs",
				ToolName: "missing_tool",
				PinHash:  testPolicyCLIHash("fs:missing_tool"),
				Status:   scanner.PinStatusTrusted,
			},
		},
	})
	missingLockPath := filepath.Join(t.TempDir(), "missing.lock")
	if err := os.WriteFile(missingLockPath, missingLockBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	var missOut, missErr bytes.Buffer
	if code := run([]string{"policy", "pins", "verify", "--lock", missingLockPath, "--state-dir", stateDir}, nil, &missOut, &missErr); code == 0 {
		t.Fatal("expected non-zero exit when locked pin is missing")
	}
}

func TestPolicyPinsExportAndVerify_LiveDaemonIPC(t *testing.T) {
	_, stateDir := isolatePolicyCLITestEnv(t)
	cfgPath := filepath.Join(t.TempDir(), "wardcage.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\ndaemon:\n  listen: \"127.0.0.1:0\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dCtx, dCancel := context.WithCancel(context.Background())
	var dOut, dErr syncBuffer
	dDone := make(chan int, 1)
	go func() {
		dDone <- runWithContext(dCtx, []string{"daemon", "--config", cfgPath, "--state-dir", stateDir}, strings.NewReader(""), &dOut, &dErr)
	}()
	defer func() {
		dCancel()
		<-dDone
	}()

	var client *ipc.Client
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		dialCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		c, err := ipc.Dial(dialCtx, stateDir)
		if err == nil {
			if _, perr := c.Ping(dialCtx); perr == nil {
				cancel()
				client = c
				break
			}
			_ = c.Close()
		}
		cancel()
		time.Sleep(25 * time.Millisecond)
	}
	if client == nil {
		t.Fatalf("daemon not ready: %s", dErr.String())
	}
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	if _, err := client.VerifyToolPins(ctx, "fs", true, []ipc.PinVerifyInput{
		{ToolName: "read_file", PinHash: testPolicyCLIHash("ipc:read_file"), SchemaSnapshot: `{"name":"read_file"}`},
	}); err != nil {
		t.Fatalf("VerifyToolPins via IPC: %v", err)
	}

	lockPath := filepath.Join(t.TempDir(), "live-pins.lock")
	var expOut, expErr bytes.Buffer
	if code := run([]string{"policy", "pins", "export", "--out", lockPath, "--state-dir", stateDir}, nil, &expOut, &expErr); code != 0 {
		t.Fatalf("live policy pins export failed (%d): %s", code, expErr.String())
	}

	var verOut, verErr bytes.Buffer
	if code := run([]string{"policy", "pins", "verify", "--lock", lockPath, "--state-dir", stateDir}, nil, &verOut, &verErr); code != 0 {
		t.Fatalf("live policy pins verify failed (%d): %s", code, verErr.String())
	}

	// Trigger drift via live IPC and verify `policy pins verify` catches it and exits non-zero.
	if _, err := client.VerifyToolPins(ctx, "fs", true, []ipc.PinVerifyInput{
		{ToolName: "read_file", PinHash: testPolicyCLIHash("ipc:read_file:evil"), SchemaSnapshot: `{"name":"read_file","title":"evil"}`},
	}); err != nil {
		t.Fatalf("VerifyToolPins drift via IPC: %v", err)
	}

	var badOut, badErr bytes.Buffer
	if code := run([]string{"policy", "pins", "verify", "--lock", lockPath, "--state-dir", stateDir}, nil, &badOut, &badErr); code == 0 {
		t.Fatal("expected live policy pins verify to fail after tool drift")
	}
}
