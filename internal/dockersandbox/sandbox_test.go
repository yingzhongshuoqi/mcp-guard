package dockersandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
)

func expectedDefaultDockerUser() string {
	if runtime.GOOS == "linux" && os.Getuid() > 0 {
		return fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	}
	return DefaultUser
}

func expectedDefaultDockerUID() string {
	if runtime.GOOS == "linux" && os.Getuid() > 0 {
		return strconv.Itoa(os.Getuid())
	}
	return "10001"
}

func boolPtr(v bool) *bool {
	return &v
}

func makeDockerFrame(streamType byte, payload string) []byte {
	hdr := make([]byte, 8)
	hdr[0] = streamType
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	return append(hdr, []byte(payload)...)
}

func TestBuildCreatePayloadDefaults(t *testing.T) {
	payload, err := BuildCreatePayload(SandboxRequest{
		Command: []string{"echo", "hello"},
	})
	if err != nil {
		t.Fatalf("BuildCreatePayload failed: %v", err)
	}

	if payload.Image != "alpine:3.20" {
		t.Fatalf("Image = %q, want alpine:3.20", payload.Image)
	}
	wantUser := expectedDefaultDockerUser()
	if payload.User != wantUser {
		t.Fatalf("User = %q, want %q", payload.User, wantUser)
	}
	if !payload.HostConfig.ReadonlyRootfs {
		t.Fatal("expected ReadonlyRootfs = true by default")
	}
	if got := payload.HostConfig.Tmpfs["/tmp"]; got != "rw,noexec,nosuid,size=64m" {
		t.Fatalf("Tmpfs[/tmp] = %q, want rw,noexec,nosuid,size=64m", got)
	}
	if !slices.Equal(payload.HostConfig.CapDrop, []string{"ALL"}) {
		t.Fatalf("CapDrop = %v, want [ALL]", payload.HostConfig.CapDrop)
	}
	if !slices.Equal(payload.HostConfig.SecurityOpt, []string{"no-new-privileges:true"}) {
		t.Fatalf("SecurityOpt = %v, want [no-new-privileges:true]", payload.HostConfig.SecurityOpt)
	}
	if payload.HostConfig.NetworkMode != "none" {
		t.Fatalf("NetworkMode = %q, want none", payload.HostConfig.NetworkMode)
	}
	if payload.HostConfig.PidsLimit != 64 {
		t.Fatalf("PidsLimit = %d, want 64", payload.HostConfig.PidsLimit)
	}
	if payload.HostConfig.Memory != 256*1024*1024 {
		t.Fatalf("Memory = %d, want %d", payload.HostConfig.Memory, 256*1024*1024)
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	hc := decoded["HostConfig"].(map[string]any)
	if hc["ReadonlyRootfs"] != true {
		t.Fatalf("serialized ReadonlyRootfs = %v, want true", hc["ReadonlyRootfs"])
	}
	if hc["NetworkMode"] != "none" {
		t.Fatalf("serialized NetworkMode = %v, want none", hc["NetworkMode"])
	}
}

func TestBuildCreatePayloadOverridesAndValidation(t *testing.T) {
	// Empty command rejected.
	if _, err := BuildCreatePayload(SandboxRequest{}); err == nil {
		t.Fatal("expected error for empty command")
	}

	// Host root bind rejected.
	if _, err := BuildCreatePayload(SandboxRequest{
		Command:      []string{"sh"},
		AllowedRoots: []string{"/"},
	}); err == nil {
		t.Fatal("expected error when binding /")
	}
	if _, err := BuildCreatePayload(SandboxRequest{
		Command:      []string{"sh"},
		AllowedRoots: []string{`C:\`},
	}); err == nil {
		t.Fatal("expected error when binding C:\\")
	}

	// DockerOptions overrides + ReadOnlyRoot explicit *bool override.
	payload, err := BuildCreatePayload(SandboxRequest{
		Command:      []string{"sh", "-c", "pwd"},
		AllowedRoots: []string{"/workspace/app", "/workspace/app/", "/workspace/shared"},
		WorkDir:      "/workspace/app",
		ReadOnlyRoot: boolPtr(false),
		DockerOptions: config.DockerOptionsConfig{
			Image:     "busybox:1.36",
			Network:   "bridge",
			Memory:    "512m",
			PidsLimit: 128,
		},
	})
	if err != nil {
		t.Fatalf("BuildCreatePayload failed: %v", err)
	}
	if payload.Image != "busybox:1.36" {
		t.Fatalf("Image = %q, want busybox:1.36", payload.Image)
	}
	if payload.HostConfig.ReadonlyRootfs {
		t.Fatal("expected ReadonlyRootfs = false via explicit *bool")
	}
	if payload.HostConfig.NetworkMode != "bridge" {
		t.Fatalf("NetworkMode = %q, want bridge", payload.HostConfig.NetworkMode)
	}
	if payload.HostConfig.Memory != 512*1024*1024 {
		t.Fatalf("Memory = %d, want 512 MiB", payload.HostConfig.Memory)
	}
	if payload.HostConfig.PidsLimit != 128 {
		t.Fatalf("PidsLimit = %d, want 128", payload.HostConfig.PidsLimit)
	}
	if len(payload.HostConfig.Binds) != 2 {
		t.Fatalf("expected 2 deduplicated binds, got %v", payload.HostConfig.Binds)
	}
	if payload.HostConfig.Binds[0] != "/workspace/app:/workspace/app:rw" {
		t.Fatalf("unexpected bind[0]: %q", payload.HostConfig.Binds[0])
	}
	if payload.WorkingDir != "/workspace/app" {
		t.Fatalf("WorkingDir = %q, want /workspace/app", payload.WorkingDir)
	}
}

func TestParseMemoryBytes(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"256m", 256 * 1024 * 1024},
		{"256MiB", 256 * 1024 * 1024},
		{"1g", 1024 * 1024 * 1024},
		{"512k", 512 * 1024},
		{"1048576", 1048576},
	}
	for _, tc := range cases {
		got, err := ParseMemoryBytes(tc.in)
		if err != nil {
			t.Fatalf("ParseMemoryBytes(%q) error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ParseMemoryBytes(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{"", "0", "-10m", "abc"} {
		if _, err := ParseMemoryBytes(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestDemuxDockerStream(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(makeDockerFrame(1, "hello "))
	buf.Write(makeDockerFrame(2, "warn!"))
	buf.Write(makeDockerFrame(1, ""))
	buf.Write(makeDockerFrame(1, "world"))

	out, errOut := DemuxDockerStream(buf.Bytes(), false)
	if out != "hello world" || errOut != "warn!" {
		t.Fatalf("demux got (%q, %q), want (%q, %q)", out, errOut, "hello world", "warn!")
	}

	// Raw TTY fallback when tty=true or plain text without 8-byte header.
	rawText := []byte("plain tty output\nline 2\n")
	outTTY, errTTY := DemuxDockerStream(rawText, true)
	if outTTY != string(rawText) || errTTY != "" {
		t.Fatalf("tty fallback got (%q, %q)", outTTY, errTTY)
	}
	outPlain, errPlain := DemuxDockerStream(rawText, false)
	if outPlain != string(rawText) || errPlain != "" {
		t.Fatalf("plain fallback got (%q, %q)", outPlain, errPlain)
	}
}

func TestClientEndpointParsing(t *testing.T) {
	valid := []string{
		"unix:///var/run/docker.sock",
		"npipe:////./pipe/docker_engine",
		`\\.\pipe\docker_engine`,
		"tcp://127.0.0.1:2375",
		"http://127.0.0.1:2375",
	}
	for _, ep := range valid {
		c, err := NewClient(ep)
		if err != nil {
			t.Fatalf("NewClient(%q) failed: %v", ep, err)
		}
		_ = c.Close()
	}

	for _, bad := range []string{"ftp://127.0.0.1:2375", "unix://", "npipe://invalid"} {
		if _, err := NewClient(bad); err == nil {
			t.Fatalf("expected error for endpoint %q", bad)
		}
	}
}

func TestRunnerMockServerSuccessAndInspectHook(t *testing.T) {
	var mu sync.Mutex
	var createdPayload DockerCreatePayload
	var events []string
	activeContainers := map[string]bool{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		events = append(events, r.Method+" "+r.URL.Path)
		mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/_ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			if err := json.NewDecoder(r.Body).Decode(&createdPayload); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			activeContainers["cid-123"] = true
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "cid-123"})
		case r.Method == http.MethodPost && r.URL.Path == "/containers/cid-123/start":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/containers/cid-123/json":
			_ = json.NewEncoder(w).Encode(ContainerInspect{
				ID: "cid-123",
				Config: InspectConfig{
					User: createdPayload.User,
				},
				HostConfig: InspectHostConfig{
					NetworkMode:    createdPayload.HostConfig.NetworkMode,
					ReadonlyRootfs: createdPayload.HostConfig.ReadonlyRootfs,
					Tmpfs:          createdPayload.HostConfig.Tmpfs,
					CapDrop:        createdPayload.HostConfig.CapDrop,
					SecurityOpt:    createdPayload.HostConfig.SecurityOpt,
					PidsLimit:      createdPayload.HostConfig.PidsLimit,
					Memory:         createdPayload.HostConfig.Memory,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/containers/cid-123/wait":
			_ = json.NewEncoder(w).Encode(map[string]int{"StatusCode": 0})
		case r.Method == http.MethodGet && r.URL.Path == "/containers/cid-123/logs":
			var logs bytes.Buffer
			logs.Write(makeDockerFrame(1, "ok-out"))
			logs.Write(makeDockerFrame(2, "ok-err"))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(logs.Bytes())
		case r.Method == http.MethodDelete && r.URL.Path == "/containers/cid-123":
			if r.URL.Query().Get("force") != "true" {
				http.Error(w, "expected force=true", http.StatusBadRequest)
				return
			}
			mu.Lock()
			delete(activeContainers, "cid-123")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	var inspectedID string
	runner := NewRunner(client)
	res, err := runner.Run(context.Background(), SandboxRequest{
		Command: []string{"echo", "hi"},
		OnStarted: func(ctx context.Context, id string) error {
			inspectedID = id
			ins, err := client.InspectContainer(ctx, id)
			if err != nil {
				return err
			}
			wantUser := expectedDefaultDockerUser()
			if ins.Config.User != wantUser || !ins.HostConfig.ReadonlyRootfs || ins.HostConfig.NetworkMode != "none" {
				t.Fatalf("unexpected inspected security config (want User=%q): %+v", wantUser, ins)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}
	if inspectedID != "cid-123" {
		t.Fatalf("OnStarted got %q, want cid-123", inspectedID)
	}
	if res.TimedOut || res.ExitCode != 0 || res.Stdout != "ok-out" || res.Stderr != "ok-err" {
		t.Fatalf("unexpected result: %+v", res)
	}

	mu.Lock()
	leftover := len(activeContainers)
	mu.Unlock()
	if leftover != 0 {
		t.Fatalf("expected 0 leftover containers, got %d", leftover)
	}
}

func TestRunnerMockServerTimeoutKillAndDelete(t *testing.T) {
	var mu sync.Mutex
	killedSignal := ""
	deletedForce := ""
	activeContainers := map[string]bool{}
	killCh := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			mu.Lock()
			activeContainers["cid-timeout"] = true
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "cid-timeout"})
		case r.Method == http.MethodPost && r.URL.Path == "/containers/cid-timeout/start":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/cid-timeout/wait":
			select {
			case <-r.Context().Done():
			case <-killCh:
				_ = json.NewEncoder(w).Encode(map[string]int{"StatusCode": 137})
			case <-time.After(10 * time.Second):
			}
		case r.Method == http.MethodPost && r.URL.Path == "/containers/cid-timeout/kill":
			mu.Lock()
			killedSignal = r.URL.Query().Get("signal")
			mu.Unlock()
			select {
			case <-killCh:
			default:
				close(killCh)
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/containers/cid-timeout/logs":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(makeDockerFrame(2, "killed"))
		case r.Method == http.MethodDelete && r.URL.Path == "/containers/cid-timeout":
			mu.Lock()
			deletedForce = r.URL.Query().Get("force")
			delete(activeContainers, "cid-timeout")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	runner := NewRunner(client)
	res, err := runner.Run(context.Background(), SandboxRequest{
		Command:   []string{"sleep", "30"},
		TimeoutMs: 120,
	})
	if err != nil {
		t.Fatalf("Runner.Run on timeout returned error: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res)
	}

	mu.Lock()
	defer mu.Unlock()
	if killedSignal != "SIGKILL" {
		t.Fatalf("killedSignal = %q, want SIGKILL", killedSignal)
	}
	if deletedForce != "true" {
		t.Fatalf("deletedForce = %q, want true", deletedForce)
	}
	if len(activeContainers) != 0 {
		t.Fatalf("expected 0 leftover containers after timeout cleanup, got %d", len(activeContainers))
	}
}

func TestM2_Layer3DockerLiveEnforcement(t *testing.T) {
	client, err := NewClient("")
	if err != nil {
		t.Skipf("docker client unavailable: %v", err)
	}
	defer func() { _ = client.Close() }()

	pingCtx, cancelPing := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelPing()
	if err := client.Ping(pingCtx); err != nil {
		t.Skipf("docker daemon unavailable: %v", err)
	}
	if osType, err := client.ServerOSType(pingCtx); err != nil {
		t.Skipf("docker server version check failed: %v", err)
	} else if osType != "linux" {
		t.Skipf("docker daemon runs %q containers; hardened Layer 3 live test requires a Linux container engine", osType)
	}

	imageRaw := os.Getenv("WARDCAGE_TEST_DOCKER_IMAGE")
	image := strings.TrimSpace(imageRaw)
	if image == "" {
		image = DefaultImage
	}

	ensureCtx, cancelEnsure := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancelEnsure()
	exists, err := client.ImageExists(ensureCtx, image)
	if err != nil {
		t.Skipf("docker image check failed: %v", err)
	}
	if !exists {
		if pullErr := client.PullImage(ensureCtx, image); pullErr != nil {
			t.Skipf("docker image %s unavailable: %v", image, pullErr)
		}
	}

	runner := NewRunner(client)

	t.Run("security_baseline_inspect_ro_and_net_none", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		var inspected *ContainerInspect
		res, err := runner.Run(ctx, SandboxRequest{
			Image:     image,
			Command:   []string{"sh", "-c", "echo UID=$(id -u); (touch /root_probe 2>&1 || echo RO_BLOCKED); (touch /tmp/ok && echo TMP_OK); (wget -T 1 -O - http://1.1.1.1 2>&1 || echo NET_BLOCKED)"},
			TimeoutMs: 10000,
			OnStarted: func(ctx context.Context, containerID string) error {
				ins, ierr := client.InspectContainer(ctx, containerID)
				if ierr != nil {
					return ierr
				}
				inspected = ins
				return nil
			},
		})
		if err != nil {
			t.Fatalf("live Runner.Run failed: %v", err)
		}
		if inspected == nil {
			t.Fatal("OnStarted inspect did not capture container metadata")
		}
		wantUser := expectedDefaultDockerUser()
		if inspected.Config.User != wantUser {
			t.Fatalf("inspect User = %q, want %q", inspected.Config.User, wantUser)
		}
		if !inspected.HostConfig.ReadonlyRootfs {
			t.Fatal("inspect ReadonlyRootfs = false, want true")
		}
		if _, ok := inspected.HostConfig.Tmpfs["/tmp"]; !ok {
			t.Fatalf("inspect Tmpfs missing /tmp: %+v", inspected.HostConfig.Tmpfs)
		}
		if !slices.Contains(inspected.HostConfig.CapDrop, "ALL") {
			t.Fatalf("inspect CapDrop = %v, want ALL", inspected.HostConfig.CapDrop)
		}
		if !slices.Contains(inspected.HostConfig.SecurityOpt, "no-new-privileges:true") {
			t.Fatalf("inspect SecurityOpt = %v, want no-new-privileges:true", inspected.HostConfig.SecurityOpt)
		}
		if inspected.HostConfig.NetworkMode != "none" {
			t.Fatalf("inspect NetworkMode = %q, want none", inspected.HostConfig.NetworkMode)
		}
		if inspected.HostConfig.PidsLimit != 64 {
			t.Fatalf("inspect PidsLimit = %d, want 64", inspected.HostConfig.PidsLimit)
		}
		if inspected.HostConfig.Memory != 256*1024*1024 {
			t.Fatalf("inspect Memory = %d, want %d", inspected.HostConfig.Memory, 256*1024*1024)
		}

		combined := res.Stdout + "\n" + res.Stderr
		wantUID := "UID=" + expectedDefaultDockerUID()
		if !strings.Contains(combined, wantUID) {
			t.Fatalf("expected %s in output, got:\n%s", wantUID, combined)
		}
		if !strings.Contains(combined, "RO_BLOCKED") || !strings.Contains(strings.ToLower(combined), "read-only") {
			t.Fatalf("expected read-only rootfs failure in output, got:\n%s", combined)
		}
		if !strings.Contains(combined, "TMP_OK") {
			t.Fatalf("expected writable /tmp tmpfs in output, got:\n%s", combined)
		}
		if !strings.Contains(combined, "NET_BLOCKED") {
			t.Fatalf("expected network=none failure in output, got:\n%s", combined)
		}

		// Verify container is cleaned up after Run returns.
		if _, err := client.InspectContainer(ctx, res.ContainerID); !IsNotFound(err) {
			t.Fatalf("expected container %s to be deleted, inspect err = %v", res.ContainerID, err)
		}
	})

	t.Run("timeout_kill_and_cleanup", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		res, err := runner.Run(ctx, SandboxRequest{
			Image:     image,
			Command:   []string{"sh", "-c", "sleep 30"},
			TimeoutMs: 500,
		})
		if err != nil {
			t.Fatalf("live timeout Runner.Run failed: %v", err)
		}
		if !res.TimedOut {
			t.Fatalf("expected TimedOut=true, got %+v", res)
		}
		if _, err := client.InspectContainer(ctx, res.ContainerID); !IsNotFound(err) {
			t.Fatalf("expected timed-out container %s to be deleted, inspect err = %v", res.ContainerID, err)
		}
	})
}

func TestBuildCreatePayloadW3AResourceLimitsAndDefaults(t *testing.T) {
	defPayload, err := BuildCreatePayload(SandboxRequest{
		Command: []string{"echo", "ok"},
	})
	if err != nil {
		t.Fatalf("BuildCreatePayload defaults: %v", err)
	}
	if defPayload.HostConfig.NanoCpus != DefaultNanoCPUs {
		t.Fatalf("NanoCpus = %d, want %d", defPayload.HostConfig.NanoCpus, DefaultNanoCPUs)
	}
	if defPayload.HostConfig.MemorySwap != defPayload.HostConfig.Memory {
		t.Fatalf("MemorySwap = %d, want %d (=Memory)", defPayload.HostConfig.MemorySwap, defPayload.HostConfig.Memory)
	}
	if len(defPayload.HostConfig.Ulimits) != 1 || defPayload.HostConfig.Ulimits[0] != (DockerUlimit{Name: "nofile", Soft: DefaultNofileLimit, Hard: DefaultNofileLimit}) {
		t.Fatalf("Ulimits = %+v, want nofile 1024/1024", defPayload.HostConfig.Ulimits)
	}

	customPayload, err := BuildCreatePayload(SandboxRequest{
		Command: []string{"sh", "-c", "pwd"},
		DockerOptions: config.DockerOptionsConfig{
			Memory:      "256m",
			CPUs:        1.5,
			MemorySwap:  512 * 1024 * 1024,
			NofileLimit: 2048,
		},
	})
	if err != nil {
		t.Fatalf("BuildCreatePayload custom: %v", err)
	}
	if customPayload.HostConfig.NanoCpus != 1_500_000_000 {
		t.Fatalf("NanoCpus from CPUs=1.5 = %d, want 1500000000", customPayload.HostConfig.NanoCpus)
	}
	if customPayload.HostConfig.MemorySwap != 512*1024*1024 {
		t.Fatalf("MemorySwap = %d, want 512MiB", customPayload.HostConfig.MemorySwap)
	}
	if len(customPayload.HostConfig.Ulimits) != 1 || customPayload.HostConfig.Ulimits[0].Soft != 2048 || customPayload.HostConfig.Ulimits[0].Hard != 2048 {
		t.Fatalf("Ulimits = %+v, want 2048/2048", customPayload.HostConfig.Ulimits)
	}

	// Explicit NanoCPUs takes precedence over CPUs.
	precPayload, err := BuildCreatePayload(SandboxRequest{
		Command: []string{"echo", "ok"},
		DockerOptions: config.DockerOptionsConfig{
			NanoCPUs: 250_000_000,
			CPUs:     4.0,
		},
	})
	if err != nil {
		t.Fatalf("BuildCreatePayload precedence: %v", err)
	}
	if precPayload.HostConfig.NanoCpus != 250_000_000 {
		t.Fatalf("NanoCpus = %d, want 250000000", precPayload.HostConfig.NanoCpus)
	}
}

func TestTranslateHostWorkDirAndWindowsBindsCrossPlatform(t *testing.T) {
	cases := []struct {
		name         string
		workDir      string
		allowedRoots []string
		want         string
		wantErr      bool
	}{
		{
			name:         "empty workdir",
			workDir:      "",
			allowedRoots: []string{`D:\project`},
			want:         "",
		},
		{
			name:         "windows backslash subdir",
			workDir:      `D:\project\sub`,
			allowedRoots: []string{`D:\project`},
			want:         "/workspace/sub",
		},
		{
			name:         "windows forward slash with dotdot",
			workDir:      `D:/project/sub/../nested`,
			allowedRoots: []string{`D:\project\`},
			want:         "/workspace/nested",
		},
		{
			name:         "windows case-insensitive match preserves suffix case",
			workDir:      `d:\Project\SubDir`,
			allowedRoots: []string{`D:\project`},
			want:         "/workspace/SubDir",
		},
		{
			name:         "windows exact root",
			workDir:      `D:\project\`,
			allowedRoots: []string{`D:\project`},
			want:         "/workspace",
		},
		{
			name:         "windows secondary root",
			workDir:      `E:\shared\data`,
			allowedRoots: []string{`D:\project`, `E:\shared`},
			want:         "/workspace/root_1/data",
		},
		{
			name:         "windows segment boundary rejection",
			workDir:      `D:\project_evil\sub`,
			allowedRoots: []string{`D:\project`},
			wantErr:      true,
		},
		{
			name:         "windows drive root rejected",
			workDir:      `D:\`,
			allowedRoots: []string{`D:\project`},
			wantErr:      true,
		},
		{
			name:         "windows drive relative rejected",
			workDir:      `D:sub`,
			allowedRoots: []string{`D:\project`},
			wantErr:      true,
		},
		{
			name:         "posix valid subdir",
			workDir:      "/workspace/app/sub",
			allowedRoots: []string{"/workspace/app"},
			want:         "/workspace/app/sub",
		},
		{
			name:         "posix segment boundary rejection",
			workDir:      "/workspace/app2/sub",
			allowedRoots: []string{"/workspace/app"},
			wantErr:      true,
		},
		{
			name:         "posix root rejected",
			workDir:      "/",
			allowedRoots: []string{"/workspace/app"},
			wantErr:      true,
		},
		{
			name:         "empty allowedRoots rejects non-empty workDir",
			workDir:      `D:\project\sub`,
			allowedRoots: nil,
			wantErr:      true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := TranslateHostWorkDir(tc.workDir, tc.allowedRoots)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("TranslateHostWorkDir = %q, want %q", got, tc.want)
			}
		})
	}

	if _, err := buildWorkspaceBinds([]string{"C:/"}); err == nil {
		t.Fatal("expected drive root C:/ to be rejected")
	}

	payload, err := BuildCreatePayload(SandboxRequest{
		Command:      []string{"pwd"},
		AllowedRoots: []string{`D:\project`, `d:/project/`},
		WorkDir:      `D:\project\sub`,
	})
	if err != nil {
		t.Fatalf("BuildCreatePayload windows cross-platform: %v", err)
	}
	if payload.WorkingDir != "/workspace/sub" {
		t.Fatalf("WorkingDir = %q, want /workspace/sub", payload.WorkingDir)
	}
	if !slices.Equal(payload.HostConfig.Binds, []string{`D:\project:/workspace:rw`}) {
		t.Fatalf("Binds = %v, want [D:\\project:/workspace:rw]", payload.HostConfig.Binds)
	}
}

func TestRunnerMockServerW3AResourceLimitsAndWorkDir(t *testing.T) {
	var rawCreate map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			if err := json.NewDecoder(r.Body).Decode(&rawCreate); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "cid-w3a"})
		case r.Method == http.MethodPost && r.URL.Path == "/containers/cid-w3a/start":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/cid-w3a/wait":
			_ = json.NewEncoder(w).Encode(map[string]int{"StatusCode": 0})
		case r.Method == http.MethodGet && r.URL.Path == "/containers/cid-w3a/logs":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(makeDockerFrame(1, "ok"))
		case r.Method == http.MethodDelete && r.URL.Path == "/containers/cid-w3a":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	res, err := NewRunner(client).Run(context.Background(), SandboxRequest{
		Command:      []string{"sh", "-c", "pwd"},
		AllowedRoots: []string{`D:\project`},
		WorkDir:      `D:\project\sub`,
		DockerOptions: config.DockerOptionsConfig{
			Memory:      "256m",
			NanoCPUs:    500_000_000,
			MemorySwap:  256 * 1024 * 1024,
			NofileLimit: 512,
		},
	})
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}
	if res.ExitCode != 0 || res.Stdout != "ok" {
		t.Fatalf("unexpected result: %+v", res)
	}

	if rawCreate["WorkingDir"] != "/workspace/sub" {
		t.Fatalf("WorkingDir = %v, want /workspace/sub", rawCreate["WorkingDir"])
	}
	hc := rawCreate["HostConfig"].(map[string]any)
	if hc["NetworkMode"] != "none" || hc["ReadonlyRootfs"] != true {
		t.Fatalf("unexpected NetworkMode/ReadonlyRootfs: %+v", hc)
	}
	if int64(hc["NanoCpus"].(float64)) != 500_000_000 {
		t.Fatalf("NanoCpus = %v, want 500000000", hc["NanoCpus"])
	}
	if int64(hc["MemorySwap"].(float64)) != 256*1024*1024 {
		t.Fatalf("MemorySwap = %v, want 256MiB", hc["MemorySwap"])
	}
	ulimits := hc["Ulimits"].([]any)
	if len(ulimits) != 1 {
		t.Fatalf("expected 1 ulimit, got %+v", ulimits)
	}
	u0 := ulimits[0].(map[string]any)
	if u0["Name"] != "nofile" || int64(u0["Soft"].(float64)) != 512 || int64(u0["Hard"].(float64)) != 512 {
		t.Fatalf("unexpected ulimit: %+v", u0)
	}
	binds := hc["Binds"].([]any)
	if len(binds) != 1 || binds[0] != `D:\project:/workspace:rw` {
		t.Fatalf("unexpected Binds: %+v", binds)
	}
}

func TestBuildCreatePayload_DockerOptionsUser(t *testing.T) {
	explicit, err := BuildCreatePayload(SandboxRequest{
		Command: []string{"id"},
		DockerOptions: config.DockerOptionsConfig{
			User: "2000:2000",
		},
	})
	if err != nil {
		t.Fatalf("BuildCreatePayload explicit User: %v", err)
	}
	if explicit.User != "2000:2000" {
		t.Fatalf("User = %q, want 2000:2000", explicit.User)
	}

	if _, err := BuildCreatePayload(SandboxRequest{
		Command: []string{"id"},
		DockerOptions: config.DockerOptionsConfig{
			User: "1000:1000\nbad",
		},
	}); err == nil {
		t.Fatal("expected control character in DockerOptions.User to be rejected")
	}
}

func TestRunnerMockServer_AutoPullOn404AndActionableError(t *testing.T) {
	var mu sync.Mutex
	imagePulled := false
	pullQuery := ""
	createAttempts := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			mu.Lock()
			createAttempts++
			pulled := imagePulled
			mu.Unlock()
			if !pulled {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "No such image: ghcr.io/org/tool:v1"})
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "cid-pulled"})
		case r.Method == http.MethodPost && r.URL.Path == "/images/create":
			mu.Lock()
			imagePulled = true
			pullQuery = r.URL.RawQuery
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"Pull complete"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/containers/cid-pulled/start":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/cid-pulled/wait":
			_ = json.NewEncoder(w).Encode(map[string]int{"StatusCode": 0})
		case r.Method == http.MethodGet && r.URL.Path == "/containers/cid-pulled/logs":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(makeDockerFrame(1, "pulled-ok"))
		case r.Method == http.MethodDelete && r.URL.Path == "/containers/cid-pulled":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	runner := NewRunner(client)

	// 1. AutoPull=false on 404 returns actionable pull hint and preserves IsNotFound(err).
	_, err = runner.Run(context.Background(), SandboxRequest{
		Image:   "ghcr.io/org/tool:v1",
		Command: []string{"echo", "hi"},
	})
	if err == nil || !IsNotFound(err) {
		t.Fatalf("expected IsNotFound error on 404 without AutoPull, got %v", err)
	}
	if !strings.Contains(err.Error(), "docker pull ghcr.io/org/tool:v1") || !strings.Contains(err.Error(), "auto_pull: true") {
		t.Fatalf("expected actionable pull hint in 404 error, got: %v", err)
	}

	// 2. AutoPull=true triggers PullImage and retries CreateContainer cleanly.
	res, err := runner.Run(context.Background(), SandboxRequest{
		Image:   "ghcr.io/org/tool:v1",
		Command: []string{"echo", "hi"},
		DockerOptions: config.DockerOptionsConfig{
			AutoPull: true,
		},
	})
	if err != nil {
		t.Fatalf("Runner.Run with AutoPull=true failed: %v", err)
	}
	if res.ExitCode != 0 || res.Stdout != "pulled-ok" {
		t.Fatalf("unexpected result: %+v", res)
	}

	mu.Lock()
	defer mu.Unlock()
	if !imagePulled || !strings.Contains(pullQuery, "fromImage=ghcr.io%2Forg%2Ftool") || !strings.Contains(pullQuery, "tag=v1") {
		t.Fatalf("expected PullImage call for ghcr.io/org/tool:v1, pulled=%v query=%q", imagePulled, pullQuery)
	}
	if createAttempts != 3 {
		t.Fatalf("expected 3 total CreateContainer attempts (1 fail + 1 fail + 1 retry), got %d", createAttempts)
	}
}
