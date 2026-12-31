package dockersandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const maxDockerLogBytes = 8 * 1024 * 1024 // 8 MiB safety cap on container log reads

// APIError represents a non-2xx HTTP response returned by Docker Engine API.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("docker api error (status %d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("docker api error (status %d)", e.StatusCode)
}

// IsNotFound reports whether the error is a Docker Engine 404 Not Found response.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// IsConflict reports whether the error is a Docker Engine 409 Conflict response.
func IsConflict(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict
}

// ContainerInspect represents the subset of `GET /containers/{id}/json` fields used for security verification.
type ContainerInspect struct {
	ID         string            `json:"Id"`
	Name       string            `json:"Name"`
	Image      string            `json:"Image"`
	Config     InspectConfig     `json:"Config"`
	HostConfig InspectHostConfig `json:"HostConfig"`
	State      InspectState      `json:"State"`
}

type InspectConfig struct {
	User  string   `json:"User"`
	Image string   `json:"Image"`
	Cmd   []string `json:"Cmd"`
	Env   []string `json:"Env"`
	Tty   bool     `json:"Tty"`
}

type InspectHostConfig struct {
	NetworkMode    string            `json:"NetworkMode"`
	ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
	Tmpfs          map[string]string `json:"Tmpfs"`
	CapDrop        []string          `json:"CapDrop"`
	SecurityOpt    []string          `json:"SecurityOpt"`
	PidsLimit      int64             `json:"PidsLimit"`
	Memory         int64             `json:"Memory"`
	MemorySwap     int64             `json:"MemorySwap"`
	NanoCpus       int64             `json:"NanoCpus"`
	Ulimits        []DockerUlimit    `json:"Ulimits"`
	Binds          []string          `json:"Binds"`
}

type InspectState struct {
	Status   string `json:"Status"`
	Running  bool   `json:"Running"`
	ExitCode int    `json:"ExitCode"`
}

// Client communicates with Docker Engine REST API over Unix socket, Windows Named Pipe, or TCP/HTTP.
type Client struct {
	endpoint   string
	baseURL    string
	httpClient *http.Client
	transport  *http.Transport
}

// NewClient constructs a Docker Engine REST API client.
// When rawEndpoint is empty, DOCKER_HOST is consulted before falling back to the platform default.
func NewClient(rawEndpoint string) (*Client, error) {
	endpoint := strings.TrimSpace(rawEndpoint)
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	if endpoint == "" {
		endpoint = defaultDockerEndpoint()
	}

	var transport *http.Transport
	var baseURL string

	lower := strings.ToLower(endpoint)
	switch {
	case strings.HasPrefix(lower, "unix://") || strings.HasPrefix(lower, "unix:") || strings.HasPrefix(endpoint, "/"):
		sockPath := endpoint
		if strings.HasPrefix(lower, "unix://") {
			sockPath = endpoint[len("unix://"):]
		} else if strings.HasPrefix(lower, "unix:") {
			sockPath = endpoint[len("unix:"):]
		}
		if strings.TrimSpace(sockPath) == "" {
			return nil, errors.New("dockersandbox: empty unix socket path")
		}
		transport = &http.Transport{
			DisableCompression: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialUnixSocket(ctx, sockPath)
			},
		}
		baseURL = "http://docker"

	case strings.HasPrefix(lower, "npipe://") || strings.HasPrefix(endpoint, `\\.\pipe\`) || strings.HasPrefix(endpoint, `//./pipe/`):
		pipePath, err := normalizePipeEndpoint(endpoint)
		if err != nil {
			return nil, err
		}
		transport = &http.Transport{
			DisableCompression: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialNamedPipe(ctx, pipePath)
			},
		}
		baseURL = "http://docker"

	case strings.HasPrefix(lower, "tcp://") || strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		normalized := endpoint
		if strings.HasPrefix(lower, "tcp://") {
			normalized = "http://" + endpoint[len("tcp://"):]
		}
		u, err := url.Parse(normalized)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("dockersandbox: invalid docker endpoint %q", endpoint)
		}
		u.Path = strings.TrimRight(u.Path, "/")
		u.RawQuery = ""
		u.Fragment = ""
		baseURL = u.String()
		transport = &http.Transport{
			DisableCompression: true,
			DialContext: (&net.Dialer{
				Timeout: 10 * time.Second,
			}).DialContext,
		}

	default:
		return nil, fmt.Errorf("dockersandbox: unsupported docker endpoint scheme %q", endpoint)
	}

	return &Client{
		endpoint:  endpoint,
		baseURL:   baseURL,
		transport: transport,
		httpClient: &http.Client{
			Transport: transport,
		},
	}, nil
}

func normalizePipeEndpoint(endpoint string) (string, error) {
	p := strings.TrimSpace(endpoint)
	if len(p) >= len("npipe://") && strings.EqualFold(p[:len("npipe://")], "npipe://") {
		p = p[len("npipe://"):]
	}
	p = strings.ReplaceAll(p, "/", `\`)
	// Handle npipe:////./pipe/docker_engine -> \\.\pipe\docker_engine
	// or npipe://./pipe/docker_engine -> \\.\pipe\docker_engine
	if strings.HasPrefix(p, `.\pipe\`) {
		p = `\\` + p
	}
	for strings.HasPrefix(p, `\\\`) {
		p = p[1:]
	}
	if !strings.HasPrefix(strings.ToLower(p), `\\.\pipe\`) || len(p) <= len(`\\.\pipe\`) {
		return "", fmt.Errorf("dockersandbox: invalid named pipe endpoint %q", endpoint)
	}
	return p, nil
}

// Endpoint returns the resolved endpoint string used by the client.
func (c *Client) Endpoint() string {
	return c.endpoint
}

// Close releases idle transport connections held by the client.
func (c *Client) Close() error {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	return nil
}

func (c *Client) doRequest(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal docker request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build docker request %s %s: %w", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func decodeAPIError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	var msgBody struct {
		Message string `json:"message"`
	}
	msg := strings.TrimSpace(string(raw))
	if json.Unmarshal(raw, &msgBody) == nil && strings.TrimSpace(msgBody.Message) != "" {
		msg = strings.TrimSpace(msgBody.Message)
	}
	return &APIError{
		StatusCode: resp.StatusCode,
		Message:    msg,
	}
}

// Ping verifies Docker Engine reachability via `GET /_ping`.
func (c *Client) Ping(ctx context.Context) error {
	resp, err := c.doRequest(ctx, http.MethodGet, "/_ping", nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return &APIError{StatusCode: resp.StatusCode, Message: "docker ping failed"}
	}
	return nil
}

// ServerOSType queries `GET /version` and returns the Docker Engine target OS (e.g. "linux" or "windows").
func (c *Client) ServerOSType(ctx context.Context) (string, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, "/version", nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", decodeAPIError(resp)
	}
	var ver struct {
		OS string `json:"Os"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&ver); err != nil {
		return "", fmt.Errorf("decode docker version: %w", err)
	}
	return strings.ToLower(strings.TrimSpace(ver.OS)), nil
}

// ImageExists checks whether an image is already present locally in Docker Engine.
func (c *Client) ImageExists(ctx context.Context, image string) (bool, error) {
	if strings.TrimSpace(image) == "" {
		return false, errors.New("dockersandbox: image cannot be empty")
	}
	resp, err := c.doRequest(ctx, http.MethodGet, "/images/"+url.PathEscape(image)+"/json", nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, decodeAPIError(resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	return true, nil
}

// PullImage pulls a container image via `POST /images/create`.
func (c *Client) PullImage(ctx context.Context, image string) error {
	if strings.TrimSpace(image) == "" {
		return errors.New("dockersandbox: image cannot be empty")
	}
	repo := image
	tag := "latest"
	if colon := strings.LastIndex(image, ":"); colon > strings.LastIndex(image, "/") {
		repo = image[:colon]
		tag = image[colon+1:]
	}
	q := url.Values{}
	q.Set("fromImage", repo)
	q.Set("tag", tag)
	resp, err := c.doRequest(ctx, http.MethodPost, "/images/create?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeAPIError(resp)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// CreateContainer calls `POST /containers/create` and returns the created container ID.
func (c *Client) CreateContainer(ctx context.Context, name string, payload DockerCreatePayload) (string, error) {
	path := "/containers/create"
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		path += "?name=" + url.QueryEscape(trimmed)
	}
	resp, err := c.doRequest(ctx, http.MethodPost, path, payload)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", decodeAPIError(resp)
	}

	var out struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1024*1024)).Decode(&out); err != nil {
		return "", fmt.Errorf("decode create container response: %w", err)
	}
	if strings.TrimSpace(out.ID) == "" {
		return "", errors.New("docker create container returned empty Id")
	}
	return out.ID, nil
}

// StartContainer starts a created container via `POST /containers/{id}/start`.
func (c *Client) StartContainer(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("dockersandbox: container id cannot be empty")
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/start", nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotModified {
		return decodeAPIError(resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

// WaitContainer waits for a container to stop via `POST /containers/{id}/wait` and returns its exit code.
func (c *Client) WaitContainer(ctx context.Context, id string) (int, error) {
	if strings.TrimSpace(id) == "" {
		return -1, errors.New("dockersandbox: container id cannot be empty")
	}
	resp, err := c.doRequest(ctx, http.MethodPost, "/containers/"+url.PathEscape(id)+"/wait", nil)
	if err != nil {
		return -1, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return -1, decodeAPIError(resp)
	}
	var out struct {
		StatusCode int `json:"StatusCode"`
		Error      *struct {
			Message string `json:"Message"`
		} `json:"Error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&out); err != nil {
		return -1, fmt.Errorf("decode wait response: %w", err)
	}
	if out.Error != nil && out.Error.Message != "" {
		return out.StatusCode, fmt.Errorf("docker wait error: %s", out.Error.Message)
	}
	return out.StatusCode, nil
}

// KillContainer sends a signal (default SIGKILL) to a running container via `POST /containers/{id}/kill`.
func (c *Client) KillContainer(ctx context.Context, id string, signal string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("dockersandbox: container id cannot be empty")
	}
	sig := strings.TrimSpace(signal)
	if sig == "" {
		sig = "SIGKILL"
	}
	path := "/containers/" + url.PathEscape(id) + "/kill?signal=" + url.QueryEscape(sig)
	resp, err := c.doRequest(ctx, http.MethodPost, path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return decodeAPIError(resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

// DeleteContainer removes a container via `DELETE /containers/{id}`.
func (c *Client) DeleteContainer(ctx context.Context, id string, force bool) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("dockersandbox: container id cannot be empty")
	}
	path := "/containers/" + url.PathEscape(id)
	if force {
		path += "?force=true"
	}
	resp, err := c.doRequest(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return decodeAPIError(resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

// ContainerLogs retrieves stdout and stderr from `GET /containers/{id}/logs?stdout=1&stderr=1`,
// demultiplexing Docker's 8-byte multiplexed stream header (or falling back to raw TTY output).
func (c *Client) ContainerLogs(ctx context.Context, id string, tty bool) (string, string, error) {
	if strings.TrimSpace(id) == "" {
		return "", "", errors.New("dockersandbox: container id cannot be empty")
	}
	path := "/containers/" + url.PathEscape(id) + "/logs?stdout=1&stderr=1"
	resp, err := c.doRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", "", decodeAPIError(resp)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDockerLogBytes))
	if err != nil {
		return "", "", fmt.Errorf("read container logs: %w", err)
	}
	stdout, stderr := DemuxDockerStream(raw, tty)
	return stdout, stderr, nil
}

// InspectContainer retrieves container metadata and security attributes via `GET /containers/{id}/json`.
func (c *Client) InspectContainer(ctx context.Context, id string) (*ContainerInspect, error) {
	if strings.TrimSpace(id) == "" {
		return nil, errors.New("dockersandbox: container id cannot be empty")
	}
	resp, err := c.doRequest(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, decodeAPIError(resp)
	}
	var out ContainerInspect
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode inspect container response: %w", err)
	}
	return &out, nil
}

// DemuxDockerStream demultiplexes Docker Engine's 8-byte frame headers ([type, 0, 0, 0, size_be32])
// into stdout and stderr strings, falling back to raw stdout when tty is true or when no valid
// multiplexed frame header is present.
func DemuxDockerStream(data []byte, tty bool) (string, string) {
	if len(data) == 0 {
		return "", ""
	}
	if tty {
		return string(data), ""
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	offset := 0
	parsedFrames := 0

	for offset < len(data) {
		if offset+8 > len(data) {
			if parsedFrames == 0 {
				return string(data), ""
			}
			stdoutBuf.Write(data[offset:])
			break
		}
		streamType := data[offset]
		if streamType > 2 || data[offset+1] != 0 || data[offset+2] != 0 || data[offset+3] != 0 {
			if parsedFrames == 0 {
				return string(data), ""
			}
			stdoutBuf.Write(data[offset:])
			break
		}
		frameLen := int(binary.BigEndian.Uint32(data[offset+4 : offset+8]))
		if frameLen < 0 || offset+8+frameLen > len(data) {
			if parsedFrames == 0 {
				return string(data), ""
			}
			stdoutBuf.Write(data[offset:])
			break
		}
		payload := data[offset+8 : offset+8+frameLen]
		switch streamType {
		case 2:
			stderrBuf.Write(payload)
		default:
			stdoutBuf.Write(payload)
		}
		offset += 8 + frameLen
		parsedFrames++
	}

	return stdoutBuf.String(), stderrBuf.String()
}
