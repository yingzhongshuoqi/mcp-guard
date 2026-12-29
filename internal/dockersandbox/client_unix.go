//go:build !windows

package dockersandbox

import (
	"context"
	"errors"
	"net"
)

func defaultDockerEndpoint() string {
	return "unix:///var/run/docker.sock"
}

func dialUnixSocket(ctx context.Context, sockPath string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", sockPath)
}

func dialNamedPipe(ctx context.Context, pipePath string) (net.Conn, error) {
	return nil, errors.New("dockersandbox: windows named pipes are not supported on this platform")
}
