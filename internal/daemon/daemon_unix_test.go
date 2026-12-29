//go:build !windows

package daemon

import "os/exec"

func configureNoWindowTestCmd(cmd *exec.Cmd) {}
