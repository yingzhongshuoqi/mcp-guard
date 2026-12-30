//go:build !windows

package oobe

import "os/exec"

func applyWindowsBatchCmdLine(_ *exec.Cmd, _ string) {}
