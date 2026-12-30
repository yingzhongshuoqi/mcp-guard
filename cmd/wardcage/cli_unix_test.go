//go:build !windows

package main

import "os/exec"

func configureNoWindowCLICmd(cmd *exec.Cmd) {}
