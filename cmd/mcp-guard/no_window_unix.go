//go:build !windows

package main

import "os/exec"

func configureNoWindowCmd(cmd *exec.Cmd) {}
