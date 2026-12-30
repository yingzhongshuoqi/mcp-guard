//go:build windows

package oobe

import (
	"os/exec"
	"syscall"
)

func applyWindowsBatchCmdLine(cmd *exec.Cmd, cmdLine string) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= 0x08000000 // CREATE_NO_WINDOW
	cmd.SysProcAttr.CmdLine = cmdLine
}
