//go:build windows

package main

import (
	"os/exec"
	"strconv"
	"syscall"
)

const createNoWindow = 0x08000000

func configureCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
}

func killProcessTree(pid int) {
	// taskkill /T also removes any child process the shell started.
	k := exec.Command("taskkill.exe", "/PID", strconv.Itoa(pid), "/T", "/F")
	configureCommand(k)
	_ = k.Run()
}

func checkAdmin() bool {
	shell := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$p=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent(); if ($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { '1' } else { '0' }")
	configureCommand(shell)
	out, err := shell.Output()
	if err != nil {
		return false
	}
	return len(out) > 0 && out[0] == '1'
}
