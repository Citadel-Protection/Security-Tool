//go:build windows

package main

import (
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	procCreateMutexW          = kernel32.NewProc("CreateMutexW")
	procGetExitCodeProcess    = kernel32.NewProc("GetExitCodeProcess")
	procOpenProcess           = kernel32.NewProc("OpenProcess")
	procSetConsoleCtrlHandler = kernel32.NewProc("SetConsoleCtrlHandler")
	procTerminateProcess      = kernel32.NewProc("TerminateProcess")
	guardMutexOnce            sync.Once
	guardMutexHandle          syscall.Handle
	consoleCloseOnce          sync.Once
	consoleCloseCallback      uintptr
	consoleCloseFn            func()
)

const (
	processQueryLimitedInformation = 0x1000
	processTerminate               = 0x0001
	stillActive                    = 259
	createDetachedProcess          = 0x00000008
	createNewProcessGroup          = 0x00000200
)

// acquireGuardMutex prevents two daemon copies from polling at once. A crashed
// daemon releases the named mutex automatically.
func acquireGuardMutex() bool {
	acquired := false
	guardMutexOnce.Do(func() {
		name, err := syscall.UTF16PtrFromString(`Local\CitadelProtectionGuard`)
		if err != nil {
			return
		}
		h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(name)))
		if h == 0 {
			return
		}
		if errno, ok := callErr.(syscall.Errno); ok && errno == 183 { // ERROR_ALREADY_EXISTS
			syscall.CloseHandle(syscall.Handle(h))
			return
		}
		guardMutexHandle = syscall.Handle(h)
		acquired = true
	})
	return acquired
}

func runGuardDaemon(paused bool) error {
	if !acquireGuardMutex() {
		return nil
	}
	defer syscall.CloseHandle(guardMutexHandle)

	if err := os.MkdirAll(guardStateDir(), 0o700); err == nil {
		_ = os.WriteFile(guardPIDPath(), []byte(strconv.Itoa(os.Getpid())), 0o600)
		defer os.Remove(guardPIDPath())
	}
	clearGuardStop()

	g := NewGuard()
	g.Start()
	if paused {
		g.SetPaused(true)
	}
	defer g.Stop()

	// Publish immediately so a console started moments later has data.
	_ = saveGuardState(g.Snapshot())

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		<-ticker.C
		if guardStopRequested() {
			clearGuardStop()
			return nil
		}
		_ = saveGuardState(g.Snapshot())
	}
}

func spawnGuardDaemon(paused bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"--guard-daemon"}
	if paused {
		args = append(args, "--guard-paused")
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createDetachedProcess | createNewProcessGroup,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// installConsoleCloseHandler runs fn when the console window is closed, the
// user logs off, or Windows shuts down. Normal exit paths call shutdown
// directly; this covers the case where the process is torn down by the
// console host instead of returning from Run.
func installConsoleCloseHandler(fn func()) {
	consoleCloseFn = fn
	consoleCloseOnce.Do(func() {
		consoleCloseCallback = syscall.NewCallback(consoleCtrlHandler)
		_, _, _ = procSetConsoleCtrlHandler.Call(consoleCloseCallback, 1)
	})
}

func consoleCtrlHandler(ctrlType uintptr) uintptr {
	switch ctrlType {
	case 2, 5, 6: // CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT
		if consoleCloseFn != nil {
			consoleCloseFn()
		}
	}
	return 0
}

func windowsProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return false
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	var code uint32
	ok, _, _ := procGetExitCodeProcess.Call(h, uintptr(unsafe.Pointer(&code)))
	if ok == 0 {
		return false
	}
	return code == stillActive
}

func terminateWindowsProcess(pid int) {
	if pid <= 0 {
		return
	}
	h, _, _ := procOpenProcess.Call(processTerminate, 0, uintptr(pid))
	if h == 0 {
		return
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	_, _, _ = procTerminateProcess.Call(h, 1)
}

// stopGuardDaemon asks a running daemon to exit and verifies it did. It is
// safe to call when no daemon exists.
func stopGuardDaemon() bool {
	st, err := readGuardState()
	if err != nil || st.SavedAt.IsZero() || time.Since(st.SavedAt) > 2*time.Minute {
		clearGuardStop()
		return false
	}
	if !windowsProcessAlive(st.PID) {
		clearGuardStop()
		return false
	}
	_ = requestGuardStop()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !windowsProcessAlive(st.PID) {
			clearGuardStop()
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	terminateWindowsProcess(st.PID)
	clearGuardStop()
	return true
}
