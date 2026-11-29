package main

import (
	"path/filepath"
	"testing"
)

func TestAppSettingsDefaultsRealtimeOff(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	cfg, err := loadAppSettings()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RealtimeProtection {
		t.Fatal("real-time protection must default off")
	}
	if !cfg.MouseInput || !cfg.GuardAfterClose || !cfg.IntroAnimation {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestAppSettingsRoundTrip(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	want := appSettings{
		RealtimeProtection: true,
		MouseInput:         false,
		GuardAfterClose:    false,
		IntroAnimation:     false,
	}
	if err := saveAppSettings(want); err != nil {
		t.Fatal(err)
	}
	got, err := loadAppSettings()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("settings = %+v, want %+v", got, want)
	}
	if filepath.Base(appSettingsPath()) != "settings.json" {
		t.Fatalf("unexpected settings path %q", appSettingsPath())
	}
}

func TestSettingsCategoryTogglesAndSaves(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	engine, err := OpenAVEngine()
	if err != nil {
		t.Fatal(err)
	}
	engine.Config.RealtimePaths = []string{t.TempDir()}
	engine.Config.RealtimeIntervalSeconds = 2

	a := NewApp()
	a.av = engine
	a.activate("go:settings", 11)
	if a.menuPath != "settings" {
		t.Fatalf("menuPath = %q, want settings", a.menuPath)
	}
	a.buildMenu(11)
	if !gridContains(a, "Real-time protection") || !gridContains(a, "[OFF]") {
		t.Fatal("settings screen does not show real-time protection as OFF")
	}
	a.sel = 0
	a.activate("set:realtime", 11)
	if !a.settings.RealtimeProtection || !a.avRealtimeOn() {
		t.Fatal("real-time setting did not start the watcher")
	}
	a.activate("set:realtime", 11)
	if a.settings.RealtimeProtection || a.avRealtimeOn() {
		t.Fatal("real-time setting did not stop the watcher")
	}

	a.sel = 1
	a.activate("set:mouse", 11)
	if a.settings.MouseInput {
		t.Fatal("mouse setting did not turn off")
	}
	a.sel = 2
	a.activate("set:guard", 11)
	if a.settings.GuardAfterClose || a.persistGuard {
		t.Fatal("guard setting did not turn off")
	}
	a.sel = 3
	a.activate("set:intro", 11)
	if a.settings.IntroAnimation {
		t.Fatal("intro setting did not turn off")
	}

	saved, err := loadAppSettings()
	if err != nil {
		t.Fatal(err)
	}
	if saved.RealtimeProtection || saved.MouseInput || saved.GuardAfterClose || saved.IntroAnimation {
		t.Fatalf("saved settings = %+v", saved)
	}
}

func TestGuardSettingChangesPersistenceCopy(t *testing.T) {
	a := NewApp()
	a.settings.GuardAfterClose = false
	a.settingsLoaded = true
	for i, item := range a.currentMenu().items {
		if item.id == "exit" {
			a.sel = i
			break
		}
	}
	a.buildMenu(11)
	if !gridContains(a, "Guard stops with console.") {
		t.Fatal("root note still says the guard continues")
	}
	if !gridContains(a, "stop the background guard") {
		t.Fatal("exit description still says the guard keeps running")
	}
}

func TestMouseClicksOpenSettingsAndToggle(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	engine, err := OpenAVEngine()
	if err != nil {
		t.Fatal(err)
	}
	engine.Config.RealtimePaths = []string{t.TempDir()}
	engine.Config.RealtimeIntervalSeconds = 2

	a := NewApp()
	a.av = engine
	a.state = stMenu
	a.menuPath = ""
	settingsRow := -1
	for i, item := range a.currentMenu().items {
		if item.id == "go:settings" {
			settingsRow = i
			break
		}
	}
	if settingsRow < 0 {
		t.Fatal("root menu has no Settings item")
	}
	a.handleClick(Key{Mouse: true, X: panelL + 5, Y: rowContent + settingsRow}, 11)
	if a.menuPath != "settings" {
		t.Fatalf("click did not open settings: %q", a.menuPath)
	}
	a.handleClick(Key{Mouse: true, X: panelL + 5, Y: rowContent}, 11)
	if !a.settings.RealtimeProtection || !a.avRealtimeOn() {
		t.Fatal("click did not toggle real-time protection")
	}
	a.handleClick(Key{Mouse: true, Button: 2, X: panelL + 5, Y: rowContent}, 11)
	if a.menuPath != "" {
		t.Fatalf("right-click did not return to root: %q", a.menuPath)
	}
	a.stopAVRealtime()
}

func TestSettingsKeyboardToggle(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	engine, err := OpenAVEngine()
	if err != nil {
		t.Fatal(err)
	}
	engine.Config.RealtimePaths = []string{t.TempDir()}
	engine.Config.RealtimeIntervalSeconds = 2
	a := NewApp()
	a.av = engine
	a.activate("go:settings", 11)
	a.sel = 0
	a.handleKey(Key{VK: 0x20}, 11)
	if !a.settings.RealtimeProtection || !a.avRealtimeOn() {
		t.Fatal("Space did not turn real-time protection on")
	}
	a.handleKey(Key{VK: 0x20}, 11)
	if a.settings.RealtimeProtection || a.avRealtimeOn() {
		t.Fatal("Space did not turn real-time protection off")
	}
}

func TestMouseClicksAVWatchButton(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	engine, err := OpenAVEngine()
	if err != nil {
		t.Fatal(err)
	}
	engine.Config.RealtimePaths = []string{t.TempDir()}
	engine.Config.RealtimeIntervalSeconds = 2
	a := NewApp()
	a.av = engine
	a.state = stAV
	a.avScreen = avViewStatus
	const buttons = "[Q Quick]  [F Full]  [T Watch]  [R Reload]"
	start := innerX + (innerW-len([]byte(buttons)))/2
	a.handleClick(Key{Mouse: true, X: start + 22, Y: rowContent + 7}, 11)
	if !a.settings.RealtimeProtection || !a.avRealtimeOn() {
		t.Fatal("clicking T Watch did not start real-time protection")
	}
	a.stopAVRealtime()
}

func TestMouseClickIgnoredWhenDisabled(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	a := NewApp()
	a.settings.MouseInput = false
	a.handleClick(Key{Mouse: true, X: panelL + 5, Y: rowContent + 6}, 11)
	if a.menuPath != "" {
		t.Fatalf("disabled mouse input still changed menu: %q", a.menuPath)
	}
}
