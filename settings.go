package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// appSettings are general console preferences. Missing fields keep the
// defaults below, so an older settings file stays compatible.
type appSettings struct {
	RealtimeProtection bool `json:"realtime_protection"`
	MouseInput         bool `json:"mouse_input"`
	GuardAfterClose    bool `json:"guard_after_close"`
	IntroAnimation     bool `json:"intro_animation"`
}

func defaultAppSettings() appSettings {
	return appSettings{
		RealtimeProtection: false,
		MouseInput:         true,
		GuardAfterClose:    true,
		IntroAnimation:     true,
	}
}

func appSettingsPath() string {
	return filepath.Join(guardStateDir(), "settings.json")
}

func loadAppSettings() (appSettings, error) {
	cfg := defaultAppSettings()
	data, err := os.ReadFile(appSettingsPath())
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return defaultAppSettings(), fmt.Errorf("settings: %w", err)
	}
	return cfg, nil
}

func saveAppSettings(cfg appSettings) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	path := appSettingsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (a *App) settingEnabled(id string) bool {
	switch id {
	case "set:realtime":
		return a.settings.RealtimeProtection
	case "set:mouse":
		return a.settings.MouseInput
	case "set:guard":
		return a.settings.GuardAfterClose
	case "set:intro":
		return a.settings.IntroAnimation
	}
	return false
}

func settingName(id string) string {
	switch id {
	case "set:realtime":
		return "Real-time protection"
	case "set:mouse":
		return "Mouse input"
	case "set:guard":
		return "Guard after close"
	case "set:intro":
		return "Intro animation"
	}
	return "Setting"
}

func (a *App) toggleSetting(id string, t float64) {
	if id == "set:realtime" {
		a.setAVRealtime(!a.settings.RealtimeProtection, t)
		return
	}
	previous := a.settings
	on := false
	switch id {
	case "set:mouse":
		a.settings.MouseInput = !a.settings.MouseInput
		on = a.settings.MouseInput
		if a.con != nil {
			if err := a.con.SetMouse(on); err != nil {
				a.settings.MouseInput = !on
				a.toastText = "Mouse input failed: " + err.Error()
				a.toastSev = sevHigh
				a.toastUntil = t + 8
				return
			}
		}
	case "set:guard":
		a.settings.GuardAfterClose = !a.settings.GuardAfterClose
		a.persistGuard = a.settings.GuardAfterClose
		on = a.settings.GuardAfterClose
	case "set:intro":
		a.settings.IntroAnimation = !a.settings.IntroAnimation
		on = a.settings.IntroAnimation
	default:
		return
	}
	if err := saveAppSettings(a.settings); err != nil {
		a.settings = previous
		a.persistGuard = previous.GuardAfterClose
		if id == "set:mouse" && a.con != nil {
			_ = a.con.SetMouse(previous.MouseInput)
		}
		a.settingsErr = err.Error()
		a.toastText = "Settings save failed: " + err.Error()
		a.toastSev = sevHigh
		a.toastUntil = t + 8
		return
	}
	a.settingsErr = ""
	state := "OFF"
	if on {
		state = "ON"
	}
	a.toastText = settingName(id) + " " + state
	if id == "set:intro" {
		a.toastText += " next launch"
	}
	a.toastSev = sevLow
	a.toastUntil = t + 6
}
