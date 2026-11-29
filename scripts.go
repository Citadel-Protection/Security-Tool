package main

import (
	"embed"
	"fmt"
	"strings"
)

//go:embed ps/*.ps1
var psFiles embed.FS

const psPreamble = `try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
function Ok([string]$m)   { '[OK] ' + $m }
function Warn([string]$m) { '[!!] ' + $m }
function Bad([string]$m)  { '[XX] ' + $m }
function Info([string]$m) { '[..] ' + $m }
function Need-Admin { if (-not $isAdmin) { Warn 'Run as administrator for full results' } }
`

var scriptNames = map[string]string{
	"quick":       "quick.ps1",
	"full":        "full.ps1",
	"custom":      "custom.ps1",
	"update":      "update.ps1",
	"update_scan": "update_scan.ps1",
	"status":      "status.ps1",
	"threats":     "threats.ps1",
	"events":      "audit_events.ps1",
	"persist":     "audit_persist.ps1",
	"accounts":    "audit_accounts.ps1",
	"patches":     "audit_patches.ps1",
}

func escapePS(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

func scriptFor(id, path string) string {
	name, ok := scriptNames[id]
	if !ok {
		return psPreamble + "\r\nBad 'Unknown action.'\r\n"
	}
	b, err := psFiles.ReadFile("ps/" + name)
	if err != nil {
		return psPreamble + fmt.Sprintf("\r\nBad 'Action script %s is missing from this build.'\r\n", name)
	}
	body := strings.ReplaceAll(string(b), "\r\n", "\n")
	body = strings.ReplaceAll(body, "\n", "\r\n")
	if path != "" {
		body = strings.ReplaceAll(body, "__PATH__", escapePS(path))
	}
	return psPreamble + "\r\n" + body
}
