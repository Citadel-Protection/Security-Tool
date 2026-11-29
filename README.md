# Citadel Protection

A Windows security console written in Go. It opens with a waterfall that fills the
console window, morphs into an ASCII eye, then settles into a categorized live panel
that drives Windows Defender, a background protection guard, a continuous threat
monitor, an in-process Citadel Antivirus engine, local LAN discovery, and read-only
Wi-Fi inspection.

Version 2.5.0.

```
+--------------------------------------------------+
|       C I T A D E L   P R O T E C T I O N        |
|                 Security Console                 |
+--------------------------------------------------+
| > [1] Scans                                   50 |
|   [2] Protection                              41 |
|   [3] Threats                                 37 |
|   [4] Network                                 34 |
|   [5] Audit and Tools                         54 |
|   [6] Citadel Antivirus                       36 |
|   [7] Settings                                 4 |
|   [0] Exit                                       |
|                                                  |
|         Guard runs after console closes.         |
+--------------------------------------------------+
| Selected: Scans                             OPEN |
|   Full, quick, custom, and planned scan scopes   |
| Up/Down select   1-7 open   Enter open   0 exit  |
|     Live status is pinned to the bottom bar.     |
| Sources: log ok proc ok net ok def ok canary ok  |
+--------------------------------------------------+
  ENGINE Windows Defender  ADMIN No  GUARD PROTECTED  ISSUES 0
  MONITOR ACTIVE  ALERTS 0  THREAT LOW  Guard continues after console closes
```

## Catalog

Each category opens a paginated catalog. The root menu lists seven categories plus
`[0] Exit`. The window shows nine entries at a time; Up and Down move through the
whole category and wrap at the ends. The counter under the list shows the visible
range, such as `8-16 of 50`.

| Category | Entries | Live in this build |
| --- | --- | --- |
| Scans | 50 | Full system scan, quick scan, custom scan, and signature update before scan |
| Protection | 41 | Real-time, behavior, download, script, network-inspection, and cloud toggles; firewall integration; protection dashboard; signature age; background guard |
| Threats | 37 | Detection history and details; live threat monitor views for severity, timeline, counters, heuristic alerts, suspicious connections, and C2 beacon detection |
| Network | 34 | Network Control, Wi-Fi security inspection, firewall rules, and suspicious-connection views |
| Audit and Tools | 54 | Security posture, Defender/admin status, account audit, persistence audit, patch check, and event summary |
| Citadel Antivirus | 36 | Quick, full, and custom scans; SHA-256 hash and byte-pattern signatures; PE import and section heuristics; script, macro, and PDF content rules; ZIP/OOXML inspection; native-notification real-time watcher; quarantine; detection log with severity and category; exclusions and config; engine diagnostics |
| Settings | 4 | Real-time protection (off by default), mouse input, guard persistence, and intro animation |
| Exit | 1 | Leaves the console and starts the background guard daemon when that setting is on |

Entries marked `PLAN` are catalog placeholders. Selecting one opens a plain explanation
that the capability is not implemented; Citadel Protection does not simulate it. Entries
that map to a working screen are marked `LIVE` when selected and open that screen
directly. The full reserved list is in `catalog.go`.

## Controls

| Context | Keys |
| --- | --- |
| Main categories | Up/Down, `1`-`7`, Enter, `0` exit; rows are mouse-clickable when Mouse input is on |
| Inside a category | Up/Down through all entries, Enter open, Esc back, `0` exit; rows are mouse-clickable, right-click goes back one level |
| Settings | Up/Down select, `1`-`4` or Space/Enter toggle, Esc back; click a row to toggle |
| Long output | Up/Down or PgUp/PgDn to scroll, Esc to go back |
| Citadel Antivirus | Up/Down select, Enter open, Esc back, `0` returns to the root menu |
| AV status | `Q` quick scan, `F` full scan, `T` toggle real-time scanning, `R` reload signatures, `C` config, `U` install incoming signatures, Esc back |
| AV signatures | `R` reload, `U` install `signatures-incoming.json`, Esc back |
| AV quarantine | Up/Down select, `R` twice to restore, `D` twice to delete permanently, Esc back |
| AV detections | Up/Down select, `Q` twice to quarantine the selected file, Esc back |
| Background Guard | `R` re-check now, Space pause/resume, Esc back |
| Real-time monitor | Esc to go back, Up/Down to scroll alerts |
| Protection Status | Up/Down select, Space toggle, `R` refresh, Esc back |
| Network Control | Up/Down select, Enter details, `R` rescan, `W` Wi-Fi, `B` block, `U` allow, `L` limit to 1 Mbps, `N` remove limit, `P` ping |
| Device detail | `B`/`U`/`L`/`N`/`P`, Up/Down moves the device selection, Esc back |
| Wi-Fi Sources | Up/Down select, Enter details, `R` rescan, Esc back |

`B` (block), `L` (limit), turning a protection off, AV quarantining a detection, AV
quarantine restore, and AV quarantine delete require a second press to confirm. Every
control is reversible from the same screen except the AV quarantine delete, which is
permanent.

Clicking needs the Windows console input mode that Citadel enables at startup, so mouse
support exists only in the animated Windows console. The plain fallback menu is
keyboard-only.

## Persistent status bar

The bottom two rows are drawn on every screen, inside and outside the panel:

```
ENGINE Windows Defender  ADMIN Yes  GUARD PROTECTED  ISSUES 0
MONITOR ACTIVE  ALERTS 0  THREAT LOW  Guard continues after console closes
```

- **ENGINE** is the antivirus engine Citadel is reading.
- **ADMIN** says whether this console is elevated.
- **GUARD** is STARTING, CHECKING, PROTECTED, ATTENTION, AT RISK, PAUSED, or
  UNAVAILABLE.
- **ISSUES** is the active guard issue count.
- **MONITOR** and **ALERTS** are the real-time monitor state and alert total.
- **THREAT** is the current LOW/MEDIUM/HIGH/CRITICAL level.
- The trailing note says whether the guard keeps running after the console closes:
  "Guard continues after console closes" when the setting is on, "Guard stops with
  console" when it is off. It changes when the guard is paused or unavailable.

## Quick start

1. Double-click `Citadel Protection.cmd`. It asks for administrator rights, because
   firewall, QoS, and Defender actions need them.
2. Or run `CitadelProtection.exe` directly from a terminal. Non-admin mode still shows
   the monitor, scans, audits, and read-only network/Wi-Fi data, but write actions are
   refused with a clear message.
3. Use a console at least 80 columns by 26 rows. Windows Terminal is recommended.

Requirements: Windows 10 or 11, PowerShell 5.1 (included with Windows), and Windows
Defender for the Defender-backed actions. Citadel Antivirus is a separate in-process
engine and does not require Defender.

## What it does

### Background Protection Guard

The guard checks the device's protection posture every 30 seconds, no matter which
screen is showing. It reads the same Defender data as the Protection Status screen and
never changes a setting.

- Eight checks: Defender engine, real-time protection, behavior monitoring, download
  scanning, network inspection, script scanning, cloud protection, and signature age.
- A single verdict: **PROTECTED**, **ATTENTION** (one setting off or signatures aging),
  **AT RISK** (real-time protection, the engine, or signatures in serious trouble), or
  **UNKNOWN** when Defender cannot be read.
- An in-console alert and a beep when protection degrades. Events are raised only on a
  transition, so a problem already on screen does not repeat every poll.
- A short event log, the last check duration, the next check time, and manual pause or
  re-check with Space or `R`.

While the console is open, the guard runs in the console process. When the console exits,
or its window is closed, it starts a detached `--guard-daemon` process that continues the
same checks while no window is open. This handoff happens only while **Guard after console
closes** is on, which is the default; with that setting off, the guard stops with the
console. The next console launch reads the cached snapshot, stops the old daemon, and
takes over in-process again.

- Cached state, the stop flag, and the daemon PID live in
  `%LOCALAPPDATA%\CitadelProtection` (falling back to the user cache directory).
- Pause state carries across the handoff. A paused guard is not restarted by the daemon.
- The daemon is detached and hidden, but it is **not** a Windows service. It does not
  start automatically after logoff or reboot, and it does not restart Defender.
- `CitadelProtection.exe --guard-stop` asks it to stop and verifies it exited. Task
  Manager can also end it.

Defender itself continues to run after exit regardless of the guard.

### Defender actions

- Quick scan, full scan, custom folder or file scan.
- Signature update.
- Protection status is a live switchboard: select a row and press Space to turn
  real-time protection, behavior monitoring, download/attachment scanning, network
  inspection, script scanning, removable-drive scanning, archive scanning, or
  cloud-delivered protection on or off. Turning an item off needs a second Space press.
  The screen also shows the antivirus engine state, Tamper Protection state, signature
  age, and the last quick scan. Changes go through `Set-MpPreference` and need
  administrator rights; Tamper Protection or a third-party antivirus can still refuse
  them, and the screen reports what Defender actually kept.
- Threat history from Defender detections.
- Scan, update, and history actions stream their output into the panel; Esc cancels the
  PowerShell process tree.

### Citadel Antivirus

A second, self-contained antivirus engine written in Go. Engine 2.0 is independent of
Windows Defender, runs inside the console process, and keeps its state in
`%LOCALAPPDATA%\CitadelProtection\av` (falling back to the user cache directory):

```
config.json               scan roots, exclusions, limits, heuristic threshold
signatures.json           active signature set
signatures-incoming.json  drop-in package installed with U or --av-update
detections.jsonl          append-only detection log
quarantine/               AES-GCM blobs (*.q), JSON metadata, and quarantine.key
```

Citadel scans alongside Defender; it does not register with Windows Security Center, turn
Defender off, or claim to replace it. Defender remains the primary antivirus, and the AV
status screen shows Defender's current state next to Citadel's.

- **Signature detection** uses full-file SHA-256 hashes and bounded byte patterns.
  Patterns match only within the first 2 MiB of a file by default; `max_bytes` can raise
  that, capped at 16 MiB. The built-in set (`builtin-1`) contains only a safe EICAR test
  signature, so real coverage depends on a signature package you supply. Each finding is
  appended to `detections.jsonl` with its time, path, SHA-256, kind, name, reason, score,
  category, severity, source, and whether it was quarantined.
- **PE heuristics** apply to `.exe`, `.dll`, `.sys`, `.scr`, `.com`, `.cpl`, `.ocx`, and
  `.drv`. The static analyzer scores entropy in executable sections, writable and
  executable sections, packer-style section names, entry points outside all sections,
  truncated or inconsistent headers, and suspicious import clusters. Import clusters
  cover process injection, credential access, network download, anti-analysis, and
  service or registry persistence APIs. A heuristic hit requires the configured score
  (default 70) **and** at least two separate reasons, so one odd trait is not a detection.
- **Content heuristics** inspect scripts (`.ps1`, `.psm1`, `.psd1`, `.bat`, `.cmd`, `.js`,
  `.jse`, `.vbs`, `.vbe`, `.wsf`, `.hta`), macro-capable Office files (`.docm`, `.xlsm`,
  `.pptm`, `.doc`, `.xls`, `.ppt`, `.dotm`, `.xlam`, `.potm`), and PDFs. Rules look for
  encoded commands, dynamic evaluation, download APIs, AMSI bypass strings, credential
  theft tooling, persistence, LOLBins, suspicious ActiveX or WScript objects, VBA
  auto-open and shell code, and PDF JavaScript, launch actions, and embedded files. Each
  group contributes at most once. A finding requires the content score (60) **and** at
  least two distinct groups. The first 2 MiB is inspected, and UTF-16LE text is decoded
  when present. Legacy OLE macro streams are usually compressed, so macro detection is
  best-effort, not a parser for every Office format.
- **Archive inspection** covers ZIP-based containers: `.zip`, `.jar`, `.war`, `.ear`,
  `.docx`, `.xlsx`, `.pptx`, `.docm`, `.xlsm`, `.pptm`, `.vsix`, and `.nupkg`. It checks
  at most 128 members, 8 MiB per member, and 64 MiB total. Members are hashed and checked
  for signatures, content rules, and PE heuristics, and `vbaProject.bin` parts are treated
  as VBA source. A hit reports the container path and the member in the reason. Archives
  are not expanded recursively, and encrypted members, symlinks, and oversized entries are
  skipped.
- **Scans** are quick (Downloads, Desktop, `%TEMP%`, local Temp, and the Startup folders),
  full (the system drive), and custom (one folder or file). Files over 512 MB and excluded
  paths are skipped. Scans use a worker pool of 2 to 8 goroutines. Detections are logged,
  not blocked; the user decides whether to quarantine.
- **Real-time protection** starts native recursive file notifications
  (`ReadDirectoryChangesW`) on Windows and keeps a polling fallback, every 5 seconds by
  default, for roots the OS will not watch and for dropped events. Changes are debounced
  for 300 ms before the file is scanned. It is off by default, and it only runs while that
  setting is on and the console is open; turning the setting off, or closing the console,
  stops it. It is not a driver, a service, a minifilter, or a daemon, and nothing keeps
  scanning after the console exits. It observes files after they change; it cannot block
  execution or open a file before another process reads it.
- **Quarantine** encrypts a copy with AES-GCM into a blob plus authenticated metadata and
  a local key. Quarantine the selected finding with `Q` twice on the AV detections screen.
  Restore refuses to overwrite an existing file and verifies the SHA-256 before writing;
  delete is permanent. The console requires `R` twice to restore and `D` twice to delete.
  Quarantining is always a user action; scans and the real-time watcher never remove files
  automatically.
- **Config** lives in `config.json`: `exclusions`, `quick_paths`, `full_roots`,
  `realtime_paths`, `realtime_interval_seconds` (minimum 2), `max_file_mb` (default 512),
  and `heuristic_score` (default 70). Edit the file and restart the console to apply it.
  Exclusion entries support `*` and `?` wildcards across directory separators.

Signature package format:

```json
{
  "version": "local-1",
  "updated": "2026-01-01T00:00:00Z",
  "hashes": {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File"
  },
  "patterns": [
    { "name": "Example marker", "hex": "4d5a90", "max_bytes": 2097152 }
  ]
}
```

`updated` is an RFC 3339 timestamp. `hashes` maps a lowercase SHA-256 to a display name.
`patterns` holds hex byte sequences; `max_bytes` is optional, defaults to 2 MiB, and is
capped at 16 MiB. Install a package from the AV status or signatures screen with `U`, or
from a terminal with `--av-update <file>`.

Package limits are deliberate: signatures are unsigned, there is no remote or TLS update
source, and no YARA support. Only install packages you have produced or trust.

### Settings

Settings is the seventh main-menu category. Its four toggles save immediately to
`%LOCALAPPDATA%\CitadelProtection\settings.json` (falling back to the user cache
directory). Fields missing from an existing file keep the defaults below, so an older
settings file still loads.

| Setting | Default | Effect |
| --- | --- | --- |
| Real-time protection | OFF | Starts the Citadel native-notification watcher with a polling fallback and keeps it running until turned off or the console exits |
| Mouse input | ON | Clicking selects menu rows, Protection Status rows, network devices, and AV list rows, and presses the AV status buttons (Quick, Full, Watch, Reload); right-click goes back one level |
| Guard after console closes | ON | Starts the detached background guard when the console exits; off means the guard stops with the console |
| Intro animation | ON | Plays the waterfall and eye; the new value applies on the next launch |

Real-time protection is off by default. Turn it on from Settings or with `T` on the AV
status screen; both save the choice to `settings.json`, so the next launch starts the
watcher again. The watcher is console-only: it uses Windows file notifications plus a
poll fallback in this process every few seconds, and it is not a Windows service, a
kernel minifilter, or a daemon. Nothing scans files after the console exits.

Mouse input and guard persistence apply at once; the intro animation change waits for the
next launch.

### Real-time threat detection

The monitor polls local telemetry every 5 seconds and raises deduplicated alerts with
severity levels. Detections include:

- Security log cleared (1102) and service installation (7045/4697).
- Account creation, admin-group changes, and lockouts (4720/4732/4740).
- Brute force: five or more failed logons for the same user and source IP in ten minutes.
- Process masquerading: `lsass`, `csrss`, `winlogon`, `services`, `smss`, `wininit`, or
  `svchost` running outside `System32`/`SysWOW64`.
- Known attacker tool names and netcat variants.
- Executables running from user-writable paths such as `%TEMP%`, `Downloads`, or
  `AppData`.
- A SHA-256 match for the EICAR test file.
- Suspicious command lines (encoded PowerShell, download cradle, credential dumping,
  hidden execution, and similar patterns).
- Office or browser processes spawning a shell.
- Process bursts (20 or more new processes in one poll).
- Outbound connections to suspicious ports (4444, 1337, 31337, 445, 3389, 5900, 9050,
  and others) to public addresses.
- Defender disabled, real-time protection off, behavior monitoring off, or signatures
  older than seven days.
- Honeytoken canary: a decoy file in the temp directory; missing or modified triggers an
  alert.

The alert level (LOW/MEDIUM/HIGH/CRITICAL) is shown in the panel and menu badge.

### Network Control

- Sweeps the local /24 of up to two private interfaces and reads the neighbor table.
- Shows IP, MAC, state, interface, gateway/self markers, and blocked/limited markers.
- Resolves hostnames in the background.
- Device detail shows role, firewall state, bandwidth limit, and the exact scope.

Traffic controls are deliberately limited and honest:

- **Block/allow** creates or removes Windows Firewall rules named
  `Citadel Protection Block <ip>` for traffic between **this PC and that device**.
- **Limit** creates a Windows QoS policy named `Citadel Protection Limit <ip>` with a
  1 Mbps throttle; **no-limit** removes it.
- The app never uses ARP spoofing, packet interception, deauthentication, or MITM, and
  does not claim to control the whole network. All changes are local to this PC and
  removable.

### Wi-Fi Sources

- Lists visible SSIDs with signal, channel, security, saved-profile and connected
  markers.
- Detail view shows authentication, encryption, network type, band, radio type, every
  BSSID with signal/channel, the saved profile, the current BSSID, the adapter state and
  rates, and the IPv4/DNS configuration.
- Read-only: no connect, disconnect, profile change, or credential access. No credentials
  are stored.

### Security Audit

- Security event summary for the last 24 hours.
- Persistence check: Run keys, Startup folder, scheduled tasks, and service paths.
- Account audit: local users, Administrators group, Guest state, and password policy.
- Patch check: latest hotfix, OS build, and pending reboot.

## Build and test

The repository is a standard Go module (`citadelprotection`, Go 1.22+). PowerShell
scripts are embedded with `go:embed`, so the executable is self-contained.

```powershell
go build -o CitadelProtection.exe .
go test ./...
go vet ./...
```

Diagnostics:

```powershell
.\CitadelProtection.exe --version
.\CitadelProtection.exe --diagnose   # one live telemetry snapshot
.\CitadelProtection.exe --netdiag    # live LAN + Wi-Fi scan, read-only, plus a gateway ping
.\CitadelProtection.exe --preview .\preview.html
.\CitadelProtection.exe --guard-stop # stop the detached background guard
```

Citadel Antivirus has its own command-line entry points:

```powershell
.\CitadelProtection.exe --av-status                      # engine, signatures, roots, state paths
.\CitadelProtection.exe --av-scan quick                 # or full, or a folder/file path
.\CitadelProtection.exe --av-update .\signatures.json    # install a signature package
.\CitadelProtection.exe --av-quarantine .\suspicious.exe
.\CitadelProtection.exe --av-list-quarantine
.\CitadelProtection.exe --av-restore <id>
.\CitadelProtection.exe --av-delete <id>
```

`--av-update` installs the named JSON package; the console's `U` key installs
`signatures-incoming.json` from the AV state folder. Restore and delete take the
quarantine id shown by `--av-list-quarantine`.

`--guard-daemon` and `--guard-paused` are internal flags used by the console when it
starts the detached guard. `--preview` writes annotated frames of the animation and every
panel screen to an HTML file, which is useful for reviewing rendering without a console.

## Project layout

| File | Purpose |
| --- | --- |
| `main.go` | Flags, version, startup, guard-stop handling |
| `app.go` | State machine, menus, keys, monitor/network/Wi-Fi/AV channels, guard lifecycle |
| `catalog.go` | Root and seven category catalogs, LIVE mappings, PLAN entries |
| `render.go`, `waterfall.go`, `eye.go`, `panel.go` | Animation, palette, compositor, panel screens, status bar |
| `click.go` | Mouse row selection, AV buttons, right-click back |
| `settings.go` | General app settings, defaults, and persistence |
| `actions.go`, `scripts.go` | PowerShell runner and embedded action scripts |
| `guard.go` | Background protection guard: polling, verdict, checks, transition events |
| `guard_state.go` | Cached guard snapshot and stop-flag files |
| `guard_daemon_windows.go` | Detached daemon: mutex, spawn, PID checks, stop handshake |
| `guard_daemon_other.go` | Non-Windows stubs |
| `monitor.go`, `telemetry.go` | Detection engine, severity, alert dedup, telemetry contract |
| `network.go`, `network_types.go` | LAN discovery, selection, firewall/QoS actions |
| `status.go`, `status_windows.go` | Protection Status screen, Defender read/write bridge |
| `wifi.go` | netsh parsers, Wi-Fi list and detail |
| `av_engine.go` | AV state, config, signature set, detection log, scan roots |
| `av_signatures.go` | Signature JSON validation, hash and bounded pattern matching |
| `av_scan.go` | Quick, full, and custom scans; worker pool; exclusions; progress |
| `av_pe.go` | Conservative PE static heuristics, import table, and scoring |
| `av_content.go` | Script, Office macro, and PDF content rules |
| `av_archive.go` | Bounded ZIP/OOXML member inspection |
| `av_quarantine.go` | AES-GCM quarantine store, hash-checked restore, permanent delete |
| `av_realtime.go` | Notification-driven real-time scanner with poll fallback |
| `av_watch_windows.go`, `av_watch_other.go` | Native `ReadDirectoryChangesW` watcher and non-Windows stub |
| `av_cli.go` | `--av-*` command-line actions |
| `av_ui.go` | Citadel Antivirus category screens and keys |
| `plain.go` | Categorized fallback menu when the animated console cannot start |
| `diagnose.go`, `preview.go` | Diagnostics and HTML preview |
| `ps/*.ps1` | Defender actions, audits, monitor, LAN scan/control, Wi-Fi scan |

## Limitations

Citadel Protection is a local console that unifies Windows-native protections and
telemetry. It is not a kernel EDR, a network tap, or an enterprise SIEM. The 250+ catalog
entries include reserved `PLAN` items so the intended scope is visible; only the `LIVE`
mappings are backed by code in this build. Advanced enterprise capabilities such as full
sandboxing, DLP engines, SSO/PAM, CASB, MDM, SAST/DAST, and micro-segmentation are not
implemented as separate products; where Windows exposes a related check, the console
surfaces it, and the README does not claim otherwise.

- Network discovery only covers the first /24 of up to two private interfaces, because a
  full sweep of a /22 would be slow and noisy.
- Traffic controls affect traffic between this PC and the selected device only.
- Wi-Fi discovery is read-only.
- Protection toggles are limited to settings that Windows exposes through
  `Set-MpPreference`; the antivirus engine row is informational. Tamper Protection,
  group policy, or a third-party antivirus can prevent a change.
- Some detections depend on Security log access, which usually needs administrator
  rights.
- The monitor is heuristic, not a machine-learning model.
- The background guard reports Defender posture. The detached daemon survives the
  console window but not logoff or reboot, and it cannot restart a stopped Defender
  service.
- Citadel Antivirus is a userspace scanner. It has no kernel minifilter, no memory or
  process-memory scan, no AMSI provider, no ETW or runtime behavioral sensor, no YARA
  engine, no code-signing trust check, no automatic quarantine or remediation, no
  self-protection, and no scheduled scan service. Real-time protection observes new and
  changed files only while the console is open; there is no AV daemon or service after it
  closes. It cannot block execution or scan a file before another process opens it.
- The AV engine inspects Windows PE files, scripts, macro-capable Office documents, PDFs,
  and ZIP-based archives. It does not parse ELF or Mach-O binaries, legacy OLE macro
  streams reliably, or arbitrary container formats. Content rules read the first 2 MiB;
  archive inspection is non-recursive and capped at 128 entries, 8 MiB per member, and
  64 MiB total; files over 512 MB are skipped. It is not a replacement for Defender or a
  commercial antivirus product.
- Signature packages are unsigned JSON files. There is no TLS remote update, no
  certificate pinning, and no signed-package verification. A dropped-in package is trusted
  exactly as written, so only install packages you produced or trust.
- Detections from scans are logged only. Quarantining is a manual decision on the
  detections or quarantine screen, and quarantine delete is permanent. Citadel does not
  remove threats automatically.
- This is not legal advice. Use these tools only on systems you own or are authorized to
  test.
