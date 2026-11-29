# Citadel Protection - Persistence Check (Run keys, Startup, tasks, service paths)
# Windows PowerShell 5.1 only. One prefixed line per finding: Ok/Warn/Bad/Info.
# Invoked by the console as: preamble + this script on `powershell.exe -Command -`.

$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$ErrorActionPreference = 'Continue'

$global:dpFindings = New-Object System.Collections.ArrayList

function Add-Finding {
    param([string]$Tag, [string]$Msg)
    if ($null -eq $Msg) { $Msg = '' }
    $Msg = ($Msg -replace '[\r\n\t]+', ' ').Trim()
    if ($Msg.Length -eq 0) { $Msg = '(no detail)' }
    # 85 keeps the final line (5-char Ok/Warn/Bad/Info prefix + message) under 90.
    if ($Msg.Length -gt 85) { $Msg = $Msg.Substring(0, 82) + '...' }
    $t = ([string]$Tag).ToUpperInvariant()
    if ($t -ne 'OK' -and $t -ne 'WARN' -and $t -ne 'BAD') { $t = 'INFO' }
    [void]$global:dpFindings.Add([pscustomobject]@{ Tag = $t; Msg = $Msg })
}

function Send-Finding {
    param([string]$Tag, [string]$Msg)
    switch ($Tag) {
        'OK'   { Ok $Msg }
        'WARN' { Warn $Msg }
        'BAD'  { Bad $Msg }
        default { Info $Msg }
    }
}

function Complete-Output {
    param([int]$Max = 24)
    $all = @($global:dpFindings)
    $dropped = 0
    if ($all.Count -gt $Max) {
        $keep = New-Object System.Collections.ArrayList
        $budget = $Max - 1
        foreach ($want in @('BAD', 'WARN')) {
            foreach ($f in $all) {
                if ($keep.Count -ge $budget) { break }
                if ($f.Tag -eq $want -and -not $keep.Contains($f)) { [void]$keep.Add($f) }
            }
        }
        foreach ($f in $all) {
            if ($keep.Count -ge $budget) { break }
            if (-not $keep.Contains($f)) { [void]$keep.Add($f) }
        }
        $ordered = New-Object System.Collections.ArrayList
        foreach ($f in $all) { if ($keep.Contains($f)) { [void]$ordered.Add($f) } }
        $dropped = $all.Count - $ordered.Count
        $all = @($ordered)
    }
    foreach ($f in $all) { Send-Finding $f.Tag $f.Msg }
    if ($dropped -gt 0) { Info ('output capped - ' + $dropped + ' lower-priority line(s) omitted') }
}

# Trims a value so registry paths and command lines do not blow out a line.
function Shorten {
    param([string]$Text, [int]$Max = 48)
    if ($null -eq $Text) { return '' }
    $t = ($Text -replace '[\r\n\t]+', ' ').Trim()
    if ($t.Length -le $Max) { return $t }
    if ($Max -lt 4) { return $t.Substring(0, $Max) }
    return $t.Substring(0, $Max - 3) + '...'
}

# Returns the .exe path when a service PathName is an unquoted drive path whose
# executable sits after a space outside \Windows\. That is the only variant an
# unprivileged user can exploit, so quoted/Windows/argument-only paths are ignored.
function Get-UnquotedExePath {
    param([string]$PathName)
    if ([string]::IsNullOrWhiteSpace($PathName)) { return $null }
    $p = $PathName.Trim()
    if ($p.StartsWith('"')) { return $null }
    if ($p -notmatch '^[A-Za-z]:\\') { return $null }
    $m = [regex]::Match($p, '(?i)^(.*?\.exe)(\s|$)')
    if (-not $m.Success) { return $null }
    $exe = $m.Groups[1].Value
    if ($exe -notmatch '\s') { return $null }
    if ($exe -match '(?i)^[A-Za-z]:\\Windows\\') { return $null }
    return $exe
}

# Keeps the tail of a long path, where the .exe name and the exploitable space
# live, instead of cutting the interesting part off.
function ShortenTail {
    param([string]$Text, [int]$Max = 44)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $t = $Text.Trim()
    if ($t.Length -le $Max) { return $t }
    if ($Max -lt 5) { return $t.Substring($t.Length - $Max) }
    return '...' + $t.Substring($t.Length - ($Max - 3))
}

Need-Admin

# ---- Run / RunOnce keys -------------------------------------------------
$runKeys = @(
    @{ Label = 'HKLM Run';    Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' },
    @{ Label = 'HKCU Run';    Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' },
    @{ Label = 'HKLM RunOnce'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' },
    @{ Label = 'HKCU RunOnce'; Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' }
)

foreach ($rk in $runKeys) {
    if (-not (Test-Path -LiteralPath $rk.Path)) {
        Add-Finding INFO ($rk.Label + ': key not present')
        continue
    }
    $props = $null
    try { $props = Get-ItemProperty -LiteralPath $rk.Path -ErrorAction Stop }
    catch { Add-Finding WARN ($rk.Label + ': access denied'); continue }

    $items = @()
    foreach ($pr in $props.PSObject.Properties) {
        if ($pr.Name -like 'PS*') { continue }
        $items += $pr
    }
    if ($items.Count -eq 0) { Add-Finding OK ($rk.Label + ': no autostart values'); continue }

    $shown = 0
    foreach ($it in $items) {
        if ($shown -ge 5) { break }
        $nm = Shorten -Text ([string]$it.Name) -Max 24
        $val = Shorten -Text ([string]$it.Value) -Max 40
        Add-Finding INFO ($rk.Label + ': ' + $nm + ' = ' + $val)
        $shown++
    }
    if ($items.Count -gt $shown) {
        Add-Finding INFO ($rk.Label + ': ' + ($items.Count - $shown) + ' more value(s) not listed')
    }
}

# ---- Startup folders ----------------------------------------------------
$startupDirs = @()
if (-not [string]::IsNullOrEmpty($env:APPDATA)) {
    $startupDirs += @{ Label = 'Startup(user)'; Path = (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup') }
}
if (-not [string]::IsNullOrEmpty($env:ProgramData)) {
    $startupDirs += @{ Label = 'Startup(all)'; Path = (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup') }
}

$startupTotal = 0
$startupShown = 0
foreach ($sd in $startupDirs) {
    if (-not (Test-Path -LiteralPath $sd.Path)) { continue }
    $files = @()
    try { $files = @(Get-ChildItem -LiteralPath $sd.Path -Force -ErrorAction Stop) }
    catch { Add-Finding WARN ($sd.Label + ': access denied'); continue }
    foreach ($f in $files) {
        $nm = [string]$f.Name
        # Folder view settings, not autostart entries.
        if ($nm -match '(?i)^(desktop\.ini|thumbs\.db)$') { continue }
        $startupTotal++
        if ($startupShown -lt 5) {
            Add-Finding WARN ($sd.Label + ': ' + (Shorten -Text $nm -Max 56))
            $startupShown++
        }
    }
}
if ($startupTotal -eq 0) { Add-Finding OK 'Startup folders empty' }
elseif ($startupTotal -gt $startupShown) {
    Add-Finding INFO ('Startup: ' + ($startupTotal - $startupShown) + ' more item(s) not listed')
}

# ---- Third-party scheduled tasks ---------------------------------------
$tasks = $null
try { $tasks = @(Get-ScheduledTask -ErrorAction Stop) }
catch { $tasks = $null }

if ($null -eq $tasks) {
    Add-Finding WARN 'Scheduled tasks not enumerated (cmdlet unavailable or denied)'
} else {
    $third = @($tasks | Where-Object {
        $_.TaskPath -notlike '\Microsoft\*' -and [string]$_.State -ne 'Disabled'
    })
    if ($third.Count -eq 0) {
        Add-Finding OK 'No enabled third-party scheduled tasks'
    } else {
        Add-Finding WARN ('Third-party scheduled tasks (enabled) x' + $third.Count)
        $shown = 0
        foreach ($t in $third) {
            if ($shown -ge 7) { break }
            Add-Finding WARN ('Task: ' + (Shorten -Text ([string]$t.TaskName) -Max 58))
            $shown++
        }
        if ($third.Count -gt $shown) {
            Add-Finding INFO ('Tasks: ' + ($third.Count - $shown) + ' more not listed')
        }
    }
}

# ---- Unquoted service paths --------------------------------------------
$svcRisk = @()
$svcErr = ''
try {
    $svcs = @(Get-CimInstance -ClassName Win32_Service -Property Name, PathName -ErrorAction Stop)
    foreach ($s in $svcs) {
        $pn = [string]$s.PathName
        $exe = Get-UnquotedExePath -PathName $pn
        if ($null -ne $exe) {
            $svcRisk += [pscustomobject]@{
                Name = Shorten -Text ([string]$s.Name) -Max 20
                Path = ShortenTail -Text $exe -Max 42
            }
        }
    }
} catch { $svcErr = [string]$_.Exception.Message }

if ($svcErr -ne '') {
    Add-Finding WARN 'Service paths not checked (WMI query failed)'
} elseif ($svcRisk.Count -eq 0) {
    Add-Finding OK 'No unquoted service paths outside \Windows\'
} else {
    $shown = 0
    foreach ($r in $svcRisk) {
        if ($shown -ge 6) { break }
        Add-Finding WARN ('Unquoted path: ' + $r.Name + ' -> ' + $r.Path)
        $shown++
    }
    if ($svcRisk.Count -gt $shown) {
        Add-Finding INFO ('Unquoted paths: ' + ($svcRisk.Count - $shown) + ' more not listed')
    }
}

Complete-Output -Max 24
