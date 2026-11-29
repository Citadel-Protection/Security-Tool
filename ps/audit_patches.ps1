# Citadel Protection - Patch Check (latest hotfix, OS build, pending reboot)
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
    param([int]$Max = 16)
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

# InstalledOn is often blank or a DMTF string; never let it throw.
function Convert-ToSafeDate {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        $d = [datetime]$Value
        if ($d.Year -lt 1990) { return $null }
        return $d
    }
    $s = ([string]$Value).Trim()
    if ($s.Length -eq 0) { return $null }
    $out = $null
    if ([datetime]::TryParse($s, [ref]$out)) {
        if ($out.Year -lt 1990) { return $null }
        return $out
    }
    # DMTF form: yyyyMMddHHmmss.ffffff+UUU
    if ($s -match '^(\d{8})') {
        $stamp = $Matches[1] + '000000'
        if ([datetime]::TryParseExact($stamp, 'yyyyMMddHHmmss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$out)) {
            return $out
        }
    }
    return $null
}

Need-Admin

$now = Get-Date

# ---- OS version ---------------------------------------------------------
$osErr = ''
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption, Version, BuildNumber -ErrorAction Stop
    if ($null -ne $os) {
        $cap = ([string]$os.Caption) -replace '\s+', ' '
        Add-Finding INFO ($cap.Trim() + ' build ' + [string]$os.BuildNumber + ' (' + [string]$os.Version + ')')
    } else {
        Add-Finding WARN 'OS version not available'
    }
} catch {
    $osErr = [string]$_.Exception.Message
    Add-Finding WARN 'OS version not available (WMI query failed)'
}

# ---- hotfix history -----------------------------------------------------
$hotfixes = $null
try { $hotfixes = @(Get-HotFix -ErrorAction Stop) }
catch { $hotfixes = $null }

$dated = New-Object System.Collections.ArrayList
$undated = 0
if ($null -ne $hotfixes) {
    foreach ($h in $hotfixes) {
        $d = $null
        try { $d = Convert-ToSafeDate $h.InstalledOn } catch { $d = $null }
        if ($null -eq $d) { $undated++; continue }
        [void]$dated.Add([pscustomobject]@{ Id = [string]$h.HotFixID; Date = $d })
    }
}

if ($null -eq $hotfixes) {
    Add-Finding WARN 'Hotfix list unavailable - patch level unknown, do not assume unpatched'
} elseif ($dated.Count -eq 0) {
    $note = 'No hotfix install dates (WSUS/Intune/3rd-party) - do not assume unpatched'
    Add-Finding WARN $note
} else {
    $sorted = @($dated | Sort-Object -Property Date -Descending)
    $latest = $sorted[0]
    $rawDays = 0
    try { $rawDays = [int](($now.Date - $latest.Date.Date).TotalDays) } catch { $rawDays = 0 }
    $days = $rawDays
    if ($days -lt 0) { $days = 0 }
    $age = $latest.Id + ' installed ' + $latest.Date.ToString('yyyy-MM-dd') + ' (' + $days + 'd ago)'

    if ($days -le 30) { Add-Finding OK ('Latest patch ' + $age) }
    elseif ($days -le 90) { Add-Finding WARN ('Latest patch ' + $age) }
    else { Add-Finding BAD ('Latest patch ' + $age + ' - patch level is stale') }

    if ($rawDays -lt 0) { Add-Finding INFO 'Newest hotfix date is in the future - check system clock' }

    $shown = 0
    foreach ($h in $sorted) {
        if ($shown -ge 5) { break }
        Add-Finding INFO ('Recent: ' + $h.Id + ' ' + $h.Date.ToString('yyyy-MM-dd'))
        $shown++
    }
    if ($undated -gt 0) {
        Add-Finding INFO ($undated + ' hotfix(es) reported without an install date')
    }
}

# ---- pending reboot -----------------------------------------------------
$rebootFlags = @()
$cbsPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$wuPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$pfrPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'

try { if (Test-Path -LiteralPath $cbsPath) { $rebootFlags += 'CBS' } } catch { }
try { if (Test-Path -LiteralPath $wuPath) { $rebootFlags += 'WindowsUpdate' } } catch { }
try {
    $sm = Get-ItemProperty -LiteralPath $pfrPath -Name 'PendingFileRenameOperations' -ErrorAction Stop
    if ($null -ne $sm -and $null -ne $sm.PendingFileRenameOperations) {
        if (@($sm.PendingFileRenameOperations).Count -gt 0) { $rebootFlags += 'FileRename' }
    }
} catch { }

if ($rebootFlags.Count -gt 0) {
    Add-Finding WARN ('Reboot pending (' + ($rebootFlags -join ', ') + ')')
} else {
    Add-Finding OK 'No pending reboot indicators'
}

Add-Finding INFO 'Get-HotFix omits some update channels - cross-check a patch tool'

Complete-Output -Max 16
