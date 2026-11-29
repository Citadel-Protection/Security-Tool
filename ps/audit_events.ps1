# Citadel Protection - Security Event Summary (last 24 hours)
# Windows PowerShell 5.1 only. One prefixed line per finding: Ok/Warn/Bad/Info.
# Invoked by the console as: preamble + this script on `powershell.exe -Command -`.
# Never terminates the panel: every check is individually guarded.

$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$ErrorActionPreference = 'Continue'

# Findings are buffered only so the console always receives clean single-line
# output and the total can be capped without dropping high-severity lines.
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
    param([int]$Max = 20)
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

# Counts events by Id in one pass. Never throws; reports the failure in Error.
function Get-IdCounts {
    param([string]$LogName, [int[]]$Ids, [datetime]$Start, [int]$Max = 500)
    $counts = @{}
    foreach ($id in $Ids) { $counts[$id] = 0 }
    $res = [pscustomobject]@{ Counts = $counts; Error = ''; Capped = $false }
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Ids; StartTime = $Start } -MaxEvents $Max -ErrorAction Stop)
        foreach ($e in $ev) {
            $eid = 0
            try { $eid = [int]$e.Id } catch { $eid = 0 }
            if ($counts.ContainsKey($eid)) { $counts[$eid] = $counts[$eid] + 1 }
        }
        if ($ev.Count -ge $Max) { $res.Capped = $true }
    } catch {
        $m = [string]$_.Exception.Message
        if ($m -notmatch 'No events were found|No matching events') { $res.Error = $m }
    }
    return $res
}

Need-Admin

$now = Get-Date
$since = $now.AddHours(-24)
Add-Finding INFO 'Security log scan: last 24 hours'

# ---- failed logons (4625) ------------------------------------------------
$failed = @()
$securityOk = $true
$securityError = ''
try {
    $failed = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -MaxEvents 2000 -ErrorAction Stop)
} catch {
    $m = [string]$_.Exception.Message
    if ($m -match 'No events were found|No matching events') { $failed = @() }
    else { $securityOk = $false; $securityError = $m }
}

if (-not $securityOk) {
    $hint = 'run as administrator'
    if ($securityError -match 'denied|unauthorized|privilege') { $hint = 'requires administrator' }
    Add-Finding WARN ('Security log not readable - logon and audit checks skipped (' + $hint + ')')
} else {
    $n = $failed.Count
    if ($n -ge 10) { Add-Finding BAD ($n.ToString() + ' failed logons in last 24h') }
    elseif ($n -gt 0) { Add-Finding WARN ($n.ToString() + ' failed logon(s) in last 24h') }
    else { Add-Finding OK 'No failed logons (4625) in last 24h' }

    if ($n -gt 0) {
        $counts = @{}
        foreach ($e in $failed) {
            $u = ''
            try { $u = [string]$e.Properties[5].Value } catch { $u = '' }
            if ([string]::IsNullOrWhiteSpace($u) -or $u -eq '-') { $u = '(blank)' }
            if ($counts.ContainsKey($u)) { $counts[$u] = $counts[$u] + 1 } else { $counts[$u] = 1 }
        }
        $top = @($counts.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 5)
        foreach ($t in $top) {
            Add-Finding INFO ('4625 target ' + [string]$t.Key + ' x' + [string]$t.Value)
        }
    }
    if ($n -ge 2000) { Add-Finding INFO '4625 count capped at 2000 records - actual count is higher' }
}

# ---- account / audit event ids ------------------------------------------
if ($securityOk) {
    $sec = Get-IdCounts -LogName 'Security' -Ids @(4740, 1102, 4720, 4732) -Start $since
    if ($sec.Error -ne '') {
        Add-Finding WARN 'Security log query failed for 4740/1102/4720/4732'
    } else {
        $c = [int]$sec.Counts[1102]
        if ($c -gt 0) { Add-Finding BAD ('Audit log was cleared (1102) x' + $c + ' - investigate') }
        else { Add-Finding OK 'Audit log not cleared (1102)' }

        $c = [int]$sec.Counts[4740]
        if ($c -gt 0) { Add-Finding WARN ('Account lockouts (4740) x' + $c) }
        else { Add-Finding OK 'No account lockouts (4740)' }

        $c = [int]$sec.Counts[4720]
        if ($c -gt 0) { Add-Finding WARN ('New user accounts created (4720) x' + $c + ' - verify') }
        else { Add-Finding OK 'No new user accounts (4720)' }

        $c = [int]$sec.Counts[4732]
        if ($c -gt 0) { Add-Finding WARN ('Users added to security groups (4732) x' + $c + ' - verify') }
        else { Add-Finding OK 'No local group additions (4732)' }

        if ($sec.Capped) { Add-Finding INFO 'Event counts hit the 500-record query cap - treat as minimums' }
    }
}

# ---- new services (7045, System log) ------------------------------------
$sys = Get-IdCounts -LogName 'System' -Ids @(7045) -Start $since
if ($sys.Error -ne '') {
    Add-Finding WARN 'System log not readable - new service installs not checked'
} else {
    $c = [int]$sys.Counts[7045]
    if ($c -gt 0) { Add-Finding WARN ('New services installed (7045) x' + $c + ' - verify publisher') }
    else { Add-Finding OK 'No new services installed (7045)' }
}

Complete-Output -Max 20
