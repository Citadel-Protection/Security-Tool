# Citadel Protection telemetry snapshot - Windows PowerShell 5.1. One line of compact JSON on stdout.
# The caller substitutes its recent-window token (see $sinceRaw below), then runs the text via:
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <b64 utf16le>
# No param() block: the text is embedded in a Go binary. Keep the file compact - the child
# command line (script * 2.67 chars once base64 encoded) must stay under 32767 characters.
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Continue'

# Recent-window token is kept inside a string so a missing/broken substitution cannot break parsing.
$sinceRaw = '__SINCE_SECONDS__'
$since = 20
if ($sinceRaw -match '^\d+$') {
    $n = 0
    if ([int]::TryParse($sinceRaw, [ref]$n) -and $n -gt 0) { $since = $n }
}
# Short overlapping windows keep each snapshot fast; Go keeps the longer
# history needed for threshold detections. The token only widens them.
$now = Get-Date
$failStart = $now.AddSeconds(-1 * [math]::Max(120, $since))
$evtStart = $now.AddSeconds(-1 * [math]::Max(120, $since))

$errors = New-Object 'System.Collections.Generic.List[string]'

function AddErr([string]$m) {
    if ($m -and $m.Trim() -and $errors.Count -lt 5) {
        $t = $m.Trim()
        if ($t.Length -gt 180) { $t = $t.Substring(0, 180) }
        if (-not $errors.Contains($t)) { $errors.Add($t) }
    }
}

function Iso($v) {
    if ($null -eq $v) { return '' }
    try { $d = [datetime]$v }
    catch {
        try { $d = [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$v) }
        catch { return '' }
    }
    if ($d.Kind -eq 'Unspecified') { $d = [datetime]::SpecifyKind($d, 'Local') }
    elseif ($d.Kind -eq 'Utc') { $d = $d.ToLocalTime() }
    return $d.ToString('o')
}

function ToInt($v, [int]$def = 0) {
    if ($null -eq $v) { return $def }
    $n = 0
    if ([int]::TryParse(([string]$v).Trim(), [ref]$n)) { return $n }
    return $def
}

# Every <Data Name="..">value</Data> pair from an event record.
function EvtData($rec) {
    $map = [ordered]@{}
    try {
        $x = New-Object System.Xml.XmlDocument
        $x.LoadXml($rec.ToXml())
        $nodes = $x.SelectNodes('/*[local-name()="Event"]/*[local-name()="EventData"]/*[local-name()="Data"]')
        foreach ($nd in $nodes) {
            $nm = $nd.GetAttribute('Name')
            if (-not $nm) { $nm = 'Data' }
            if (-not $map.Contains($nm)) { $map[$nm] = [string]$nd.InnerText }
        }
    } catch { }
    return $map
}

function DVal($map, [string[]]$names) {
    foreach ($n in $names) {
        if ($map.Contains($n)) {
            $v = $map[$n]
            if ($null -ne $v) { return [string]$v }
        }
    }
    return ''
}

# Read a log, distinguishing "no matching events" (fine) from a real read failure (not elevated).
function QLog([string]$log, [int[]]$ids, [datetime]$start, [int]$max) {
    $items = New-Object 'System.Collections.Generic.List[object]'
    $ok = $true
    $err = ''
    try {
        $filter = @{ LogName = $log; Id = $ids; StartTime = $start }
        foreach ($e in @(Get-WinEvent -FilterHashtable $filter -MaxEvents $max -ErrorAction Stop)) {
            if ($null -ne $e) { $items.Add($e) }
        }
    } catch {
        $msg = ''
        try { $msg = [string]$_.Exception.Message } catch { }
        $fq = ''
        try { $fq = [string]$_.FullyQualifiedErrorId } catch { }
        $noMatch = ($msg -match 'No events were found|No matching events|does not contain any events') -or ($fq -match 'NoMatchingEventsFound')
        if (-not $noMatch) {
            $ok = $false
            if ($msg -match 'Access is denied|denied|unauthori|privilege|elevation') {
                $err = "$log log read denied (needs elevation)"
            } else {
                if (-not $msg) { $msg = 'unknown error' }
                $err = "$log log read failed: $msg"
            }
        }
    }
    return @{ I = $items; Ok = $ok; Err = $err }
}

# ---------------- 1. failed logons (Security 4625, 10 min, max 100) ----------------
$failed = New-Object 'System.Collections.Generic.List[object]'
$secOk = $true
$q = QLog 'Security' @(4625) $failStart 100
if (-not $q.Ok) { $secOk = $false; AddErr $q.Err }
foreach ($ev in $q.I) {
    try {
        $m = EvtData $ev
        $failed.Add([ordered]@{
            recordId    = (ToInt $ev.RecordId)
            time        = (Iso $ev.TimeCreated)
            user        = (DVal $m @('TargetUserName'))
            domain      = (DVal $m @('TargetDomainName'))
            ip          = (DVal $m @('IpAddress'))
            workstation = (DVal $m @('WorkstationName'))
            logonType   = (DVal $m @('LogonType'))
            status      = (DVal $m @('Status'))
        })
    } catch { AddErr 'failed logon record parse error' }
}

# ---------------- 2. audited events (5 min, max 100) ----------------
# 7045 is written by the Service Control Manager to System, so sweep both logs.
$events = New-Object 'System.Collections.Generic.List[object]'
$rawEvts = New-Object 'System.Collections.Generic.List[object]'
$auditIds = @(1102, 4697, 4720, 4732, 4740, 7045)
$qs = QLog 'Security' $auditIds $evtStart 100
if (-not $qs.Ok) { $secOk = $false; AddErr $qs.Err }
if ($qs.I.Count -gt 0) { $rawEvts.AddRange($qs.I) }
$qy = QLog 'System' @(7045) $evtStart 100
if (-not $qy.Ok) { AddErr $qy.Err }
if ($qy.I.Count -gt 0) { $rawEvts.AddRange($qy.I) }
$seen = @{}
foreach ($ev in $rawEvts) {
    try {
        $rid = ToInt $ev.RecordId
        $eid = ToInt $ev.Id
        $k = ([string]$eid) + ':' + ([string]$rid)
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $events.Add([ordered]@{ recordId = $rid; id = $eid; time = (Iso $ev.TimeCreated); data = (EvtData $ev) })
    } catch { AddErr 'security event parse error' }
    if ($events.Count -ge 100) { break }
}

# ---------------- 3. processes (single CIM call, PID map reused below) ----------------
$procs = New-Object 'System.Collections.Generic.List[object]'
$pidName = @{}
try {
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
        if ($null -eq $p) { continue }
        $procId = ToInt $p.ProcessId -1
        if ($procId -le 0) { continue }
        $pname = [string]$p.Name
        if (-not $pname) { continue }
        if (-not $pidName.ContainsKey($procId)) { $pidName[$procId] = $pname }
        $procs.Add([ordered]@{
            pid     = $procId
            ppid    = (ToInt $p.ParentProcessId)
            name    = $pname
            path    = [string]$p.ExecutablePath
            cmd     = [string]$p.CommandLine
            created = (Iso $p.CreationDate)
        })
    }
} catch { AddErr 'process enumeration failed' }

# ---------------- 4. established non-loopback TCP connections ----------------
$conns = New-Object 'System.Collections.Generic.List[object]'
try {
    foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction Stop)) {
        if ($null -eq $c) { continue }
        $r = [string]$c.RemoteAddress
        if (-not $r) { continue }
        if ($r -match '^127\.' -or $r -eq '::1' -or $r -eq '0.0.0.0' -or $r -eq '::') { continue }
        $op = ToInt $c.OwningProcess
        $pname = ''
        if ($op -gt 0 -and $pidName.ContainsKey($op)) { $pname = [string]$pidName[$op] }
        $conns.Add([ordered]@{ remote = $r; port = (ToInt $c.RemotePort); pid = $op; process = $pname })
    }
} catch { AddErr 'TCP connection enumeration failed' }

# ---------------- 5. defender status ----------------
$def = [ordered]@{
    available = $false; enabled = $false; rt = $false; behavior = $false
    ioav = $false; nis = $false; sigUpdated = ''; sigAgeDays = 0; error = ''
}
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $def.available = $true
    if ($null -ne $mp.AntivirusEnabled) { $def.enabled = [bool]$mp.AntivirusEnabled }
    if ($null -ne $mp.RealTimeProtectionEnabled) { $def.rt = [bool]$mp.RealTimeProtectionEnabled }
    if ($null -ne $mp.BehaviorMonitorEnabled) { $def.behavior = [bool]$mp.BehaviorMonitorEnabled }
    if ($null -ne $mp.IoavProtectionEnabled) { $def.ioav = [bool]$mp.IoavProtectionEnabled }
    if ($null -ne $mp.NISEnabled) { $def.nis = [bool]$mp.NISEnabled }
    $sig = $mp.AntivirusSignatureLastUpdated
    if ($null -ne $sig) {
        $sd = $null
        try { $sd = [datetime]$sig } catch { $sd = $null }
        if ($null -ne $sd -and $sd.Year -gt 1900) {
            $def.sigUpdated = (Iso $sd)
            $age = ((Get-Date) - $sd).TotalDays
            if ($age -lt 0) { $age = 0 }
            $def.sigAgeDays = [math]::Round($age, 1)
        }
    }
} catch {
    $m = ''
    try { $m = [string]$_.Exception.Message } catch { $m = '' }
    if (-not $m) { $m = 'Get-MpComputerStatus failed' }
    if ($m.Length -gt 150) { $m = $m.Substring(0, 150) }
    $def.error = $m
    AddErr 'defender status unavailable'
}

# ---------------- 6. emit exactly one line of compact JSON ----------------
# NOTE: PS 5.1 throws "Argument types do not match" when a generic List is wrapped with @()
# inside a dictionary literal, so the lists are flattened with .ToArray() (empty -> []).
$out = [ordered]@{
    time                  = $now.ToString('o')
    failedLogons          = $failed.ToArray()
    events                = $events.ToArray()
    processes             = $procs.ToArray()
    connections           = $conns.ToArray()
    defender              = $def
    securityLogAccessible = [bool]$secOk
    errors                = $errors.ToArray()
}

$json = ConvertTo-Json -InputObject $out -Compress -Depth 6

# Keep stdout pure ASCII so no console code page can corrupt the JSON in the Go reader.
if ($json -and $json -match '[^\x00-\x7F]') {
    $esc = [System.Text.RegularExpressions.MatchEvaluator] { param($m) return ('\u{0:x4}' -f [int][char]$m.Value) }
    $json = [regex]::Replace($json, '[^\x00-\x7F]', $esc)
}
if (-not $json) {
    $json = '{"time":"","failedLogons":[],"events":[],"processes":[],"connections":[],"defender":null,"securityLogAccessible":false,"errors":["snapshot serialization failed"]}'
}

[Console]::Out.WriteLine($json)
[Console]::Out.Flush()
