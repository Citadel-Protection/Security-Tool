# Citadel Protection LAN inventory (PS 5.1). Read-only; one JSON line.
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Continue'

$errors = New-Object 'System.Collections.Generic.List[string]'
function AddErr([string]$m) {
    if ($m -and $errors.Count -lt 6) {
        $t = $m.Trim(); if ($t.Length -gt 160) { $t = $t.Substring(0, 160) }
        if ($t -and -not $errors.Contains($t)) { $errors.Add($t) }
    }
}
function IsPriv([string]$ip) { return ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)') }
function NormMac([string]$m) {
    if (-not $m) { return '' }
    $h = $m -replace '[^0-9A-Fa-f]', ''
    if ($h.Length -ne 12) { return '' }
    if ($h -eq '000000000000') { return '' }
    if (([Convert]::ToInt32($h.Substring(0, 2), 16) -band 1)) { return '' }
    return ((0..5 | ForEach-Object { $h.Substring($_ * 2, 2) }) -join ':').ToLower()
}
$rank = @{ Reachable = 4; Stale = 3; Permanent = 3; Delay = 2; Probe = 2; ARP = 1 }

$scanNets = New-Object 'System.Collections.Generic.List[string]'
$selfIps = New-Object 'System.Collections.Generic.List[string]'
$gw = ''; $gwIf = 0; $alias = @{}
try {
    foreach ($r in @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {
        if ($r.NextHop -and $r.NextHop -ne '0.0.0.0' -and (IsPriv ([string]$r.NextHop))) {
            $gw = [string]$r.NextHop; $gwIf = [int]$r.InterfaceIndex; break
        }
    }
} catch { AddErr ('Default route: ' + $_.Exception.Message) }
try { foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue)) { if ($a.ifIndex) { $alias[[int]$a.ifIndex] = [string]$a.Name } } } catch { }

# Gateway route and aliases.
$locals = @()
try {
    $locals = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
        $_.IPAddress -and $_.IPAddress -notmatch '^(127\.|169\.254\.|0\.0\.0\.0$)' -and (IsPriv ([string]$_.IPAddress))
    } | Sort-Object @{ Expression = { if ([int]$_.InterfaceIndex -eq $gwIf) { 0 } else { 1 } } }, InterfaceIndex)
} catch { AddErr ('Local addresses: ' + $_.Exception.Message) }
foreach ($a in $locals) {
    $o = ([string]$a.IPAddress) -split '\.'
    if ($o.Count -ne 4) { continue }
    $net = $o[0] + '.' + $o[1] + '.' + $o[2]
    if (-not $scanNets.Contains($net)) {
        if ($scanNets.Count -ge 2) { continue }
        $scanNets.Add($net)
    }
}
foreach ($a in $locals) {
    $o = ([string]$a.IPAddress) -split '\.'
    if ($o.Count -eq 4 -and $scanNets.Contains($o[0] + '.' + $o[1] + '.' + $o[2])) {
        $ip = [string]$a.IPAddress
        if (-not $selfIps.Contains($ip)) { $selfIps.Add($ip) }
    }
}

# Bounded ICMP sweep.
$tasks = New-Object 'System.Collections.Generic.List[object]'
try {
    foreach ($net in $scanNets) {
        for ($i = 1; $i -le 254; $i++) {
            if ($tasks.Count -ge 512) { break }
            $ip = $net + '.' + $i
            if ($selfIps.Contains($ip)) { continue }
            $p = New-Object System.Net.NetworkInformation.Ping
            $tasks.Add(@{ P = $p; T = $p.SendPingAsync($ip, 450) })
        }
    }
    if ($tasks.Count -gt 0) {
        [void][System.Threading.Tasks.Task]::WaitAll(@($tasks | ForEach-Object { $_.T }), 5000)
    }
} catch { AddErr ('ICMP sweep: ' + $_.Exception.Message) }
finally { foreach ($t in $tasks) { try { $t.P.Dispose() } catch { } } }

# ARP table, arp.exe fallback.
$neigh = New-Object 'System.Collections.Generic.List[object]'
try {
    foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop)) {
        $idx = 0
        try { $idx = [int]$n.InterfaceIndex } catch { }
        $neigh.Add(@{ ip = [string]$n.IPAddress; mac = [string]$n.LinkLayerAddress; state = [string]$n.State; idx = $idx; alias = [string]$n.InterfaceAlias })
    }
} catch {
    AddErr ('Neighbor table: ' + $_.Exception.Message)
    $cur = 0
    try {
        foreach ($line in @(& arp.exe -a 2>$null)) {
            $s = [string]$line
            $h = [regex]::Match($s, 'Interface:\s*\d{1,3}(?:\.\d{1,3}){3}\s*---\s*0x([0-9a-fA-F]+)')
            if ($h.Success) { $cur = [Convert]::ToInt32($h.Groups[1].Value, 16); continue }
            $m = [regex]::Match($s, '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+\S+')
            if ($m.Success) {
                $al = ''
                if ($alias.ContainsKey($cur)) { $al = [string]$alias[$cur] }
                $neigh.Add(@{ ip = $m.Groups[1].Value; mac = $m.Groups[2].Value; state = 'ARP'; idx = $cur; alias = $al })
            }
        }
    } catch { AddErr ('arp -a: ' + $_.Exception.Message) }
}

$ownMac = @{}
try { foreach ($w in @(Get-CimInstance Win32_NetworkAdapter -ErrorAction SilentlyContinue)) { if ($w.InterfaceIndex) { $ownMac[[int]$w.InterfaceIndex] = NormMac ([string]$w.MACAddress) } } } catch { }

$dev = @{}; $devRank = @{}
foreach ($n in $neigh) {
    $ip = [string]$n.ip
    if (-not $ip -or -not (IsPriv $ip)) { continue }
    $inScan = $false
    foreach ($net in $scanNets) {
        if ($ip.StartsWith($net + '.', [StringComparison]::Ordinal)) { $inScan = $true; break }
    }
    if (-not $inScan -and $ip -ne $gw) { continue }
    $mac = NormMac ([string]$n.mac)
    if (-not $mac) { continue }
    $st = [string]$n.state; if (-not $st) { $st = 'ARP' }
    $rk = 0
    if ($rank.ContainsKey($st)) { $rk = [int]$rank[$st] }
    if ($devRank.ContainsKey($ip) -and $rk -le [int]$devRank[$ip]) { continue }
    $al = [string]$n.alias
    if (-not $al -and $n.idx -and $alias.ContainsKey([int]$n.idx)) { $al = [string]$alias[[int]$n.idx] }
    $devRank[$ip] = $rk
    $dev[$ip] = [ordered]@{
        ip = $ip; mac = $mac; state = $st; interface = $al
        ifIndex = [int]$n.idx; self = $false; gateway = ($gw -ne '' -and $ip -eq $gw)
    }
}

foreach ($ip in $selfIps) {
    if ($dev.ContainsKey($ip)) {
        $dev[$ip].self = $true
        if (-not $dev[$ip].mac -and $dev[$ip].ifIndex -gt 0 -and $ownMac.ContainsKey([int]$dev[$ip].ifIndex)) {
            $dev[$ip].mac = [string]$ownMac[[int]$dev[$ip].ifIndex]
        }
    } else {
        $idx = 0; $al = ''
        foreach ($a in $locals) {
            if ([string]$a.IPAddress -eq $ip) { $idx = [int]$a.InterfaceIndex; $al = [string]$a.InterfaceAlias; break }
        }
        $mac = ''
        if ($idx -gt 0 -and $ownMac.ContainsKey($idx)) { $mac = [string]$ownMac[$idx] }
        $dev[$ip] = [ordered]@{
            ip = $ip; mac = $mac; state = 'Local'; interface = $al
            ifIndex = $idx; self = $true; gateway = $false
        }
    }
}

if ($gw) {
    if ($dev.ContainsKey($gw)) {
        $dev[$gw].gateway = $true
    } else {
        $al = ''
        if ($gwIf -gt 0 -and $alias.ContainsKey($gwIf)) { $al = [string]$alias[$gwIf] }
        $dev[$gw] = [ordered]@{
            ip = $gw; mac = ''; state = 'Gateway'; interface = $al
            ifIndex = $gwIf; self = $false; gateway = $true
        }
    }
}

$devices = @($dev.Values | Sort-Object @{ Expression = { if ($_.gateway) { 0 } elseif ($_.self) { 1 } else { 2 } } }, @{ Expression = { try { [version]$_.ip } catch { [version]'0.0.0.0' } } } | Select-Object -First 256)

$blocked = New-Object 'System.Collections.Generic.List[string]'
try {
    foreach ($r in @(Get-NetFirewallRule -DisplayName 'Citadel Protection Block *' -ErrorAction SilentlyContinue)) {
        $m = [regex]::Match([string]$r.DisplayName, '\d{1,3}(?:\.\d{1,3}){3}')
        if ($m.Success -and (IsPriv $m.Value) -and -not $blocked.Contains($m.Value)) { $blocked.Add($m.Value) }
    }
} catch { AddErr ('Firewall rules: ' + $_.Exception.Message) }

$limited = @()
try {
    foreach ($q in @(Get-NetQosPolicy -ErrorAction SilentlyContinue)) {
        if ([string]$q.Name -notlike 'Citadel Protection Limit *') { continue }
        $m = [regex]::Match([string]$q.Name, '\d{1,3}(?:\.\d{1,3}){3}')
        if (-not $m.Success -or -not (IsPriv $m.Value)) { continue }
        $bps = 0
        try {
            if ($q.PSObject.Properties['ThrottleRateActionBitsPerSecond']) { $bps = [double]$q.ThrottleRateActionBitsPerSecond }
            elseif ($q.PSObject.Properties['ThrottleRateAction']) { $bps = [double]$q.ThrottleRateAction }
        } catch { }
        $mbps = 0
        if ($bps -gt 0) { $mbps = [int][math]::Round($bps / 1000000); if ($mbps -lt 1) { $mbps = 1 } }
        $limited += [ordered]@{ ip = $m.Value; mbps = $mbps }
    }
} catch { AddErr ('QoS policies: ' + $_.Exception.Message) }

$out = [ordered]@{
    time = (Get-Date).ToString('o'); subnets = @($scanNets | ForEach-Object { $_ + '.0/24' })
    gateway = $gw; devices = $devices; blocked = @($blocked)
    limited = @($limited); errors = @($errors)
}
try { $json = $out | ConvertTo-Json -Compress -Depth 6 } catch { }
if (-not $json) { $json = '{"time":"' + (Get-Date).ToString('o') + '","subnets":[],"gateway":"","devices":[],"blocked":[],"limited":[],"errors":["encode failed"]}' }
Write-Output $json
