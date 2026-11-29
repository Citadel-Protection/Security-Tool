# Citadel Protection local traffic controls (Windows PowerShell 5.1, stdin).
# Self-contained: the Go app substitutes __ACTION__, __IP__, and __MBPS__.
# Prints only plain [OK] / [!!] / [XX] lines. Firewall and QoS changes are
# scoped to this PC's traffic with the given LAN device.
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Continue'

$action = '__ACTION__'
$ipRaw = '__IP__'
$mbpsRaw = '__MBPS__'

$isAdmin = $false
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

function Say([string]$m) { [Console]::Out.WriteLine($m) }

if (@('block', 'allow', 'limit', 'unlimit', 'ping') -notcontains $action) {
    Say '[XX] Unknown action.'
    exit 0
}

# Strict dotted-quad: four octets 0-255, no leading zeros, no hostnames.
if ($ipRaw -notmatch '^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$') {
    Say '[XX] Invalid IPv4 address.'
    exit 0
}
$ip = $ipRaw

$isRfc1918 = ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)')
$isLinkLocal = ($ip -match '^169\.254\.')
$isLoopback = ($ip -match '^127\.')
if ($action -eq 'ping') {
    if (-not ($isRfc1918 -or $isLinkLocal -or $isLoopback)) {
        Say '[XX] Address is not local to this PC.'
        exit 0
    }
} elseif (-not $isRfc1918) {
    Say '[XX] Only private LAN addresses (10/8, 172.16/12, 192.168/16) are supported.'
    exit 0
}

if ($action -ne 'ping' -and -not $isAdmin) {
    Say '[XX] Requires administrator rights'
    exit 0
}

$mbps = 0
if ($action -eq 'limit') {
    if ($mbpsRaw -notmatch '^[1-9]\d{0,6}$') {
        Say '[XX] Invalid bandwidth value.'
        exit 0
    }
    $mbps = [int]$mbpsRaw
    if ($mbps -lt 1 -or $mbps -gt 1000000) {
        Say '[XX] Invalid bandwidth value.'
        exit 0
    }
}

$outName = 'Citadel Protection Block ' + $ip + ' Out'
$inName = 'Citadel Protection Block ' + $ip + ' In'
$limitName = 'Citadel Protection Limit ' + $ip

if ($action -eq 'block') {
    try {
        Remove-NetFirewallRule -DisplayName $outName -Confirm:$false -ErrorAction SilentlyContinue
        Remove-NetFirewallRule -DisplayName $inName -Confirm:$false -ErrorAction SilentlyContinue
        New-NetFirewallRule -Name $outName -DisplayName $outName -Direction Outbound -Action Block -RemoteAddress $ip -Profile Any -Enabled True -Confirm:$false -ErrorAction Stop | Out-Null
        New-NetFirewallRule -Name $inName -DisplayName $inName -Direction Inbound -Action Block -RemoteAddress $ip -Profile Any -Enabled True -Confirm:$false -ErrorAction Stop | Out-Null
        Say ('[OK] Blocked traffic between this PC and ' + $ip)
    } catch {
        try {
            Remove-NetFirewallRule -DisplayName $outName -Confirm:$false -ErrorAction SilentlyContinue
            Remove-NetFirewallRule -DisplayName $inName -Confirm:$false -ErrorAction SilentlyContinue
        } catch { }
        Say ('[XX] Block failed: ' + $_.Exception.Message)
    }
    exit 0
}

if ($action -eq 'allow') {
    try {
        foreach ($n in @($outName, $inName)) {
            if (Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue) {
                Remove-NetFirewallRule -DisplayName $n -Confirm:$false -ErrorAction Stop
            }
        }
        Say ('[OK] Allowed traffic between this PC and ' + $ip)
    } catch {
        Say ('[XX] Allow failed: ' + $_.Exception.Message)
    }
    exit 0
}

if ($action -eq 'limit') {
    try {
        if (Get-NetQosPolicy -Name $limitName -ErrorAction SilentlyContinue) {
            Remove-NetQosPolicy -Name $limitName -Confirm:$false -ErrorAction Stop
        }
        New-NetQosPolicy -Name $limitName -IPDstPrefixMatchCondition ($ip + '/32') -ThrottleRateActionBitsPerSecond ([long]$mbps * 1000000) -Confirm:$false -ErrorAction Stop | Out-Null
        Say ('[OK] Limited outbound traffic to ' + $ip + ' to ' + $mbps + ' Mbps')
    } catch {
        try { Remove-NetQosPolicy -Name $limitName -Confirm:$false -ErrorAction SilentlyContinue } catch { }
        Say ('[XX] Limit failed: ' + $_.Exception.Message)
    }
    exit 0
}

if ($action -eq 'unlimit') {
    try {
        if (Get-NetQosPolicy -Name $limitName -ErrorAction SilentlyContinue) {
            Remove-NetQosPolicy -Name $limitName -Confirm:$false -ErrorAction Stop
        }
        Say ('[OK] Removed the bandwidth limit for ' + $ip)
    } catch {
        Say ('[XX] Remove limit failed: ' + $_.Exception.Message)
    }
    exit 0
}

# ping: read-only reachability check, no administrator rights needed.
$ok = $false
try {
    $r = Test-Connection -ComputerName $ip -Count 1 -Quiet -ErrorAction Stop
    if ($r) { $ok = $true }
} catch {
    try {
        $pg = New-Object System.Net.NetworkInformation.Ping
        $ok = (($pg.Send($ip, 1200)).Status -eq 'Success')
        $pg.Dispose()
    } catch { $ok = $false }
}
if ($ok) {
    Say ('[OK] ' + $ip + ' responded to ping')
} else {
    Say ('[!!] ' + $ip + ' did not respond to ping')
}
