$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Continue'

# Read-only Wi-Fi capture. Emits exactly one compact JSON line on stdout.
$errors = New-Object System.Collections.ArrayList
function Add-Err([string]$m) {
    if (-not $m) { return }
    $m = ([string]$m).Trim()
    if ($m.Length -gt 80) { $m = $m.Substring(0, 80) }
    if ($errors.Count -lt 5 -and -not $errors.Contains($m)) { [void]$errors.Add($m) }
}
function Get-NormalizedText($s) {
    if ($null -eq $s) { return '' }
    $t = [string]$s
    $t = $t -replace "`r`n", "`n"
    $t = $t -replace "`r", "`n"
    return $t.TrimEnd("`n")
}

# Native tools write in the console OEM code page.
$oemEnc = [Text.Encoding]::GetEncoding(437)
try {
    $cp = [Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage
    $oemEnc = [Text.Encoding]::GetEncoding($cp)
} catch {
    $oemEnc = [Text.Encoding]::GetEncoding(437)
    Add-Err 'OEM code page detection failed'
}

function Get-NetshText([string[]]$netArgs) {
    $out = ''
    try {
        [Console]::OutputEncoding = $oemEnc
        $out = (& netsh.exe @netArgs 2>$null | Out-String -Width 4096)
    } catch {
        Add-Err ('netsh capture failed: ' + $_.Exception.Message)
    }
    return (Get-NormalizedText $out)
}

$rawInterfaces = Get-NetshText @('wlan', 'show', 'interfaces')
$rawNetworks = Get-NetshText @('wlan', 'show', 'networks', 'mode=bssid')
$rawProfiles = Get-NetshText @('wlan', 'show', 'profiles')

# Wireless service state.
$wifiService = 'not found'
try {
    $svc = Get-Service -Name WlanSvc -ErrorAction Stop
    $wifiService = $svc.Status.ToString().ToLower()
} catch {
    $wifiService = 'not found'
}

# Wireless adapter presence (numeric media type keeps this locale independent).
$available = $false
try {
    $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object {
            $_.NdisPhysicalMedium -eq 9 -or $_.InterfaceType -eq 'Wi-Fi'
        })
    if ($adapters.Count -gt 0) { $available = $true }
} catch {
    Add-Err 'Adapter query failed'
}
if (-not $available -and $rawInterfaces -match 'SSID|([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}') {
    $available = $true
}
if (-not $available) { Add-Err 'No wireless interface detected' }

# IPv4 configuration per interface.
$ipList = New-Object System.Collections.ArrayList
try {
    foreach ($cfg in @(Get-NetIPConfiguration -ErrorAction Stop)) {
        $ipv4 = @($cfg.IPv4Address)
        if ($ipv4.Count -eq 0) { continue }
        $addr = $ipv4[0]
        if (-not $addr -or -not $addr.IPAddress) { continue }
        if ($addr.IPAddress -like '127.*') { continue }
        $gw = ''
        if ($cfg.IPv4DefaultGateway) { $gw = [string]$cfg.IPv4DefaultGateway.NextHop }
        $dns = New-Object System.Collections.ArrayList
        if ($cfg.DNSServer) {
            foreach ($srv in @($cfg.DNSServer)) {
                foreach ($s in @($srv.ServerAddresses)) {
                    if ($s) { [void]$dns.Add([string]$s) }
                }
            }
        }
        [void]$ipList.Add([pscustomobject][ordered]@{
                alias   = [string]$cfg.InterfaceAlias
                ipv4    = [string]$addr.IPAddress
                prefix  = [int]$addr.PrefixLength
                gateway = [string]$gw
                dns     = @($dns)
            })
    }
} catch {
    $ipList = New-Object System.Collections.ArrayList
    Add-Err ('IP configuration failed: ' + $_.Exception.Message)
}

$result = [pscustomobject][ordered]@{
    time          = (Get-Date).ToString('o')
    available     = [bool]$available
    wifiService   = [string]$wifiService
    rawInterfaces = [string]$rawInterfaces
    rawNetworks   = [string]$rawNetworks
    rawProfiles   = [string]$rawProfiles
    ipconfig      = @($ipList)
    errors        = @($errors)
}

$json = ConvertTo-Json -InputObject $result -Compress -Depth 5

# Emit UTF-8 (no BOM) so non-ASCII SSIDs survive the pipe.
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }
try { [Console]::Out.WriteLine($json) } catch { Write-Output $json }
