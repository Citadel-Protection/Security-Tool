# Citadel Protection - read Defender protection status (Windows PowerShell 5.1).
# Prints one compact JSON line. No changes are made.
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

$result = [ordered]@{
    time         = (Get-Date).ToString('o')
    available    = $false
    prefs        = $false
    error        = ''
    antivirus    = $false
    tamper       = $false
    realtime     = $false
    behavior     = $false
    ioav         = $false
    nis          = $false
    script       = $false
    removable    = $false
    archive      = $false
    cloud        = $false
    signature    = ''
    signatureAge = -1
    quickScan    = ''
    fullScan     = ''
}

try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    $result.available = $true
    $result.antivirus = [bool]$s.AntivirusEnabled
    $result.tamper = [bool]$s.IsTamperProtected
    $result.realtime = [bool]$s.RealTimeProtectionEnabled
    $result.behavior = [bool]$s.BehaviorMonitorEnabled
    $result.ioav = [bool]$s.IoavProtectionEnabled
    $result.nis = [bool]$s.NISEnabled
    if ($s.AntivirusSignatureLastUpdated) {
        $result.signature = $s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm')
        $result.signatureAge = [math]::Round(((Get-Date) - $s.AntivirusSignatureLastUpdated).TotalDays, 1)
    }
    if ($s.QuickScanEndTime) { $result.quickScan = $s.QuickScanEndTime.ToString('yyyy-MM-dd HH:mm') }
    if ($s.FullScanEndTime) { $result.fullScan = $s.FullScanEndTime.ToString('yyyy-MM-dd HH:mm') }
} catch {
    $result.error = $_.Exception.Message
}

try {
    $p = Get-MpPreference -ErrorAction Stop
    $result.prefs = $true
    # An unset Disable* value means the feature keeps its enabled default.
    $result.script = -not [bool]$p.DisableScriptScanning
    $result.removable = -not [bool]$p.DisableRemovableDriveScanning
    $result.archive = -not [bool]$p.DisableArchiveScanning
    $maps = 2
    if ($null -ne $p.MAPSReporting) { $maps = [int]$p.MAPSReporting }
    $result.cloud = ($maps -ne 0)
} catch {
    if ($result.error -eq '') { $result.error = $_.Exception.Message }
}

[Console]::Out.WriteLine((ConvertTo-Json -InputObject $result -Compress))
