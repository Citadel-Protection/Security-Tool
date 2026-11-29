# Citadel Protection - change one Defender protection (Windows PowerShell 5.1).
# The Go app substitutes __SETTING__, __VALUE__, __LABEL__, and __STATE__ from
# its own fixed table. Only the settings below are accepted.
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Stop'

$setting = '__SETTING__'
$value = '__VALUE__'
$label = '__LABEL__'
$state = '__STATE__'

function Say([string]$m) { [Console]::Out.WriteLine($m) }

$allowed = @(
    'DisableRealtimeMonitoring',
    'DisableBehaviorMonitoring',
    'DisableIOAVProtection',
    'DisableIntrusionPreventionSystem',
    'DisableScriptScanning',
    'DisableRemovableDriveScanning',
    'DisableArchiveScanning',
    'MAPSReporting'
)
if ($allowed -notcontains $setting) {
    Say '[XX] Unknown protection setting.'
    exit 0
}
if (@('$true', '$false', '0', '2') -notcontains $value) {
    Say '[XX] Invalid protection value.'
    exit 0
}

$isAdmin = $false
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }
if (-not $isAdmin) {
    Say '[XX] Administrator rights are required to change protection.'
    exit 0
}

if ($setting -eq 'MAPSReporting') {
    $typed = [int]$value
} elseif ($value -eq '$true') {
    $typed = $true
} else {
    $typed = $false
}

try {
    $params = @{}
    $params[$setting] = $typed
    Set-MpPreference @params -ErrorAction Stop
    Say ('[OK] ' + $label + ' is now ' + $state)
} catch {
    Say ('[XX] ' + $_.Exception.Message)
}
