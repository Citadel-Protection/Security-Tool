# Citadel Protection - Account Audit (local users, Administrators, Guest)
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

Need-Admin

# ---- local users --------------------------------------------------------
$users = $null
try { $users = @(Get-LocalUser -ErrorAction Stop) }
catch { $users = $null }

if ($null -eq $users) {
    # Fallback: names only via net.exe. No password detail is available.
    $names = @()
    try {
        $raw = @(& net.exe user 2>$null)
        $inList = $false
        foreach ($line in $raw) {
            $s = [string]$line
            if ($s -match '^-{4,}') { $inList = $true; continue }
            if (-not $inList) { continue }
            if ($s.Trim().Length -eq 0) { continue }
            if ($s -match '^The command completed') { break }
            foreach ($tok in ($s.Trim() -split '\s+')) {
                if ($tok.Length -gt 0) { $names += $tok }
            }
        }
    } catch { $names = @() }

    if ($names.Count -eq 0) {
        Add-Finding WARN 'Local accounts not readable (Get-LocalUser unavailable or denied)'
    } else {
        Add-Finding WARN 'Limited account detail - Get-LocalUser unavailable, names only'
        $shown = 0
        foreach ($nm in $names) {
            if ($shown -ge 8) { break }
            Add-Finding INFO ('User: ' + $nm)
            $shown++
        }
        if ($names.Count -gt $shown) {
            Add-Finding INFO ('Users: ' + ($names.Count - $shown) + ' more not listed')
        }
    }
} else {
    $enabled = @()
    $disabled = @()
    $noPwdDiff = @()
    foreach ($u in $users) {
        if ($u.Enabled) { $enabled += $u } else { $disabled += $u }
    }

    Add-Finding INFO ('Local users: ' + $users.Count + ' total, ' + $enabled.Count + ' enabled, ' + $disabled.Count + ' disabled')

    $flagLines = 0
    foreach ($u in $enabled) {
        $nm = [string]$u.Name
        $pwdRequired = $null
        try { $pwdRequired = $u.PasswordRequired } catch { $pwdRequired = $null }
        $pwdExpires = $null
        try { $pwdExpires = $u.PasswordExpires } catch { $pwdExpires = $null }

        if ($pwdRequired -eq $false) {
            Add-Finding BAD ('User ' + $nm + ': enabled, no password required')
            $flagLines++
        } elseif ($pwdExpires -eq $false) {
            Add-Finding WARN ('User ' + $nm + ': enabled, password never expires')
            $flagLines++
        }
    }

    $shown = 0
    foreach ($u in $enabled) {
        if ($shown -ge 8) { break }
        $last = ''
        try {
            if ($null -ne $u.PasswordLastSet) { $last = ' pw set ' + ([datetime]$u.PasswordLastSet).ToString('yyyy-MM-dd') }
            else { $last = ' no password set' }
        } catch { $last = '' }
        Add-Finding INFO ('User ' + [string]$u.Name + ' [on]' + $last)
        $shown++
    }
    if ($enabled.Count -gt $shown) {
        Add-Finding INFO ('Users: ' + ($enabled.Count - $shown) + ' more enabled account(s) not listed')
    }
    if ($disabled.Count -gt 0) {
        Add-Finding INFO ('Disabled accounts: ' + $disabled.Count)
    }
    if ($flagLines -eq 0 -and $enabled.Count -gt 0) {
        Add-Finding OK 'Enabled accounts require a password and it can expire'
    }
}

# ---- Administrators group ----------------------------------------------
$admins = $null
try {
    $grp = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop
    $admins = @(Get-LocalGroupMember -Group $grp -ErrorAction Stop)
} catch {
    try { $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop) }
    catch { $admins = $null }
}

if ($null -eq $admins) {
    Add-Finding WARN 'Administrators group membership not readable'
} elseif ($admins.Count -eq 0) {
    Add-Finding WARN 'Administrators group appears empty - verify manually'
} else {
    $shown = 0
    foreach ($m in $admins) {
        if ($shown -ge 8) { break }
        $src = ''
        try { if ($m.ObjectClass -eq 'User') { $src = ' (local)' } else { $src = ' (' + [string]$m.ObjectClass + ')' } } catch { $src = '' }
        Add-Finding WARN ('Admin: ' + [string]$m.Name + $src)
        $shown++
    }
    if ($admins.Count -gt $shown) {
        Add-Finding INFO ('Admins: ' + ($admins.Count - $shown) + ' more not listed')
    }
}

# ---- Guest account -----------------------------------------------------
$guestState = 'absent'
try {
    $guest = Get-LocalUser -SID 'S-1-5-32-501' -ErrorAction Stop
    if ($null -ne $guest) {
        if ($guest.Enabled) { $guestState = 'enabled' } else { $guestState = 'disabled' }
    }
} catch {
    $gm = [string]$_.Exception.Message
    if ($gm -match 'exist|found|Cannot find|not found') { $guestState = 'absent' }
    else { $guestState = 'unknown' }
}

switch ($guestState) {
    'enabled'  { Add-Finding BAD 'Guest account is enabled - disable it' }
    'disabled' { Add-Finding OK 'Guest account disabled' }
    'absent'   { Add-Finding OK 'Guest account absent' }
    default    { Add-Finding INFO 'Guest account state could not be determined' }
}

Complete-Output -Max 20
