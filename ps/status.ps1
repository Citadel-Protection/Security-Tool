try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    if ($s.AntivirusEnabled) { Ok 'Antivirus enabled' } else { Bad 'Antivirus DISABLED' }
    if ($s.RealTimeProtectionEnabled) { Ok 'Real-time protection on' } else { Bad 'Real-time protection OFF' }
    if ($s.BehaviorMonitorEnabled) { Ok 'Behavior monitoring on' } else { Warn 'Behavior monitoring off' }
    if ($s.IoavProtectionEnabled) { Ok 'Download/attachment scan on' } else { Warn 'Download scan off' }
    if ($s.NISEnabled) { Ok 'Network inspection on' } else { Warn 'Network inspection off' }
    if ($s.AntivirusSignatureLastUpdated) {
        $age = ((Get-Date) - $s.AntivirusSignatureLastUpdated).TotalDays
        if ($age -gt 3) { Warn ('Signatures are {0:N0} days old' -f $age) } else { Ok 'Signatures are current' }
        Info ('Updated ' + $s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm'))
    } else {
        Warn 'Signature date unavailable'
    }
    if ($s.QuickScanEndTime) { Info ('Last quick scan: ' + $s.QuickScanEndTime.ToString('yyyy-MM-dd HH:mm')) } else { Warn 'No quick scan on record' }
    if ($s.FullScanEndTime) { Info ('Last full scan: ' + $s.FullScanEndTime.ToString('yyyy-MM-dd HH:mm')) } else { Warn 'No full scan on record' }
} catch {
    Bad ('Defender status unavailable: ' + $_.Exception.Message)
    Info 'Windows Defender may be disabled or replaced by another product.'
}
