Info 'Fetching newest definitions before the scan...'
try {
    Update-MpSignature -ErrorAction Stop
    $s = Get-MpComputerStatus -ErrorAction Stop
    Ok ('Signatures updated: ' + $s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm'))
} catch {
    Warn ('Signature update failed: ' + $_.Exception.Message)
    Info 'Continuing with the signatures already installed.'
}

Info 'Starting quick scan...'
try {
    Start-MpScan -ScanType QuickScan -ErrorAction Stop
    Ok 'Quick scan finished.'
    $new = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddHours(-1) })
    if ($new.Count -gt 0) {
        Bad ('' + $new.Count + ' new detection(s). See Threat History.')
    } else {
        Ok 'No new threats found.'
    }
} catch {
    Bad ('Scan failed: ' + $_.Exception.Message)
    Info 'Windows Defender may be disabled, replaced, or require administrator.'
}
