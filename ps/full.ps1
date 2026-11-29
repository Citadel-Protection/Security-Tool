Info 'Starting full scan. This can take a long time.'
try {
    Start-MpScan -ScanType FullScan -ErrorAction Stop
    Ok 'Full scan finished.'
    $new = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddHours(-6) })
    if ($new.Count -gt 0) {
        Bad ('' + $new.Count + ' new detection(s). See Threat History.')
    } else {
        Ok 'No new threats found.'
    }
} catch {
    Bad ('Scan failed: ' + $_.Exception.Message)
    Info 'Full scans usually need administrator rights.'
}
