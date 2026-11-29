$p = '__PATH__'
if (-not (Test-Path -LiteralPath $p)) {
    Bad ('Path not found: ' + $p)
    return
}
Info ('Scanning ' + $p)
try {
    Start-MpScan -ScanType CustomScan -ScanPath $p -ErrorAction Stop
    Ok 'Custom scan finished.'
    $new = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddMinutes(-30) })
    if ($new.Count -gt 0) {
        Bad ('' + $new.Count + ' new detection(s). See Threat History.')
    }
} catch {
    Bad ('Scan failed: ' + $_.Exception.Message)
}
