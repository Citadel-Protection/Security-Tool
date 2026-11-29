try {
    $t = @(Get-MpThreatDetection -ErrorAction Stop)
    if ($t.Count -eq 0) {
        Ok 'No threats on record.'
        return
    }
    Info ('' + $t.Count + ' detection(s), newest first')
    $i = 0
    foreach ($d in ($t | Sort-Object InitialDetectionTime -Descending | Select-Object -First 12)) {
        $n = ''
        try { $n = (Get-MpThreat -ThreatID $d.ThreatID -ErrorAction SilentlyContinue).ThreatName } catch { }
        if (-not $n) { $n = 'threat ID ' + $d.ThreatID }
        $when = 'unknown time'
        if ($d.InitialDetectionTime) { $when = $d.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm') }
        Warn ($when + '  ' + $n)
        $i++
    }
} catch {
    Bad ('Threat history unavailable: ' + $_.Exception.Message)
}
