Info 'Fetching newest definitions...'
try {
    Update-MpSignature -ErrorAction Stop
    $s = Get-MpComputerStatus -ErrorAction Stop
    Ok ('Signatures updated: ' + $s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm'))
    Info ('Version ' + $s.AntivirusSignatureVersion)
} catch {
    Bad ('Update failed: ' + $_.Exception.Message)
    Info 'Check your internet connection or run as administrator.'
}
