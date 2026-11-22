$ErrorActionPreference = 'SilentlyContinue'
$hostName = 'com.aidlp.dlp.scanner'
foreach ($browser in @(
    'HKCU:\Software\Google\Chrome\NativeMessagingHosts',
    'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts'
)) {
    $key = Join-Path $browser $hostName
    Remove-Item -Path $key -Recurse -Force
    Write-Host "removed: $key"
}
