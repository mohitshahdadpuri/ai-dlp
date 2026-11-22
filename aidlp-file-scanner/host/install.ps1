# ---------------------------------------------------------------------------
# install.ps1 — register the native messaging host with Chrome / Edge
# ---------------------------------------------------------------------------
# Run from this directory:   powershell -ExecutionPolicy Bypass -File install.ps1
#
# Writes an HKCU registry value pointing Chrome at the host manifest. HKCU
# means no admin rights and it applies to the current user only.
# ---------------------------------------------------------------------------

$ErrorActionPreference = 'Stop'

$hostName    = 'com.aidlp.dlp.scanner'
$here        = Split-Path -Parent $MyInvocation.MyCommand.Path
$manifest    = Join-Path $here "$hostName.json"

if (-not (Test-Path $manifest)) { throw "Host manifest not found: $manifest" }

# Node is required by dlp-host.js.
$node = (Get-Command node -ErrorAction SilentlyContinue)
if (-not $node) {
    Write-Warning "node.exe is not on PATH. Chrome launches dlp-host.bat with a minimal environment, so set DLP_NODE to the full node.exe path in dlp-host.bat if the port fails to connect."
} else {
    Write-Host "node: $($node.Source)"
}

foreach ($browser in @(
    'HKCU:\Software\Google\Chrome\NativeMessagingHosts',
    'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts'
)) {
    $key = Join-Path $browser $hostName
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name '(default)' -Value $manifest
    Write-Host "registered: $key"
}

Write-Host ""
Write-Host "Host manifest : $manifest"
Write-Host "Allowed origin: $((Get-Content $manifest -Raw | ConvertFrom-Json).allowed_origins -join ', ')"
Write-Host ""
Write-Host "Now load the extension folder in chrome://extensions (Developer mode -> Load unpacked)."
Write-Host "Its ID must match the allowed origin above. The bundled manifest key fixes it, so it will."
