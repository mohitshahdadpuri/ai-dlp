<#
  install-windows.ps1 — register the native-messaging host on Windows.

  1) Build the host first:   cd host ; cargo build --release
  2) Load the extension unpacked and copy its ID from chrome://extensions
  3) Run:
       ./install-windows.ps1 -ExtensionId <ID>
     optional:
       -Browser Edge            (default Chrome)
       -ExePath  C:\path\fx-native-host.exe   (default: ..\host\target\release)
       -HostName com.example.file_exchange
#>

param(
  [Parameter(Mandatory = $true)] [string] $ExtensionId,
  [ValidateSet('Chrome', 'Edge')] [string] $Browser = 'Chrome',
  [string] $ExePath,
  [string] $HostName = 'com.example.file_exchange'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not $ExePath) {
  $ExePath = Join-Path $root '..\host\target\release\fx-native-host.exe'
}
$ExePath = (Resolve-Path $ExePath).Path
if (-not (Test-Path $ExePath)) { throw "host exe not found: $ExePath (run 'cargo build --release' in host/)" }

# Write the host manifest next to the exe, with real path + extension id.
$manifest = [ordered]@{
  name            = $HostName
  description     = 'File Exchange native host'
  path            = $ExePath
  type            = 'stdio'
  allowed_origins = @("chrome-extension://$ExtensionId/")
}
$manifestPath = Join-Path (Split-Path -Parent $ExePath) "$HostName.json"
$manifest | ConvertTo-Json -Depth 5 | Set-Content -Path $manifestPath -Encoding UTF8
Write-Host "wrote manifest: $manifestPath"

# Point the registry at the manifest (per-user hive, no admin needed).
$base = if ($Browser -eq 'Edge') { 'Software\Microsoft\Edge' } else { 'Software\Google\Chrome' }
$key  = "HKCU:\$base\NativeMessagingHosts\$HostName"
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name '(default)' -Value $manifestPath
Write-Host "registered: HKCU:\$base\NativeMessagingHosts\$HostName"
Write-Host ""
Write-Host "Done. Fully quit $Browser and reopen it, then click the extension." -ForegroundColor Green
