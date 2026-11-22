<#
  Registers AIDLPAssist.exe (in this folder) as the AI DLP native-messaging host
  for the current user, in Chrome and Edge. No admin rights needed.

  Leave this folder where it is afterwards: the browser launches the exe from here.
  For a machine-wide install (Program Files, HKLM, GPO/Intune), use the MSI instead.

  Usage:
    .\install.ps1
    .\install.ps1 -ExtensionId <id>[,<id>]     # if your unpacked extension got a different id
    .\install.ps1 -Remove
#>
[CmdletBinding()]
param(
    # Both ids are pinned by the `key` in each extension's manifest, so they are
    # the same on every machine.
    [string[]]$ExtensionId = @('cmhgjnhpgnphoaocgmaknbbjmcehbjme', 'bbaobfolcplfehhmbkhnpfabkaojdobg'),
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$hostName = 'com.aidlp.regex_ocr'
$keys = @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$hostName",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$hostName"
)

if ($Remove) {
    foreach ($k in $keys) { if (Test-Path $k) { Remove-Item $k -Recurse -Force; Write-Host "  removed $k" } }
    & (Join-Path $here 'host-setup.ps1') -InstallDir $here -Remove
    Write-Host 'AI DLP host unregistered.'
    exit 0
}

# Writes com.aidlp.regex_ocr.json (UTF-8, no BOM) beside the exe and proves the
# host answers over the native-messaging protocol.
& (Join-Path $here 'host-setup.ps1') -InstallDir $here -ExtensionId ($ExtensionId -join ',') -Merge
if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "host-setup.ps1 failed (exit $LASTEXITCODE)" }

$manifest = Join-Path $here "$hostName.json"
foreach ($k in $keys) {
    New-Item -Path $k -Force | Out-Null
    Set-ItemProperty -Path $k -Name '(default)' -Value $manifest
    Write-Host "  registered $k"
}

Write-Host ''
Write-Host 'Done. Close ALL Chrome/Edge windows and reopen them so the browser picks up the host.'
