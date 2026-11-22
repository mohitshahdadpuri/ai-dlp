$ErrorActionPreference = 'Stop'
$HostRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'native-host'))
$KeyRoot = 'HKCU:\Software\Google\Chrome\NativeMessagingHosts'

foreach ($name in @('com.aidlp.e2e', 'com.aidlp.e2e.regex')) {
  $key = Join-Path $KeyRoot $name
  if (!(Test-Path -LiteralPath $key)) { continue }

  $manifest = (Get-Item -LiteralPath $key).GetValue('')
  $manifestPath = [System.IO.Path]::GetFullPath([string]$manifest)
  if (!$manifestPath.StartsWith($HostRoot + [System.IO.Path]::DirectorySeparatorChar,
      [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to remove $key because it points outside the test native-host folder: $manifestPath"
  }
  Remove-Item -LiteralPath $key -Force
  Write-Output "Removed temporary native-host registration $name."
}
