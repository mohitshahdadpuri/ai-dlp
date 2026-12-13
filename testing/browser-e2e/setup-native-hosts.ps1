# -Ollama picks the model the LLM-enabled host talks to:
#   real  a local Ollama by default, or an endpoint passed with -LlmEndpoint
#   mock  tools/mock_ollama.py on 127.0.0.1:-MockPort, which run.js starts and stops
# The choice is written to native-host/ollama.json so run.js --ollama can check
# it was staged for the mode it is asked to run.
param(
  [ValidateSet('real', 'mock')]
  [string]$Ollama = 'real',
  [ValidatePattern('^https?://')]
  [string]$LlmEndpoint,
  [string]$Model = 'gemma3:4b',
  [ValidateRange(1024, 65535)]
  [int]$MockPort = 11435,
  [ValidateRange(1, 3999)]
  [int]$ConnectTimeoutMs = 1800
)

# Default local Ollama. To use a remote host, pass -LlmEndpoint.
$DefaultRealEndpoint = 'http://127.0.0.1:11434/api/chat'
if (-not $LlmEndpoint) {
  $LlmEndpoint = if ($Ollama -eq 'mock') { "http://127.0.0.1:$MockPort/api/chat" } else { $DefaultRealEndpoint }
}
# A "mock" run that points at a real server (or the reverse) would report a
# result for the wrong thing.
$isLocal = $LlmEndpoint -match '^https?://(127\.0\.0\.1|localhost)[:/]'
if ($Ollama -eq 'mock' -and -not $isLocal) {
  throw "-Ollama mock needs a local endpoint; $LlmEndpoint is not 127.0.0.1/localhost."
}

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$AppRoot = $RepoRoot
$SourceExe = Join-Path $AppRoot 'aidlp-sanitizer\target\release\AIDLPAssist.exe'
$SourceConfig = Join-Path $AppRoot 'aidlp-sanitizer\aidlp-host.json'
$SourcePatterns = Join-Path $AppRoot 'aidlp-sanitizer\patterns.json'
$SourcePrompts = Join-Path $RepoRoot 'prompts'
$HostRoot = Join-Path $PSScriptRoot 'native-host'
$ExtensionId = 'cmhgjnhpgnphoaocgmaknbbjmcehbjme'

foreach ($required in @($SourceExe, $SourceConfig, $SourcePatterns, (Join-Path $SourcePrompts 'pii-extract.txt'))) {
  if (!(Test-Path -LiteralPath $required -PathType Leaf)) {
    throw "Required main build file is missing: $required. Build aidlp-sanitizer first."
  }
}

# aidlp-host.json now ships detector.engine "tiered" (no Ollama needed), so
# each test host pins the engine its cases were written for: the LLM host runs
# the Ollama-specific cases (PRM-LLM-01..03, POL-LLM-01) on engine "llm"; the
# regex-only host runs Tier 0 alone, as it did before the default changed.
$hosts = @(
  @{ Name = 'com.aidlp.e2e'; Folder = 'llm'; LlmEnabled = $true; Engine = 'llm' },
  @{ Name = 'com.aidlp.e2e.regex'; Folder = 'regex-only'; LlmEnabled = $false; Engine = 'regex' }
)
$keys = $hosts | ForEach-Object { Join-Path 'HKCU:\Software\Google\Chrome\NativeMessagingHosts' $_.Name }
$existing = $keys | Where-Object { Test-Path -LiteralPath $_ }
if ($existing) {
  throw "Test host registry entry already exists: $($existing -join ', '). Run cleanup-native-hosts.ps1 first."
}

foreach ($hostSpec in $hosts) {
  $folder = Join-Path $HostRoot $hostSpec.Folder
  New-Item -ItemType Directory -Path $folder -Force | Out-Null
  Copy-Item -LiteralPath $SourceExe -Destination (Join-Path $folder 'AIDLPAssist.exe') -Force
  Copy-Item -LiteralPath $SourcePatterns -Destination (Join-Path $folder 'patterns.json') -Force
  Copy-Item -LiteralPath $SourcePrompts -Destination $folder -Recurse -Force

  Copy-Item -LiteralPath (Join-Path $AppRoot 'aidlp-sanitizer/models') -Destination $folder -Recurse -Force
  $config = Get-Content -LiteralPath $SourceConfig -Raw | ConvertFrom-Json
  $config.log.path = if ($hostSpec.LlmEnabled) { 'aidlp-host.log' } else { 'regex-host.log' }
  if ($config.PSObject.Properties['detector']) {
    $config.detector | Add-Member -NotePropertyName engine -NotePropertyValue $hostSpec.Engine -Force
  } else {
    $config | Add-Member -NotePropertyName detector -NotePropertyValue ([pscustomobject]@{ engine = $hostSpec.Engine }) -Force
  }
  $config.llm.enabled = $hostSpec.LlmEnabled
  $config.llm.endpoint = $LlmEndpoint
  $config.llm.model = $Model
  $config.llm.timeoutMs = 4000
  $config.llm.promptPath = 'prompts/pii-extract.txt'
  $config.llm | Add-Member -NotePropertyName connectTimeoutMs -NotePropertyValue $ConnectTimeoutMs -Force
  $config | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $folder 'aidlp-host.json')

  $manifestPath = Join-Path $folder "$($hostSpec.Name).json"
  $manifest = @{
    name = $hostSpec.Name
    description = 'Temporary main-branch AI DLP browser E2E host'
    path = (Join-Path $folder 'AIDLPAssist.exe')
    type = 'stdio'
    allowed_origins = @("chrome-extension://$ExtensionId/")
  } | ConvertTo-Json -Depth 4
  Set-Content -LiteralPath $manifestPath -Value $manifest

  $key = Join-Path 'HKCU:\Software\Google\Chrome\NativeMessagingHosts' $hostSpec.Name
  New-Item -Path $key -Force | Out-Null
  Set-Item -Path $key -Value $manifestPath
}

@{ mode = $Ollama; endpoint = $LlmEndpoint; model = $Model } | ConvertTo-Json |
  Set-Content -LiteralPath (Join-Path $HostRoot 'ollama.json')

Write-Output "Registered $($hosts.Count) temporary native hosts for extension $ExtensionId."
Write-Output "LLM host (engine llm): $Ollama Ollama at $LlmEndpoint ($Model); regex-only host (engine regex): LLM disabled."
