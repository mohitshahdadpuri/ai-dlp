<#
  Registers the AI DLP sanitizer host as a Chrome/Edge native-messaging host.

  The SAME exe is both the CLI and the native host: when Chrome launches it, it
  passes the calling extension's origin as an argument, which main() detects and
  switches into the stdio host loop. No wrapper script is needed.

  Two extensions in this repo talk to the host and BOTH have to be listed, in
  one manifest — a second run with a different id replaces the file rather than
  adding to it, and the extension that was registered first stops working:

    aidlp-sanitizer/extension   the standalone sanitizer
    ai-dlp-capture              the DLP gate, when its popup is set to the
                                local engine (its popup has a "Copy extension
                                id" button for exactly this)

  Unpacked extensions get a fresh id per profile, so read the ids off
  chrome://extensions rather than assuming the ones checked in here.

  Usage:
    .\install-windows.ps1 -ExtensionId <ID>
    .\install-windows.ps1 -ExtensionId <ID_A>,<ID_B>
    .\install-windows.ps1 -ExtensionId <ID> -Browser Edge
    .\install-windows.ps1 -ExtensionId <ID> -ExePath "D:\path\to\AIDLPAssist.exe"
#>

param(
    [Parameter(Mandatory = $true)]
    [string[]]$ExtensionId,

    # Defaults to the release build inside this checkout. The binary is named
    # after the Cargo package (AIDLPAssist), not the crate's old name.
    # (Filled in below, not here: Windows PowerShell 5.1 leaves $PSScriptRoot
    # empty in parameter defaults of a script with [Parameter()] attributes.)
    [string]$ExePath,

    [ValidateSet("Chrome", "Edge")]
    [string]$Browser = "Chrome",

    [string]$HostName = "com.aidlp.regex_ocr"
)

$ErrorActionPreference = "Stop"

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ExePath) {
    $ExePath = Join-Path (Split-Path -Parent $scriptDir) "target\release\AIDLPAssist.exe"
}

if (-not (Test-Path -LiteralPath $ExePath)) {
    Write-Warning "Executable not found at: $ExePath"
    Write-Warning "Build it first: cargo build --release"
    Write-Warning "Or pass -ExePath with the correct path."
}

# Chrome matches the origin exactly, so a stray space or a chrome-extension://
# prefix pasted along with the id produces a host that silently refuses to
# connect. Normalise both here rather than leaving it to be debugged later.
$ids = @()
# `powershell -File ... -ExtensionId a,b` passes "a,b" as ONE string (only an
# in-session call builds an array), so split on commas here as well.
foreach ($raw in ($ExtensionId -split ',' | Where-Object { $_.Trim() })) {
    $id = $raw.Trim()
    $id = $id -replace '^chrome-extension://', ''
    $id = $id.TrimEnd('/')
    if ($id -notmatch '^[a-p]{32}$') {
        Write-Warning "'$id' does not look like an extension id (32 letters a-p). Registering it anyway."
    }
    $ids += "chrome-extension://$id/"
}

$exeDir = Split-Path -Parent $ExePath
$manifestPath = Join-Path $exeDir "$HostName.json"

# ConvertTo-Json unrolls a single-element array into a scalar, which Chrome
# rejects — the comma operator forces it to stay an array.
$manifest = [ordered]@{
    name            = $HostName
    description     = "AI DLP sanitizer native-messaging host"
    path            = $ExePath
    type            = "stdio"
    allowed_origins = @($ids)
}

$json = $manifest | ConvertTo-Json -Depth 5
Set-Content -LiteralPath $manifestPath -Value $json -Encoding UTF8

Write-Host "Wrote host manifest: $manifestPath"
foreach ($o in $ids) { Write-Host "  allows $o" }

if ($Browser -eq "Edge") {
    $root = "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName"
}
else {
    $root = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName"
}

New-Item -Path $root -Force | Out-Null
Set-ItemProperty -Path $root -Name "(default)" -Value $manifestPath

Write-Host "Registered $Browser native-messaging host at: $root"

# The host resolves both of these against its own location, because Chrome
# launches it with an unpredictable working directory.
$repoRoot = Split-Path -Parent $scriptDir

# Without patterns.json the host refuses every job, which reaches the extension
# as a generic host error with nothing to explain it.
$patterns = Join-Path $exeDir "patterns.json"
if (-not (Test-Path -LiteralPath $patterns)) {
    $source = Join-Path $repoRoot "patterns.json"
    if (Test-Path -LiteralPath $source) {
        Copy-Item -LiteralPath $source -Destination $patterns
        Write-Host "Copied patterns.json next to the executable"
    }
    else {
        Write-Warning "patterns.json not found next to the executable ($patterns)"
        Write-Warning "The host will fail every job until it is there."
    }
}

# Optional, but the difference between a diagnosable crash and a silent one.
$hostConfig = Join-Path $exeDir "aidlp-host.json"
if (-not (Test-Path -LiteralPath $hostConfig)) {
    $source = Join-Path $repoRoot "aidlp-host.json"
    if (Test-Path -LiteralPath $source) {
        Copy-Item -LiteralPath $source -Destination $hostConfig
        Write-Host "Copied aidlp-host.json next to the executable (logging on, level info)"
    }
}
if (Test-Path -LiteralPath $hostConfig) {
    Write-Host "Host log: $(Join-Path $exeDir 'aidlp-host.log')  (edit aidlp-host.json to change)"
}

# The local-LLM system prompt (llm.promptPath, default prompts\pii-extract.txt
# beside the exe). Copied every run, so an updated prompt in the repo reaches
# the host. Without it the host uses a short built-in prompt and says so in
# its log.
$promptSource = Join-Path $repoRoot "..\prompts\pii-extract.txt"
$schemaSource = Join-Path $repoRoot "..\prompts\pii-schema.json"
if (Test-Path -LiteralPath $promptSource) {
    $promptDir = Join-Path $exeDir "prompts"
    New-Item -ItemType Directory -Force -Path $promptDir | Out-Null
    Copy-Item -LiteralPath $promptSource -Destination (Join-Path $promptDir "pii-extract.txt") -Force
    Write-Host "Copied the LLM prompt to $(Join-Path $promptDir 'pii-extract.txt')"
    if (Test-Path -LiteralPath $schemaSource) {
        Copy-Item -LiteralPath $schemaSource -Destination (Join-Path $promptDir "pii-schema.json") -Force
        Write-Host "Copied the LLM schema to $(Join-Path $promptDir 'pii-schema.json')"
    }
}
else {
    Write-Warning "LLM prompt not found at $promptSource; the host will use its built-in prompt."
}

Write-Host ""
Write-Host "Done."
Write-Host "Fully restart $Browser by closing ALL browser windows, then open the extension."

# Image OCR models are required even when the extension uses the API file engine.
$modelDir = Join-Path $exeDir 'models'
New-Item -ItemType Directory -Path $modelDir -Force | Out-Null
foreach ($modelFile in @('pp-ocrv5_mobile_det.onnx', 'pp-ocrv5_mobile_rec.onnx', 'ppocrv5_dict.txt')) {
    $sourceModel = Join-Path $repoRoot "models/$modelFile"
    if (!(Test-Path -LiteralPath $sourceModel)) { throw "Missing OCR model: $sourceModel" }
    Copy-Item -LiteralPath $sourceModel -Destination (Join-Path $modelDir $modelFile) -Force
}
Write-Host 'Installed image OCR models.'
