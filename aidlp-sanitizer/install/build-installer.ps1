<#
  Builds AIDLP-Host-Setup-<version>.exe.

  Two steps that are easy to get out of order: the release binary has to exist
  before ISCC runs, because Inno embeds it at compile time. Shipping an
  installer built against a stale target\release is the kind of mistake that
  only shows up on someone else's machine, so the build is done here rather
  than left as a prerequisite.

  Usage:
    .\build-installer.ps1
    .\build-installer.ps1 -SkipBuild            # binary is already current
    .\build-installer.ps1 -Version 0.2.0
    .\build-installer.ps1 -IncludeNerModels     # optional Tier 1 GLiNER model
    # Ship onnx/model_uint8.onnx (349 MB, U8U8) for all x86 CPUs.
    # https://huggingface.co/onnx-community/gliner_multi_pii-v1/tree/2e0397a7e8a250d76c37122232b3cbde42c8d629
    # Place it directly in models\gliner with tokenizer.json and gliner_config.json.
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$Version,
    [string]$Iscc,
    [string]$ExeName = 'AIDLPAssist.exe',
    [switch]$IncludeNerModels
)

$ErrorActionPreference = 'Stop'

$here = $PSScriptRoot
$crateRoot = Split-Path -Parent $here
$targetDir = if ($env:CARGO_TARGET_DIR) {
    if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR }
    else { [IO.Path]::GetFullPath((Join-Path $crateRoot $env:CARGO_TARGET_DIR)) }
} else {
    Join-Path $crateRoot 'target'
}
$releaseDir = Join-Path $targetDir 'release'
$exePath = Join-Path $releaseDir $ExeName
$iss = Join-Path $here 'setup.iss'
$outDir = Join-Path $crateRoot 'dist'

# ---------------------------------------------------------------------------
# 1. the binary
# ---------------------------------------------------------------------------
if (-not $SkipBuild) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'cargo is not on PATH. Install Rust, or pass -SkipBuild if the binary is already built.'
    }
    Write-Host 'Building the release binary...'
    # ort-sys rc.12 copy-dylibs needs deps and examples under the copy destination.
    # Cargo's build-dir layout can put that destination under the profile's build directory.
    $dllDirs = 'build\deps', 'build\examples', 'deps', 'examples' |
        ForEach-Object { Join-Path $releaseDir $_ }
    New-Item -ItemType Directory -Force -Path $dllDirs | Out-Null
    Push-Location $crateRoot
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit $LASTEXITCODE)" }
    }
    finally { Pop-Location }
}

if (-not (Test-Path -LiteralPath $exePath)) {
    throw "$ExeName is not in $releaseDir. Build it first, or drop it there."
}

Write-Host "Binary: $exePath"
Write-Host "        $([math]::Round((Get-Item $exePath).Length / 1MB, 1)) MB, built $((Get-Item $exePath).LastWriteTime)"

# Named here rather than left to fail inside ISCC, where the error is a line
# number in a generated script and says nothing about which file is missing.
foreach ($needed in @('patterns.json', 'aidlp-host.json')) {
    if (-not (Test-Path -LiteralPath (Join-Path $crateRoot $needed))) {
        throw "$needed is not next to Cargo.toml - setup.iss bundles it from there."
    }
}

# ---------------------------------------------------------------------------
# 2. the installer
# ---------------------------------------------------------------------------
if (-not $Iscc) {
    $candidates = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    )
    $Iscc = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $Iscc) {
        $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
        if ($cmd) { $Iscc = $cmd.Source }
    }
}

if (-not $Iscc -or -not (Test-Path -LiteralPath $Iscc)) {
    throw @'
Inno Setup 6 was not found.

Install it from https://jrsoftware.org/isdl.php, or pass -Iscc with the path
to ISCC.exe. Everything else in this script has already succeeded - the binary
is built and ready to be packaged.
'@
}

Write-Host "Compiler: $Iscc"

# Not $args - that is an automatic variable, and writing to it inside a script
# is a good way to confuse the next person reading this.
$isccArgs = @("/DSourceDir=$releaseDir")
if ($Version) { $isccArgs += "/DAppVersion=$Version" }
if ($IncludeNerModels) {
    $nerDir = Join-Path $crateRoot 'models\gliner'
    $nerModel = 'model_uint8.onnx', 'model_quantized.onnx', 'model_int8.onnx', 'model.onnx' |
        Where-Object { Test-Path -LiteralPath (Join-Path $nerDir $_) -PathType Leaf } |
        Select-Object -First 1
    if ($nerModel -and
        (Test-Path -LiteralPath (Join-Path $nerDir 'tokenizer.json') -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $nerDir 'gliner_config.json') -PathType Leaf)) {
        $isccArgs += "/DNerModelFile=$nerModel"
    }
    else {
        Write-Warning "-IncludeNerModels was passed but the GLiNER files are missing or incomplete in $nerDir."
    }
}
$isccArgs += $iss

& $Iscc @isccArgs
if ($LASTEXITCODE -ne 0) { throw "ISCC failed (exit $LASTEXITCODE)" }

Write-Host ''
$built = Get-ChildItem -LiteralPath $outDir -Filter '*.exe' -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($built) {
    Write-Host "Installer: $($built.FullName)"
    Write-Host "           $([math]::Round($built.Length / 1MB, 1)) MB"
}
else {
    Write-Host "Installer written to $outDir"
}
