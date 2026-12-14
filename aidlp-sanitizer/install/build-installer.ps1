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
    .\build-installer.ps1 -WithoutNerModels # no Tier 1 GLiNER / Tier 2 MiniLM models (see below)
    # Ship onnx/model_uint8.onnx (349 MB, U8U8) for all x86 CPUs.
    # https://huggingface.co/onnx-community/gliner_multi_pii-v1/tree/2e0397a7e8a250d76c37122232b3cbde42c8d629
    # Place it directly in models\gliner with tokenizer.json and gliner_config.json.
    # MiniLM comes from .fastembed_cache\models--Qdrant--all-MiniLM-L6-v2-onnx (crate dir or FASTEMBED_CACHE_DIR).
    # The models ship by default. The bundled aidlp-host.json runs the tiered
    # engine, and since the host fails closed, a build without the models
    # blocks every prompt that an AI policy enforces. -WithoutNerModels is for
    # a regex-only host: set detector.engine to "regex" in its aidlp-host.json.
    # -IncludeNerModels is still accepted and does nothing (it is the default).
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$Version,
    [string]$Iscc,
    [string]$ExeName = 'AIDLPAssist.exe',
    [switch]$IncludeNerModels,
    [switch]$WithoutNerModels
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
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        # winget install JRSoftware.InnoSetup installs per-user here.
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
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
# The cached MiniLM snapshot (Tier 2 context model) that the default build also
# bundles: refs\main plus snapshots\<revision>, the layout the host reads from
# .fastembed_cache beside the exe. FASTEMBED_CACHE_DIR wins over the crate's
# own .fastembed_cache (fill it with huggingface_hub snapshot_download; cargo
# test does not create it, see README).
function Find-MiniLmCache([string]$CrateDir) {
    $name = 'models--Qdrant--all-MiniLM-L6-v2-onnx'
    $files = 'model.onnx', 'tokenizer.json', 'config.json', 'special_tokens_map.json', 'tokenizer_config.json'
    $roots = @()
    if ($env:FASTEMBED_CACHE_DIR) { $roots += $env:FASTEMBED_CACHE_DIR }
    $roots += (Join-Path $CrateDir '.fastembed_cache')
    foreach ($root in $roots) {
        $dir = Join-Path $root $name
        $ref = Join-Path $dir 'refs\main'
        if (-not (Test-Path -LiteralPath $ref -PathType Leaf)) { continue }
        $revision = (Get-Content -LiteralPath $ref -Raw).Trim()
        if ($revision -notmatch '^[0-9a-fA-F]{40}$') { continue }
        $snapshot = Join-Path $dir "snapshots\$revision"
        $absent = @($files | Where-Object { -not (Test-Path -LiteralPath (Join-Path $snapshot $_) -PathType Leaf) })
        if ($absent.Count -eq 0) {
            return [pscustomobject]@{
                Name = $name; Ref = $ref; Revision = $revision; Snapshot = $snapshot; Files = $files
            }
        }
    }
    return $null
}
$miniLmMissing = 'MiniLM (Tier 2) cache not found. cargo test does not create it. Fill aidlp-sanitizer\.fastembed_cache once with network access: python -c "from huggingface_hub import snapshot_download; snapshot_download(''Qdrant/all-MiniLM-L6-v2-onnx'', cache_dir=r''.fastembed_cache'')" (run it in aidlp-sanitizer, after pip install huggingface_hub), or set FASTEMBED_CACHE_DIR to a filled cache, or pass -WithoutNerModels for a build without models.'

$isccArgs = @("/DSourceDir=$releaseDir")
if ($Version) { $isccArgs += "/DAppVersion=$Version" }
if ($WithoutNerModels) {
    Write-Warning 'Building WITHOUT the GLiNER and MiniLM models. The bundled aidlp-host.json runs the tiered engine, which now fails closed: prompts an AI policy enforces will be blocked. Set detector.engine to "regex" for a regex-only host.'
}
else {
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
        Write-Warning "The GLiNER files are missing or incomplete in $nerDir."
        throw "The default build ships the NER models. Add them as above, or pass -WithoutNerModels for a build without them."
    }
    $miniLm = Find-MiniLmCache $crateRoot
    if ($miniLm) {
        $isccArgs += "/DMiniLmRef=$($miniLm.Ref)"
        $isccArgs += "/DMiniLmSnapshot=$($miniLm.Snapshot)"
        $isccArgs += "/DMiniLmRevision=$($miniLm.Revision)"
    }
    else {
        throw $miniLmMissing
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
