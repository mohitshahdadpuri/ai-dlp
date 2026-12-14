<#
  Builds the portable, per-user native host bundle:
    dist\AIDLPAssist-native-host-win-x64\      (folder)
    dist\AIDLPAssist-native-host-win-x64.zip

  The bundle holds the release exe, the OCR models, patterns.json, the LLM
  prompt and schema, aidlp-host.json, the VC++ runtime DLLs, the portable
  install/uninstall scripts and the Ollama warm-up script. Unzip it anywhere and
  run install.cmd; no admin rights are needed.

  Usage:
    .\build-portable.ps1
    .\build-portable.ps1 -SkipBuild                 # target\release is current
    .\build-portable.ps1 -LlmEndpoint http://host:11434/api/chat
    .\build-portable.ps1 -WithoutNerModels # no Tier 1 GLiNER / Tier 2 MiniLM models (see below)
    # Recommended Tier 1 export is GLiNER Multi PII v1 (Apache-2.0).
    # https://huggingface.co/onnx-community/gliner_multi_pii-v1/tree/2e0397a7e8a250d76c37122232b3cbde42c8d629
    # Ship onnx/model_uint8.onnx (349 MB, U8U8) for all x86 CPUs.
    # Place it directly in models\gliner with tokenizer.json and gliner_config.json.
    # model_int8.onnx and model_quantized.onnx are accepted but require VNNI for accuracy. model.onnx is also accepted.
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
    [switch]$IncludeNerModels,
    [switch]$WithoutNerModels,
    # Overrides llm.endpoint in the bundled aidlp-host.json (default: local Ollama).
    [string]$LlmEndpoint,
    # Folder holding vcruntime140.dll etc. Default: the copies in System32.
    [string]$VcRuntimeDir = "$env:WINDIR\System32"
)

$ErrorActionPreference = 'Stop'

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
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$crate = Split-Path -Parent $here
$repo = Split-Path -Parent $crate

$targetDir = if ($env:CARGO_TARGET_DIR) {
    if ([IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) { $env:CARGO_TARGET_DIR }
    else { [IO.Path]::GetFullPath((Join-Path $crate $env:CARGO_TARGET_DIR)) }
} else {
    Join-Path $crate 'target'
}
$releaseDir = Join-Path $targetDir 'release'

if (-not $SkipBuild) {
    # ort-sys rc.12 copy-dylibs needs deps and examples under the copy destination.
    # Cargo's build-dir layout can put that destination under the profile's build directory.
    $dllDirs = 'build\deps', 'build\examples', 'deps', 'examples' |
        ForEach-Object { Join-Path $releaseDir $_ }
    New-Item -ItemType Directory -Force -Path $dllDirs | Out-Null
    Push-Location $crate
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed (exit $LASTEXITCODE)" }
    } finally { Pop-Location }
}

$exe = Join-Path $releaseDir 'AIDLPAssist.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "Release binary not found: $exe" }

$outDir = Join-Path $crate 'dist'
$name = 'AIDLPAssist-native-host-win-x64'
$bundle = Join-Path $outDir $name
if (Test-Path -LiteralPath $bundle) { Remove-Item -LiteralPath $bundle -Recurse -Force }
New-Item -ItemType Directory -Path $bundle -Force | Out-Null

Copy-Item -LiteralPath $exe -Destination $bundle
Copy-Item -LiteralPath (Join-Path $crate 'patterns.json') -Destination $bundle
$models = Join-Path $crate 'models'
$bundleModels = Join-Path $bundle 'models'
New-Item -ItemType Directory -Path $bundleModels -Force | Out-Null
Get-ChildItem -LiteralPath $models -File | Copy-Item -Destination $bundleModels
if ($WithoutNerModels) {
    Write-Warning 'Building WITHOUT the GLiNER and MiniLM models. The bundled aidlp-host.json runs the tiered engine, which now fails closed: prompts an AI policy enforces will be blocked. Set detector.engine to "regex" for a regex-only host.'
}
else {
    $nerDir = Join-Path $models 'gliner'
    $nerModelNames = 'model_uint8.onnx', 'model_quantized.onnx', 'model_int8.onnx', 'model.onnx'
    $nerModel = $nerModelNames | Where-Object {
        Test-Path -LiteralPath (Join-Path $nerDir $_) -PathType Leaf
    } | Select-Object -First 1
    if ($nerModel -and
        (Test-Path -LiteralPath (Join-Path $nerDir 'tokenizer.json') -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $nerDir 'gliner_config.json') -PathType Leaf)) {
        $bundleNerDir = Join-Path $bundleModels 'gliner'
        New-Item -ItemType Directory -Path $bundleNerDir -Force | Out-Null
        Get-ChildItem -LiteralPath $nerDir |
            Where-Object { $_.Name -notin $nerModelNames -or $_.Name -eq $nerModel } |
            Copy-Item -Destination $bundleNerDir -Recurse
    }
    else {
        Write-Warning "The GLiNER files are missing or incomplete in $nerDir."
        Write-Warning "Download onnx/model_uint8.onnx (U8U8), tokenizer.json and gliner_config.json from https://huggingface.co/onnx-community/gliner_multi_pii-v1/tree/2e0397a7e8a250d76c37122232b3cbde42c8d629."
        throw "The default build ships the NER models. Add them as above, or pass -WithoutNerModels for a build without them."
    }
    $miniLm = Find-MiniLmCache $crate
    if ($miniLm) {
        $bundleMiniLm = Join-Path $bundle ".fastembed_cache\$($miniLm.Name)"
        $bundleRefs = Join-Path $bundleMiniLm 'refs'
        $bundleSnapshot = Join-Path $bundleMiniLm "snapshots\$($miniLm.Revision)"
        New-Item -ItemType Directory -Path $bundleRefs, $bundleSnapshot -Force | Out-Null
        Copy-Item -LiteralPath $miniLm.Ref -Destination $bundleRefs
        foreach ($file in $miniLm.Files) {
            Copy-Item -LiteralPath (Join-Path $miniLm.Snapshot $file) -Destination $bundleSnapshot
        }
    }
    else {
        throw $miniLmMissing
    }
}
Copy-Item -LiteralPath (Join-Path $repo 'prompts') -Destination $bundle -Recurse
Copy-Item -LiteralPath (Join-Path $here 'host-setup.ps1') -Destination $bundle
Copy-Item -Path (Join-Path $here 'portable\*') -Destination $bundle
Copy-Item -LiteralPath (Join-Path $repo 'tools\ollama-warmup.ps1') -Destination $bundle

# warmup.cmd keeps the model warm on exactly the endpoint the host calls.
$warm = "@echo off`r`nrem Keeps the LLM warm on the endpoint aidlp-host.json points at (default 3 hours).`r`n" +
        "powershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0ollama-warmup.ps1`" -ConfigPath `"%~dp0aidlp-host.json`" %*`r`n"
[IO.File]::WriteAllText((Join-Path $bundle 'warmup.cmd'), $warm, [Text.Encoding]::ASCII)

$config = Get-Content -LiteralPath (Join-Path $crate 'aidlp-host.json') -Raw | ConvertFrom-Json
if ($LlmEndpoint) { $config.llm.endpoint = $LlmEndpoint }
$json = $config | ConvertTo-Json -Depth 20
[IO.File]::WriteAllText((Join-Path $bundle 'aidlp-host.json'), $json, (New-Object Text.UTF8Encoding $false))

foreach ($dll in 'vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll', 'msvcp140_1.dll') {
    $src = Join-Path $VcRuntimeDir $dll
    if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $bundle }
    else { Write-Warning "VC++ runtime file not found: $src (the target PC then needs the VC++ 2015-2022 redistributable)" }
}

$zip = Join-Path $outDir "$name.zip"
if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path $bundle -DestinationPath $zip
Write-Host "Bundle: $bundle"
Write-Host "Zip:    $zip"
