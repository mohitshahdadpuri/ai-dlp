<#
  Builds AIDLP-Host-<version>.msi - a single, prerequisite-free, GPO-deployable MSI.

  Three steps, in this order, because each depends on the last:

    1. cargo build with a STATIC CRT. An MSI cannot install a prerequisite, so
       a binary that needed the Visual C++ redistributable would force a
       chained bootstrapper .exe instead of one clean .msi. Linking the runtime
       in is what keeps this a single file.
    2. harvest whatever the build actually put next to the exe, so a DLL the
       crate graph decides to emit is packaged without anyone remembering to
       add it to a list.
    3. candle + light.

  Usage:
    .\build-msi.ps1
    .\build-msi.ps1 -Version 0.2.0
    .\build-msi.ps1 -SkipBuild            # binary is already current
    .\build-msi.ps1 -WithoutNerModels # no Tier 1 GLiNER / Tier 2 MiniLM models (see below)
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
    # The OCR models always ship: the host scans image uploads with them, and
    # blocks every image without them. -IncludeOcrModels does nothing now.
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$Version = '0.1.0',
    [string]$Wix,

    [switch]$IncludeOcrModels,
    [switch]$IncludeNerModels,
    [switch]$WithoutNerModels,

    [string]$ExeName = 'AIDLPAssist.exe',
    [string]$Triple = 'x86_64-pc-windows-msvc'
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
$releaseDir = Join-Path $targetDir "$Triple\release"
$exePath = Join-Path $releaseDir $ExeName
$outDir = Join-Path $crateRoot 'dist'
$objDir = Join-Path $outDir 'wixobj'

New-Item -ItemType Directory -Path $outDir, $objDir -Force | Out-Null

# ---------------------------------------------------------------------------
# 1. the binary, statically linked
# ---------------------------------------------------------------------------
if (-not $SkipBuild) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'cargo is not on PATH. Install Rust, or pass -SkipBuild if the binary is already built.'
    }

    Write-Host 'Building with a static CRT...'
    # --target is not redundant. With an explicit target, RUSTFLAGS applies to
    # the target only; without one it also hits build scripts and proc macros,
    # which do not link statically and fail in confusing ways.
    # ort-sys rc.12 copy-dylibs needs deps and examples under the copy destination.
    # Cargo's build-dir layout can put that destination under the profile's build directory.
    $dllDirs = 'build\deps', 'build\examples', 'deps', 'examples' |
        ForEach-Object { Join-Path $releaseDir $_ }
    New-Item -ItemType Directory -Force -Path $dllDirs | Out-Null
    $previous = $env:RUSTFLAGS
    $env:RUSTFLAGS = '-C target-feature=+crt-static'
    try {
        Push-Location $crateRoot
        try { cargo build --release --target $Triple }
        finally { Pop-Location }
    }
    finally {
        $env:RUSTFLAGS = $previous
    }

    if ($LASTEXITCODE -ne 0) {
        throw @"
The static-CRT build failed (cargo exit $LASTEXITCODE).

If the errors are unresolved symbols from the ONNX Runtime or another C/C++
dependency, that library was built against the DYNAMIC runtime and cannot be
linked into a static one. That is a real possibility here - this crate pulls in
ort and fastembed - and it is not something to work around blindly.

Two ways forward:
  * drop -C target-feature=+crt-static and ship a WiX Burn bundle (.exe) that
    installs the VC++ redistributable before the .msi, or
  * keep the .msi and make the redistributable a documented prerequisite.

Both were on the table when this was chosen; nothing else here has to change.
"@
    }
}

if (-not (Test-Path -LiteralPath $exePath)) {
    throw "$ExeName is not in $releaseDir. Build it first, or drop it there."
}

$exe = Get-Item $exePath
Write-Host "Binary: $($exe.FullName)"
Write-Host "        $([math]::Round($exe.Length / 1MB, 1)) MB, built $($exe.LastWriteTime)"

foreach ($needed in @('patterns.json', 'aidlp-host.json')) {
    if (-not (Test-Path -LiteralPath (Join-Path $crateRoot $needed))) {
        throw "$needed is not next to Cargo.toml - product.wxs packages it from there."
    }
}

# ---------------------------------------------------------------------------
# 2. harvest the loose payload
#
# A static build should leave nothing beside the exe. Should is not the same as
# does: ort and fastembed both ship native libraries, and a DLL that the MSI
# does not carry is an install that fails on a machine without a build tree.
# Whatever is actually there gets packaged.
# ---------------------------------------------------------------------------
$payload = @()
$payload += @(Get-ChildItem -LiteralPath $releaseDir -File -Filter '*.dll')

# Read from models\ beside the exe, whichever detector engine is configured.
$ocrPayload = @('pp-ocrv5_mobile_det.onnx', 'pp-ocrv5_mobile_rec.onnx', 'ppocrv5_dict.txt' | ForEach-Object {
    $file = Join-Path $crateRoot "models\$_"
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing OCR model: $file" }
    Get-Item -LiteralPath $file
})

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

$nerPayload = @()
$miniLm = $null
if ($WithoutNerModels) {
    Write-Warning 'Building WITHOUT the GLiNER and MiniLM models. The bundled aidlp-host.json runs the tiered engine, which now fails closed: prompts an AI policy enforces will be blocked. Set detector.engine to "regex" for a regex-only host.'
}
else {
    $nerDir = Join-Path $crateRoot 'models\gliner'
    $nerModelNames = 'model_uint8.onnx', 'model_quantized.onnx', 'model_int8.onnx', 'model.onnx'
    $nerModel = $nerModelNames | Where-Object {
        Test-Path -LiteralPath (Join-Path $nerDir $_) -PathType Leaf
    } | Select-Object -First 1
    if ($nerModel -and
        (Test-Path -LiteralPath (Join-Path $nerDir 'tokenizer.json') -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $nerDir 'gliner_config.json') -PathType Leaf)) {
        $nerPayload = @(Get-ChildItem -LiteralPath $nerDir -File |
            Where-Object { $_.Name -notin $nerModelNames -or $_.Name -eq $nerModel } |
            Sort-Object Name)
    }
    else {
        Write-Warning "The GLiNER files are missing or incomplete in $nerDir."
        Write-Warning "Download onnx/model_uint8.onnx (U8U8), tokenizer.json and gliner_config.json from https://huggingface.co/onnx-community/gliner_multi_pii-v1/tree/2e0397a7e8a250d76c37122232b3cbde42c8d629."
        throw "The default build ships the NER models. Add them as above, or pass -WithoutNerModels for a build without them."
    }
    $miniLm = Find-MiniLmCache $crateRoot
    if (-not $miniLm) { throw $miniLmMissing }
}

$payloadWxs = Join-Path $objDir 'payload.wxs'
$sb = [System.Text.StringBuilder]::new()
[void]$sb.AppendLine('<?xml version="1.0" encoding="UTF-8"?>')
[void]$sb.AppendLine('<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">')
[void]$sb.AppendLine('  <Fragment>')
[void]$sb.AppendLine('    <ComponentGroup Id="PayloadFiles" Directory="INSTALLFOLDER">')

$i = 0
foreach ($f in ($payload + $ocrPayload + $nerPayload)) {
    $i++
    $directory = if ($nerPayload -contains $f) { 'GlinerModelsDir' }
        elseif ($ocrPayload -contains $f) { 'HostModelsDir' }
        else { 'INSTALLFOLDER' }
    # Deterministic ids so a rebuild does not churn the component table, and
    # safe ones: WiX ids may not contain dots or dashes.
    $id = 'Payload' + $i + '_' + ($f.Name -replace '[^A-Za-z0-9_]', '_')
    if ($id.Length -gt 70) { $id = $id.Substring(0, 70) }
    $src = [System.Security.SecurityElement]::Escape($f.FullName)
    [void]$sb.AppendLine("      <Component Id=`"$id`" Guid=`"*`" Directory=`"$directory`">")
    [void]$sb.AppendLine("        <File Id=`"File_$id`" Source=`"$src`" KeyPath=`"yes`" />")
    [void]$sb.AppendLine('      </Component>')
}

if ($miniLm) {
    # refs\main and snapshots\<revision>, the fastembed cache layout the host
    # reads beside the exe.
    $miniLmEntries = @(@{ Dir = 'MiniLmRefsDir'; Path = $miniLm.Ref }) +
        @($miniLm.Files | ForEach-Object { @{ Dir = 'MiniLmSnapshotDir'; Path = (Join-Path $miniLm.Snapshot $_) } })
    $m = 0
    foreach ($entry in $miniLmEntries) {
        $m++
        $id = 'MiniLm' + $m + '_' + ((Split-Path -Leaf $entry.Path) -replace '[^A-Za-z0-9_]', '_')
        $src = [System.Security.SecurityElement]::Escape($entry.Path)
        [void]$sb.AppendLine("      <Component Id=`"$id`" Guid=`"*`" Directory=`"$($entry.Dir)`">")
        [void]$sb.AppendLine("        <File Id=`"File_$id`" Source=`"$src`" KeyPath=`"yes`" />")
        [void]$sb.AppendLine('      </Component>')
    }
}

[void]$sb.AppendLine('    </ComponentGroup>')
[void]$sb.AppendLine('  </Fragment>')
if ($miniLm) {
    [void]$sb.AppendLine('  <Fragment>')
    [void]$sb.AppendLine('    <DirectoryRef Id="INSTALLFOLDER">')
    [void]$sb.AppendLine('      <Directory Id="FastembedCacheDir" Name=".fastembed_cache">')
    [void]$sb.AppendLine("        <Directory Id=`"MiniLmModelDir`" Name=`"$($miniLm.Name)`">")
    [void]$sb.AppendLine('          <Directory Id="MiniLmRefsDir" Name="refs" />')
    [void]$sb.AppendLine('          <Directory Id="MiniLmSnapshotsDir" Name="snapshots">')
    [void]$sb.AppendLine("            <Directory Id=`"MiniLmSnapshotDir`" Name=`"$($miniLm.Revision)`" />")
    [void]$sb.AppendLine('          </Directory>')
    [void]$sb.AppendLine('        </Directory>')
    [void]$sb.AppendLine('      </Directory>')
    [void]$sb.AppendLine('    </DirectoryRef>')
    [void]$sb.AppendLine('  </Fragment>')
}
[void]$sb.AppendLine('</Wix>')
[System.IO.File]::WriteAllText($payloadWxs, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))

if ($payload.Count -eq 0) {
    Write-Host 'Payload: no DLLs beside the exe - the static link held.'
}
Write-Host "Payload: $($payload.Count + $ocrPayload.Count + $nerPayload.Count) extra file(s)"
foreach ($f in ($payload + $ocrPayload + $nerPayload)) { Write-Host "         $($f.Name)" }

# ---------------------------------------------------------------------------
# 3. the MSI
# ---------------------------------------------------------------------------
if (-not $Wix) {
    $candidates = @(
        "${env:ProgramFiles(x86)}\WiX Toolset v3.14\bin",
        "${env:ProgramFiles(x86)}\WiX Toolset v3.11\bin",
        "$env:WIX\bin"
    )
    $Wix = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath (Join-Path $_ 'candle.exe')) } |
        Select-Object -First 1
}

if (-not $Wix -or -not (Test-Path -LiteralPath (Join-Path $Wix 'candle.exe'))) {
    throw @'
WiX Toolset v3 was not found.

Install it from https://github.com/wixtoolset/wix3/releases (wix311.exe or
later), or pass -Wix with the path to the folder holding candle.exe. The binary
has already been built - only the packaging step is missing.
'@
}

$candle = Join-Path $Wix 'candle.exe'
$light = Join-Path $Wix 'light.exe'
Write-Host "WiX: $Wix"

$msi = Join-Path $outDir "AIDLP-Host-$Version.msi"
$productWxs = Join-Path $here 'product.wxs'

& $candle -nologo -arch x64 `
    "-dVersion=$Version" `
    "-dSourceDir=$releaseDir" `
    "-dDataDir=$crateRoot" `
    -ext WixUtilExtension `
    -out "$objDir\" `
    $productWxs $payloadWxs
if ($LASTEXITCODE -ne 0) { throw "candle failed (exit $LASTEXITCODE)" }

# -b is the base for relative Source paths, which is how product.wxs finds
# host-setup.ps1 sitting next to it.
& $light -nologo `
    -b $here `
    -ext WixUIExtension -ext WixUtilExtension `
    -out $msi `
    "$objDir\product.wixobj" "$objDir\payload.wixobj"
if ($LASTEXITCODE -ne 0) { throw "light failed (exit $LASTEXITCODE)" }

Write-Host ''
$built = Get-Item $msi
Write-Host "Installer: $($built.FullName)"
Write-Host "           $([math]::Round($built.Length / 1MB, 1)) MB"
Write-Host ''
Write-Host 'Install interactively:  double-click it'
Write-Host "Install silently:       msiexec /i `"$($built.Name)`" /qn EXTENSIONID=<id>[,<id>]"
Write-Host "Uninstall:              msiexec /x `"$($built.Name)`" /qn"
