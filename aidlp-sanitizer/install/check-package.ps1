<#
  Checks a built or installed native host folder before it goes to a PC.

  Looks for every file the default (tiered) host needs, then starts the exe
  the way Chrome does and asks it two things over the real stdio protocol:
  its config (engine and missing models) and one prompt scan (does the AI
  check actually run). Prints PASS/FAIL per item and exits 1 on any FAIL.

  Usage:
    .\check-package.ps1 -Path ..\dist\AIDLPAssist-native-host-win-x64
    .\check-package.ps1 -Path "$env:LOCALAPPDATA\Programs\AI DLP"   # an installed copy

  Read-only: it writes nothing into the folder (the host may append to its
  own aidlp-host.log, as it does whenever Chrome starts it).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Path,

    [string]$ExeName = 'AIDLPAssist.exe',

    # The first tiered scan loads GLiNER and MiniLM, which takes a few seconds.
    [int]$TimeoutMs = 60000
)

$ErrorActionPreference = 'Stop'
$script:failures = 0

function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { $tag = 'PASS' } else { $tag = 'FAIL'; $script:failures++ }
    if ($Detail) { Write-Host "$tag  $Name - $Detail" } else { Write-Host "$tag  $Name" }
}

function Has([string]$Relative) {
    return (Test-Path -LiteralPath (Join-Path $Path $Relative) -PathType Leaf)
}

if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
    Write-Host "FAIL  folder not found: $Path"
    exit 1
}
$Path = (Resolve-Path -LiteralPath $Path).Path
Write-Host "Checking $Path"
Write-Host ''

# --- files -----------------------------------------------------------------
Check "$ExeName" (Has $ExeName)
$strayDlls = @(Get-ChildItem -LiteralPath $Path -File -Filter '*.dll' -ErrorAction SilentlyContinue)
Check 'no stray DLLs (static CRT)' ($strayDlls.Count -eq 0) $(if ($strayDlls.Count) { 'found: ' + (($strayDlls | ForEach-Object { $_.Name }) -join ', ') } else { '' })
Check 'patterns.json' (Has 'patterns.json')
Check 'aidlp-host.json' (Has 'aidlp-host.json')
foreach ($f in 'pp-ocrv5_mobile_det.onnx', 'pp-ocrv5_mobile_rec.onnx', 'ppocrv5_dict.txt') {
    Check "models\$f (OCR)" (Has "models\$f")
}

$engine = 'tiered'
if (Has 'aidlp-host.json') {
    try {
        $cfg = Get-Content -LiteralPath (Join-Path $Path 'aidlp-host.json') -Raw | ConvertFrom-Json
        if ($cfg.detector -and $cfg.detector.engine) { $engine = [string]$cfg.detector.engine }
        Check 'aidlp-host.json parses' $true "detector.engine = $engine"
    } catch {
        Check 'aidlp-host.json parses' $false $_.Exception.Message
    }
}
if ($env:AIDLP_DETECTOR_ENGINE) {
    Write-Host "INFO  AIDLP_DETECTOR_ENGINE=$($env:AIDLP_DETECTOR_ENGINE) is set in this shell and overrides the file"
}

$needsGliner = $engine -in @('tiered', 'ner')
$needsMiniLm = $engine -eq 'tiered'

if ($needsGliner) {
    $onnx = @('model_uint8.onnx', 'model_int8.onnx', 'model_quantized.onnx', 'model.onnx') |
        Where-Object { Has "models\gliner\$_" } | Select-Object -First 1
    Check 'models\gliner model (Tier 1)' ([bool]$onnx) $(if ($onnx) { $onnx } else { 'no model_uint8.onnx (or another accepted export)' })
    Check 'models\gliner\tokenizer.json' (Has 'models\gliner\tokenizer.json')
    Check 'models\gliner\gliner_config.json' (Has 'models\gliner\gliner_config.json')
}

if ($needsMiniLm) {
    $mini = Join-Path $Path '.fastembed_cache\models--Qdrant--all-MiniLM-L6-v2-onnx'
    $ref = Join-Path $mini 'refs\main'
    $revision = ''
    if (Test-Path -LiteralPath $ref -PathType Leaf) { $revision = (Get-Content -LiteralPath $ref -Raw).Trim() }
    Check 'MiniLM refs\main (Tier 2)' ($revision -match '^[0-9a-fA-F]{40}$') $(if ($revision) { $revision } else { 'missing' })
    if ($revision) {
        foreach ($f in 'model.onnx', 'tokenizer.json', 'config.json', 'special_tokens_map.json', 'tokenizer_config.json') {
            Check "MiniLM snapshot\$f" (Test-Path -LiteralPath (Join-Path $mini "snapshots\$revision\$f") -PathType Leaf)
        }
    }
}

# --- the host itself ---------------------------------------------------------
function Read-Exactly {
    param($Stream, [int]$Count, [int]$WaitMs)
    $buf = New-Object byte[] $Count
    $got = 0
    while ($got -lt $Count) {
        $task = $Stream.ReadAsync($buf, $got, $Count - $got)
        if (-not $task.Wait($WaitMs)) { throw "the host did not answer within $WaitMs ms" }
        if ($task.Result -le 0) { throw 'the host closed the pipe without answering' }
        $got += $task.Result
    }
    return , $buf
}

function Send-Frame($Stdin, [string]$Json) {
    $body = (New-Object System.Text.UTF8Encoding $false).GetBytes($Json)
    $Stdin.Write([BitConverter]::GetBytes([uint32]$body.Length), 0, 4)
    $Stdin.Write($body, 0, $body.Length)
    $Stdin.Flush()
}

function Read-Frame($Stdout, [int]$WaitMs) {
    $len = [BitConverter]::ToUInt32((Read-Exactly -Stream $Stdout -Count 4 -WaitMs $WaitMs), 0)
    if ($len -le 0 -or $len -gt 16777216) { throw "the host sent a nonsense frame length ($len)" }
    $payload = Read-Exactly -Stream $Stdout -Count ([int]$len) -WaitMs $WaitMs
    return ([System.Text.Encoding]::UTF8.GetString($payload) | ConvertFrom-Json)
}

if (Has $ExeName) {
    Write-Host ''
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $Path $ExeName
    $psi.Arguments = '--native-host'
    $psi.WorkingDirectory = $Path
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.CreateNoWindow = $true

    # Same reason as host-setup.ps1: a UTF-8 console encoding would put a BOM
    # ahead of the first frame and corrupt its length prefix.
    $savedInputEncoding = $null
    try {
        $savedInputEncoding = [Console]::InputEncoding
        [Console]::InputEncoding = New-Object System.Text.UTF8Encoding $false
    } catch { $savedInputEncoding = $null }
    try {
        $proc = [System.Diagnostics.Process]::Start($psi)
    } finally {
        if ($savedInputEncoding) { try { [Console]::InputEncoding = $savedInputEncoding } catch {} }
    }

    try {
        $stdin = $proc.StandardInput.BaseStream
        $stdout = $proc.StandardOutput.BaseStream

        Send-Frame $stdin '{"type":"config","id":"pkg-1"}'
        $hello = Read-Frame $stdout 15000
        Check 'host answers config' ($hello.type -eq 'config') "engine $($hello.engine), up to $([math]::Round($hello.maxSizeBytes / 1MB)) MB"
        $missing = @($hello.missingModels | Where-Object { $_ })
        Check 'host finds its models' ($missing.Count -eq 0) $(if ($missing.Count) { 'missing: ' + ($missing -join ', ') } else { '' })
        Check 'host can scan prompts and images' ((@($hello.capabilities) -contains 'scan_text') -and (@($hello.capabilities) -contains 'image_ocr_v1'))

        # One prompt through every tier, with the default AI policy active so
        # the host runs its model tiers (it skips them when no AI policy is
        # on). The values are made up.
        $policies = '[{"id":"pol-tax-id","status":"active","action":"redact","detectors":["PAN"]},' +
            '{"id":"pol-pii-personal","status":"active","action":"replace","detectors":["PersonName","Address","DateOfBirth","OtherPII"]}]'
        Send-Frame $stdin ('{"type":"scan_text","id":"pkg-2","event":"submit","text":"please email Ravi Kumar, PAN ABCPE1234F","policies":' + $policies + '}')
        $scan = Read-Frame $stdout $TimeoutMs
        Check 'prompt scan answers' ($scan.type -eq 'scan_text') $(if ($scan.type -ne 'scan_text') { $scan | ConvertTo-Json -Compress -Depth 5 } else { '' })
        $patterns = @($scan.matches | ForEach-Object { $_.pattern })
        Check 'Tier 0 finds the PAN' ($patterns -contains 'PAN') ($patterns -join ', ')
        if ($hello.engine -in @('tiered', 'ner')) {
            $status = if ($scan.llm) { [string]$scan.llm.status } else { 'none' }
            Check 'AI check runs (status ok)' ($status -eq 'ok') "status $status; anything else means prompts an AI policy enforces are held"
        } else {
            Write-Host "INFO  engine $($hello.engine): no local AI tiers to check"
        }
    } catch {
        Check 'host round trip' $false $_.Exception.Message
    } finally {
        try { $proc.StandardInput.Close() } catch {}
        if (-not $proc.WaitForExit(5000)) { try { $proc.Kill() } catch {} }
    }
}

Write-Host ''
if ($script:failures) {
    Write-Host "$($script:failures) check(s) failed."
    exit 1
}
Write-Host 'Package OK.'
exit 0
