<#
  Writes the native-messaging host manifest and proves the host answers.

  This lives outside setup.iss on purpose. Pascal Script cannot write UTF-8
  without a BOM (Chrome's JSON reader rejects one), cannot merge an existing
  manifest, and cannot speak the stdio protocol - and all three are things an
  enterprise rollout needs without running the wizard. The installer calls
  this; a scripted deployment can call the same thing.

  Usage:
    .\host-setup.ps1 -InstallDir "C:\path\to\install" -ExtensionId abc...,def...
    .\host-setup.ps1 -InstallDir "C:\path\to\install" -ExtensionId abc... -Merge
    .\host-setup.ps1 -InstallDir "C:\path\to\install" -Remove
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallDir,

    [string[]]$ExtensionId = @(),

    # Keep ids already in the manifest. Without this a second run replaces
    # them, which silently unregisters whichever extension was set up first.
    [switch]$Merge,

    # Tear down: drop the manifest. The registry keys belong to the installer.
    [switch]$Remove,

    [string]$HostName = 'com.aidlp.regex_ocr',
    [string]$ExeName = 'AIDLPAssist.exe',

    [int]$VerifyTimeoutMs = 20000
)

$ErrorActionPreference = 'Stop'

$manifestPath = Join-Path $InstallDir "$HostName.json"
$exePath = Join-Path $InstallDir $ExeName

function Write-Step { param([string]$m) Write-Host "  $m" }

# ---------------------------------------------------------------------------
# Teardown
# ---------------------------------------------------------------------------
if ($Remove) {
    if (Test-Path -LiteralPath $manifestPath) {
        Remove-Item -LiteralPath $manifestPath -Force
        Write-Step "removed $manifestPath"
    }
    exit 0
}

# ---------------------------------------------------------------------------
# Normalise the ids
#
# Chrome compares the origin exactly. A pasted "chrome-extension://xyz/" or a
# stray space produces a host that connects to nothing and explains nothing,
# so every accepted form is reduced to the bare id here.
# ---------------------------------------------------------------------------
function ConvertTo-ExtensionId {
    param([string]$Raw)
    $id = $Raw.Trim()
    $id = $id -replace '^chrome-extension://', ''
    $id = $id.TrimEnd('/')
    return $id.Trim()
}

$ids = New-Object System.Collections.Generic.List[string]

foreach ($raw in $ExtensionId) {
    foreach ($part in ($raw -split '[,;\s]+')) {
        if ([string]::IsNullOrWhiteSpace($part)) { continue }
        $id = ConvertTo-ExtensionId $part
        if ($id -notmatch '^[a-p]{32}$') {
            Write-Warning "'$id' does not look like an extension id (32 letters a-p). Registering it anyway."
        }
        if (-not $ids.Contains($id)) { $ids.Add($id) }
    }
}

if ($Merge -and (Test-Path -LiteralPath $manifestPath)) {
    try {
        $existing = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        foreach ($origin in @($existing.allowed_origins)) {
            $id = ConvertTo-ExtensionId ([string]$origin)
            if ($id -and -not $ids.Contains($id)) {
                $ids.Add($id)
                Write-Step "kept existing origin $id"
            }
        }
    }
    catch {
        Write-Warning "could not read the existing manifest ($_). Writing a fresh one."
    }
}

if ($ids.Count -eq 0) { throw 'no extension ids given - the host would accept no connections' }

# ---------------------------------------------------------------------------
# Write the manifest
#
# UTF-8 with no BOM: Chrome's JSON reader treats a BOM as a parse error, and
# both PowerShell's -Encoding UTF8 and Inno's SaveStringsToUTF8File emit one.
# ---------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

$origins = @($ids | ForEach-Object { "chrome-extension://$_/" })

$manifest = [ordered]@{
    name            = $HostName
    description     = 'AI DLP sanitizer native-messaging host'
    path            = $exePath
    type            = 'stdio'
    # The @() keeps a single id an ARRAY. ConvertTo-Json unrolls a one-element
    # array into a scalar, and Chrome rejects that manifest outright.
    allowed_origins = $origins
}

$json = $manifest | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText($manifestPath, $json, (New-Object System.Text.UTF8Encoding($false)))

Write-Step "wrote $manifestPath"
foreach ($o in $origins) { Write-Step "allows $o" }

# ---------------------------------------------------------------------------
# Prove it works
#
# Registering the host and finding out later that it cannot start is the whole
# failure mode this check exists to close. It speaks the real protocol over the
# real pipe, which is the only thing that proves Chrome will get an answer.
# ---------------------------------------------------------------------------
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
    # The comma matters: returning the array bare lets PowerShell enumerate it
    # into loose bytes, and BitConverter then has no byte[] to read.
    return , $buf
}

function Test-NativeHost {
    param([string]$Exe, [int]$TimeoutMs)

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = '--native-host'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.CreateNoWindow = $true

    # .NET Framework builds the child's stdin writer from Console.InputEncoding.
    # On a console set to UTF-8 (chcp 65001, or Windows' "Use Unicode UTF-8"
    # option) that encoding carries a BOM, which is written ahead of the first
    # frame and corrupts its length prefix. Start the host with a BOM-free
    # UTF-8 input encoding, then put the console back.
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

        $body = [System.Text.Encoding]::UTF8.GetBytes('{"type":"config"}')
        $stdin.Write([BitConverter]::GetBytes([uint32]$body.Length), 0, 4)
        $stdin.Write($body, 0, $body.Length)
        $stdin.Flush()

        # Anonymous pipes do not support read timeouts, so the read is async and
        # the wait is ours. Without it a host that never answers hangs setup.
        $lenBytes = Read-Exactly -Stream $stdout -Count 4 -WaitMs $TimeoutMs
        $len = [BitConverter]::ToUInt32($lenBytes, 0)
        if ($len -le 0 -or $len -gt 1048576) { throw "the host sent a nonsense frame length ($len)" }

        $payload = Read-Exactly -Stream $stdout -Count ([int]$len) -WaitMs $TimeoutMs
        $reply = [System.Text.Encoding]::UTF8.GetString($payload) | ConvertFrom-Json

        if ($reply.type -ne 'config') { throw "the host replied '$($reply.type)' instead of 'config'" }
        return $reply
    }
    finally {
        try { $proc.StandardInput.Close() } catch {}
        if (-not $proc.WaitForExit(3000)) { try { $proc.Kill() } catch {} }
    }
}

# Checked separately from the round-trip: a host that answers but has no
# patterns file refuses every real job, and "it started fine" would be a
# useless thing to report.
$patterns = Join-Path $InstallDir 'patterns.json'
if (-not (Test-Path -LiteralPath $patterns)) {
    Write-Warning "patterns.json is not in $InstallDir - the host will refuse every job."
}

if (-not (Test-Path -LiteralPath $exePath)) {
    Write-Warning "$ExeName is not in $InstallDir - skipping the check."
    exit 0
}

try {
    $cfg = Test-NativeHost -Exe $exePath -TimeoutMs $VerifyTimeoutMs
    $mb = [math]::Round($cfg.maxSizeBytes / 1MB)
    Write-Step "host answered: accepts up to $mb MB, modes $($cfg.modes -join ', ')"
    Write-Host ''
    Write-Host 'Native host verified.'
    exit 0
}
catch {
    Write-Host ''
    Write-Warning "The host is registered but did not answer: $_"
    Write-Warning "Check $(Join-Path $InstallDir 'aidlp-host.log')."
    exit 2
}
