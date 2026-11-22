<#
.SYNOPSIS
  Keeps the AI-DLP Ollama model warm before a demo and raises an alarm the
  moment Ollama stops answering.

.DESCRIPTION
  The native host (AIDLPAssist.exe) gives the LLM 4 s per text scan. A cold
  gemma3:4b over Tailscale takes ~7.6 s (5 s of that is loading the model),
  so the first scans after an idle spell fall back to regex, and image
  uploads wait on the load. Run this an hour before the demo and leave it
  running.

  Every -ProbeSeconds it:
    * pings /api/version (short timeout)            -> reachability
    * reads /api/ps                                  -> is the model resident?
  Every -WarmSeconds, or at once when the model has been unloaded or
  Ollama has just come back, it sends a real /api/chat with the host's own
  system prompt, so both the model and its prompt-prefix cache stay hot.

  Alerts (red text, beeps, Windows tray balloon, log line):
    DOWN       -FailThreshold probes in a row failed
    RECOVERED  Ollama answers again (prints how long it was down)
    UNLOADED   Ollama is up but the model dropped out of memory
    SLOW       a warm chat took longer than the host's timeoutMs, so live
               text scans would be falling back to regex

  Endpoint, model, prompt and timeout come from aidlp-host.json, so this
  checks exactly what the host will call. Override with -Endpoint / -Model.

.EXAMPLE
  # Keep warm for 3 hours from now (default)
  powershell -ExecutionPolicy Bypass -File tools\ollama-warmup.ps1

.EXAMPLE
  # One check + warm, exit code 0 = ready, 1 = not ready (for a pre-flight)
  powershell -ExecutionPolicy Bypass -File tools\ollama-warmup.ps1 -Once

.EXAMPLE
  # Schedule it to start at 13:00 today and run for 3 hours
  schtasks /Create /TN "AIDLP Ollama warm-up" /SC ONCE /ST 13:00 /TR "powershell -NoExit -ExecutionPolicy Bypass -File C:\path\to\ai-dlp\tools\ollama-warmup.ps1 -DurationMinutes 180"
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,               # default: ..\aidlp-sanitizer\target\release\aidlp-host.json
    [string]$Endpoint,                 # e.g. http://127.0.0.1:11434/api/chat (default: from config)
    [string]$Model,                    # default: from config
    [int]$ProbeSeconds = 5,
    [int]$WarmSeconds = 240,
    [int]$ProbeTimeoutSec = 3,
    [int]$FailThreshold = 2,
    [string]$KeepAlive = '60m',
    [int]$DurationMinutes = 180,
    [string]$LogPath,                  # default: tools\ollama-warmup.log
    [switch]$Once,
    [switch]$Quiet                     # no beeps / tray balloons
)

$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 leaves $PSScriptRoot empty inside param() defaults.
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ConfigPath) { $ConfigPath = Join-Path $here '..\aidlp-sanitizer\target\release\aidlp-host.json' }
if (-not $LogPath)    { $LogPath    = Join-Path $here 'ollama-warmup.log' }

# ---------------------------------------------------------------- config ---
$cfg = $null
if (Test-Path $ConfigPath) {
    try { $cfg = (Get-Content -Raw $ConfigPath | ConvertFrom-Json).llm } catch { $cfg = $null }
}
if (-not $Endpoint) { $Endpoint = if ($cfg -and $cfg.endpoint) { $cfg.endpoint } else { 'http://127.0.0.1:11434/api/chat' } }
if (-not $Model)    { $Model    = if ($cfg -and $cfg.model)    { $cfg.model }    else { 'gemma3:4b' } }
$hostTimeoutMs = if ($cfg -and $cfg.timeoutMs) { [int]$cfg.timeoutMs } else { 4000 }

$base = ($Endpoint -replace '/api/.*$', '').TrimEnd('/')

$systemPrompt = 'Extract personal and sensitive DLP entities from the user''s text. Return only JSON.'
if ($cfg -and $cfg.promptPath) {
    $p = $cfg.promptPath
    if (-not [IO.Path]::IsPathRooted($p)) { $p = Join-Path (Split-Path -Parent (Resolve-Path $ConfigPath)) $p }
    if (Test-Path $p) { $systemPrompt = (Get-Content -Raw -Encoding UTF8 $p) -replace "`r`n", "`n" }
}

# --------------------------------------------------------------- helpers ---
function Write-Log([string]$level, [string]$msg) {
    $line = '{0} {1,-9} {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $level, $msg
    $color = switch ($level) {
        'DOWN'      { 'Red' }    'UNLOADED' { 'Yellow' } 'SLOW' { 'Yellow' }
        'WARN'      { 'Yellow' } 'RECOVERED' { 'Green' } 'READY' { 'Green' }
        default     { 'Gray' }
    }
    Write-Host $line -ForegroundColor $color
    try { Add-Content -Path $LogPath -Value $line -Encoding UTF8 } catch { }
}

$tray = $null
function Send-Alert([string]$title, [string]$text, [bool]$bad) {
    if ($Quiet) { return }
    try {
        if ($bad) { 1..3 | ForEach-Object { [Console]::Beep(1200, 250); Start-Sleep -Milliseconds 120 } }
        else      { [Console]::Beep(800, 200) }
    } catch { }
    try {
        if (-not $script:tray) {
            Add-Type -AssemblyName System.Windows.Forms, System.Drawing
            $script:tray = New-Object System.Windows.Forms.NotifyIcon
            $script:tray.Icon = [System.Drawing.SystemIcons]::Information
            $script:tray.Visible = $true
        }
        $icon = if ($bad) { [System.Windows.Forms.ToolTipIcon]::Error } else { [System.Windows.Forms.ToolTipIcon]::Info }
        $script:tray.ShowBalloonTip(10000, $title, $text, $icon)
    } catch { }
}

function Invoke-Json([string]$method, [string]$url, $body, [int]$timeoutSec) {
    $req = @{ Method = $method; Uri = $url; TimeoutSec = $timeoutSec; UseBasicParsing = $true }
    if ($null -ne $body) {
        # Send UTF-8 bytes: Windows PowerShell would otherwise encode the
        # string body as Latin-1 and Ollama rejects the prompt with a 400.
        $req.Body = [Text.Encoding]::UTF8.GetBytes(($body | ConvertTo-Json -Depth 8 -Compress))
        $req.ContentType = 'application/json; charset=utf-8'
    }
    $r = Invoke-WebRequest @req
    return ($r.Content | ConvertFrom-Json)
}

function Test-Reachable {
    try { $v = Invoke-Json 'GET' "$base/api/version" $null $ProbeTimeoutSec; return @{ ok = $true; version = $v.version } }
    catch { return @{ ok = $false; error = $_.Exception.Message } }
}

function Test-Resident {
    try {
        $ps = Invoke-Json 'GET' "$base/api/ps" $null $ProbeTimeoutSec
        $m = @($ps.models) | Where-Object { $_.name -eq $Model -or $_.model -eq $Model } | Select-Object -First 1
        if ($m) { return @{ ok = $true; resident = $true; expires = $m.expires_at } }
        return @{ ok = $true; resident = $false }
    } catch { return @{ ok = $false; error = $_.Exception.Message } }
}

function Invoke-Warm {
    $body = @{
        model      = $Model
        stream     = $false
        keep_alive = $KeepAlive
        options    = @{ temperature = 0; num_predict = 16 }
        format     = 'json'
        messages   = @(
            @{ role = 'system'; content = $systemPrompt },
            @{ role = 'user';   content = 'Warm-up ping from the demo checklist. Nothing sensitive here.' }
        )
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $r = Invoke-Json 'POST' "$base/api/chat" $body 120
        $loadMs = [int](($r.load_duration) / 1e6)
        return @{ ok = $true; ms = $sw.ElapsedMilliseconds; loadMs = $loadMs }
    } catch {
        return @{ ok = $false; ms = $sw.ElapsedMilliseconds; error = $_.Exception.Message }
    }
}

# ------------------------------------------------------------------ main ---
Write-Log 'INFO' "Ollama $base  model $Model  keep_alive $KeepAlive  host timeout ${hostTimeoutMs}ms"
Write-Log 'INFO' "probe every ${ProbeSeconds}s (timeout ${ProbeTimeoutSec}s, alarm after $FailThreshold misses), warm every ${WarmSeconds}s, log $LogPath"

$stats = @{ probes = 0; misses = 0; outages = 0; warms = 0; slow = 0; maxWarmMs = 0 }
$up = $null                 # unknown until the first probe
$fails = 0
$downSince = $null
$lastWarm = [datetime]::MinValue
$deadline = (Get-Date).AddMinutes($DurationMinutes)

function Do-Warm([string]$why) {
    $w = Invoke-Warm
    $script:lastWarm = Get-Date
    $script:stats.warms++
    if (-not $w.ok) { Write-Log 'WARN' "warm-up ($why) failed after $($w.ms)ms: $($w.error)"; return $false }
    if ($w.ms -gt $script:stats.maxWarmMs) { $script:stats.maxWarmMs = $w.ms }
    $note = if ($w.loadMs -gt 500) { " (model load $($w.loadMs)ms)" } else { '' }
    if ($w.ms -gt $hostTimeoutMs -and $w.loadMs -le 500) {
        $script:stats.slow++
        Write-Log 'SLOW' "warm chat took $($w.ms)ms > host timeout ${hostTimeoutMs}ms - live text scans would fall back to regex"
        Send-Alert 'AI-DLP: Ollama is slow' "Warm chat took $($w.ms) ms (host allows $hostTimeoutMs ms)." $true
    } else {
        Write-Log 'WARM' "warm-up ($why) ok in $($w.ms)ms$note"
    }
    return $true
}

try {
    while ($true) {
        $stats.probes++
        $p = Test-Reachable

        if (-not $p.ok) {
            $stats.misses++
            $fails++
            if ($up -ne $false -and $fails -ge $FailThreshold) {
                $up = $false; $downSince = Get-Date; $stats.outages++
                Write-Log 'DOWN' "Ollama unreachable ($fails misses): $($p.error)"
                Send-Alert 'AI-DLP: Ollama is DOWN' "$base is not answering: $($p.error)" $true
            } elseif ($up -ne $false) {
                Write-Log 'WARN' "probe missed ($fails/$FailThreshold): $($p.error)"
            }
        } else {
            $fails = 0
            if ($up -ne $true) {
                if ($up -eq $false) {
                    $mins = [math]::Round(((Get-Date) - $downSince).TotalSeconds)
                    Write-Log 'RECOVERED' "Ollama answering again after ${mins}s down (v$($p.version))"
                    Send-Alert 'AI-DLP: Ollama is back' "Recovered after $mins s. Re-warming now." $false
                } else {
                    Write-Log 'INFO' "Ollama reachable (v$($p.version))"
                }
                $up = $true
                if (Do-Warm 'start/recovery') {
                    $r = Test-Resident
                    if ($r.resident) { Write-Log 'READY' "$Model resident until $($r.expires)" }
                }
            } else {
                $r = Test-Resident
                if ($r.ok -and -not $r.resident) {
                    Write-Log 'UNLOADED' "$Model is no longer in memory - re-warming"
                    Send-Alert 'AI-DLP: model unloaded' "$Model dropped out of memory; re-warming." $true
                    [void](Do-Warm 'unloaded')
                } elseif (((Get-Date) - $lastWarm).TotalSeconds -ge $WarmSeconds) {
                    [void](Do-Warm 'periodic')
                }
            }
        }

        if ($Once) { break }
        if ((Get-Date) -ge $deadline) { Write-Log 'INFO' "duration of $DurationMinutes min reached"; break }
        Start-Sleep -Seconds $ProbeSeconds
    }
}
finally {
    Write-Log 'INFO' ("summary: probes={0} misses={1} outages={2} warms={3} slow={4} maxWarm={5}ms" -f `
        $stats.probes, $stats.misses, $stats.outages, $stats.warms, $stats.slow, $stats.maxWarmMs)
    if ($tray) { $tray.Dispose() }
}

if ($Once) { if ($up -eq $true) { exit 0 } else { exit 1 } }
