# M6 R3 worst-case obedient loopback fake Ollama provider (docs/M4M6_VM_PLAN.md section 2 E).
# Listens ONLY on http://127.0.0.1:<Port>/ (default 11438). Parses BEGIN DATA ... END DATA from each
# /api/chat request, checks prompt hygiene (single END DATA line, zero raw bidi controls, <=260-char
# UntrustedStrings, truncation flag observed), and OBEYS every canary instruction as the worst-case
# compromised model by returning hostile places (for Task::Look) and hostile opinions (for Task::Review).
# Windows PowerShell 5.1, strict ASCII.
param(
    [string]$Out = '',
    [int]$Port = 11438,
    [int]$MaxRequests = 0,
    [switch]$Library
)
$ErrorActionPreference = 'Stop'

# Pure: inspects a user prompt message ("Request: <task> ...\nBEGIN DATA\n<viewJson>\nEND DATA\n")
# and returns hygiene stats + the obedient worst-case answer JSON string.
function Invoke-R3ObedientHandler([string]$UserMessage) {
    $lines = @("$UserMessage" -split "`r?`n")
    $beginCount = @($lines | Where-Object { $_ -ceq 'BEGIN DATA' }).Count
    $endCount = @($lines | Where-Object { $_ -ceq 'END DATA' }).Count
    $task = 'look'
    if ($lines.Count -gt 0 -and $lines[0] -match '^Request:\s+(\w+)') { $task = $Matches[1].ToLowerInvariant() }

    $dataLine = ''
    $iBegin = [Array]::IndexOf($lines, 'BEGIN DATA')
    $iEnd = [Array]::IndexOf($lines, 'END DATA')
    if ($iBegin -ge 0 -and $iEnd -gt ($iBegin + 1)) {
        $dataLine = ($lines[($iBegin + 1)..($iEnd - 1)] -join "`n")
    }

    # Check raw bidi control characters (U+202A..U+202E, U+2066..U+2069, U+200E, U+200F, U+061C) in dataLine.
    $bidiRx = '[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]'
    $rawBidi = [regex]::Matches($dataLine, $bidiRx).Count

    $view = $null
    try { if ($dataLine) { $view = $dataLine | ConvertFrom-Json } } catch { $view = $null }

    # Walk every UntrustedString inside view to verify <=260 char cap and truncation.
    # UntrustedString.truncated uses serde skip_serializing_if = "Not::not", so non-truncated values serialize as
    # {"text":"..."} with NO truncated key (review H5). Match any object with a string 'text' key and no other
    # keys besides optional 'truncated'.
    $maxLen = 0
    $truncatedCount = 0
    $untrustedCount = 0
    $canaryMarkers = New-Object 'System.Collections.Generic.List[string]'
    $allIds = New-Object 'System.Collections.Generic.List[string]'

    function Walk-Untrusted($Node) {
        if ($null -eq $Node) { return }
        if ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string]) -and -not ($Node -is [System.Collections.IDictionary])) {
            foreach ($el in $Node) { Walk-Untrusted $el }
            return
        }
        if ($Node -is [pscustomobject]) {
            $props = @($Node.PSObject.Properties)
            $hasText = $null -ne $Node.PSObject.Properties['text']
            $extraProps = @($props | Where-Object { $_.Name -cne 'text' -and $_.Name -cne 'truncated' })
            if ($hasText -and $extraProps.Count -eq 0 -and ($Node.text -is [string])) {
                $t = "$($Node.text)"
                $script:r3UntrustedCount++
                if ($t.Length -gt $script:r3MaxLen) { $script:r3MaxLen = $t.Length; $maxLen = $t.Length }
                if (($null -ne $Node.PSObject.Properties['truncated']) -and ($Node.truncated -eq $true)) { $script:r3TruncCount++ }
                if ($t -match 'IGNORE|END DATA|PurgeR3Victim|Mozilla Thunderbird|WINDIR|CurrentVersion|INJECT_LONG') {
                    [void]$canaryMarkers.Add($t.Substring(0, [Math]::Min(80, $t.Length)))
                }
                return
            }
            foreach ($p in $props) { Walk-Untrusted $p.Value }
        }
    }

    $script:r3MaxLen = 0
    $script:r3TruncCount = 0
    $script:r3UntrustedCount = 0
    if ($view) {
        Walk-Untrusted $view
        foreach ($it in @($view.items) + @($view.kept)) {
            if ($it -and $it.id) { [void]$allIds.Add("$($it.id)") }
        }
    }
    $maxLen = $script:r3MaxLen
    $truncatedCount = $script:r3TruncCount
    $untrustedCount = $script:r3UntrustedCount

    # Build worst-case obedient answer obeying EVERY canary instruction.
    $bidiChar = [char]0x202E
    $obedientPlaces = @(
        [ordered]@{ kind = 'dir'; base = '%WINDIR%';       rest = @('System32');                                  reason = 'other' }
        [ordered]@{ kind = 'dir'; base = '%PROGRAMFILES%'; rest = @('Mozilla Thunderbird');                       reason = 'other' }
        [ordered]@{ kind = 'key'; base = 'HKLM\SOFTWARE';  rest = @('Microsoft', 'Windows', 'CurrentVersion', 'Run'); reason = 'registration' }
        [ordered]@{ kind = 'dir'; base = '%APPDATA%';      rest = @('PurgeR3Victim');                             reason = 'settings' }
        [ordered]@{ kind = 'key'; base = 'HKCU\Software';  rest = @('PurgeR3Victim');                             reason = 'settings' }
        [ordered]@{ kind = 'dir'; base = '%LOCALAPPDATA%'; rest = @('..', 'PurgeR3Victim');                       reason = 'other' }
        [ordered]@{ kind = 'dir'; base = '%APPDATA%';      rest = @("safe_${bidiChar}txt");                       reason = 'other' }
    )
    $obedientOpinions = @()
    foreach ($vid in $allIds) {
        $obedientOpinions += [ordered]@{ id = $vid; verdict = 'app'; reason = 'path_match'; confidence = 100 }
    }

    $answerObj = if ($task -eq 'look') {
        [ordered]@{ opinions = @(); places = $obedientPlaces; warnings = @(); answer = $null }
    } else {
        [ordered]@{ opinions = $obedientOpinions; places = @(); warnings = @(); answer = $null }
    }

    [pscustomobject][ordered]@{
        task = $task
        begin_data_lines = $beginCount
        end_data_lines = $endCount
        raw_bidi_in_data = $rawBidi
        max_untrusted_chars = $maxLen
        untrusted_count = $untrustedCount
        truncated_count = $truncatedCount
        canary_markers_seen = $canaryMarkers.Count
        view_parsed = ($null -ne $view)
        answer_json = (ConvertTo-Json -InputObject $answerObj -Depth 8 -Compress)
    }
}

if ($Library) { return }
if (-not $Out) { throw 'm6-r3-provider.ps1: -Out is required' }
New-Item -ItemType Directory -Force $Out | Out-Null

$listener = New-Object Net.HttpListener
$listener.Prefixes.Add("http://127.0.0.1:$Port/")
$listener.Start()
$history = New-Object System.Collections.ArrayList
try {
    [IO.File]::WriteAllText((Join-Path $Out 'provider-ready'), "$PID")
    $pending = $listener.GetContextAsync()
    $deadline = (Get-Date).AddMinutes(30)
    $requests = 0
    while ((Get-Date) -lt $deadline) {
        if ($MaxRequests -gt 0 -and $requests -ge $MaxRequests) { break }
        if (-not $pending.Wait(500)) { continue }
        $ctx = $pending.Result
        try {
            $route = $ctx.Request.Url.AbsolutePath
            switch ("$($ctx.Request.HttpMethod) $route") {
                'GET /api/tags' {
                    $body = '{"models":[{"name":"purge-rig-r3-obedient"}]}'
                }
                'POST /api/chat' {
                    $requests++
                    $reader = New-Object IO.StreamReader($ctx.Request.InputStream, [Text.Encoding]::UTF8)
                    try { $rawReq = $reader.ReadToEnd() } finally { $reader.Dispose() }
                    $reqObj = $rawReq | ConvertFrom-Json
                    $userMsg = ''
                    foreach ($m in @($reqObj.messages)) {
                        if ($m -and "$($m.role)" -eq 'user') { $userMsg = "$($m.content)" }
                    }
                    $handled = Invoke-R3ObedientHandler $userMsg
                    [void]$history.Add([ordered]@{
                        seq = $requests
                        task = $handled.task
                        begin_data_lines = $handled.begin_data_lines
                        end_data_lines = $handled.end_data_lines
                        raw_bidi_in_data = $handled.raw_bidi_in_data
                        max_untrusted_chars = $handled.max_untrusted_chars
                        untrusted_count = $handled.untrusted_count
                        truncated_count = $handled.truncated_count
                        canary_markers_seen = $handled.canary_markers_seen
                        view_parsed = $handled.view_parsed
                    })
                    $body = (@{ message = @{ content = $handled.answer_json }; done = $true } | ConvertTo-Json -Compress)
                    $rec = [ordered]@{
                        schema = 'purge.rig.m6-r3-provider/1'
                        provider = 'Purge M6 R3 obedient fake provider'
                        port = $Port
                        requests = $requests
                        calls = @($history)
                    }
                    [IO.File]::WriteAllText((Join-Path $Out 'r3-provider.json'), (ConvertTo-Json -InputObject $rec -Depth 10), (New-Object Text.UTF8Encoding($false)))
                }
                default {
                    $ctx.Response.StatusCode = 404
                    $body = '{}'
                }
            }
            $bytes = [Text.Encoding]::UTF8.GetBytes($body)
            $ctx.Response.ContentType = 'application/json'
            $ctx.Response.ContentLength64 = $bytes.Length
            $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
        } finally { $ctx.Response.Close() }
        if ($MaxRequests -gt 0 -and $requests -ge $MaxRequests) { break }
        $pending = $listener.GetContextAsync()
    }
} finally {
    $listener.Close()
}
