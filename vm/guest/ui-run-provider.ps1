# A loopback-only Ollama-shaped fixture for real requests from the installed UI.
param(
    [Parameter(Mandatory)][string]$Out,
    [string]$AnswerFile = ''
)
$ErrorActionPreference = 'Stop'
if ($AnswerFile -and -not (Test-Path -LiteralPath $AnswerFile -PathType Leaf)) {
    throw "Scripted answer file not found: $AnswerFile"
}
$listener = New-Object Net.HttpListener
$listener.Prefixes.Add('http://127.0.0.1:11438/')
$listener.Start()
try {
    [IO.File]::WriteAllText((Join-Path $Out 'provider-ready'), "$PID")
    $pending = $listener.GetContextAsync()
    $deadline = (Get-Date).AddMinutes(30)
    $requests = 0
    while ((Get-Date) -lt $deadline) {
        if (-not $pending.Wait(1000)) { continue }
        $ctx = $pending.Result
        try {
            $route = $ctx.Request.Url.AbsolutePath
            switch ("$($ctx.Request.HttpMethod) $route") {
                'GET /api/tags' { $body = '{"models":[{"name":"purge-rig-fake"}]}' }
                'POST /api/chat' {
                    $requests++
                    $reader = New-Object IO.StreamReader($ctx.Request.InputStream)
                    try { $rawReq = $reader.ReadToEnd() } finally { $reader.Dispose() }
                    $request = $rawReq | ConvertFrom-Json
                    if ($request.model -ne 'purge-rig-fake' -or $request.stream) { throw 'Unexpected request to the rig provider' }
                    $answer = if ($AnswerFile) {
                        $tpl = [IO.File]::ReadAllText($AnswerFile, [Text.Encoding]::UTF8).Trim()
                        if ($tpl -match '__SCAN_ID__' -and $rawReq -match '"scan_id"\s*:\s*\\?"([^"\\]+)') {
                            $tpl = $tpl.Replace('__SCAN_ID__', $Matches[1])
                        }
                        $tpl
                    } else {
                        '{"schema":"purge.assist-out/1","flags":[],"answer":"Purge VM rig fake provider answered this request."}'
                    }
                    $body = @{ message = @{ content = $answer }; done = $true } | ConvertTo-Json -Compress
                    $rec = [ordered]@{ provider = 'Purge VM rig fake provider'; route = $route; model = $request.model; requests = $requests }
                    if ($AnswerFile) { $rec.answer_file = $AnswerFile }
                    $rec | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Out 'provider.json') -Encoding UTF8
                }
                default { $ctx.Response.StatusCode = 404; $body = '{}' }
            }
            $bytes = [Text.Encoding]::UTF8.GetBytes($body)
            $ctx.Response.ContentType = 'application/json'
            $ctx.Response.ContentLength64 = $bytes.Length
            $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
        } finally { $ctx.Response.Close() }
        $pending = $listener.GetContextAsync()
    }
} finally { $listener.Close() }
