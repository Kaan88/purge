# A loopback-only Ollama-shaped fixture for one real request from the installed UI.
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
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
                    try { $request = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
                    if ($request.model -ne 'purge-rig-fake' -or $request.stream) { throw 'Unexpected request to the rig provider' }
                    $answer = '{"opinions":[],"places":[],"warnings":[],"answer":"Purge VM rig fake provider answered this request."}'
                    $body = @{ message = @{ content = $answer }; done = $true } | ConvertTo-Json -Compress
                    @{ provider = 'Purge VM rig fake provider'; route = $route; model = $request.model; requests = $requests } |
                        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Out 'provider.json') -Encoding UTF8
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
