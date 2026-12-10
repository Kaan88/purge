[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Checkout,
    [Parameter(Mandatory)][string]$ProductEngine,
    [Parameter(Mandatory)][string]$EvidencePath
)
$ErrorActionPreference = 'Stop'
$checkoutRoot = (Resolve-Path -LiteralPath $Checkout).Path
$enginePath = (Resolve-Path -LiteralPath $ProductEngine).Path
$outputPath = [IO.Path]::GetFullPath($EvidencePath)
if (Test-Path -LiteralPath $outputPath) { throw "Evidence exists: $outputPath" }
$null = New-Item -ItemType Directory -Path $outputPath

. (Join-Path $checkoutRoot 'vm\rig-m3.ps1')
. (Join-Path $checkoutRoot 'vm\rig-ui-run.ps1')
if ([IO.File]::ReadAllText($env:VMPWFILE) -match '(?im)^\s*password\s*=') { throw 'Expected the original bare VirtualBox password file' }

Assert-M3Start
$owned = $false
$exitCode = 1
try {
    if ((Get-VmState) -ne 'poweroff') { throw 'Inbound must be powered off before the campaign' }
    if ((Get-PSDrive E).Free -lt 12GB) { throw 'E: has insufficient room for the B10 guest work and reserve' }
    $owned = $true
    $rows = @(Invoke-M1bMode -Mode m1b-apps -Ids 'vcredist','python' -Nulls 3 -Engine $enginePath -RunPrefix 'post10-' -No3D)
    ConvertTo-Json -InputObject $rows -Depth 5 | Set-Content -LiteralPath (Join-Path $outputPath 'runs.json') -Encoding UTF8
    if ($rows.Count -eq 5 -and -not @($rows | Where-Object { -not $_.ok }).Count) { $exitCode = 0 }
} finally {
    try {
        if ($owned) { Stop-UiVm }
    } finally {
        if ($script:M3Lock) { $script:M3Lock.Dispose() }
    }
}
exit $exitCode
