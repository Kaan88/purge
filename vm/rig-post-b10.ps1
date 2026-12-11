[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Checkout,
    [Parameter(Mandatory)] [string] $ProductEngine,
    [Parameter(Mandatory)] [string] $EvidencePath
)
$ErrorActionPreference = 'Stop'
$checkoutRoot = (Resolve-Path -LiteralPath $Checkout).Path
$enginePath = (Resolve-Path -LiteralPath $ProductEngine).Path
$outputPath = [IO.Path]::GetFullPath($EvidencePath)
if (Test-Path -LiteralPath $outputPath) { throw "Evidence exists: $outputPath" }
$null = New-Item -ItemType Directory -Path $outputPath

. (Join-Path $checkoutRoot 'vm\rig-m3.ps1')
. (Join-Path $checkoutRoot 'vm\rig-ui-run.ps1')
if ([IO.File]::ReadAllText($env:VMPWFILE) -match '(?im)^\s*password\s*=') {
    throw 'Expected the original bare VirtualBox password file'
}

# The B10 scorer binds the app runs to an unmodified checkout of the product commit.
# Apply laptop limits outside that checkout's scored rig inputs.
$script:B10VBox = ${function:Invoke-VBox}
$script:B10ReserveStop = $false

function Assert-B10Space {
    foreach ($drive in 'C', 'E') {
        $reserve = if ($drive -eq 'C') { 8GB } else { 5GB }
        $free = (Get-PSDrive -Name $drive).Free
        if ($free -lt $reserve) {
            $script:B10ReserveStop = $true
            throw "${drive}: reached the VM run's free-space reserve ($free bytes remain)"
        }
    }
}

function Invoke-VBox([string[]] $A) {
    if ($A[0] -eq 'startvm' -or ($A[0] -eq 'snapshot' -and $A[2] -eq 'restore')) {
        if ($script:B10ReserveStop) { throw 'B10 stopped at the laptop resource reserve' }
        Assert-B10Space
    }
    if ($A[0] -eq 'startvm') {
        $free = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).FreePhysicalMemory / 1MB
        Write-RigLog ("  laptop RAM before boot: {0:N2} GiB free" -f $free)
        if ($free -lt 6) {
            $script:B10ReserveStop = $true
            throw ("Free laptop RAM {0:N2} GiB is below the boot reserve of 6 GiB" -f $free)
        }
    }
    # Once stopped, guest calls are the stopped run's evidence (Pull-Run's listing and copies, a pack, stat): let them
    # through; restores and boots stay refused above.
    if ($A[0] -eq 'guestcontrol' -and $A -notcontains 'copyfrom' -and -not $script:B10ReserveStop) { Assert-B10Space }
    & $script:B10VBox $A
}

Assert-M3Start
$owned = $false
try {
    if ((Get-VmState) -ne 'poweroff') { throw 'Inbound must be powered off before the campaign' }
    Assert-B10Space
    $owned = $true
    $rows = @(Invoke-M1bMode -Mode m1b-apps -Ids 'vcredist','python' -Nulls 3 -Engine $enginePath -RunPrefix 'post10-' -No3D)
    ConvertTo-Json -InputObject $rows -Depth 5 | Set-Content -LiteralPath (Join-Path $outputPath 'runs.json') -Encoding UTF8
    $passed = $rows.Count -eq 5 -and -not @($rows | Where-Object { -not $_.ok }).Count
} finally {
    try {
        if ($owned -and $script:B10ReserveStop -and (Get-VmState) -in 'running', 'paused', 'stuck') {
            $null = Invoke-VBox @('controlvm', $M3Vm, 'poweroff')
            $null = Wait-VmState @('poweroff', 'aborted') 120
        }
        if ($owned -and -not $script:B10ReserveStop) {
            Stop-UiVm
            $restore = Invoke-VBox @('snapshot', $M3Vm, 'restore', 'rig-base')
            if ($restore.code -ne 0) { throw "Restore rig-base failed: $($restore.out -join ' ')" }
        }
    } finally {
        if ($script:M3Lock) { $script:M3Lock.Dispose() }
    }
}
exit $(if ($passed) { 0 } else { 1 })
