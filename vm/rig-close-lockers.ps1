# Run on DESKTOP-K1F333G over SSH with the verified payload staged below the evidence root.
[CmdletBinding()]
param(
    [string] $Evidence = 'E:\purge-evidence\close-lockers-2',
    [Parameter(Mandatory)] [string] $Run,
    [Parameter(Mandatory)] [string] $Cases
)

$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DESKTOP-K1F333G' -or -not $env:SSH_CONNECTION) {
    throw 'Run this driver over SSH on DESKTOP-K1F333G.'
}
. (Join-Path $PSScriptRoot 'rig.ps1') -VmName 'Inbound-Win11-Test'
$env:VMPWFILE = 'C:\Users\kaank\Downloads\secrets\Inbound-Win11-Test.txt'
$payload = Join-Path $Evidence 'payload'
$runDir = Join-Path $Evidence $Run
New-Item -ItemType Directory -Path $runDir | Out-Null
$script:RigLogFile = Join-Path $runDir 'host.log'
$guest = 'C:\cr\close-lockers'
$guestOut = "$guest\out"
$vm = 'Inbound-Win11-Test'

function Assert-VBox($Result) {
    if ($Result.code -ne 0) { throw ($Result.out -join ' ') }
}

function Invoke-ClosePhase([string]$Phase, [int]$TimeoutSec = 420) {
    Write-RigLog "guest phase $Phase"
    $job = Invoke-GuestJob -Text "& '$guest\close-lockers.ps1' -Case '$Phase'" -Name "close-$Phase" `
        -TimeoutSec $TimeoutSec -LogCopy (Join-Path $runDir "$Phase.log")
    if (-not $job.done -or $job.log -notmatch "(?m)^CLOSE-LOCKERS $Phase completed\s*$") {
        Write-RigLog "phase $Phase did not complete successfully; see $Phase.log"
        return $false
    }
    $shot = Join-Path $runDir "$Phase.png"
    $null = Invoke-VBox @('controlvm', $vm, 'screenshotpng', $shot)
    $true
}

function Copy-CloseEvidence {
    $dest = Join-Path $runDir 'guest'
    if (-not (Test-Path -LiteralPath $dest)) { New-Item -ItemType Directory -Path $dest | Out-Null }
    Assert-VBox (Invoke-Guest @('copyfrom', '--recursive', '--target-directory', "$dest\", $guestOut))
}

if (-not (Test-Path -LiteralPath $env:VMPWFILE -PathType Leaf)) { throw 'Guest password file unavailable.' }
$running = Invoke-VBox @('list', 'runningvms')
Assert-VBox $running
if (($running.out -join '').Trim()) { throw 'A VM is already running.' }
Write-RigLog "E: free bytes $((Get-PSDrive E).Free); no new snapshots"
foreach ($line in Get-Content -LiteralPath (Join-Path $payload 'bin\SHA256SUMS')) {
    if ($line -notmatch '^([a-f0-9]{64})  (Purge.exe|purge-broker.exe|purge-engine.exe|purge-mcp.exe)$') { throw 'Bad SHA256SUMS line.' }
    $want = $Matches[1]; $name = $Matches[2]
    $have = (Get-FileHash -LiteralPath (Join-Path $payload "bin\$name")).Hash.ToLowerInvariant()
    if ($want -ne $have) { throw "Hash mismatch: $name" }
    Write-RigLog "verified $name $have"
}

$phases = $Cases.Split(',')
if (@($phases | Where-Object { $_ -notmatch '^[a-z0-9-]+$' }).Count) { throw 'Invalid case name.' }
try {
    Restore-Base -Snapshot rig-base -No3D -DiagDir (Join-Path $runDir 'boot-diag')
    Assert-VBox (Invoke-Guest @('mkdir', '--parents', $guest))
    $files = @('close-lockers.ps1', 'close-lockers-fixture.cs', 'close-lockers-pidspin.cs', 'm3sec.cs', 'm3rec.cs', 'riglib.ps1') |
        ForEach-Object { Join-Path $PSScriptRoot "guest\$_" }
    $files += @('purge-broker.exe', 'Purge.exe', 'purge-engine.exe', 'purge-mcp.exe', 'kb.zip', 'install.ps1') |
        ForEach-Object { Join-Path $payload "bin\$_" }
    if (@($phases | Where-Object { $_ -in 'cap', 'single-file', 'undo-before', 'undo-stage', 'undo-after', 'acl', 'boot-move' }).Count) {
        $files += Join-Path $payload 'bin\close-lockers-files.exe'
    }
    if ($phases -contains 'msi') { $files += Join-Path $payload 'bin\msi-center.exe' }
    Assert-VBox (Invoke-Guest (@('copyto', '--target-directory', "$guest\") + $files))
    if (-not (Invoke-ClosePhase 'setup')) { throw 'Guest fixture setup failed.' }
    foreach ($phase in $phases) {
        if ($phase -eq 'reboot') {
            $boot = (Invoke-GuestCmd 'powershell.exe -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString(''o'')"').out |
                Where-Object { $_ -match '^\d{4}-\d\d-\d\dT' } | Select-Object -First 1
            if (-not $boot) { throw 'Cannot read guest boot time.' }
            $null = Invoke-GuestJob -Text '& shutdown.exe /r /t 12 /d p:4:1' -Name 'close-reboot' -TimeoutSec 30
            $null = Wait-GuestReboot -BootBefore $boot -TimeoutSec 360
        } else {
            $timeout = if ($phase -eq 'msi') { 660 } elseif ($phase -like 'pid-*') { 900 } else { 420 }
            $null = Invoke-ClosePhase $phase $timeout
        }
    }
} finally {
    try {
        if ((Get-VmState) -eq 'running') {
            try {
                $null = Invoke-ClosePhase 'cleanup' 40
                Copy-CloseEvidence
            } finally {
                Assert-VBox (Invoke-VBox @('controlvm', $vm, 'poweroff'))
                $null = Wait-VmState @('poweroff', 'aborted') 120
                Start-Sleep -Seconds 3
            }
        }
    } finally {
        Assert-VBox (Invoke-VBox @('snapshot', $vm, 'restore', 'rig-base'))
        $state = (Invoke-VBox @('showvminfo', $vm, '--machinereadable')).out |
            Where-Object { $_ -match '^(VMState|CurrentSnapshotName)=' }
        $state | Set-Content -LiteralPath (Join-Path $runDir 'final-vm.txt')
        if ($state -notcontains 'VMState="poweroff"' -or $state -notcontains 'CurrentSnapshotName="rig-base"') {
            throw "Final snapshot state is unexpected: $state"
        }
        Remove-PwTemp
        Write-RigLog "restored rig-base and verified poweroff; E: free bytes $((Get-PSDrive E).Free)"
    }
}
