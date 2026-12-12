<#
  Generalised unattended scheduled-task wrapper and preflight for M4/M6 VM runs on the laptop.
  All VirtualBox operations target Inbound-Win11-Test only.

  Preflight (read-only):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-task.ps1 -Preflight

  Register and start a run (from an SSH session on the laptop):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\rig-task.ps1 `
      -RunName ui-m4-run1 `
      -Driver vm\rig-ui-m4.ps1 `
      -DriverArgLine "-Setup C:\purge-build\setup\Purge-Setup-1.0.0.exe -Evidence C:\purge-build\m4m6\ui-m4-run1" `
      -Scorer vm\truth\ui-m4-score.ps1 `
      -ScorerArgLine "-Evidence C:\purge-build\m4m6\ui-m4-run1"
#>
[CmdletBinding()]
param(
    [switch] $Preflight,
    [ValidatePattern('^$|^[a-z0-9-]+$')] [string] $RunName = '',
    [string] $Driver = '',
    [string[]] $DriverArgs = @(),
    [string] $DriverArgLine = '',
    [string] $Scorer = '',
    [string[]] $ScorerArgs = @(),
    [string] $ScorerArgLine = '',
    [string] $EvidenceRoot = 'C:\purge-build\m4m6',
    [string] $Checkout = '',
    [string] $PrincipalTask = 'PurgePost10-downgrade-01',
    [string] $PasswordFile = 'C:\Users\kaank\Downloads\secrets\Inbound-Win11-Test.txt',
    [int] $CReserveGiB = 8,
    [int] $EReserveGiB = 5,
    [int] $RamReserveGiB = 6,
    [int] $MinEGiB = 8,
    [switch] $Require19GiB,
    [int] $TimeoutHours = 10,
    [switch] $Detached
)
$ErrorActionPreference = 'Stop'

$VmName = 'Inbound-Win11-Test'
$ExpectedSnapshots = @('rig-base', 'dirty-base', 'm2-base', 'm3-uac-on', 'purge-022-base')
$CheckoutPath = if ($Checkout) { (Resolve-Path -LiteralPath $Checkout).Path } else { (Resolve-Path -LiteralPath (Split-Path -Parent $PSScriptRoot)).Path }

function Find-VBoxManage {
    $cmd = Get-Command VBoxManage.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $fallback = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
    if (Test-Path -LiteralPath $fallback -PathType Leaf) { return $fallback }
    throw 'VBoxManage.exe not found on PATH or in Program Files'
}

function Format-CmdArg([string]$Arg) {
    if ([string]::IsNullOrEmpty($Arg)) { throw 'Empty launcher argument is not supported' }
    if ($Arg -match '[\r\n"%&|<>^!]') { throw "Unsupported cmd metacharacter in launcher argument: $Arg" }
    if ($Arg.EndsWith('\')) { throw "Trailing backslash in launcher argument is not supported: $Arg" }
    if ($Arg -match '[\s();,=]') { return ('"{0}"' -f $Arg) }
    return $Arg
}

function Split-RigArgLine([string]$Line) {
    if ([string]::IsNullOrWhiteSpace($Line)) { return @() }
    if ($Line -match '[\r\n"%&|<>^!]') { throw "Unsupported cmd metacharacter in argument line: $Line" }
    $tokens = New-Object 'System.Collections.Generic.List[string]'
    $buf = New-Object 'System.Text.StringBuilder'
    $inSingle = $false
    $hasToken = $false
    for ($i = 0; $i -lt $Line.Length; $i++) {
        $ch = $Line[$i]
        if ($inSingle) {
            if ($ch -eq "'") {
                $inSingle = $false
            } else {
                [void]$buf.Append($ch)
            }
        } else {
            if ($ch -eq "'") {
                $inSingle = $true
                $hasToken = $true
            } elseif ([char]::IsWhiteSpace($ch)) {
                if ($hasToken) {
                    [void]$tokens.Add($buf.ToString())
                    [void]$buf.Clear()
                    $hasToken = $false
                }
            } else {
                [void]$buf.Append($ch)
                $hasToken = $true
            }
        }
    }
    if ($inSingle) { throw "Unterminated single quote in argument line: $Line" }
    if ($hasToken) { [void]$tokens.Add($buf.ToString()) }
    return [string[]]$tokens.ToArray()
}

function Resolve-RigArgList([string[]]$List, [string]$Line, [string]$Name) {
    $arr = @($List)
    if ($arr.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($Line)) {
        throw "Specify either -${Name}Args or -${Name}ArgLine, not both"
    }
    if (-not [string]::IsNullOrWhiteSpace($Line)) {
        return [string[]](Split-RigArgLine $Line)
    }
    return [string[]]$arr
}

function Test-RigLauncherPath([string]$PathValue) {
    if (-not $PathValue) { return $true }
    return (-not ($PathValue -match '[\r\n"%&|<>^!]' -or $PathValue.EndsWith('\')))
}

# Launches a launcher .cmd detached from Windows OpenSSH via Win32_Process.Create (never Start-Process,
# whose children die when the OpenSSH session closes). Returns [pscustomobject]@{ pid; command_line }.
function Start-RigDetachedProcess {
    param([Parameter(Mandatory)][string]$LauncherPath)
    if (-not (Test-RigLauncherPath $LauncherPath)) { throw "Unsupported launcher path: $LauncherPath" }
    $cmdLine = 'cmd.exe /d /c ""{0}""' -f $LauncherPath
    $res = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmdLine }
    if ($res.ReturnValue -ne 0 -or [int]$res.ProcessId -le 0) {
        throw ("Win32_Process.Create failed (return={0}) for: {1}" -f $res.ReturnValue, $cmdLine)
    }
    return [pscustomobject]@{
        pid = [int]$res.ProcessId
        command_line = $cmdLine
    }
}

function Invoke-Preflight {
    $ok = $true
    $cFreeGiB = [math]::Round((Get-PSDrive C).Free / 1GB, 2)
    $eFreeGiB = [math]::Round((Get-PSDrive E).Free / 1GB, 2)
    $ramFreeGiB = [math]::Round((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB, 2)

    Write-Host "Preflight: VM=$VmName"
    Write-Host ("  Checkout : {0}" -f $CheckoutPath)
    $underPurgeBuild = $CheckoutPath.StartsWith('C:\purge-build\', [StringComparison]::OrdinalIgnoreCase) -or
                       $CheckoutPath.Equals('C:\purge-build', [StringComparison]::OrdinalIgnoreCase)
    if (-not $underPurgeBuild) {
        Write-Host '  FAIL checkout is not under C:\purge-build (rig.ps1 writes runs only to <checkout>\vm\runs)'
        $ok = $false
    } else {
        Write-Host '  OK   checkout sits under C:\purge-build'
    }

    Write-Host ("  Disk C:  : {0} GiB free (reserve {1} GiB)" -f $cFreeGiB, $CReserveGiB)
    Write-Host ("  Disk E:  : {0} GiB free (floor {1} GiB, reserve {2} GiB)" -f $eFreeGiB, $MinEGiB, $EReserveGiB)
    Write-Host ("  RAM free : {0} GiB free (reserve {1} GiB)" -f $ramFreeGiB, $RamReserveGiB)
    if ($cFreeGiB -lt $CReserveGiB) { Write-Host "  FAIL C: free space below $CReserveGiB GiB"; $ok = $false }
    if ($eFreeGiB -lt $MinEGiB) { Write-Host "  FAIL E: free space below $MinEGiB GiB"; $ok = $false }
    if ($ramFreeGiB -lt $RamReserveGiB) { Write-Host "  FAIL free RAM below $RamReserveGiB GiB"; $ok = $false }

    $vbox = Find-VBoxManage
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & $vbox snapshot $VmName list --machinereadable 2>&1
        $vbCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($vbCode -ne 0) {
        Write-Host ("  FAIL VBoxManage snapshot list failed: {0}" -f ($raw -join ' '))
        $ok = $false
    } else {
        $found = New-Object 'System.Collections.Generic.List[string]'
        foreach ($line in @($raw)) {
            if ("$line" -match '^SnapshotName(?:-\d+)*="([^"]+)"$') {
                [void]$found.Add($Matches[1])
            }
        }
        Write-Host ("  Snapshots ({0}): {1}" -f $found.Count, ($found -join ', '))
        foreach ($snap in $ExpectedSnapshots) {
            if ($found -contains $snap) {
                Write-Host "  OK   snapshot $snap"
            } else {
                Write-Host "  FAIL missing snapshot $snap"
                $ok = $false
            }
        }
    }

    if ($ok) {
        Write-Host 'PREFLIGHT OK'
        return 0
    }
    Write-Host 'PREFLIGHT FAILED'
    return 1
}

if ($MyInvocation.InvocationName -eq '.') { return }

if ($Require19GiB -and $MinEGiB -lt 19) { $MinEGiB = 19 }
if ($CReserveGiB -lt 1 -or $EReserveGiB -lt 1 -or $RamReserveGiB -lt 1) {
    throw 'Reserves (CReserveGiB, EReserveGiB, RamReserveGiB) must be >= 1'
}
if ($TimeoutHours -lt 1 -or $TimeoutHours -gt 10) {
    throw "TimeoutHours ($TimeoutHours) must be between 1 and 10"
}
if ($MinEGiB -lt $EReserveGiB) {
    throw "MinEGiB ($MinEGiB) must be >= EReserveGiB ($EReserveGiB)"
}
if ($EvidenceRoot -notmatch '^[A-Za-z]:\\') {
    throw "EvidenceRoot must be a drive-rooted absolute path: $EvidenceRoot"
}

if ($Preflight) {
    exit (Invoke-Preflight)
}

if (-not $RunName) { throw '-RunName is required' }
if (-not $Driver) { throw '-Driver is required' }
if (-not $env:SSH_CONNECTION) { throw 'Register the laptop task from an SSH session' }

$driverPath = if ([IO.Path]::IsPathRooted($Driver)) {
    (Resolve-Path -LiteralPath $Driver).Path
} else {
    (Resolve-Path -LiteralPath (Join-Path $CheckoutPath $Driver)).Path
}
$scorerPath = ''
if ($Scorer) {
    $scorerPath = if ([IO.Path]::IsPathRooted($Scorer)) {
        (Resolve-Path -LiteralPath $Scorer).Path
    } else {
        (Resolve-Path -LiteralPath (Join-Path $CheckoutPath $Scorer)).Path
    }
}

foreach ($p in $CheckoutPath, $EvidenceRoot, $driverPath, $scorerPath, $PasswordFile) {
    if (-not (Test-RigLauncherPath $p)) { throw "Unsupported launcher path: $p" }
}

$driverArgList = @(Resolve-RigArgList $DriverArgs $DriverArgLine 'Driver')
$scorerArgList = @(Resolve-RigArgList $ScorerArgs $ScorerArgLine 'Scorer')
$driverArgStr = (@($driverArgList) | ForEach-Object { Format-CmdArg $_ }) -join ' '
$scorerArgStr = if ($scorerPath) { (@($scorerArgList) | ForEach-Object { Format-CmdArg $_ }) -join ' ' } else { '' }

if (Get-ScheduledTask -TaskName 'Purge*' -ErrorAction SilentlyContinue | Where-Object State -eq 'Running') {
    throw 'A Purge task is active'
}
if (Get-Process VBoxHeadless, VirtualBoxVM -ErrorAction SilentlyContinue) {
    throw 'A VM is active'
}
if ((Get-PSDrive C).Free -lt ($CReserveGiB * 1GB) -or (Get-PSDrive E).Free -lt ($MinEGiB * 1GB)) {
    throw "Insufficient laptop disk space (need C: >= ${CReserveGiB} GiB, E: >= ${MinEGiB} GiB)"
}
if ((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB -lt $RamReserveGiB) {
    throw "Free laptop RAM is below ${RamReserveGiB} GiB"
}

$task = "PurgeM4M6-$RunName"
$evidence = Join-Path $EvidenceRoot $RunName
$launcher = Join-Path $EvidenceRoot "$RunName.cmd"
foreach ($path in $evidence, "$evidence-console.log", "$evidence-score.log", "$evidence.exit", $launcher) {
    if (Test-Path -LiteralPath $path) { throw "Run path already exists: $path" }
}
if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
    throw "Task already exists: $task"
}

# Look up the principal before writing anything (ScheduledTask mode only) so no launcher is left behind when it is missing.
$principal = $null
if (-not $Detached) {
    $principalTasks = @(Get-ScheduledTask -TaskName $PrincipalTask -ErrorAction Stop)
    if ($principalTasks.Count -ne 1 -or -not $principalTasks[0].Principal) {
        throw "Expected exactly one task with a principal for $PrincipalTask (found $($principalTasks.Count))"
    }
    $principal = $principalTasks[0].Principal
}

if (-not (Test-Path -LiteralPath $PasswordFile -PathType Leaf)) {
    throw "VirtualBox password file not found: $PasswordFile"
}
if ([IO.File]::ReadAllText($PasswordFile) -match '(?im)^\s*password\s*=') {
    throw 'Expected the original bare VirtualBox password file'
}

$null = New-Item -ItemType Directory -Force -Path $EvidenceRoot

$driverCmd = ('powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{0}" {1} >"{2}-console.log" 2>&1' -f $driverPath, $driverArgStr, $evidence).Trim()

$lines = New-Object 'System.Collections.Generic.List[string]'
[void]$lines.Add('@echo off')
[void]$lines.Add(('cd /d "{0}"' -f $CheckoutPath))
[void]$lines.Add(('set "VMPWFILE={0}"' -f $PasswordFile))
[void]$lines.Add(('set "RIG_C_RESERVE_GIB={0}"' -f $CReserveGiB))
[void]$lines.Add(('set "RIG_E_RESERVE_GIB={0}"' -f $EReserveGiB))
[void]$lines.Add(('set "RIG_RAM_RESERVE_GIB={0}"' -f $RamReserveGiB))
[void]$lines.Add($driverCmd)
[void]$lines.Add('set "DRIVER=%ERRORLEVEL%"')
if ($scorerPath) {
    [void]$lines.Add(('powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{0}" {1} >"{2}-score.log" 2>&1' -f $scorerPath, $scorerArgStr, $evidence))
    [void]$lines.Add(('>"{0}.exit" echo driver=%DRIVER% score=%ERRORLEVEL%' -f $evidence))
} else {
    [void]$lines.Add(('>"{0}.exit" echo driver=%DRIVER%' -f $evidence))
}

$lines | Set-Content -LiteralPath $launcher -Encoding ASCII
if ($Detached) {
    try {
        $launched = Start-RigDetachedProcess -LauncherPath $launcher
    } catch {
        Remove-Item -LiteralPath $launcher -Force -ErrorAction SilentlyContinue
        throw
    }
    [pscustomobject]@{ Mode = 'Detached(Win32_Process)'; RunName = $RunName; ProcessId = $launched.pid; Launcher = $launcher }
    exit 0
}
try {
    $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/d /c ""{0}""' -f $launcher)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours $TimeoutHours)
    $null = Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings
} catch {
    Remove-Item -LiteralPath $launcher -Force -ErrorAction SilentlyContinue
    throw
}
Start-ScheduledTask -TaskName $task
Get-ScheduledTask -TaskName $task | Select-Object TaskName, State
