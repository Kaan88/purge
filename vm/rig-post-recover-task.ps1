[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidatePattern('^[a-z0-9-]+$')] [string] $RunName,
    [Parameter(Mandatory)] [ValidatePattern('^k[0-9]{2}-(?:resume|rollback)(?:,k[0-9]{2}-(?:resume|rollback))*$')] [string] $Rounds,
    [string] $Root = 'C:\purge-build\vm-post-1.0'
)
$ErrorActionPreference = 'Stop'
if (-not $env:SSH_CONNECTION) { throw 'Register the laptop task from an SSH session' }
$rootPath = (Resolve-Path -LiteralPath $Root).Path
if ($rootPath -match '["%]') { throw 'Unsupported launcher path' }
$task = "PurgePost10-$RunName"
$evidence = Join-Path $rootPath "evidence\$RunName"
$launcher = Join-Path $rootPath "$RunName.cmd"
if (Get-ScheduledTask -TaskName 'PurgePost10-*' | Where-Object State -eq 'Running') { throw 'A Purge task is active' }
if (Get-Process VBoxHeadless,VirtualBoxVM -ErrorAction SilentlyContinue) { throw 'A VM is active' }
if ((Get-PSDrive C).Free -lt 8GB -or (Get-PSDrive E).Free -lt 19GB) { throw 'Insufficient laptop disk space for recovery' }
if ((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB -lt 6) { throw 'Free laptop RAM is below 6 GiB' }
foreach ($path in $evidence, "$evidence-console.log", "$evidence-score.log", "$evidence.exit", $launcher) {
    if (Test-Path -LiteralPath $path) { throw "Run path already exists: $path" }
}
if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { throw "Task already exists: $task" }
# The principal the earlier post-1.0 tasks run as, looked up before anything is written: no launcher is left behind
# when it is missing.
$principal = (Get-ScheduledTask -TaskName 'PurgePost10-downgrade-01' -ErrorAction Stop).Principal
if (-not $principal) { throw 'No principal on the task PurgePost10-downgrade-01' }
$passwordFile = 'C:\Users\kaank\Downloads\secrets\Inbound-Win11-Test.txt'
if ([IO.File]::ReadAllText($passwordFile) -match '(?im)^\s*password\s*=') { throw 'Expected the original bare VirtualBox password file' }
$lines = @(
    '@echo off'
    ('cd /d "{0}"' -f $rootPath)
    ('set "VMPWFILE={0}"' -f $passwordFile)
    'set "RIG_C_RESERVE_GIB=8"'
    'set "RIG_E_RESERVE_GIB=5"'
    'set "RIG_RAM_RESERVE_GIB=6"'
    ('powershell.exe -NoProfile -ExecutionPolicy Bypass -File src\vm\rig-m3-recover.ps1 -Mode m3-recover -FreshFixture -Rounds {0} -Evidence "{1}" -Engine "%CD%\assets\d259494a\purge-engine.exe" -Broker "%CD%\assets\d259494a\purge-broker.exe" -UiPublish "%CD%\assets\d259494a\Purge.exe" >"{1}-console.log" 2>&1' -f $Rounds, $evidence)
    'set "DRIVER=%ERRORLEVEL%"'
    ('powershell.exe -NoProfile -ExecutionPolicy Bypass -File src\vm\truth\m3-recover-score.ps1 -Mode recover -Evidence "{0}" >"{0}-score.log" 2>&1' -f $evidence)
    ('>"{0}.exit" echo driver=%DRIVER% score=%ERRORLEVEL%' -f $evidence)
)
$lines | Set-Content -LiteralPath $launcher -Encoding ASCII
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/d /c ""{0}""' -f $launcher)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 10)
$null = Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings
Start-ScheduledTask -TaskName $task
Get-ScheduledTask -TaskName $task | Select-Object TaskName, State
