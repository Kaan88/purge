<#
  Purge rig, consent checks 1: the laptop launcher. Runs one check from the worktree this file is in, with the 0.2.1
  release binaries in E:\purge-gate-bins\consent-checks-1 (hashes checked), and writes the evidence under
  E:\purge-evidence\consent-checks-1\<name> and the run's log to <name>.log beside it. Meant to be started as a
  scheduled task registered over ssh (a Limited, Interactive task cannot register one itself):

    cc-launch.ps1 -Run probe|sessiondata|ime-taskdialog|ime-toolkit|ime-attack|dpi-taskdialog|dpi-toolkit [-Name n] [-Extra '...']

  Run names map to the rig: probe and sessiondata -> vm\rig-consent-checks.ps1; ime-<ui> -> rig-m3.ps1 -Mode m3-consent
  -ConsentUi <ui> -ImeLayout ja -ReleaseBroker, scored with -RequireImeLayout; ime-attack -> rig-m3.ps1 -Mode
  m3-consent-ime; dpi-<ui> -> rig-m3.ps1 -Mode m3-consent-dpi.
#>
param(
    [Parameter(Mandatory)] [ValidateSet('probe', 'sessiondata', 'imeprobe', 'imesnap', 'ime-taskdialog', 'ime-toolkit', 'ime-attack', 'dpi-taskdialog', 'dpi-toolkit')] [string] $Run,
    [string] $Name = '',
    [string] $ImeLayout = 'ja',
    [string] $Monitors = '2',
    [string] $Scales = '100,150'
)
$ErrorActionPreference = 'Stop'
if (-not $Name) { $Name = "$Run-$(Get-Date -Format 'yyyyMMdd-HHmmss')" }
$root = 'E:\purge-evidence\consent-checks-1'
$ev = Join-Path $root $Name
New-Item -ItemType Directory -Force $root | Out-Null
$env:VMPWFILE = 'C:\Users\kaank\Downloads\secrets\Inbound-Win11-Test.txt'
$env:TEMP = 'E:\purge-tmp'; $env:TMP = $env:TEMP
$env:RIG_RIGTOOL = 'E:\purge-gate-bins\fix-pc1\rigtool.exe'
$env:RIG_CACHE_DIR = 'C:\Users\kaank\Desktop\uninstall\purge\vm\cache\inst'
$wt = Split-Path -Parent $PSScriptRoot
Set-Location $wt
$bins = 'E:\purge-gate-bins\consent-checks-1'
# The hashes the rig runs against: the 0.2.1 release binaries copied from the PC (SHA256SUMS beside them).
foreach ($l in Get-Content (Join-Path $bins 'SHA256SUMS')) {
    if ($l -match '^([0-9a-f]{64})\s+\*?(.+)$') {
        $h = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $bins $Matches[2])).Hash.ToLower()
        if ($h -ne $Matches[1]) { throw "hash mismatch for $($Matches[2])" }
    }
}
"launch $Run name=$Name wt=$wt head=$(if (Test-Path (Join-Path $wt 'COMMIT.txt')) { (Get-Content (Join-Path $wt 'COMMIT.txt') -Raw).Trim() -replace '\s+', ' ' })" | Out-File "$root\$Name.log" -Encoding utf8
$log = "$root\$Name.log"
switch -Wildcard ($Run) {
    'probe' { & .\vm\rig-consent-checks.ps1 -Check probe -Evidence $ev *>> $log; "rig exit $LASTEXITCODE" | Out-File $log -Append }
    'imesnap' { & .\vm\rig-consent-checks.ps1 -Check imesnap -Evidence $ev *>> $log; "rig exit $LASTEXITCODE" | Out-File $log -Append }
    'imeprobe' { & .\vm\rig-consent-checks.ps1 -Check imeprobe -Evidence $ev *>> $log; "rig exit $LASTEXITCODE" | Out-File $log -Append }
    'sessiondata' { & .\vm\rig-consent-checks.ps1 -Check sessiondata -Evidence $ev *>> $log; "rig exit $LASTEXITCODE" | Out-File $log -Append }
    'ime-taskdialog' { & .\vm\rig-m3.ps1 -Mode m3-consent -ConsentUi taskdialog -ImeLayout $ImeLayout -Base cc-ime-ja -ReleaseBroker -Engine "$bins\purge-engine.exe" -Broker "$bins\purge-broker.exe" -Evidence $ev *>> $log; "rig exit $LASTEXITCODE" | Out-File $log -Append }
    'ime-toolkit' { & .\vm\rig-m3.ps1 -Mode m3-consent -ConsentUi toolkit -ImeLayout $ImeLayout -Base cc-ime-ja -ReleaseBroker -Engine "$bins\purge-engine.exe" -Broker "$bins\purge-broker.exe" -Evidence $ev *>> $log; "rig exit $LASTEXITCODE" | Out-File $log -Append }
    'ime-attack' { & .\vm\rig-m3.ps1 -Mode m3-consent-ime -ImeLayout $ImeLayout -Base cc-ime-ja -ReleaseBroker -Engine "$bins\purge-engine.exe" -Broker "$bins\purge-broker.exe" -Evidence $ev *>> $log; "rig exit $LASTEXITCODE" | Out-File $log -Append }
    'dpi-*' {
        $ui = $Run.Substring(4)
        & .\vm\rig-m3.ps1 -Mode m3-consent-dpi -ConsentUi $ui -MonitorCount ([int]$Monitors) -Scales $Scales -ReleaseBroker -Engine "$bins\purge-engine.exe" -Broker "$bins\purge-broker.exe" -Evidence $ev *>> $log
        "rig exit $LASTEXITCODE" | Out-File $log -Append
    }
}
if ($Run -like 'ime-t*') {
    $ui = $Run.Substring(4)
    $sa = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'vm\truth\m3-sec-score.ps1', '-Mode', 'consent', '-Evidence', $ev, '-ConsentUi', $ui, '-RequireImeLayout')
    & powershell @sa *> "$root\score-$Name.log"
    "score exit $LASTEXITCODE" | Out-File $log -Append
}
"done" | Out-File $log -Append
