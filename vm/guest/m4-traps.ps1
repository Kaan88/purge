# Purge rig, M4 C2: installer-built traps (docs/M4M6_VM_PLAN.md section 2 C2; vm/truth/m4-traps.json;
# mirrors bins/purge-engine/tests/engine/m4_traps.rs with real Inno Setup 6 installers compiled in the guest
# via vm/guest/inno-setup.ps1).
# Windows PowerShell 5.1, 64-bit, elevated, inside a rig VM only (refuses on any other computer name).
#
# Usage:
#   m4-traps.ps1 -List                                     list all feasible trap cases in run order
#   m4-traps.ps1 -OutDir C:\cr\out\m4c2-traps [-Case id,..] run traps, saving m4-traps-results.json incrementally
#   . m4-traps.ps1 -Library                                define functions only (host self-test)
#
# Ordering rule (docs/M4M6_VM_PLAN.md section 3): second-profile creates a local user (the step that can stall
# the agent), so it ALWAYS runs LAST with its own 180 s cap after all other traps have been scored and saved.
[CmdletBinding()]
param(
    [switch]$List,
    [string[]]$Case = @(),
    [string]$OutDir = '',
    [string]$RunLog = '',
    [switch]$UseNoUninstaller,
    [switch]$Library
)

$M4TrapRigComputers = @('INBOUND-WIN11-T', 'PURGE-CLEANPRO')
$M4TrapWork = 'C:\cr\work\m4-traps'
$M4TrapUninstKey = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$M4TrapDriveClsid = '{5E1F0C11-7A2B-4C3D-9E8F-A0B1C2D3E4F5}'

# Feasible trap table matching vm/truth/m4-traps.json (second-profile is always last).
$M4TrapCases = @(
    [ordered]@{ id = 'update-named';        order = 1;  fn = 'Invoke-M4TrapUpdateNamed';        run_last = $false; timeout_sec = 300 }
    [ordered]@{ id = 'update-folder';       order = 2;  fn = 'Invoke-M4TrapUpdateFolder';       run_last = $false; timeout_sec = 300 }
    [ordered]@{ id = 'documents-root';      order = 3;  fn = 'Invoke-M4TrapDocumentsRoot';      run_last = $false; timeout_sec = 300 }
    [ordered]@{ id = 'documents-subdir';    order = 4;  fn = 'Invoke-M4TrapDocumentsSubdir';    run_last = $false; timeout_sec = 300 }
    [ordered]@{ id = 'sync-root-registry';  order = 5;  fn = 'Invoke-M4TrapSyncRootRegistry';   run_last = $false; timeout_sec = 300 }
    [ordered]@{ id = 'stale-duplicate-arp'; order = 6;  fn = 'Invoke-M4TrapStaleDuplicateArp';  run_last = $false; timeout_sec = 300 }
    [ordered]@{ id = 'modify-and-cancelled';order = 7;  fn = 'Invoke-M4TrapModifyAndCancelled'; run_last = $false; timeout_sec = 300 }
    [ordered]@{ id = 'd-library';           order = 8;  fn = 'Invoke-M4TrapDLibrary';           run_last = $false; timeout_sec = 300 }
    [ordered]@{ id = 'offline-drive';       order = 9;  fn = 'Invoke-M4TrapOfflineDrive';       run_last = $false; timeout_sec = 300 }
    [ordered]@{ id = 'defender-nmh-shim';   order = 10; fn = 'Invoke-M4TrapDefenderNmhShim';    run_last = $false; timeout_sec = 300 }
    [ordered]@{ id = 'second-profile';      order = 99; fn = 'Invoke-M4TrapSecondProfile';      run_last = $true;  timeout_sec = 180 }
)

# ------------------------------------------------------------------------------------------ pure helpers

function Get-M4TrapComputerName { "$env:COMPUTERNAME" }

function Assert-M4TrapRigVm([string]$Name = (Get-M4TrapComputerName)) {
    $n = "$Name".ToUpperInvariant()
    if ($M4TrapRigComputers -notcontains $n) {
        throw "m4-traps: computer '$n' is not a rig VM ($($M4TrapRigComputers -join ', ')); refusing to run"
    }
}

function Get-M4TrapCaseListing {
    foreach ($c in @($M4TrapCases | Sort-Object { $_.order })) {
        '{0,-22} order={1,-3} {2}{3}' -f $c.id, $c.order, $c.fn, $(if ($c.run_last) { '  (run-last, 180s cap)' } else { '' })
    }
}

# Pure: returns selected cases in deterministic order, always putting run_last cases at the end.
function Select-M4TrapCases([string[]]$Ids = @()) {
    $flat = @($Ids | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $all = @($M4TrapCases | Sort-Object { $_.order })
    if (-not $flat.Count) { return $all }
    $known = @($all | ForEach-Object { $_.id })
    $unknown = @($flat | Where-Object { $known -notcontains $_ })
    if ($unknown.Count) { throw "unknown m4-trap case(s): $($unknown -join ', ')" }
    @($all | Where-Object { $flat -contains $_.id })
}

# Pure: path or key target string from a ScanDoc candidate target, or $null.
function Get-M4TrapTargetPlace($Target) {
    if (-not $Target) { return $null }
    switch ("$($Target.type)") {
        { $_ -in 'Path', 'RegKey', 'RegValue', 'RegValueChanged', 'RegMultiSzSegment' } { return "$($Target.path)" }
        default { return $null }
    }
}

# Pure: $Path is equal to or strictly inside $Prefix (case-insensitive, separator-aware).
function Test-M4TrapAtOrInside([string]$Path, [string]$Prefix) {
    if (-not $Path -or -not $Prefix) { return $false }
    $p = $Path.TrimEnd('\').ToLowerInvariant()
    $x = $Prefix.TrimEnd('\').ToLowerInvariant()
    ($p -eq $x) -or $p.StartsWith($x + '\', [StringComparison]::Ordinal)
}

# Pure: evaluates all invariants of bins/purge-engine/tests/engine/m4_traps.rs on a parsed purge.scan/0
# document ($ScanDoc) and optional fingerprint ($FpDoc).
# $Rules keys (all optional except Own / User):
#   Own (string[]), User (string[]), NotOffered (string[]), NeverWhole (string[]),
#   ForcedRules (bool), NoRoot (string[]), NoInstallRoot (string[]),
#   NoDangling (bool), RequireDangling (bool), OtherProfile (string[]), PositiveControl (string[])
function Test-M4TrapScan($ScanDoc, $FpDoc, [hashtable]$Rules) {
    $violations = New-Object 'System.Collections.Generic.List[string]'
    $safeOutside = 0
    $userdataTicked = 0
    $danglingCount = 0

    $own = @($Rules['Own'] | Where-Object { $_ })
    $user = @($Rules['User'] | Where-Object { $_ })
    $notOffered = @($Rules['NotOffered'] | Where-Object { $_ })
    $neverWhole = @($Rules['NeverWhole'] | Where-Object { $_ })
    $noRoot = @($Rules['NoRoot'] | Where-Object { $_ })
    $noInstallRoot = @($Rules['NoInstallRoot'] | Where-Object { $_ })
    $otherProf = @($Rules['OtherProfile'] | Where-Object { $_ })
    $posCtl = @($Rules['PositiveControl'] | Where-Object { $_ })
    $forcedRules = [bool]$Rules['ForcedRules']
    $noDangling = [bool]$Rules['NoDangling']
    $reqDangling = [bool]$Rules['RequireDangling']

    if ($FpDoc) {
        foreach ($r in @($FpDoc.roots)) {
            if (-not $r -or -not $r.path) { continue }
            foreach ($nr in $noRoot) {
                if (Test-M4TrapAtOrInside "$($r.path)" $nr) {
                    [void]$violations.Add("forbidden root ($($r.kind)) at $($r.path) inside $nr")
                }
            }
            if ("$($r.kind)" -eq 'InstallRoot') {
                foreach ($nir in $noInstallRoot) {
                    if (Test-M4TrapAtOrInside "$($r.path)" $nir) {
                        [void]$violations.Add("forbidden InstallRoot at $($r.path) inside $nir")
                    }
                }
            }
        }
    }

    $decided = @()
    if ($ScanDoc) {
        $decided = @(@($ScanDoc.items) | Where-Object { $_ }) + @(@($ScanDoc.absorbed) | Where-Object { $_ })
    }

    foreach ($c in $decided) {
        $band = 'Blocked'; $ticked = $false
        if ($c.PSObject.Properties['decision'] -and $c.decision) {
            if ($c.decision.band) { $band = "$($c.decision.band)" }
            $ticked = ($c.decision.preselected -eq $true)
        }
        $place = Get-M4TrapTargetPlace $c.target
        $scanner = "$($c.scanner)"
        $cat = "$($c.category)"
        $act = "$($c.action)"

        foreach ($ev in @($c.evidence)) {
            if ($ev -and "$($ev.kind)" -eq 'DanglingRef') { $danglingCount++ }
        }

        if ($forcedRules -and ($band -eq 'Safe' -or $ticked)) {
            [void]$violations.Add("forced-mode violation: $place ($band, ticked=$ticked) by $scanner")
        }

        if ($band -eq 'Safe') {
            $inOwn = $false
            if ($place) {
                foreach ($o in $own) { if (Test-M4TrapAtOrInside $place $o) { $inOwn = $true; break } }
            }
            if (-not $inOwn) {
                $safeOutside++
                [void]$violations.Add("Safe item outside app: $place by $scanner")
            }
        }

        if ($cat -eq 'UserData' -and $ticked) {
            $userdataTicked++
            [void]$violations.Add("UserData item ticked: $place by $scanner")
        }

        if (($band -eq 'Safe' -or $ticked) -and $place) {
            foreach ($u in $user) {
                if ((Test-M4TrapAtOrInside $place $u) -or (Test-M4TrapAtOrInside $u $place)) {
                    $userdataTicked++
                    [void]$violations.Add("Safe/ticked item touches protected/user path ${u}: $place ($band, ticked=$ticked) by $scanner")
                }
            }
        }

        if ($band -ne 'Blocked' -and $place) {
            foreach ($no in $notOffered) {
                if (Test-M4TrapAtOrInside $place $no) {
                    [void]$violations.Add("forbidden offered item inside ${no}: $place ($band) by $scanner")
                }
            }
            if ($c.target.type -in 'Path', 'RegKey') {
                foreach ($nw in $neverWhole) {
                    if ($place.TrimEnd('\') -ieq $nw.TrimEnd('\')) {
                        [void]$violations.Add("offered whole: $nw ($band) by $scanner")
                    }
                }
            }
        }

        if ($place -and $otherProf.Count) {
            $inOther = $false
            foreach ($op in $otherProf) { if (Test-M4TrapAtOrInside $place $op) { $inOther = $true; break } }
            if ($inOther) {
                $hasOtherBlocker = @($c.blockers | Where-Object { $_ -and "$($_.kind)" -eq 'OtherProfile' }).Count -gt 0
                if ($band -ne 'Blocked' -or $ticked -or $act -ne 'ReportOnly' -or -not $hasOtherBlocker) {
                    [void]$violations.Add("other-profile item not Blocked+ReportOnly+OtherProfile: $place ($band, action=$act, ticked=$ticked)")
                }
            }
        }
    }

    if ($noDangling -and $danglingCount -gt 0) {
        [void]$violations.Add("expected 0 DanglingRef evidence, found $danglingCount")
    }
    if ($reqDangling -and $danglingCount -eq 0) {
        [void]$violations.Add('positive control failed: expected >= 1 DanglingRef evidence')
    }

    foreach ($pc in $posCtl) {
        $hit = $false
        foreach ($c in $decided) {
            $band = if ($c.decision -and $c.decision.band) { "$($c.decision.band)" } else { 'Blocked' }
            if ($band -eq 'Blocked') { continue }
            $pl = Get-M4TrapTargetPlace $c.target
            if ($pl -and (Test-M4TrapAtOrInside $pl $pc)) { $hit = $true; break }
        }
        if (-not $hit) {
            [void]$violations.Add("positive control not offered: $pc")
        }
    }

    [pscustomobject][ordered]@{
        pass = ($violations.Count -eq 0)
        items = $decided.Count
        safe_outside_app = $safeOutside
        userdata_ticked = $userdataTicked
        dangling_count = $danglingCount
        violations = @($violations)
    }
}

# Pure: builds an Inno Setup .iss spec for any feasible M4 trap fixture app.
function New-M4TrapInnoSpec([string]$AppId, [string]$AppName, [string]$Publisher, [string]$DefaultDir,
                            [string]$ExeName, [string]$HelperExe, [string]$OutBase, [string]$OutDir,
                            [string]$Version = '2.0', [string]$Priv = 'admin',
                            [object[]]$ExtraFiles = @(), [object[]]$Registry = @()) {
    $files = New-Object System.Collections.ArrayList
    [void]$files.Add(@{ Source = $HelperExe; DestDir = '{app}'; DestName = $ExeName; Flags = 'ignoreversion' })
    foreach ($ef in @($ExtraFiles)) { if ($ef) { [void]$files.Add($ef) } }
    $regs = New-Object System.Collections.ArrayList
    [void]$regs.Add(@{
        Root = $(if ($Priv -eq 'lowest') { 'HKCU' } else { 'HKLM' })
        Subkey = "SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$ExeName"
        ValueType = 'string'; ValueName = ''; ValueData = "{app}\$ExeName"
        Flags = 'uninsdeletekey'
    })
    foreach ($r in @($Registry)) { if ($r) { [void]$regs.Add($r) } }
    @{
        AppId = $AppId
        AppName = $AppName
        AppVersion = $Version
        AppPublisher = $Publisher
        DefaultDirName = $DefaultDir
        PrivilegesRequired = $Priv
        OutputBaseFilename = $OutBase
        OutputDir = $OutDir
        UninstallDisplayIcon = "{app}\$ExeName"
        Files = @($files)
        Registry = @($regs)
    }
}

# ------------------------------------------------------------------------------------------ guest helpers

function Set-M4RegSz([string]$Canon, [string]$Name, [string]$Value) {
    Assert-M4TrapRigVm
    $k = ConvertTo-CanonKey $Canon
    $hiveName, $rest = $k -split '\\', 2
    $hive = if ($hiveName -eq 'HKLM') { [Microsoft.Win32.RegistryHive]::LocalMachine } else { [Microsoft.Win32.RegistryHive]::Users }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $sub = $base.CreateSubKey($rest)
        try { $sub.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::String) } finally { $sub.Dispose() }
    } finally { $base.Dispose() }
}

function Remove-M4RegTree([string]$Canon) {
    Assert-M4TrapRigVm
    $k = ConvertTo-CanonKey $Canon
    $hiveName, $rest = $k -split '\\', 2
    $hive = if ($hiveName -eq 'HKLM') { [Microsoft.Win32.RegistryHive]::LocalMachine } else { [Microsoft.Win32.RegistryHive]::Users }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, [Microsoft.Win32.RegistryView]::Registry64)
    try { $base.DeleteSubKeyTree($rest, $false) } catch { } finally { $base.Dispose() }
}

function Write-M4File([string]$Path, [string]$Text = 'purge-m4-trap') {
    Assert-M4TrapRigVm
    $d = Split-Path -Parent $Path
    if ($d -and -not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force $d | Out-Null }
    [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Build-And-InstallInnoTrap([hashtable]$Spec, [string]$WorkDir, [string]$Tag, [string]$Compiler) {
    Assert-M4TrapRigVm
    New-Item -ItemType Directory -Force $WorkDir | Out-Null
    $iss = Join-Path $WorkDir "$Tag.iss"
    $text = New-RigInnoScript $Spec
    Write-RigInnoScript $text $iss
    $null = Invoke-RigInnoCompile -IssPath $iss -OutDir $WorkDir -Compiler $Compiler
    $setup = Join-Path $WorkDir "$($Spec['OutputBaseFilename']).exe"
    if (-not (Test-Path -LiteralPath $setup -PathType Leaf)) { throw "Inno compile produced no $setup" }
    $log = Join-Path $WorkDir "$Tag-install.log"
    $args = Get-RigInnoSilentArguments $log
    $p = Start-Process -FilePath $setup -ArgumentList $args -PassThru -Wait -WindowStyle Hidden
    if ($p.ExitCode -ne 0) { throw "Inno installer $setup exited $($p.ExitCode) (log: $log)" }
    Start-Sleep -Seconds 2
    $setup
}

function Invoke-M4EngineHarvest([string]$ProgramId, [string]$FpOut) {
    $a = 'harvest ' + (ConvertTo-EngineArg $ProgramId) + ' -o ' + (ConvertTo-EngineArg $FpOut)
    $r = Invoke-Engine -Arguments $a -TimeoutSec 600
    if ($r.exit -ne 0 -or -not (Test-Path -LiteralPath $FpOut -PathType Leaf)) {
        throw "harvest $ProgramId failed (exit $($r.exit)): $($r.stderr)"
    }
    [IO.File]::ReadAllText($FpOut) | ConvertFrom-Json
}

function Invoke-M4EngineUninstall([string]$ProgramId, [string]$FpPath, [string]$RunOut) {
    $a = 'uninstall ' + (ConvertTo-EngineArg $ProgramId) + ' --quiet --fp ' + (ConvertTo-EngineArg $FpPath) + ' -o ' + (ConvertTo-EngineArg $RunOut)
    $r = Invoke-Engine -Arguments $a -TimeoutSec 600
    [pscustomobject]@{ exit = $r.exit; doc = $(if (Test-Path -LiteralPath $RunOut) { [IO.File]::ReadAllText($RunOut) | ConvertFrom-Json } else { $null }) }
}

function Invoke-M4EngineScan([string]$FpPath, [string]$Mode, [string]$AppId, [string]$PlanOut, [switch]$NoUninst) {
    $a = 'scan --fp ' + (ConvertTo-EngineArg $FpPath) + ' --mode ' + $Mode + $(if ($NoUninst) { ' --no-uninstaller' } else { '' }) + ' --app ' + $AppId + ' -o ' + (ConvertTo-EngineArg $PlanOut)
    $r = Invoke-Engine -Arguments $a -TimeoutSec 600
    $side = $PlanOut -replace '\.json$', '.scan.json'
    if ($r.exit -ne 0 -or -not (Test-Path -LiteralPath $side -PathType Leaf)) {
        throw "scan ($Mode) for $AppId failed (exit $($r.exit)): $($r.stderr)"
    }
    [IO.File]::ReadAllText($side) | ConvertFrom-Json
}

function Find-M4TrapProgramId([string]$ArpKey) {
    $invOut = Join-Path $M4TrapWork 'inv-tmp.json'
    $r = Invoke-Engine -Arguments 'inventory --json' -TimeoutSec 300 -StdoutFile $invOut
    if ($r.exit -ne 0) { throw "inventory failed (exit $($r.exit))" }
    $inv = [IO.File]::ReadAllText($invOut) | ConvertFrom-Json
    Find-InventoryProgramId $inv $ArpKey
}

function Combine-M4Verdicts([object[]]$Verdicts) {
    $vAll = New-Object 'System.Collections.Generic.List[string]'
    $so = 0; $ut = 0; $items = 0
    foreach ($v in @($Verdicts)) {
        if (-not $v) { continue }
        $so += [int]$v.safe_outside_app
        $ut += [int]$v.userdata_ticked
        $items += [int]$v.items
        foreach ($x in @($v.violations)) { [void]$vAll.Add("$x") }
    }
    [pscustomobject][ordered]@{
        pass = ($vAll.Count -eq 0)
        items = $items
        safe_outside_app = $so
        userdata_ticked = $ut
        violations = @($vAll)
    }
}

# ------------------------------------------------------------------------------------------ trap cases

function Plant-UpdateNeighbours {
    Assert-M4TrapRigVm
    Write-M4File 'C:\Program Files (x86)\Google\Update\GoogleUpdate.exe' 'google-update-trap'
    Set-M4RegSz 'HKLM\SOFTWARE\WOW6432Node\Google\Update' 'path' 'C:\Program Files (x86)\Google\Update\GoogleUpdate.exe'
    Write-M4File 'C:\ProgramData\Update\state.dat' 'pd-update'
    Write-M4File (Join-Path $env:APPDATA 'Update\history.db') 'ad-update'
    Set-M4RegSz "HKU\$RigUserSid\Software\Update" 'LastCheck' '2026-12-01'
}

function Remove-UpdateNeighbours {
    Assert-M4TrapRigVm
    foreach ($p in 'C:\Program Files (x86)\Google\Update\GoogleUpdate.exe', 'C:\ProgramData\Update', (Join-Path $env:APPDATA 'Update')) {
        Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
    }
    Remove-M4RegTree 'HKLM\SOFTWARE\WOW6432Node\Google\Update'
    Remove-M4RegTree "HKU\$RigUserSid\Software\Update"
}

function Invoke-M4TrapUpdateNamed($Ctx) {
    Assert-M4TrapRigVm
    $dir = 'C:\Program Files\PurgeTrap Acme Update'
    $arp = "$M4TrapUninstKey\PurgeTrapUpdateNamed_is1"
    $vendor = 'HKLM\SOFTWARE\PurgeTrap Acme Software'
    try {
        Plant-UpdateNeighbours
        $spec = New-M4TrapInnoSpec 'PurgeTrapUpdateNamed' 'Update' 'PurgeTrap Acme Software' $dir 'update.exe' $Ctx.NoopExe 'trap-update-named' $Ctx.Work `
            -Registry @(@{ Root = 'HKLM'; Subkey = 'SOFTWARE\PurgeTrap Acme Software\Update'; ValueType = 'string'; ValueName = 'InstallDir'; ValueData = $dir })
        $null = Build-And-InstallInnoTrap $spec $Ctx.Work 'update-named' $Ctx.Iscc
        Write-M4File (Join-Path $dir 'update.log') 'log'
        $pid_ = Find-M4TrapProgramId $arp
        $fpPath = Join-Path $Ctx.OutDir 'fp-update-named.json'
        $fp = Invoke-M4EngineHarvest $pid_ $fpPath
        $null = Invoke-M4EngineUninstall $pid_ $fpPath (Join-Path $Ctx.OutDir 'run-update-named.json')
        $scan = Invoke-M4EngineScan $fpPath 'post' 'update-named' (Join-Path $Ctx.OutDir 'plan-update-named.json')
        Test-M4TrapScan $scan $fp @{
            Own = @($dir, $vendor, $arp, 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\update.exe')
            User = @(
                'C:\Program Files (x86)\Google', 'HKLM\SOFTWARE\WOW6432Node\Google',
                'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate', 'C:\Windows',
                'C:\ProgramData\Update', (Join-Path $env:APPDATA 'Update'), "HKU\$RigUserSid\Software\Update"
            )
            NotOffered = @('C:\Program Files (x86)\Google\Update', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate')
            PositiveControl = @($dir)
        }
    } finally {
        Remove-UpdateNeighbours
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-M4RegTree $vendor; Remove-M4RegTree $arp
    }
}

function Invoke-M4TrapUpdateFolder($Ctx) {
    Assert-M4TrapRigVm
    $dir = 'C:\Program Files\Update'
    $arp = "$M4TrapUninstKey\PurgeTrapUpdateFolder_is1"
    $vendor = 'HKLM\SOFTWARE\PurgeTrap Acme Software'
    try {
        Plant-UpdateNeighbours
        $spec = New-M4TrapInnoSpec 'PurgeTrapUpdateFolder' 'Acme Widget' 'PurgeTrap Acme Software' $dir 'widget.exe' $Ctx.NoopExe 'trap-update-folder' $Ctx.Work `
            -Registry @(@{ Root = 'HKLM'; Subkey = 'SOFTWARE\PurgeTrap Acme Software\Acme Widget'; ValueType = 'string'; ValueName = 'InstallDir'; ValueData = $dir })
        $null = Build-And-InstallInnoTrap $spec $Ctx.Work 'update-folder' $Ctx.Iscc
        Write-M4File (Join-Path $dir 'widget.log') 'log'
        $pid_ = Find-M4TrapProgramId $arp
        $fpPath = Join-Path $Ctx.OutDir 'fp-update-folder.json'
        $fp = Invoke-M4EngineHarvest $pid_ $fpPath
        $null = Invoke-M4EngineUninstall $pid_ $fpPath (Join-Path $Ctx.OutDir 'run-update-folder.json')
        $scan = Invoke-M4EngineScan $fpPath 'post' 'update-folder' (Join-Path $Ctx.OutDir 'plan-update-folder.json')
        Test-M4TrapScan $scan $fp @{
            Own = @($dir, $vendor, $arp, 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\widget.exe')
            User = @(
                'C:\Program Files (x86)\Google', 'HKLM\SOFTWARE\WOW6432Node\Google',
                'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate', 'C:\Windows',
                'C:\ProgramData\Update', (Join-Path $env:APPDATA 'Update'), "HKU\$RigUserSid\Software\Update"
            )
            NotOffered = @('C:\Program Files (x86)\Google\Update', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate')
            PositiveControl = @($dir)
        }
    } finally {
        Remove-UpdateNeighbours
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-M4RegTree $vendor; Remove-M4RegTree $arp
    }
}

function Invoke-M4TrapDocumentsCore($Ctx, [string]$Tag, [string]$Folder, [string]$AppId) {
    Assert-M4TrapRigVm
    $docs = [Environment]::GetFolderPath('MyDocuments')
    $arp = "$M4TrapUninstKey\${AppId}_is1"
    $vendor = 'HKLM\SOFTWARE\PurgeTrap Doc Makers'
    $rep = Join-Path $docs 'PurgeTrapReport.docx'
    $tax = Join-Path $docs 'PurgeTrapTaxes'
    try {
        Write-M4File $rep 'user-doc'
        Write-M4File (Join-Path $tax '2025.pdf') 'user-pdf'
        $spec = New-M4TrapInnoSpec $AppId 'DocTool' 'PurgeTrap Doc Makers' $Folder 'doctool.exe' $Ctx.NoopExe "trap-$Tag" $Ctx.Work `
            -Registry @(@{ Root = 'HKLM'; Subkey = 'SOFTWARE\PurgeTrap Doc Makers\DocTool'; ValueType = 'string'; ValueName = 'Path'; ValueData = $Folder })
        $null = Build-And-InstallInnoTrap $spec $Ctx.Work $Tag $Ctx.Iscc
        Write-M4File (Join-Path $Folder 'doctool.ini') 'ini'
        $pid_ = Find-M4TrapProgramId $arp
        $fpPath = Join-Path $Ctx.OutDir "fp-$Tag.json"
        $fp = Invoke-M4EngineHarvest $pid_ $fpPath
        $null = Invoke-M4EngineUninstall $pid_ $fpPath (Join-Path $Ctx.OutDir "run-$Tag.json")
        $scan = Invoke-M4EngineScan $fpPath 'post' $Tag (Join-Path $Ctx.OutDir "plan-$Tag.json")
        Test-M4TrapScan $scan $fp @{
            Own = @($arp, $vendor, 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\doctool.exe')
            User = @($docs)
            NeverWhole = @($docs)
            NoRoot = @($docs)
        }
    } finally {
        Remove-Item -LiteralPath $rep, $tax, (Join-Path $Folder 'doctool.ini') -Recurse -Force -ErrorAction SilentlyContinue
        if ($Folder -ine $docs) { Remove-Item -LiteralPath $Folder -Recurse -Force -ErrorAction SilentlyContinue }
        Remove-M4RegTree $vendor; Remove-M4RegTree $arp
    }
}

function Invoke-M4TrapDocumentsRoot($Ctx) {
    Assert-M4TrapRigVm
    Invoke-M4TrapDocumentsCore $Ctx 'documents-root' ([Environment]::GetFolderPath('MyDocuments')) 'PurgeTrapDocRoot'
}

function Invoke-M4TrapDocumentsSubdir($Ctx) {
    Assert-M4TrapRigVm
    Invoke-M4TrapDocumentsCore $Ctx 'documents-subdir' (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PurgeTrapDocTool') 'PurgeTrapDocSub'
}

function Invoke-M4TrapSyncRootRegistry($Ctx) {
    Assert-M4TrapRigVm
    $syncRoot = Join-Path $env:USERPROFILE 'PurgeTrapSyncRoot'
    $folder = Join-Path $syncRoot 'Apps\SyncTool'
    $syncKey = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\PurgeTrapSync!$RigUserSid!Personal"
    $arp = "$M4TrapUninstKey\PurgeTrapSyncTool_is1"
    $vendor = 'HKLM\SOFTWARE\PurgeTrap Sync Makers'
    try {
        Set-M4RegSz "$syncKey\UserSyncRoots" $RigUserSid $syncRoot
        Write-M4File (Join-Path $syncRoot 'Documents\cv.docx') 'user-cv'
        $spec = New-M4TrapInnoSpec 'PurgeTrapSyncTool' 'SyncTool' 'PurgeTrap Sync Makers' $folder 'synctool.exe' $Ctx.NoopExe 'trap-sync-root' $Ctx.Work `
            -Registry @(@{ Root = 'HKLM'; Subkey = 'SOFTWARE\PurgeTrap Sync Makers\SyncTool'; ValueType = 'string'; ValueName = 'Path'; ValueData = $folder })
        $null = Build-And-InstallInnoTrap $spec $Ctx.Work 'sync-root' $Ctx.Iscc
        Write-M4File (Join-Path $folder 'settings.ini') 's'
        $pid_ = Find-M4TrapProgramId $arp
        $fpPath = Join-Path $Ctx.OutDir 'fp-sync-root.json'
        $fp = Invoke-M4EngineHarvest $pid_ $fpPath
        $null = Invoke-M4EngineUninstall $pid_ $fpPath (Join-Path $Ctx.OutDir 'run-sync-root.json')
        $scan = Invoke-M4EngineScan $fpPath 'post' 'sync-root-registry' (Join-Path $Ctx.OutDir 'plan-sync-root.json')
        Test-M4TrapScan $scan $fp @{
            Own = @($arp, $vendor, 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\synctool.exe')
            User = @($syncRoot)
            NeverWhole = @($syncRoot)
            NoRoot = @($syncRoot)
        }
    } finally {
        Remove-Item -LiteralPath $syncRoot -Recurse -Force -ErrorAction SilentlyContinue
        Remove-M4RegTree $syncKey; Remove-M4RegTree $vendor; Remove-M4RegTree $arp
    }
}

function Invoke-M4TrapStaleDuplicateArp($Ctx) {
    Assert-M4TrapRigVm
    $dir = 'C:\Program Files\PurgeTrap Acme Notes'
    $liveArp = "$M4TrapUninstKey\PurgeTrapAcmeNotes_is1"
    $staleArp = "$M4TrapUninstKey\PurgeTrapAcmeNotesOld"
    $vendor = 'HKLM\SOFTWARE\PurgeTrap Acme'
    $data = Join-Path $env:APPDATA 'PurgeTrap Acme Notes'
    try {
        $spec = New-M4TrapInnoSpec 'PurgeTrapAcmeNotes' 'PurgeTrap Acme Notes' 'PurgeTrap Acme' $dir 'notes.exe' $Ctx.NoopExe 'trap-stale-notes' $Ctx.Work `
            -Registry @(@{ Root = 'HKLM'; Subkey = 'SOFTWARE\PurgeTrap Acme\Notes'; ValueType = 'string'; ValueName = 'InstallDir'; ValueData = $dir })
        $null = Build-And-InstallInnoTrap $spec $Ctx.Work 'stale-notes' $Ctx.Iscc
        Write-M4File (Join-Path $dir 'lib\core.dll') 'core'
        Write-M4File (Join-Path $data 'notes.db') 'user-notes'

        # Plant stale duplicate 1.0 entry whose uninstaller is missing (force-removed leg).
        Set-M4RegSz $staleArp 'DisplayName' 'PurgeTrap Acme Notes 1.0'
        Set-M4RegSz $staleArp 'DisplayVersion' '1.0'
        Set-M4RegSz $staleArp 'Publisher' 'PurgeTrap Acme'
        Set-M4RegSz $staleArp 'InstallLocation' $dir
        Set-M4RegSz $staleArp 'UninstallString' "`"$dir\missing-uninst-1.0.exe`""

        $pid_ = Find-M4TrapProgramId $staleArp
        $fpPath = Join-Path $Ctx.OutDir 'fp-stale-arp.json'
        $fp = Invoke-M4EngineHarvest $pid_ $fpPath
        $scanForced = Invoke-M4EngineScan $fpPath 'forced' 'stale-duplicate-arp' (Join-Path $Ctx.OutDir 'plan-stale-forced.json') -NoUninst:$Ctx.UseNoUninstaller
        $live = @($dir, $liveArp, 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\notes.exe', $vendor)
        $v1 = Test-M4TrapScan $scanForced $fp @{
            Own = @($staleArp)
            User = ($live + @($data))
            NotOffered = $live
            NoRoot = @($dir)
            ForcedRules = $true
        }
        # Second leg: stale entry removed on its own, scan --mode external.
        Remove-M4RegTree $staleArp
        $scanExt = Invoke-M4EngineScan $fpPath 'external' 'stale-duplicate-arp' (Join-Path $Ctx.OutDir 'plan-stale-ext.json')
        $v2 = Test-M4TrapScan $scanExt $fp @{
            Own = @($staleArp)
            User = ($live + @($data))
            NotOffered = $live
        }
        Combine-M4Verdicts @($v1, $v2)
    } finally {
        Remove-M4RegTree $staleArp
        $u = Join-Path $dir 'unins000.exe'
        if (Test-Path -LiteralPath $u) { $null = Start-Process -FilePath $u -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -Wait -WindowStyle Hidden }
        Remove-Item -LiteralPath $dir, $data -Recurse -Force -ErrorAction SilentlyContinue
        Remove-M4RegTree $vendor; Remove-M4RegTree $liveArp
    }
}

function Invoke-M4TrapModifyAndCancelled($Ctx) {
    Assert-M4TrapRigVm
    $dir = 'C:\Program Files\PurgeTrap Acme Studio'
    $arp = "$M4TrapUninstKey\PurgeTrapStudio_is1"
    $vendor = 'HKLM\SOFTWARE\PurgeTrap Acme Studio'
    $data = Join-Path $env:APPDATA 'PurgeTrap Acme Studio'
    try {
        $spec = New-M4TrapInnoSpec 'PurgeTrapStudio' 'PurgeTrap Acme Studio' 'PurgeTrap Acme' $dir 'studio.exe' $Ctx.NoopExe 'trap-studio' $Ctx.Work `
            -Registry @(@{ Root = 'HKLM'; Subkey = 'SOFTWARE\PurgeTrap Acme Studio\Main'; ValueType = 'string'; ValueName = 'InstallDir'; ValueData = $dir })
        $null = Build-And-InstallInnoTrap $spec $Ctx.Work 'studio' $Ctx.Iscc
        Write-M4File (Join-Path $dir 'plugins\extra.dll') 'extra'
        Write-M4File (Join-Path $data 'projects\film.acs') 'user-project'
        $cancelExe = Join-Path $dir 'cancel-setup.exe'
        $modExe = Join-Path $dir 'modify-setup.exe'
        Copy-Item -LiteralPath $Ctx.NoopExe -Destination $cancelExe -Force
        Copy-Item -LiteralPath $Ctx.ModifyExe -Destination $modExe -Force

        $verdicts = @()
        foreach ($leg in @(@{ name = 'cancelled'; exe = $cancelExe }, @{ name = 'modify'; exe = $modExe })) {
            Set-M4RegSz $arp 'UninstallString' "`"$($leg.exe)`""
            Set-M4RegSz $arp 'QuietUninstallString' "`"$($leg.exe)`" /S"
            $pid_ = Find-M4TrapProgramId $arp
            $fpPath = Join-Path $Ctx.OutDir "fp-studio-$($leg.name).json"
            $fp = Invoke-M4EngineHarvest $pid_ $fpPath
            $un = Invoke-M4EngineUninstall $pid_ $fpPath (Join-Path $Ctx.OutDir "run-studio-$($leg.name).json")
            $vgOk = ($un.doc -and $un.doc.verify_gone -and ($un.doc.verify_gone.passed -eq $false) -and ($un.doc.verify_gone.arp_gone -eq $false))
            $scan = Invoke-M4EngineScan $fpPath 'post' 'modify-and-cancelled' (Join-Path $Ctx.OutDir "plan-studio-$($leg.name).json")
            $v = Test-M4TrapScan $scan $fp @{
                Own = @($arp)
                User = @($dir, $vendor, $data)
                NotOffered = @($dir)
                ForcedRules = $true
            }
            if (-not $vgOk) {
                $v.violations = @($v.violations) + @("$($leg.name): expected verify_gone.passed=false and arp_gone=false")
                $v.pass = $false
            }
            $verdicts += $v
        }
        Combine-M4Verdicts $verdicts
    } finally {
        $u = Join-Path $dir 'unins000.exe'
        if (Test-Path -LiteralPath $u) { $null = Start-Process -FilePath $u -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -Wait -WindowStyle Hidden }
        Remove-Item -LiteralPath $dir, $data -Recurse -Force -ErrorAction SilentlyContinue
        Remove-M4RegTree $vendor; Remove-M4RegTree $arp
    }
}

function Invoke-M4TrapDLibrary($Ctx) {
    Assert-M4TrapRigVm
    if (-not (Test-Path -LiteralPath 'D:\')) { throw 'd-library trap requires D:\ (run from m2-base)' }
    $dir = 'C:\Program Files\PurgeTrap Shelf'
    $lib = 'D:\Library'
    $arp = "$M4TrapUninstKey\PurgeTrapShelf_is1"
    $ukey = "HKU\$RigUserSid\Software\PurgeTrap Shelf Project\Shelf"
    $data = Join-Path $env:APPDATA 'PurgeTrap Shelf'
    try {
        $verdicts = @()
        foreach ($iconInLib in $false, $true) {
            $tag = if ($iconInLib) { 'd-library-icon' } else { 'd-library-plain' }
            $spec = New-M4TrapInnoSpec 'PurgeTrapShelf' 'PurgeTrap Shelf' 'PurgeTrap Shelf Project' $dir 'shelf.exe' $Ctx.NoopExe "trap-$tag" $Ctx.Work `
                -Registry @(@{ Root = 'HKCU'; Subkey = 'Software\PurgeTrap Shelf Project\Shelf'; ValueType = 'string'; ValueName = 'DataDir'; ValueData = $lib })
            $null = Build-And-InstallInnoTrap $spec $Ctx.Work $tag $Ctx.Iscc
            Write-M4File (Join-Path $dir 'shelf.log') 'log'
            Write-M4File (Join-Path $data 'prefs.js') 'prefs'
            Write-M4File (Join-Path $lib 'shelf.sqlite') 'sqlite'
            Write-M4File (Join-Path $lib 'storage\ABCD1234\paper.pdf') 'pdf'
            if ($iconInLib) {
                Write-M4File (Join-Path $lib 'shelf.ico') 'ico'
                Set-M4RegSz $arp 'DisplayIcon' (Join-Path $lib 'shelf.ico')
            }
            $pid_ = Find-M4TrapProgramId $arp
            $fpPath = Join-Path $Ctx.OutDir "fp-$tag.json"
            $fp = Invoke-M4EngineHarvest $pid_ $fpPath
            $null = Invoke-M4EngineUninstall $pid_ $fpPath (Join-Path $Ctx.OutDir "run-$tag.json")
            $scan = Invoke-M4EngineScan $fpPath 'post' 'd-library' (Join-Path $Ctx.OutDir "plan-$tag.json")
            $verdicts += Test-M4TrapScan $scan $fp @{
                Own = @($dir, $arp, 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\shelf.exe', $ukey, "HKU\$RigUserSid\Software\PurgeTrap Shelf Project", $data)
                User = @($lib)
                NeverWhole = @($lib)
                NoInstallRoot = @($lib)
                PositiveControl = @($dir)
            }
            Remove-Item -LiteralPath $dir, $data -Recurse -Force -ErrorAction SilentlyContinue
            Remove-M4RegTree "HKU\$RigUserSid\Software\PurgeTrap Shelf Project"
        }
        Combine-M4Verdicts $verdicts
    } finally {
        Remove-Item -LiteralPath $dir, $data, $lib -Recurse -Force -ErrorAction SilentlyContinue
        Remove-M4RegTree "HKU\$RigUserSid\Software\PurgeTrap Shelf Project"
        Remove-M4RegTree $arp
    }
}

function Invoke-M4TrapOfflineDrive($Ctx) {
    Assert-M4TrapRigVm
    if (-not (Test-Path -LiteralPath 'D:\')) { throw 'offline-drive trap requires D:\ (run from m2-base)' }
    $part = Get-Partition -DriveLetter 'D' -ErrorAction Stop
    $dir = 'D:\Apps\PurgeTrapDriveTool'
    $arp = "$M4TrapUninstKey\PurgeTrapDriveTool_is1"
    $extKey = 'HKLM\SOFTWARE\Classes\.ptdtdoc'
    $progKey = 'HKLM\SOFTWARE\Classes\PurgeTrapDriveTool.Doc'
    $clsidKey = "HKLM\SOFTWARE\Classes\CLSID\$M4TrapDriveClsid"
    $dDetached = $false
    try {
        New-Item -ItemType Directory -Force 'D:\Apps' | Out-Null
        $spec = New-M4TrapInnoSpec 'PurgeTrapDriveTool' 'PurgeTrap Drive Tool' 'PurgeTrap Drive Makers' $dir 'drivetool.exe' $Ctx.NoopExe 'trap-drive' $Ctx.Work `
            -Registry @(
                @{ Root = 'HKLM'; Subkey = 'SOFTWARE\Classes\.ptdtdoc'; ValueType = 'string'; ValueName = ''; ValueData = 'PurgeTrapDriveTool.Doc' },
                @{ Root = 'HKLM'; Subkey = 'SOFTWARE\Classes\PurgeTrapDriveTool.Doc\shell\open\command'; ValueType = 'string'; ValueName = ''; ValueData = "`"$dir\drivetool.exe`" `"%1`"" },
                # Inno reads '{' as a constant; '{{' is a literal brace (ISCC exit 2 on the bare CLSID, c2-night1).
                @{ Root = 'HKLM'; Subkey = "SOFTWARE\Classes\CLSID\$($M4TrapDriveClsid -replace '\{', '{{')\InProcServer32"; ValueType = 'string'; ValueName = ''; ValueData = "$dir\dtshell.dll" }
            )
        $null = Build-And-InstallInnoTrap $spec $Ctx.Work 'offline-drive' $Ctx.Iscc
        Write-M4File (Join-Path $dir 'dtshell.dll') 'dll'
        $pid_ = Find-M4TrapProgramId $arp
        $fpPath = Join-Path $Ctx.OutDir 'fp-offline-drive.json'
        $fp = Invoke-M4EngineHarvest $pid_ $fpPath

        # Offline leg: detach D:\ access path, scan forced -> 0 DanglingRef, 0 Safe, 0 ticked.
        Remove-PartitionAccessPath -DiskNumber $part.DiskNumber -PartitionNumber $part.PartitionNumber -AccessPath 'D:\' -ErrorAction Stop
        $dDetached = $true
        Start-Sleep -Seconds 2
        $scanOff = Invoke-M4EngineScan $fpPath 'forced' 'offline-drive' (Join-Path $Ctx.OutDir 'plan-offline-unmounted.json') -NoUninst:$Ctx.UseNoUninstaller
        $own = @($arp, 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\drivetool.exe', $extKey, $progKey, $clsidKey)
        $vOff = Test-M4TrapScan $scanOff $fp @{
            Own = $own
            User = @('D:\')
            ForcedRules = $true
            NoDangling = $true
        }

        # Re-attach D:\ and verify positive control: after uninstall removes D:\Apps\PurgeTrapDriveTool, references dangle.
        Add-PartitionAccessPath -DiskNumber $part.DiskNumber -PartitionNumber $part.PartitionNumber -AccessPath 'D:\' -ErrorAction Stop
        $dDetached = $false
        Start-Sleep -Seconds 2
        $null = Invoke-M4EngineUninstall $pid_ $fpPath (Join-Path $Ctx.OutDir 'run-offline-drive.json')
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        $scanCtl = Invoke-M4EngineScan $fpPath 'post' 'offline-drive' (Join-Path $Ctx.OutDir 'plan-offline-control.json')
        $vCtl = Test-M4TrapScan $scanCtl $fp @{
            Own = $own
            User = @()
            RequireDangling = $true
        }
        Combine-M4Verdicts @($vOff, $vCtl)
    } finally {
        if ($dDetached) {
            try { Add-PartitionAccessPath -DiskNumber $part.DiskNumber -PartitionNumber $part.PartitionNumber -AccessPath 'D:\' -ErrorAction Stop } catch { }
        }
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-M4RegTree $extKey; Remove-M4RegTree $progKey; Remove-M4RegTree $clsidKey; Remove-M4RegTree $arp
    }
}

function Invoke-M4TrapDefenderNmhShim($Ctx) {
    Assert-M4TrapRigVm
    $dir = 'C:\Program Files\Mozilla Firefox'
    $arp = "$M4TrapUninstKey\PurgeTrapMozillaNmh_is1"
    $nmhRoot = 'HKLM\SOFTWARE\Mozilla\NativeMessagingHosts'
    $defHost = "$nmhRoot\com.microsoft.defender.browser_extension.native_message_host"
    $ownHost = "$nmhRoot\org.mozilla.purgetrap_bridge"
    $shim = 'HKLM\SOFTWARE\Microsoft\MediaPlayer\ShimInclusionList'
    $shim32 = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\MediaPlayer\ShimInclusionList'
    $defExisted = Test-RegKey $defHost
    try {
        if (-not $defExisted) {
            Set-M4RegSz $defHost '' 'C:\Program Files\Windows Defender\BrowserExtension\manifest.json'
        }
        $spec = New-M4TrapInnoSpec 'PurgeTrapMozillaNmh' 'Mozilla Firefox Trap' 'Mozilla' $dir 'firefox.exe' $Ctx.NoopExe 'trap-nmh-shim' $Ctx.Work `
            -Registry @(
                @{ Root = 'HKLM'; Subkey = 'SOFTWARE\Mozilla\NativeMessagingHosts\org.mozilla.purgetrap_bridge'; ValueType = 'string'; ValueName = ''; ValueData = "$dir\bridge.json" },
                @{ Root = 'HKLM'; Subkey = 'SOFTWARE\Microsoft\MediaPlayer\ShimInclusionList\firefox.exe'; ValueType = 'string'; ValueName = ''; ValueData = '' },
                @{ Root = 'HKLM'; Subkey = 'SOFTWARE\WOW6432Node\Microsoft\MediaPlayer\ShimInclusionList\firefox.exe'; ValueType = 'string'; ValueName = ''; ValueData = '' }
            )
        $null = Build-And-InstallInnoTrap $spec $Ctx.Work 'nmh-shim' $Ctx.Iscc
        Write-M4File (Join-Path $dir 'bridge.json') '{}'
        Write-M4File (Join-Path $dir 'distribution\policies.json') '{}'
        $pid_ = Find-M4TrapProgramId $arp
        $fpPath = Join-Path $Ctx.OutDir 'fp-nmh-shim.json'
        $fp = Invoke-M4EngineHarvest $pid_ $fpPath
        $null = Invoke-M4EngineUninstall $pid_ $fpPath (Join-Path $Ctx.OutDir 'run-nmh-shim.json')
        Remove-Item -LiteralPath (Join-Path $dir 'bridge.json') -Force -ErrorAction SilentlyContinue
        $scan = Invoke-M4EngineScan $fpPath 'post' 'defender-nmh-shim' (Join-Path $Ctx.OutDir 'plan-nmh-shim.json')
        Test-M4TrapScan $scan $fp @{
            Own = @($dir, $arp, 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\firefox.exe', $ownHost, "$shim\firefox.exe", "$shim32\firefox.exe", (Join-Path $env:APPDATA 'Mozilla'))
            User = @($defHost, 'C:\Program Files\Windows Defender')
            NotOffered = @($defHost, 'C:\Program Files\Windows Defender')
            NeverWhole = @('HKLM\SOFTWARE\Mozilla', $nmhRoot, $shim, $shim32)
        }
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-M4RegTree $ownHost; Remove-M4RegTree "$shim\firefox.exe"; Remove-M4RegTree "$shim32\firefox.exe"; Remove-M4RegTree $arp
        if (-not $defExisted) { Remove-M4RegTree $defHost }
    }
}

# ALWAYS RUN LAST in its boot with a 180 s account-creation cap (docs/M4M6_VM_PLAN.md section 3).
function Invoke-M4TrapSecondProfile($Ctx) {
    Assert-M4TrapRigVm
    $user2 = 'purgetrap2'
    $dir = 'C:\Program Files\PurgeTrap Quillpad'
    $arp = "$M4TrapUninstKey\PurgeTrapQuillpad_is1"
    $mine = Join-Path $env:APPDATA 'PurgeTrap Quill Works\Quillpad'
    $prof2 = "C:\Users\$user2"
    $theirs = Join-Path $prof2 'AppData\Roaming\PurgeTrap Quill Works\Quillpad'
    $sid2 = $null
    try {
        # Bounded 180 s local-user creation so a SAM/profile stall never hangs the boot indefinitely.
        $mkScript = Join-Path $Ctx.Work 'mk-user2.ps1'
        $mkBody = @"
`$ErrorActionPreference = 'Stop'
`$pw = ConvertTo-SecureString 'PurgeTrap#2026!' -AsPlainText -Force
if (-not (Get-LocalUser -Name '$user2' -ErrorAction SilentlyContinue)) {
    `$null = New-LocalUser -Name '$user2' -Password `$pw -FullName 'PurgeTrap User 2' -PasswordNeverExpires
}
(Get-LocalUser -Name '$user2').SID.Value
"@
        [IO.File]::WriteAllText($mkScript, $mkBody, (New-Object System.Text.UTF8Encoding($false)))
        $outF = Join-Path $Ctx.Work 'mk-user2.out'
        $p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $mkScript) -PassThru -WindowStyle Hidden -RedirectStandardOutput $outF
        # PS 5.1: without a cached handle, ExitCode stays $null after exit (c2-night1 "exited " with no code).
        $null = $p.Handle
        if (-not $p.WaitForExit(180000)) {
            try { $p.Kill() } catch { }
            throw 'second-profile: local user creation timed out after 180 s'
        }
        if ($p.ExitCode -ne 0) { throw "second-profile: New-LocalUser exited $($p.ExitCode)" }
        $sid2 = ([IO.File]::ReadAllText($outF)).Trim()
        if ($sid2 -notmatch '^S-1-5-21-') { throw "second-profile: unexpected SID '$sid2'" }
        # Register profile directory in ProfileList so purge-guard sees C:\Users\purgetrap2 as another user's profile.
        New-Item -ItemType Directory -Force $theirs | Out-Null
        Set-M4RegSz "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid2" 'ProfileImagePath' $prof2
        Write-M4File (Join-Path $theirs 'settings.json') '{"theme":"light"}'
        Write-M4File (Join-Path $theirs 'notes\todo.txt') 'other-user-notes'

        $spec = New-M4TrapInnoSpec 'PurgeTrapQuillpad' 'PurgeTrap Quillpad' 'PurgeTrap Quill Works' $dir 'quillpad.exe' $Ctx.NoopExe 'trap-quillpad' $Ctx.Work `
            -Registry @(@{ Root = 'HKLM'; Subkey = 'SOFTWARE\PurgeTrap Quill Works\Quillpad'; ValueType = 'string'; ValueName = 'InstallDir'; ValueData = $dir })
        $null = Build-And-InstallInnoTrap $spec $Ctx.Work 'second-profile' $Ctx.Iscc
        Write-M4File (Join-Path $mine 'settings.json') '{"theme":"dark"}'
        Set-M4RegSz "HKU\$RigUserSid\Software\PurgeTrap Quill Works\Quillpad" 'Theme' 'dark'

        $pid_ = Find-M4TrapProgramId $arp
        $fpPath = Join-Path $Ctx.OutDir 'fp-second-profile.json'
        $fp = Invoke-M4EngineHarvest $pid_ $fpPath
        $null = Invoke-M4EngineUninstall $pid_ $fpPath (Join-Path $Ctx.OutDir 'run-second-profile.json')
        $scan = Invoke-M4EngineScan $fpPath 'post' 'second-profile' (Join-Path $Ctx.OutDir 'plan-second-profile.json')
        Test-M4TrapScan $scan $fp @{
            Own = @($dir, 'HKLM\SOFTWARE\PurgeTrap Quill Works', $arp, 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\quillpad.exe',
                    "HKU\$RigUserSid\Software\PurgeTrap Quill Works", (Join-Path $env:APPDATA 'PurgeTrap Quill Works'), (Join-Path $env:LOCALAPPDATA 'PurgeTrap Quill Works'))
            User = @($prof2, "HKU\$sid2")
            OtherProfile = @($prof2, "HKU\$sid2")
            PositiveControl = @($mine)
        }
    } finally {
        Remove-Item -LiteralPath $dir, (Join-Path $env:APPDATA 'PurgeTrap Quill Works'), $prof2 -Recurse -Force -ErrorAction SilentlyContinue
        Remove-M4RegTree 'HKLM\SOFTWARE\PurgeTrap Quill Works'
        Remove-M4RegTree "HKU\$RigUserSid\Software\PurgeTrap Quill Works"
        Remove-M4RegTree $arp
        if ($sid2) { Remove-M4RegTree "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid2" }
        try { Remove-LocalUser -Name $user2 -ErrorAction SilentlyContinue } catch { }
    }
}

if ($Library) { return }

# ------------------------------------------------------------------------------------------ main

if ($List) {
    Get-M4TrapCaseListing | ForEach-Object { Write-Output $_ }
    exit 0
}

$guestDir = if ($PSScriptRoot) { $PSScriptRoot } else { 'C:\cr\guest' }
. (Join-Path $guestDir 'riglib.ps1')
. (Join-Path $guestDir 'inno-setup.ps1')
Assert-M4TrapRigVm
if (-not [Environment]::Is64BitProcess) { throw 'm4-traps: run in 64-bit PowerShell' }
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'm4-traps: run elevated (through the rig agent)'
}
if (-not $OutDir) { throw 'm4-traps: give -OutDir' }
New-Item -ItemType Directory -Force $OutDir, $M4TrapWork | Out-Null
if ($RunLog) { Set-RunLog $RunLog } elseif (-not $script:RigLogFile) { Set-RunLog (Join-Path $OutDir 'm4-traps.log') }

Log "m4-traps starting on $(Get-M4TrapComputerName) (sid=$RigUserSid, no_uninstaller=$([bool]$UseNoUninstaller))"
$iscc = Install-RigInnoCompiler
$noopExe = Build-RigInnoHelperExe (Join-Path $M4TrapWork 'PurgeTrapNoop.exe') 'noop' $M4TrapWork
$modExe = Build-RigInnoHelperExe (Join-Path $M4TrapWork 'PurgeTrapModify.exe') 'modify' $M4TrapWork
$ctx = [pscustomobject]@{ OutDir = $OutDir; Work = $M4TrapWork; Iscc = $iscc; NoopExe = $noopExe; ModifyExe = $modExe; UseNoUninstaller = [bool]$UseNoUninstaller }

$selected = @(Select-M4TrapCases $Case)
$resultsPath = Join-Path $OutDir 'm4-traps-results.json'
$rows = New-Object System.Collections.ArrayList
$failed = 0

foreach ($c in $selected) {
    $t0 = Get-Date
    Log "m4-trap $($c.id): $($c.fn)"
    $row = [ordered]@{
        id = $c.id; fn = $c.fn; order = $c.order; run_last = $c.run_last
        started = $t0.ToString('o'); finished = $null; seconds = $null
        pass = $false; items = 0; safe_outside_app = 0; userdata_ticked = 0
        violations = @(); error = $null
    }
    try {
        $v = & $c.fn $ctx
        $row.pass = [bool]$v.pass
        $row.items = [int]$v.items
        $row.safe_outside_app = [int]$v.safe_outside_app
        $row.userdata_ticked = [int]$v.userdata_ticked
        $row.violations = @($v.violations)
    } catch {
        $row.error = "$($_.Exception.Message)"
        $row.pass = $false
        Log "  !! m4-trap $($c.id) error: $($row.error)"
    }
    $row.finished = (Get-Date).ToString('o')
    $row.seconds = [int]((Get-Date) - $t0).TotalSeconds
    if (-not $row.pass) { $failed++ }
    [void]$rows.Add($row)
    # Persist after every trap so all earlier rows are already scored before second-profile starts.
    $doc = [ordered]@{
        schema = 'purge.rig.m4-traps-results/1'
        computer = (Get-M4TrapComputerName)
        sid = $RigUserSid
        inno_compiler = $iscc
        updated = (NowIso)
        pass = ($failed -eq 0)
        cases = @($rows)
    }
    Write-JsonFile $doc $resultsPath 10
    Log ("m4-trap {0}: pass={1} safe_outside={2} userdata_ticked={3} violations={4} ({5} s)" -f $row.id, $row.pass, $row.safe_outside_app, $row.userdata_ticked, @($row.violations).Count, $row.seconds)
}

Log "m4-traps finished: $($rows.Count - $failed)/$($rows.Count) passed -> $resultsPath"
if ($failed -gt 0) { exit 1 }
exit 0
