# Host self-test for M4 Package C2 rig code:
#   - run-app.ps1 -Flow ext / -Flow force (+ optional -NoUninstaller) & rig.ps1 wiring
#   - exec-run.ps1 -PlanFile / -Fp (and opts.plan_file / opts.fp) + riglib New-M2ExecArgs -Fp
#   - inno-setup.ps1 pinned metadata, .iss generation, and live ISCC.exe + csc.exe compile (in %TEMP%, never installed)
#   - m4-traps.ps1 + truth/m4-traps.json (rig VM guard, ordering with second-profile last, Test-M4TrapScan invariants)
#   - m4-app-crash.ps1 (reduced 18-round matrix vs fault.rs, unreached-point failure, poweroff cut proof)
#   - rig-m4-c2.ps1 (work plan, resumable state merge, 19 GiB E: + m2-base start conditions, batch budget)
#   - truth/m4-c2.sh --selftest
# Needs no VM, no VBoxManage, and makes no system change.
# Windows PowerShell 5.1:
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\guest\tests\rig-m4-c2.tests.ps1
$ErrorActionPreference = 'Stop'
$Vm = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Repo = Split-Path -Parent $Vm
$Guest = Join-Path $Vm 'guest'
$script:passes = 0; $script:fails = 0
function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { $script:passes++; Write-Host "ok   $Name" }
    else { $script:fails++; Write-Host "FAIL $Name  $Detail" }
}
function Expect-Throw([string]$Name, [scriptblock]$Body, [string]$Match = '') {
    $err = $null
    try { $null = & $Body } catch { $err = $_.Exception.Message }
    $ok = ($null -ne $err) -and (-not $Match -or "$err" -match $Match)
    Check $Name $ok "got='$err'"
}

$Work = Join-Path ([IO.Path]::GetTempPath()) ('rig-m4-c2-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $Work | Out-Null
Write-Host "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition)); work dir $Work"

try {
# ------------------------------------------------------------------------ 1. parse & strict ASCII
$asciiTargets = @(
    (Join-Path $Guest 'inno-setup.ps1'),
    (Join-Path $Guest 'm4-traps.ps1'),
    (Join-Path $Guest 'm4-app-crash.ps1'),
    (Join-Path $Vm 'rig-m4-c2.ps1'),
    $PSCommandPath
)
foreach ($f in @($asciiTargets) + @((Join-Path $Guest 'exec-run.ps1'))) {
    $tok = $null; $err = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($f, [ref]$tok, [ref]$err)
    $leaf = Split-Path -Leaf $f
    Check "parse $leaf" (@($err).Count -eq 0) (@($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ')
}
foreach ($f in $asciiTargets) {
    $leaf = Split-Path -Leaf $f
    Check "ascii $leaf" (-not ([IO.File]::ReadAllText($f) -match '[^\x00-\x7F]'))
}
$trapsJsonPath = Join-Path $Vm 'truth\m4-traps.json'
Check 'ascii m4-traps.json' (-not ([IO.File]::ReadAllText($trapsJsonPath) -match '[^\x00-\x7F]'))

# ------------------------------------------------------------------------ 2. run-app.ps1 -Flow & rig.ps1
& {
    . (Join-Path $Vm 'rig.ps1')
    $ErrorActionPreference = 'Stop'

    $tExt = New-RunJobText -Id npp -Run m4ext-npp -Engine -Flow ext
    Check 'New-RunJobText -Flow ext replaces __FLOW__ and leaves no placeholder' ($tExt -notmatch '__FLOW__|__NO_UNINST__' -and $tExt.Contains("[string]`$Flow = 'ext'"))
    $tForce = New-RunJobText -Id npp -Run m4force-npp -Engine -Flow force -NoUninstaller
    Check 'New-RunJobText -Flow force -NoUninstaller sets both placeholders' ($tForce.Contains("[string]`$Flow = 'force'") -and $tForce.Contains("`$NoUninstFlag = '1'"))
    Expect-Throw 'New-RunJobText -Flow ext without -Engine throws' { New-RunJobText -Id npp -Run m4ext-npp -Flow ext } 'needs -Engine'
    Expect-Throw 'New-RunJobText -NoUninstaller with -Flow ext throws' { New-RunJobText -Id npp -Run m4ext-npp -Engine -Flow ext -NoUninstaller } 'force'

    # Head-check execution: bad flow or -Flow ext without engine exits 2 before riglib loads.
    $headRun = {
        param([string]$Text, [string[]]$ExtraArgs = @())
        $i = $Text.IndexOf('. C:\cr\guest\riglib.ps1')
        $f = Join-Path $Work ('head-' + [guid]::NewGuid().ToString('N') + '.ps1')
        [IO.File]::WriteAllText($f, $Text.Substring(0, $i) + "`r`nWrite-Host ('FLOW=' + `$Flow + ' NOU=' + [bool]`$NoUninstaller)`r`nexit 7`r`n", (New-Object System.Text.UTF8Encoding($true)))
        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        try { $o = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $f @ExtraArgs 2>&1; $c = $LASTEXITCODE } finally { $ErrorActionPreference = $prev }
        [pscustomobject]@{ code = $c; out = ($o -join ' ') }
    }
    $r1 = & $headRun $tExt
    Check 'run-app head: -Flow ext passes (FLOW=ext)' ($r1.code -eq 7 -and $r1.out -match 'FLOW=ext NOU=False') "$($r1.code): $($r1.out)"
    $r2 = & $headRun $tForce
    Check 'run-app head: -Flow force -NoUninstaller passes' ($r2.code -eq 7 -and $r2.out -match 'FLOW=force NOU=True') "$($r2.code): $($r2.out)"
    $tPost = New-RunJobText -Id npp -Run m4post-npp -Engine
    $r3 = & $headRun $tPost @('-Flow', 'ext')
    Check 'run-app head: direct CLI parameter -Flow ext overrides default' ($r3.code -eq 7 -and $r3.out -match 'FLOW=ext') "$($r3.code): $($r3.out)"
    $r4 = & $headRun $tPost @('-Flow', 'bogus')
    Check 'run-app head: bad -Flow exits 2' ($r4.code -eq 2 -and $r4.out -match 'bad flow') "$($r4.code): $($r4.out)"

    # Static check: run-app.ps1 calls --mode external for ext, --mode forced for force, guards destructive flows with Assert-RigVmComputer & Test-ForceSafeInstallDir (H1).
    $raText = [IO.File]::ReadAllText((Join-Path $Guest 'run-app.ps1'))
    Check 'run-app.ps1 wires vendor-external, force-delete-install-dir, Assert-RigVmComputer, and scan mode switch' (
        $raText.Contains("vendor-external") -and $raText.Contains("force-delete-install-dir") -and
        $raText.Contains("'ext' { 'external' } 'force' { 'forced' }") -and
        $raText.Contains('Test-ForceSafeInstallDir') -and $raText.Contains('Assert-RigVmComputer')
    )

    # H1: hardened Test-ForceSafeInstallDir, Resolve-ForceInstallDirs, and Assert-RigVmComputer (in riglib.ps1).
    . (Join-Path $Guest 'riglib.ps1')
    Expect-Throw 'H1: Assert-RigVmComputer refuses this dev PC' { Assert-RigVmComputer } 'not a rig VM'
    Check 'H1: Assert-RigVmComputer accepts Inbound and CleanPro' (& { Assert-RigVmComputer 'INBOUND-WIN11-T'; Assert-RigVmComputer 'PURGE-CLEANPRO'; $true })
    Check 'Test-ForceSafeInstallDir accepts C:\Program Files\Notepad++' (Test-ForceSafeInstallDir 'C:\Program Files\Notepad++')
    Check 'H1: Test-ForceSafeInstallDir rejects .., /, protected subtrees, user folders, and roots (fails on old code)' (
        (-not (Test-ForceSafeInstallDir 'C:\')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Windows')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Windows\System32')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Common Files')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Common Files\Vendor')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\App\..\..')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\App\..')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files/Notepad++')) -and
        (-not (Test-ForceSafeInstallDir 'C:\ProgramData')) -and
        (-not (Test-ForceSafeInstallDir 'C:\ProgramData\Foo')) -and
        (-not (Test-ForceSafeInstallDir 'C:\cr')) -and
        (-not (Test-ForceSafeInstallDir 'C:\cr\guest')) -and
        (-not (Test-ForceSafeInstallDir $env:USERPROFILE)) -and
        (-not (Test-ForceSafeInstallDir (Join-Path $env:USERPROFILE 'Documents'))) -and
        (-not (Test-ForceSafeInstallDir (Join-Path $env:USERPROFILE 'Documents\Notes'))) -and
        (-not (Test-ForceSafeInstallDir $env:APPDATA)) -and
        (-not (Test-ForceSafeInstallDir (Join-Path $env:APPDATA 'SomeApp'))) -and
        (-not (Test-ForceSafeInstallDir 'C:\Users\tester\AppData')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Users\tester\Documents'))
    )

    # H1: reparse point (NTFS junction) is rejected even under an allowed parent.
    $jTarget = Join-Path $Work 'j-target'
    New-Item -ItemType Directory -Force $jTarget | Out-Null
    $jLink = Join-Path $env:LOCALAPPDATA ('PurgeTestJunction_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    try {
        $null = & cmd.exe /c "mklink /J `"$jLink`" `"$jTarget`"" 2>&1
        if (Test-Path -LiteralPath $jLink) {
            Check 'H1: Test-ForceSafeInstallDir rejects NTFS junction reparse point' (-not (Test-ForceSafeInstallDir $jLink))
        }
    } finally {
        if (Test-Path -LiteralPath $jLink) { $null = & cmd.exe /c "rmdir `"$jLink`"" 2>&1 }
    }

    # H1 + R3 M1: Resolve-ForceInstallDirs restricts fp.json roots to the app's own resolved install dir
    # AND refuses any directory that already existed in snap0 (.tsv.gz) or PreExistingDirs.
    Check 'R3 M1: Test-ForceSafeInstallDir rejects dot/space segments, 8.3 short names, DOS devices, and extended Windows/MS PF dirs (fails on 0aca14c5)' (
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\App\.. .')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\App\...')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Common Files \System')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\App ')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\ App')) -and
        (-not (Test-ForceSafeInstallDir 'C:\PROGRA~1\Notepad++')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\COMMON~1\Sub')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\CON')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\NUL')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\COM0')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\COM1')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\LPT0')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\LPT1.txt')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\WindowsPowerShell')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\dotnet')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Windows Media Player')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Windows Mail')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Windows Photo Viewer')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Windows Sidebar')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Windows Portable Devices')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Windows Security')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Internet Explorer')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Microsoft')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Microsoft Update Health Tools')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\ModifiableWindowsApps')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Reference Assemblies')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\MSBuild')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\PackageManagement')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Uninstall Information')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Microsoft.NET')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files (x86)\WindowsPowerShell\Modules')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files (x86)\Internet Explorer')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files (x86)\Reference Assemblies\Microsoft')) -and
        (-not (Test-ForceSafeInstallDir 'C:\Program Files\Purge'))
    )

    $fpTmp = Join-Path $Work 'fp-anchor.json'
    [IO.File]::WriteAllText($fpTmp, '{"roots":[{"kind":"InstallRoot","path":"C:\\Program Files\\Notepad++"},{"kind":"InstallRoot","path":"C:\\Program Files\\OtherApp"},{"kind":"InstallRoot","path":"C:\\Windows\\System32"}]}')
    $resolved = @(Resolve-ForceInstallDirs $fpTmp $null ([pscustomobject]@{ loc = 'C:\Program Files\Notepad++' }))
    Check 'H1: Resolve-ForceInstallDirs keeps only the app own install dir' ($resolved.Count -eq 1 -and $resolved[0] -ceq 'C:\Program Files\Notepad++') ($resolved -join ', ')

    # R3 M1 + R4: Test-DirInSnap0 & Read-Snap0DirIndex fail closed on 0-byte, non-gzip garbage, header-less text,
    # missing #roots, truncated/corrupt records, and dirs outside recursive #roots (all failed open on 322be33c).
    $snap0Gz = Join-Path $Work 'snap-test-0.tsv.gz'
    $snapText = "#purge-snap 1`t2026-12-12T00:00:00Z`tINBOUND-WIN11-T`tEnterpriseSEval`t26100.1742`n#roots`tHKLM\\SOFTWARE`tC:\\Program Files`tC:\\Users@1`nD`tC:\\Program Files\\PreExistingApp`t10`t1`t0`n"
    $fs = [IO.File]::Create($snap0Gz)
    try {
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Compress)
        try {
            $b = [System.Text.Encoding]::UTF8.GetBytes($snapText)
            $gz.Write($b, 0, $b.Length)
        } finally { $gz.Dispose() }
    } finally { $fs.Dispose() }

    $snap0Zero = Join-Path $Work 'snap-zero.tsv.gz'
    [IO.File]::WriteAllBytes($snap0Zero, [byte[]]@())
    $snap0Garbage = Join-Path $Work 'snap-garbage.tsv.gz'
    [IO.File]::WriteAllBytes($snap0Garbage, [byte[]]@(0xFF, 0xFE, 0x00, 0x80, 0x99, 0xAB, 0xCD))
    $snap0NoHeader = Join-Path $Work 'snap-no-header.tsv'
    [IO.File]::WriteAllText($snap0NoHeader, "D`tC:\\Program Files\\PreExistingApp`t10`t1`t0`n", (New-Object Text.UTF8Encoding($false)))
    $snap0NoRoots = Join-Path $Work 'snap-no-roots.tsv'
    [IO.File]::WriteAllText($snap0NoRoots, "#purge-snap 1`t2026-12-12T00:00:00Z`tINBOUND-WIN11-T`tEnterpriseSEval`t26100.1742`nD`tC:\\Program Files\\PreExistingApp`t10`t1`t0`n", (New-Object Text.UTF8Encoding($false)))
    $snap0BadRec = Join-Path $Work 'snap-bad-rec.tsv'
    [IO.File]::WriteAllText($snap0BadRec, "#purge-snap 1`t2026-12-12T00:00:00Z`tINBOUND-WIN11-T`tEnterpriseSEval`t26100.1742`n#roots`tC:\\Program Files`nD`ttruncated-row`n", (New-Object Text.UTF8Encoding($false)))

    Check 'R4: Test-DirInSnap0 positive case allows new dir under captured recursive root and catches pre-existing dir' (
        (Test-DirInSnap0 $snap0Gz 'C:\Program Files\PreExistingApp') -and
        (-not (Test-DirInSnap0 $snap0Gz 'C:\Program Files\Notepad++'))
    )
    Check 'R4: Test-DirInSnap0 fails closed on 0-byte, non-gzip garbage, header-less text, missing #roots, corrupt record, and missing file (fails on 322be33c)' (
        (Test-DirInSnap0 $snap0Zero 'C:\Program Files\Notepad++') -and
        (Test-DirInSnap0 $snap0Garbage 'C:\Program Files\Notepad++') -and
        (Test-DirInSnap0 $snap0NoHeader 'C:\Program Files\Notepad++') -and
        (Test-DirInSnap0 $snap0NoRoots 'C:\Program Files\Notepad++') -and
        (Test-DirInSnap0 $snap0BadRec 'C:\Program Files\Notepad++') -and
        (Test-DirInSnap0 (Join-Path $Work 'no-such-snap0.tsv.gz') 'C:\Program Files\Notepad++')
    )
    Check 'R4: Test-DirInSnap0 fails closed when dir lies outside #roots (D:\Apps) or under depth-1 (@1) root (fails on 322be33c)' (
        (Test-DirInSnap0 $snap0Gz 'D:\Apps\MyApp') -and
        (Test-DirInSnap0 $snap0Gz (Join-Path $env:LOCALAPPDATA 'Programs\SomeApp'))
    )
    $fpPre = Join-Path $Work 'fp-pre.json'
    [IO.File]::WriteAllText($fpPre, '{"roots":[{"kind":"InstallRoot","path":"C:\\Program Files\\PreExistingApp"}]}')
    $fpOutside = Join-Path $Work 'fp-outside.json'
    [IO.File]::WriteAllText($fpOutside, '{"roots":[{"kind":"InstallRoot","path":"D:\\Apps\\OutsideApp"}]}')
    $resPreSnap = @(Resolve-ForceInstallDirs -FpPath $fpPre -App $null -Main ([pscustomobject]@{ loc = 'C:\Program Files\PreExistingApp' }) -Snap0Path $snap0Gz)
    $resNewSnap = @(Resolve-ForceInstallDirs -FpPath $fpTmp -App $null -Main ([pscustomobject]@{ loc = 'C:\Program Files\Notepad++' }) -Snap0Path $snap0Gz)
    $resOutside = @(Resolve-ForceInstallDirs -FpPath $fpOutside -App $null -Main ([pscustomobject]@{ loc = 'D:\Apps\OutsideApp' }) -Snap0Path $snap0Gz)
    $resBadSnap = @(Resolve-ForceInstallDirs -FpPath $fpTmp -App $null -Main ([pscustomobject]@{ loc = 'C:\Program Files\Notepad++' }) -Snap0Path $snap0Zero)
    $resPreList = @(Resolve-ForceInstallDirs -FpPath $fpTmp -App $null -Main ([pscustomobject]@{ loc = 'C:\Program Files\Notepad++' }) -PreExistingDirs @('C:\Program Files\Notepad++'))
    Check 'R3 M1 + R4: Resolve-ForceInstallDirs refuses pre-existing, outside-#roots, and corrupt-snap0 dirs while allowing newly-created dirs under #roots' (
        $resPreSnap.Count -eq 0 -and $resNewSnap.Count -eq 1 -and $resNewSnap[0] -ceq 'C:\Program Files\Notepad++' -and
        $resOutside.Count -eq 0 -and $resBadSnap.Count -eq 0 -and $resPreList.Count -eq 0
    )
    # Verify single-pass streaming: Resolve-ForceInstallDirs invokes Read-Snap0DirIndex once for multiple candidates.
    $fpMulti = Join-Path $Work 'fp-multi.json'
    [IO.File]::WriteAllText($fpMulti, '{"roots":[{"kind":"InstallRoot","path":"C:\\Program Files\\Notepad++"},{"kind":"InstallRoot","path":"C:\\Program Files\\Notepad++\\plugins"}]}')
    $snapReads = 0
    $origRead = (Get-Item Function:\Read-Snap0DirIndex).ScriptBlock
    try {
        function Read-Snap0DirIndex([string]$Snap0Path, [string[]]$CandidateDirs = @()) {
            $script:r4SnapReads++
            & $origRead $Snap0Path $CandidateDirs
        }
        $script:r4SnapReads = 0
        $resMulti = @(Resolve-ForceInstallDirs -FpPath $fpMulti -App $null -Main ([pscustomobject]@{ loc = 'C:\Program Files\Notepad++' }) -Snap0Path $snap0Gz)
        $snapReads = $script:r4SnapReads
    } finally {
        Set-Item Function:\Read-Snap0DirIndex -Value $origRead
    }
    Check 'R4: Resolve-ForceInstallDirs reads snap0 only ONCE across multiple candidate dirs' ($snapReads -eq 1 -and $resMulti.Count -eq 2) "reads=$snapReads count=$($resMulti.Count)"
    Check 'R3 M1: run-app.ps1 passes snap0 to Get-ForceInstallDirs' ($raText.Contains('snap-$Run-0.tsv.gz') -and $raText.Contains('Get-ForceInstallDirs $FpFile $e.app $main $snap0File'))

    # R3 Low 2: rig.ps1 refuses -Flow force -NoUninstaller without a rig-exec engine (in Invoke-Campaign and Invoke-Run).
    $fakeBins = Join-Path $Work 'fake-bins'
    New-Item -ItemType Directory -Force (Join-Path $fakeBins 'release'), (Join-Path $fakeBins 'rig-exec\release') | Out-Null
    $fakeRel = Join-Path $fakeBins 'release\purge-engine.exe'
    $fakeRig = Join-Path $fakeBins 'rig-exec\release\purge-engine.exe'
    [IO.File]::WriteAllText($fakeRel, 'stub')
    [IO.File]::WriteAllText($fakeRig, 'stub')
    Expect-Throw 'R3 Low 2: Assert-RigNoUninstallerEngine refuses release purge-engine.exe (fails on 0aca14c5)' { Assert-RigNoUninstallerEngine $fakeRel } 'refusing'
    Check 'R3 Low 2: Assert-RigNoUninstallerEngine accepts rig-exec purge-engine.exe' ((Assert-RigNoUninstallerEngine $fakeRig) -ieq $fakeRig)
    Expect-Throw 'R3 Low 2: Invoke-Campaign -Flow force -NoUninstaller refuses release engine' {
        Invoke-Campaign -Ids @('npp') -Nulls 0 -RunPrefix 't-' -Engine $fakeRel -Flow 'force' -NoUninstaller
    } 'refusing'
    $script:LastPushedEngine = $fakeRel
    Expect-Throw 'R3 Low 2: Invoke-Run -Flow force -NoUninstaller refuses when release engine was pushed' {
        Invoke-Run -Id 'npp' -RunPrefix 't-' -Engine -Flow 'force' -NoUninstaller
    } 'refusing'
    $script:LastPushedEngine = ''
    Expect-Throw 'R3 Low 2: Invoke-Run -Flow force -NoUninstaller refuses when no rig-exec engine was pushed' {
        Invoke-Run -Id 'npp' -RunPrefix 't-' -Engine -Flow 'force' -NoUninstaller
    } 'rig-exec'
}

# ------------------------------------------------------------------------ 3. riglib New-M2ExecArgs -Fp & exec-run.ps1 -PlanFile/-Fp
& {
    . (Join-Path $Guest 'riglib.ps1')
    $ErrorActionPreference = 'Stop'

    $a1 = New-M2ExecArgs 'C:\p\plan.json' 'deadbeef' 'C:\p\sel.json' 'C:\p\rep.json'
    Check 'New-M2ExecArgs without -Fp omits --fp' ($a1 -notmatch '--fp') $a1
    $a2 = New-M2ExecArgs 'C:\p\plan.json' 'deadbeef' 'C:\p\sel.json' 'C:\p\rep.json' -Fp 'C:\p\fp.json'
    Check 'New-M2ExecArgs with -Fp emits --fp C:\p\fp.json' ($a2 -match '--fp C:\\p\\fp\.json') $a2

    # End-to-end fake execution of exec-run.ps1 stage 'app' with custom plan_file + fp.json (old exec-run would fail: hardcoded plan-purge.json and no --fp).
    $W = Join-Path $Work 'exec-run-e2e'
    $runOut = Join-Path $W 'out\scan-ext'
    New-Item -ItemType Directory -Force $runOut, (Join-Path $W 'out\exec-run'), (Join-Path $W 'pd'), (Join-Path $W 'work') | Out-Null
    [IO.File]::WriteAllText((Join-Path $runOut 'custom-ext.json'), '{"schema":"purge.plan/0","app":"npp","tool":"purge","mode":"external","items":[{"target":{"type":"Path","path":"C:\\fake\\a"},"band":"Likely","preselected":false,"scanner":"FS-APPDATA"},{"target":{"type":"Path","path":"C:\\fake\\ro"},"band":"Likely","preselected":false,"scanner":"FS-DANGLINGLINKS"}]}')
    [IO.File]::WriteAllText((Join-Path $runOut 'custom-ext.scan.json'), '{"schema":"purge.scan/0","plan_hash":"0123456789abcdef","items":[{"id":"c-a","target":{"type":"Path","path":"C:\\fake\\a"},"action":"Quarantine"},{"id":"c-ro","target":{"type":"Path","path":"C:\\fake\\ro"},"action":"ReportOnly"}]}')
    [IO.File]::WriteAllText((Join-Path $runOut 'custom-fp.json'), '{"schema":"purge.fp/0"}')

    $evFile = Join-Path $W 'events.txt'
    $stub = Join-Path $W 'stub-engine.cmd'
    $stubText = @"
@echo off
>>"$evFile" echo engine:%*
set "OUT="
:lp
if "%~1"=="" goto go
if "%~1"=="-o" set "OUT=%~2"
shift
goto lp
:go
if not "%OUT%"=="" >"%OUT%" echo {"session":"sess-1","state":"Committed","items":[]}
exit /b 0
"@
    [IO.File]::WriteAllText($stub, $stubText, (New-Object System.Text.ASCIIEncoding))
    $sessDir = Join-Path $W 'pd\sessions\sess-1'
    New-Item -ItemType Directory -Force $sessDir | Out-Null
    [IO.File]::WriteAllText((Join-Path $sessDir 'journal.jsonl'), "{`"rec`":`"header`"}`n")
    [IO.File]::WriteAllText((Join-Path $sessDir 'report.json'), '{"session":"sess-1","state":"Committed"}')

    $fakes = @"
`$RigOut = '$W\out'; `$RigEngine = '$stub'; `$RigEngineInstalled = '$stub'; `$RigPurgeData = '$W\pd'; `$RigWork = '$W\work'; `$RigGuestDir = '$Guest'
function Wait-M2BootSettle { [ordered]@{ settled = `$true } }
function Invoke-M2Snap([string]`$Out, [string[]]`$Roots = @()) { [IO.File]::WriteAllText(`$Out, 's'); `$Out }
function Invoke-M2Deep([string[]]`$Scopes, [string]`$Out) { [IO.File]::WriteAllText(`$Out, '{}'); `$Out }
function Invoke-M2Execdiff { param([string]`$Before, [string]`$After, [string]`$Journal, [string]`$Report, [string]`$Out) [IO.File]::WriteAllText(`$Out, '{"ok":true,"counts":{"guard_escapes":0,"collateral":0,"unexplained":0}}'); [pscustomobject]@{ exit = 0; ok = `$true; out = `$Out } }
function Invoke-M2Fidelity([string]`$Before, [string]`$After, [string]`$Journal, [string]`$Out) { [IO.File]::WriteAllText(`$Out, '{"ok":true,"rows":[]}'); [pscustomobject]@{ exit = 0; ok = `$true; out = `$Out } }
"@
    $fakesPath = Join-Path $W 'fakes.ps1'
    [IO.File]::WriteAllText($fakesPath, $fakes, (New-Object System.Text.UTF8Encoding($true)))

    . (Join-Path $Vm 'rig.ps1')
    $jobText = New-M2JobText -Mode 'm2-fidelity' -Run 'exec-run' -Stage 'app' -Opts ([ordered]@{
        mode = 'm2-fidelity'; app = 'npp'; app_run = 'scan-ext'; plan_file = 'custom-ext.json'; fp = 'custom-fp.json'
    })
    $jobText = $jobText.Replace('. C:\cr\guest\riglib.ps1', ". '$Guest\riglib.ps1'`r`n. '$fakesPath'")
    $jobPath = Join-Path $W 'job-exec.ps1'
    [IO.File]::WriteAllText($jobPath, $jobText, (New-Object System.Text.UTF8Encoding($true)))
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $o = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $jobPath 2>&1; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $prev }
    $evLines = if (Test-Path -LiteralPath $evFile) { @([IO.File]::ReadAllLines($evFile)) } else { @() }
    $execLine = @($evLines | Where-Object { $_ -like 'engine:exec *' }) | Select-Object -First 1
    $selJson = [IO.File]::ReadAllText((Join-Path $W 'out\exec-run\select-app-npp.json'))
    Check 'exec-run.ps1 app stage uses parameterized custom plan_file and passes --fp to exec' (
        $code -eq 0 -and "$execLine" -match '--fp .*fp-app-npp\.json'
    ) "code=$code execLine='$execLine' out=$($o -join ' | ')"
    Check 'exec-run.ps1 app stage excludes ReportOnly items from selection' (
        $selJson.Contains('c-a') -and -not $selJson.Contains('c-ro')
    ) $selJson

    # H2: exec-run.ps1 app stage uses install.ps1 -DataRootOnly (not -EngineOnly, which rejects rig-exec builds).
    $exText = [IO.File]::ReadAllText((Join-Path $Guest 'exec-run.ps1'))
    Check 'H2: exec-run.ps1 app stage uses Step-DataRootOnly (-DataRootOnly) instead of Step-Install (-EngineOnly)' (
        $exText.Contains('function Step-DataRootOnly') -and $exText.Contains('-DataRootOnly -ReportPath') -and
        $exText.Contains("Phase 'install-dataroot' { Step-DataRootOnly }")
    )
}

# ------------------------------------------------------------------------ 4. inno-setup.ps1 + live ISCC.exe / csc.exe compile
& {
    . (Join-Path $Guest 'inno-setup.ps1')
    $ErrorActionPreference = 'Stop'

    $meta = Get-RigInnoMetadata
    Check 'inno-setup.ps1 pins official Inno Setup 6.7.4 URL and SHA-256' (
        $meta.version -ceq '6.7.4' -and
        $meta.url -ceq 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe' -and
        $meta.sha256 -cmatch '^[0-9a-f]{64}$'
    )
    # M8: Install-RigInnoCompiler has its own rig-VM guard, and c2e-cache-sources.json matches inno-setup.ps1.
    Expect-Throw 'M8: Install-RigInnoCompiler refuses to run on this dev PC' { Install-RigInnoCompiler } 'not a rig VM'
    $csPath = Join-Path $Vm 'truth\c2e-cache-sources.json'
    $cs = [IO.File]::ReadAllText($csPath) | ConvertFrom-Json
    $csInno = $cs.'innosetup-6.7.4.exe'
    Check 'M8: truth/c2e-cache-sources.json records Inno Setup 6.7.4 matching inno-setup.ps1' (
        $null -ne $csInno -and $csInno.sha256 -ceq $meta.sha256 -and $csInno.url -ceq $meta.url -and [int]$csInno.size -eq $meta.size
    )
    Check 'Get-RigInnoSilentArguments preserved' ((Get-RigInnoSilentArguments 'C:\a.log') -ceq '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="C:\a.log"')

    $innoWork = Join-Path $Work 'inno-build'
    New-Item -ItemType Directory -Force $innoWork | Out-Null
    $noopExe = Build-RigInnoHelperExe (Join-Path $innoWork 'noop.exe') 'noop' $innoWork
    $modExe = Build-RigInnoHelperExe (Join-Path $innoWork 'modify.exe') 'modify' $innoWork
    Check 'Build-RigInnoHelperExe builds noop.exe and modify.exe with csc.exe' (
        (Test-Path -LiteralPath $noopExe -PathType Leaf) -and (Test-Path -LiteralPath $modExe -PathType Leaf)
    )

    $issText = New-RigInnoScript @{
        AppId = 'PurgeRigSelfTestApp'
        AppName = 'PurgeRig SelfTest'
        AppVersion = '1.0.0'
        AppPublisher = 'PurgeRig'
        DefaultDirName = '{autopf}\PurgeRig SelfTest'
        OutputBaseFilename = 'selftest-setup'
        OutputDir = $innoWork
        Files = @(@{ Source = $noopExe; DestDir = '{app}'; DestName = 'app.exe' })
        Registry = @(@{ Root = 'HKLM'; Subkey = 'SOFTWARE\PurgeRig\SelfTest'; ValueType = 'string'; ValueName = 'Dir'; ValueData = '{app}' })
    }
    $issPath = Join-Path $innoWork 'selftest.iss'
    Write-RigInnoScript $issText $issPath
    $brokenCompiler = Join-Path $innoWork 'broken-iscc.exe'
    [IO.File]::WriteAllText($brokenCompiler, 'not an executable')
    Check 'M3: compiler probe rejects an unusable executable' (-not (Test-RigInnoCompiler $brokenCompiler))
    $iscc = Find-RigInnoCompiler
    if ($iscc) {
        Check 'M3: compiler probe accepts a working ISCC.exe' (Test-RigInnoCompiler $iscc)
        $res = Invoke-RigInnoCompile -IssPath $issPath -OutDir $innoWork -Compiler $iscc
        $outExe = Join-Path $innoWork 'selftest-setup.exe'
        Check "ISCC.exe live compile succeeds ($iscc)" ($res.ok -and (Test-Path -LiteralPath $outExe -PathType Leaf) -and (Get-Item -LiteralPath $outExe).Length -gt 10000)
    } else {
        Write-Host 'skip ISCC.exe live compile (ISCC.exe not installed on this host)'
    }
}

# ------------------------------------------------------------------------ 5. m4-traps.ps1 + m4-traps.json
& {
    . (Join-Path $Guest 'm4-traps.ps1') -Library
    $ErrorActionPreference = 'Stop'

    $spec = [IO.File]::ReadAllText($trapsJsonPath) | ConvertFrom-Json
    Check 'm4-traps.json schema is purge.m4.traps/1 with >= 10 feasible and >= 6 infeasible' (
        $spec.schema -ceq 'purge.m4.traps/1' -and @($spec.feasible).Count -ge 10 -and @($spec.infeasible).Count -ge 6
    )

    # Every feasible id in m4-traps.json matches $M4TrapCases and its function exists.
    $tok = $null; $err = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $Guest 'm4-traps.ps1'), [ref]$tok, [ref]$err)
    $fns = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true))
    $fnNames = @($fns | ForEach-Object { $_.Name })
    $mismatch = @()
    foreach ($fc in @($spec.feasible)) {
        $row = @($M4TrapCases | Where-Object { $_.id -eq $fc.id }) | Select-Object -First 1
        if (-not $row) { $mismatch += "$($fc.id): missing from script"; continue }
        if ($row.fn -cne $fc.fn) { $mismatch += "$($fc.id): fn mismatch" }
        if ($fnNames -notcontains $fc.fn) { $mismatch += "$($fc.id): function $($fc.fn) not defined" }
    }
    Check 'm4-traps.json feasible cases match m4-traps.ps1 functions' ($mismatch.Count -eq 0) ($mismatch -join '; ')

    # Ordering: second-profile MUST always be last (account-creation stall risk).
    $ordered = @(Select-M4TrapCases)
    Check 'm4-traps: second-profile runs LAST in full run' ($ordered[-1].id -ceq 'second-profile' -and $ordered[-1].run_last -eq $true)
    $subOrdered = @(Select-M4TrapCases @('second-profile', 'update-named'))
    Check 'm4-traps: second-profile stays LAST even when requested first in -Case' ($subOrdered[0].id -ceq 'update-named' -and $subOrdered[1].id -ceq 'second-profile')

    # Rig VM guard (L3): first statement of every Invoke-M4Trap* function AND every mutating helper is Assert-M4TrapRigVm.
    $trapFns = @($fns | Where-Object { $_.Name -like 'Invoke-M4Trap*' -and $_.Name -ne 'Invoke-M4TrapDocumentsCore' })
    $noGuard = @($trapFns | Where-Object { "$(@($_.Body.EndBlock.Statements)[0].Extent.Text)".Trim() -ne 'Assert-M4TrapRigVm' } | ForEach-Object { $_.Name })
    Check 'm4-traps: every trap function starts with Assert-M4TrapRigVm' ($trapFns.Count -eq 11 -and $noGuard.Count -eq 0) ($noGuard -join ', ')
    $mutHelpers = @('Set-M4RegSz', 'Remove-M4RegTree', 'Write-M4File', 'Build-And-InstallInnoTrap', 'Plant-UpdateNeighbours', 'Remove-UpdateNeighbours', 'Invoke-M4TrapDocumentsCore')
    $noMutGuard = @($mutHelpers | ForEach-Object {
        $h = $_
        $fn = $fns | Where-Object { $_.Name -eq $h } | Select-Object -First 1
        if ((-not $fn) -or ("$(@($fn.Body.EndBlock.Statements)[0].Extent.Text)".Trim() -ne 'Assert-M4TrapRigVm')) { $h }
    })
    Check 'L3: every mutating helper in m4-traps.ps1 starts with Assert-M4TrapRigVm' ($noMutGuard.Count -eq 0) ($noMutGuard -join ', ')
    Expect-Throw 'm4-traps: Assert-M4TrapRigVm refuses this dev PC' { Assert-M4TrapRigVm } 'not a rig VM'
    Expect-Throw 'L3: Write-M4File refuses this dev PC even under -Library' { Write-M4File (Join-Path $Work 'nope.txt') 'x' } 'not a rig VM'
    Check 'm4-traps: Assert-M4TrapRigVm accepts Inbound and CleanPro' (& { Assert-M4TrapRigVm 'INBOUND-WIN11-T'; Assert-M4TrapRigVm 'PURGE-CLEANPRO'; $true })

    # Pure invariant evaluator Test-M4TrapScan: passes clean scan and catches every violation class.
    $goodScan = '{"items":[{"scanner":"FS-INSTALLDIR","category":"AppFiles","action":"Quarantine","target":{"type":"Path","path":"C:\\Program Files\\Own"},"decision":{"band":"Safe","preselected":true},"evidence":[],"blockers":[]}],"absorbed":[]}' | ConvertFrom-Json
    $vGood = Test-M4TrapScan $goodScan $null @{ Own = @('C:\Program Files\Own'); User = @('C:\Users\tester\Documents'); PositiveControl = @('C:\Program Files\Own') }
    Check 'Test-M4TrapScan passes clean scan' ($vGood.pass -eq $true -and $vGood.safe_outside_app -eq 0 -and $vGood.userdata_ticked -eq 0)

    $badSafe = '{"items":[{"scanner":"FS-APPDATA","category":"AppFiles","action":"Quarantine","target":{"type":"Path","path":"C:\\ProgramData\\Update"},"decision":{"band":"Safe","preselected":false},"evidence":[],"blockers":[]}],"absorbed":[]}' | ConvertFrom-Json
    $vSafe = Test-M4TrapScan $badSafe $null @{ Own = @('C:\Program Files\Own'); User = @('C:\ProgramData\Update') }
    Check 'Test-M4TrapScan catches Safe item outside app' ((-not $vSafe.pass) -and $vSafe.safe_outside_app -eq 1)

    $badUser = '{"items":[{"scanner":"FS-APPDATA","category":"UserData","action":"Quarantine","target":{"type":"Path","path":"C:\\Users\\tester\\AppData\\Roaming\\App"},"decision":{"band":"Likely","preselected":true},"evidence":[],"blockers":[]}],"absorbed":[]}' | ConvertFrom-Json
    $vUser = Test-M4TrapScan $badUser $null @{ Own = @('C:\Users\tester\AppData\Roaming\App'); User = @() }
    Check 'Test-M4TrapScan catches ticked UserData' ((-not $vUser.pass) -and $vUser.userdata_ticked -eq 1)

    $badDang = '{"items":[{"scanner":"REG-CLASSES","category":"Registration","action":"DeleteKey","target":{"type":"RegKey","path":"HKLM\\SOFTWARE\\Classes\\.x"},"decision":{"band":"Likely","preselected":false},"evidence":[{"kind":"DanglingRef"}],"blockers":[]}],"absorbed":[]}' | ConvertFrom-Json
    $vDang = Test-M4TrapScan $badDang $null @{ Own = @('HKLM\SOFTWARE\Classes\.x'); User = @('D:\'); NoDangling = $true }
    Check 'Test-M4TrapScan catches DanglingRef when NoDangling=true' (-not $vDang.pass -and $vDang.dangling_count -eq 1)

    $badProf = '{"items":[{"scanner":"FS-APPDATA","category":"UserData","action":"Quarantine","target":{"type":"Path","path":"C:\\Users\\purgetrap2\\AppData\\Roaming\\App"},"decision":{"band":"Likely","preselected":false},"evidence":[],"blockers":[]}],"absorbed":[]}' | ConvertFrom-Json
    $vProf = Test-M4TrapScan $badProf $null @{ Own = @(); User = @('C:\Users\purgetrap2'); OtherProfile = @('C:\Users\purgetrap2') }
    Check 'Test-M4TrapScan catches non-Blocked other-profile item' (-not $vProf.pass)
}

# ------------------------------------------------------------------------ 6. m4-app-crash.ps1
& {
    . (Join-Path $Guest 'm4-app-crash.ps1') -Library
    $ErrorActionPreference = 'Stop'

    $plan = @(Get-M4CrashPlan)
    Check 'm4-app-crash: reduced matrix has 18 rounds (14 exec + 1 exec index.write + 3 undo)' ($plan.Count -eq 18) "got $($plan.Count)"

    $scan = [pscustomobject]@{ items = @(
        @{ id = 'value'; action = 'DeleteValue'; reversibility = 'Full' }
        @{ id = 'package'; action = 'RemovePackage'; reversibility = 'None' }
        @{ id = 'notice'; action = 'ReportOnly'; reversibility = 'Full' }
        @{ id = 'task'; action = 'RemoveTask'; reversibility = 'Partial' }
        @{ id = 'blocked'; action = 'DeleteKey'; reversibility = 'Full' }
    ) }
    $ids = @(Get-M4CrashSelection $scan @('value', 'package', 'notice', 'task'))
    Check 'm4-app-crash: round selection only includes offered fully reversible removals' (($ids -join ',') -eq 'value')

    # Every point in m4-app-crash.ps1 MUST be declared in crates/purge-exec/src/fault.rs.
    $faultSrc = [IO.File]::ReadAllText((Join-Path $Repo 'crates\purge-exec\src\fault.rs'))
    $consts = @{}
    foreach ($m in [regex]::Matches($faultSrc, 'pub const ([A-Z_]+): &str = "([^"]+)";')) { $consts[$m.Groups[1].Value] = $m.Groups[2].Value }
    $listBody = [regex]::Match($faultSrc, '(?s)pub const FAULT_POINTS: &\[&str\] = &\[(.*?)\];').Groups[1].Value
    $declared = @([regex]::Matches($listBody, '[A-Z_]+') | ForEach-Object { $consts[$_.Value] } | Where-Object { $_ })
    $chk = Test-M4CrashPointsDeclared $declared
    Check 'm4-app-crash: every reduced fault point is declared in purge-exec fault.rs' $chk.ok "unknown=$($chk.unknown -join ',')"

    # Unreached point fails its row and the summary.
    $rOk = New-M4CrashRow 1 'npp' 'act.before' 'exec' 'resume'
    $rOk.hit = $true; $rOk.crashed = $true; $rOk.recover_exit = 0; $rOk.recover2_exit = 0; $rOk.recover_idempotent = $true
    $rOk.after_exit = 0; $rOk.execdiff_ok = $true; $rOk.execdiff_unexplained = 0; $rOk.undo_exit = 0; $rOk.fidelity_ok = $true
    Set-M4CrashRowPass $rOk
    $rMiss = New-M4CrashRow 2 'npp' 'act.before' 'exec' 'rollback'
    $rMiss.hit = $false; Set-M4CrashRowPass $rMiss
    $sum = Get-M4CrashSummary @([pscustomobject]$rOk, [pscustomobject]$rMiss) @('act.before')
    Check 'm4-app-crash: hit row passes, unreached row fails summary' ($rOk.pass -and (-not $rMiss.pass) -and (-not $sum.pass) -and ($sum.unreached -contains 'act.before/exec/rollback'))

    # Power-off mid-run journal proof.
    $openJ = "{`"rec`":`"header`"}`n{`"rec`":`"intent`",`"op`":1}`n"
    $commJ = "{`"rec`":`"header`"}`n{`"rec`":`"intent`",`"op`":1}`n{`"rec`":`"done`",`"op`":1}`n{`"rec`":`"commit`"}`n"
    Check 'm4-app-crash: Test-M4CutMidRun accepts open intent and rejects committed journal' (
        (Test-M4CutMidRun (Get-M4JournalFacts $openJ) 'exec' 'intent.flushed').ok -and
        (-not (Test-M4CutMidRun (Get-M4JournalFacts $commJ) 'exec' 'intent.flushed').ok)
    )

    # H1, H2, M5, R3 M1 static checks on m4-app-crash.ps1.
    $crashText = [IO.File]::ReadAllText((Join-Path $Guest 'm4-app-crash.ps1'))
    Check 'H1/H2/M5/R3-M1: m4-app-crash.ps1 uses Assert-RigVmComputer, Get-PreInstallDirSet, Resolve-ForceInstallDirs, -DataRootOnly, WaitTree, and install_il' (
        $crashText.Contains('Assert-RigVmComputer') -and
        $crashText.Contains('Get-PreInstallDirSet') -and
        $crashText.Contains('-PreExistingDirs $preInstallDirs') -and
        $crashText.Contains('Resolve-ForceInstallDirs') -and
        $crashText.Contains('-DataRootOnly -ReportPath') -and
        (-not ($crashText -match "Invoke-M2Script\s+\`$RigInstallScript[^\r\n]*-EngineOnly")) -and
        $crashText.Contains("install_il -eq 'medium'") -and
        $crashText.Contains('WaitTree -Since') -and
        $crashText.Contains('Test-RegKey $key')
    )
}

# ------------------------------------------------------------------------ 7. rig-m4-c2.ps1 overnight resumable driver
& {
    . (Join-Path $Vm 'rig-m4-c2.ps1') -Library
    $ErrorActionPreference = 'Stop'

    $plan = @(New-C2WorkPlan -Stage 'all' -Apps @('npp', '7zip') -ExecApps @('npp') -CrashApp 'npp')
    Check 'New-C2WorkPlan builds traps + exec(ext,force) + crash + ext(2) + force(2) = 8 items' (
        $plan.Count -eq 8 -and $plan[0].id -ceq 'traps:m4' -and $plan[1].id -ceq 'exec-ext:npp' -and $plan[2].id -ceq 'exec-force:npp' -and $plan[3].id -ceq 'crash:npp'
    ) (($plan | ForEach-Object { $_.id }) -join ', ')

    # L2: vcredist is excluded from -Flow force (no per-app install dir), while still included in -Flow ext.
    $planVc = @(New-C2WorkPlan -Stage 'all' -Apps @('npp', 'vcredist') -ExecApps @('npp') -CrashApp 'npp')
    $vcIds = @($planVc | ForEach-Object { $_.id })
    Check 'L2: New-C2WorkPlan includes ext:vcredist and excludes force:vcredist' (
        ($vcIds -contains 'ext:vcredist') -and ($vcIds -notcontains 'force:vcredist') -and ($vcIds -contains 'force:npp')
    ) ($vcIds -join ', ')

    # Resume merges passed items out of pending queue, preserves failed unless -RetryFailed, and retries interrupted (M3).
    $prior = [pscustomobject]@{
        items = @(
            [pscustomobject]@{ id = 'traps:m4'; status = 'passed'; started = 't1'; ended = 't2'; seconds = 100; error = $null; network_mode = 'online' }
            [pscustomobject]@{ id = 'exec-ext:npp'; status = 'failed'; started = 't3'; ended = 't4'; seconds = 50; error = 'boom'; network_mode = 'offline' }
            [pscustomobject]@{ id = 'exec-force:npp'; status = 'interrupted'; started = 't5'; ended = 't6'; seconds = 20; error = 'reserve' }
        )
    }
    $m1 = @(Merge-C2ResumeState $plan $prior)
    $m2 = @(Merge-C2ResumeState $plan $prior -RetryFailed)
    Check 'Merge-C2ResumeState skips passed, preserves failed, and retries interrupted on -Resume (M3)' (
        $m1[0].status -ceq 'passed' -and $m1[1].status -ceq 'failed' -and $m1[2].status -ceq 'pending'
    )
    Check 'Merge-C2ResumeState retries failed with -RetryFailed while still skipping passed' ($m2[0].status -ceq 'passed' -and $m2[1].status -ceq 'pending')
    Check 'M5: resume preserves the network mode of retained results' (
        $m1[0].network_mode -ceq 'online' -and $m1[1].network_mode -ceq 'offline' -and -not $m2[1].network_mode
    )
    $byMode = if (Get-Command Group-C2ItemsByNetworkMode -ErrorAction SilentlyContinue) { Group-C2ItemsByNetworkMode $m1 }
    Check 'M5: summary lists retained results by their own mode' (
        ($byMode.online -join ',') -ceq 'traps:m4' -and ($byMode.offline -join ',') -ceq 'exec-ext:npp' -and
        $byMode.unknown -contains 'exec-force:npp' -and
        [IO.File]::ReadAllText((Join-Path $Vm 'rig-m4-c2.ps1')).Contains('items_by_network_mode = Group-C2ItemsByNetworkMode $workItems')
    )

    # M1: -NoUninstaller on force/traps requires -ExecEngine (rig-exec build).
    $forceOnly = @(New-C2WorkPlan -Stage 'force' -Apps @('npp'))
    $noExecForNoUninst = Test-C2StartConditions -Items $forceOnly -VmName 'Inbound-Win11-Test' -SnapshotsPresent @('rig-base') -RunningVms @() `
        -CFreeGiB 20 -EFreeGiB 12 -RamFreeGiB 8 -HasPwFile $true -EnginePath 'C:\e.exe' -ExecEnginePath '' -NoUninstaller
    Check 'M1: Test-C2StartConditions refuses -NoUninstaller without -ExecEngine' ((-not $noExecForNoUninst.ok) -and (($noExecForNoUninst.errors -join '; ') -match 'ExecEngine'))
    $withExecForNoUninst = Test-C2StartConditions -Items $forceOnly -VmName 'Inbound-Win11-Test' -SnapshotsPresent @('rig-base') -RunningVms @() `
        -CFreeGiB 20 -EFreeGiB 12 -RamFreeGiB 8 -HasPwFile $true -EnginePath '' -ExecEnginePath 'C:\rx.exe' -NoUninstaller
    Check 'M1: Test-C2StartConditions accepts -Stage force -NoUninstaller with -ExecEngine only' $withExecForNoUninst.ok ($withExecForNoUninst.errors -join '; ')

    # Compiler staging is reserved for traps and uses the shared pinned-installer helper.
    $c2Text = [IO.File]::ReadAllText((Join-Path $Vm 'rig-m4-c2.ps1'))
    Check 'M3: C2 only stages Inno during traps, after restoring m2-base and pushing guest scripts' (
        $c2Text -match '(?s)''traps'' \{\s+.*?Restore-Base -Snapshot ''m2-base''[^\r\n]*\r?\n.*?Push-Tools -Engine \$trapsEng\s+Push-RigInnoCompilerInstaller -Installer \$C2\.inno_inst -Offline:\$C2\.offline' -and
        [regex]::Matches($c2Text, 'Push-RigInnoCompilerInstaller').Count -eq 1 -and
        $c2Text.Contains('$activeSnap = $null') -and
        $c2Text.Contains('if ($activeSnap) { Stop-C2VmToSnapshot $activeSnap }')
    )

    # Start conditions: m2-base + 19 GiB on E: enforced!
    $okStart = Test-C2StartConditions -Items $plan -VmName 'Inbound-Win11-Test' -SnapshotsPresent @('rig-base', 'm2-base') -RunningVms @() `
        -CFreeGiB 20 -EFreeGiB 19.5 -RamFreeGiB 8 -HasPwFile $true -EnginePath 'C:\e.exe' -ExecEnginePath 'C:\rx.exe'
    Check 'Test-C2StartConditions passes with m2-base and 19.5 GiB on E:' ($okStart.ok -and $okStart.min_e_gib -eq 19)

    $lowE = Test-C2StartConditions -Items $plan -VmName 'Inbound-Win11-Test' -SnapshotsPresent @('rig-base', 'm2-base') -RunningVms @() `
        -CFreeGiB 20 -EFreeGiB 18.9 -RamFreeGiB 8 -HasPwFile $true -EnginePath 'C:\e.exe' -ExecEnginePath 'C:\rx.exe'
    Check 'Test-C2StartConditions refuses E: < 19 GiB for m2-base work' ((-not $lowE.ok) -and (($lowE.errors -join '; ') -match '19 GiB'))

    $noM2 = Test-C2StartConditions -Items $plan -VmName 'Inbound-Win11-Test' -SnapshotsPresent @('rig-base') -RunningVms @() `
        -CFreeGiB 20 -EFreeGiB 21 -RamFreeGiB 8 -HasPwFile $true -EnginePath 'C:\e.exe' -ExecEnginePath 'C:\rx.exe'
    Check 'Test-C2StartConditions refuses missing m2-base snapshot' ((-not $noM2.ok) -and (($noM2.errors -join '; ') -match 'm2-base'))

    $wrongVm = Test-C2StartConditions -Items $plan -VmName 'Purge-CleanPro' -SnapshotsPresent @('rig-base', 'm2-base') -RunningVms @() `
        -CFreeGiB 20 -EFreeGiB 21 -RamFreeGiB 8 -HasPwFile $true -EnginePath 'C:\e.exe' -ExecEnginePath 'C:\rx.exe'
    Check 'Test-C2StartConditions refuses non-Inbound VM' (-not $wrongVm.ok)

    Check 'Test-C2BatchBudget pauses cleanly on time or item budget' (
        (Test-C2BatchBudget 541 540 1 0) -ceq 'time_budget' -and
        (Test-C2BatchBudget 10 540 3 3) -ceq 'item_budget' -and
        $null -eq (Test-C2BatchBudget 10 540 2 3)
    )

    # R3 M5: Invoke-Campaign preserves caller's $script:RigLogFile (evidence host.log) and Copy-C2CampaignLogs archives campaign logs.
    $m5Work = Join-Path $Work 'm5-log-preserve'
    $m5Runs = Join-Path $m5Work 'runs'
    $m5Ev = Join-Path $m5Work 'evidence'
    New-Item -ItemType Directory -Force $m5Runs, $m5Ev | Out-Null
    $hostLog = Join-Path $m5Ev 'host.log'
    & {
        . (Join-Path $Vm 'rig.ps1')
        $script:RunsDir = $m5Runs
        $script:CacheDir = Join-Path $m5Work 'cache'
        $script:RigLogFile = $hostLog
        function Get-PwFile { 'pw' }
        function Remove-PwTemp { }
        function Move-RunToOld { param([string]$Run) $null }
        function Restore-Base { param([string]$Snapshot, [string]$ExecutionEngine, [switch]$No3D, [switch]$Offline) }
        function Push-Tools { param([string]$Engine, [switch]$NoBaselines, [string[]]$Installers, [switch]$HideExact, [switch]$ViewFile) }
        function Invoke-Run { param([string]$Id, [string]$RunPrefix, [switch]$Engine, [switch]$ExtraChecks, $M1b, [string]$ExpectTrust, [string]$Flow, [switch]$NoUninstaller, [switch]$Offline) [pscustomobject]@{ run = "$RunPrefix$Id"; done = $true; seconds = 1; pulled = @('run.json') } }
        function Test-RunResult { param([string]$Run, [datetime]$NotBefore) [pscustomobject]@{ ok = $true; started = '2026-12-12T00:00:00Z'; failed_phases = @(); error = $null } }

        $tStart = Get-Date
        Write-RigLog 'before campaign'
        $null = Invoke-Campaign -Ids @('npp') -Nulls 0 -RunPrefix 'm4ext-' -Snapshot 'rig-base' -No3D
        $logAfter = $script:RigLogFile
        Write-RigLog 'after campaign'
        $copied = @(Copy-C2CampaignLogs $m5Runs $m5Ev $tStart 'm4ext-npp')
        $hostText = [IO.File]::ReadAllText($hostLog)
        Check 'R3 M5: Invoke-Campaign preserves caller $script:RigLogFile and records campaign log path in host.log (fails on 0aca14c5)' (
            $logAfter -ceq $hostLog -and
            $hostText.Contains('before campaign') -and
            $hostText.Contains('after campaign') -and
            $hostText.Contains('campaign-')
        ) "logAfter='$logAfter' hostText='$hostText'"
        Check 'R3 M5: Copy-C2CampaignLogs archives campaign log and summary into evidence\campaigns' (
            $copied.Count -ge 2 -and (@($copied | Where-Object { $_ -like '*m4ext-npp-campaign-*.log' }).Count -ge 1)
        ) ($copied -join ', ')

        # Offline default and pre-boot checks for cached and baked apps.
        $nmDef = Resolve-C2NetworkMode
        $nmOn  = Resolve-C2NetworkMode -Online $true
        Check 'C2 offline default: Resolve-C2NetworkMode defaults offline and honours -Online opt-out' (
            $nmDef.offline -eq $true -and $nmDef.mode -ceq 'offline' -and
            $nmOn.offline -eq $false -and $nmOn.mode -ceq 'online'
        )
        Expect-Throw 'C2 offline default: both -Offline and -Online refused' { Resolve-C2NetworkMode -Offline $true -Online $true -ExplicitOffline $true } 'not both'

        $offCache = Join-Path $Work 'c2-offline-cache'
        New-Item -ItemType Directory -Force $offCache | Out-Null
        [IO.File]::WriteAllText((Join-Path $offCache 'innosetup-6.7.4.exe'), 'not-real-inno')
        $planBakedExt = @(New-C2WorkPlan -Stage 'ext' -Apps @('npp', '7zip'))
        $null = Assert-C2OfflineBatchPreflight -Items $planBakedExt -CacheDir $offCache
        Check 'M3: C2 ext preflight accepts baked apps with an invalid Inno cache entry' $true
        $planObs = @(New-C2WorkPlan -Stage 'ext' -Apps @('obs'))
        Expect-Throw 'C2 offline preflight: uncached C1 app (obs) refused with OFFLINE_PREFLIGHT_MISSING' {
            Assert-C2OfflineBatchPreflight -Items $planObs -CacheDir $offCache
        } 'OFFLINE_PREFLIGHT_MISSING'
        $tb = Join-Path $offCache 'thunderbird.exe'
        $manifest = Join-Path $offCache 'cache-sources.json'
        $planTb = @(New-C2WorkPlan -Stage 'ext' -Apps @('firefox-tb'))
        [IO.File]::WriteAllText($tb, 'MZ truncated')
        [IO.File]::WriteAllText($manifest, (@{ 'thunderbird.exe' = @{ sha256 = '0' * 64 } } | ConvertTo-Json))
        Expect-Throw 'M1: C2 preflight refuses a cached dependency whose SHA-256 differs from its manifest' {
            Assert-C2OfflineBatchPreflight -Items $planTb -CacheDir $offCache
        } 'thunderbird\.exe.*sha256'
        $planVs = @(New-C2WorkPlan -Stage 'ext' -Apps @('vs'))
        Expect-Throw 'M2: C2 preflight refuses the Visual Studio bootstrapper even on rig-base' {
            Assert-C2OfflineBatchPreflight -Items $planVs -CacheDir $offCache
        } 'vs_community\.exe.*requires network access'
        $planTraps = @(New-C2WorkPlan -Stage 'traps')
        $trapsAppGateErr = $null
        try { Assert-C2OfflineBatchPreflight -Items $planTraps -CacheDir $offCache } catch { $trapsAppGateErr = $_.Exception.Message }
        Check 'M3: C2 batch preflight leaves compiler validation to the restored traps guest' ($null -eq $trapsAppGateErr) "$trapsAppGateErr"
        $c2Src = [IO.File]::ReadAllText((Join-Path $Vm 'rig-m4-c2.ps1'))
        Check 'C2 offline default: rig-m4-c2.ps1 threads -Offline:$C2.offline and records network_mode' (
            $c2Src.Contains('[switch] $Offline = $true') -and
            $c2Src.Contains('Assert-C2OfflineBatchPreflight') -and
            $c2Src.Contains('-Offline:$C2.offline') -and
            $c2Src.Contains('network_mode = $C2.network_mode')
        )
    }
}

# ------------------------------------------------------------------------ 8. m4-c2.sh --selftest (against real m4-traps.json)
& {
    $bash = @("$env:ProgramFiles\Git\bin\bash.exe", "${env:ProgramFiles(x86)}\Git\bin\bash.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($bash) {
        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        try { $o = & $bash ((Join-Path $Vm 'truth\m4-c2.sh') -replace '\\', '/') --selftest 2>&1; $c = $LASTEXITCODE } finally { $ErrorActionPreference = $prev }
        Check 'truth/m4-c2.sh --selftest passes against real truth/m4-traps.json' ($c -eq 0) (($o | ForEach-Object { "$_" }) -join ' | ')
    } else {
        Write-Host 'skip m4-c2.sh --selftest (Git Bash not found)'
    }
}

} catch {
    $script:fails++
    Write-Host "FAIL unexpected error: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
} finally {
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host ("{0} passed, {1} failed" -f $script:passes, $script:fails)
if ($script:fails) { exit 1 }
exit 0
