# Host self-test of the rig mode m3-elevated-ci (vm\rig-m3-ci.ps1, vm\guest\m3-ci.ps1; vm\RIG.md section 18). Needs no
# VM and starts nothing in one: the host driver is dot-sourced for its pure functions, and the guest runner runs on this
# host end to end against a fake bundle in a temporary directory (fake test executables built
# with the .NET Framework csc.exe). Windows PowerShell 5.1:
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\guest\tests\rig-m3-ci.tests.ps1
# Exit 0 when every check passes. (Not under guest\*.ps1, so nothing copies it to the guest.)
$ErrorActionPreference = 'Stop'
$Vm = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Guest = Join-Path $Vm 'guest'
$Repo = Split-Path -Parent $Vm
$script:passes = 0; $script:fails = 0
function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { $script:passes++; Write-Host "ok   $Name" } else { $script:fails++; Write-Host "FAIL $Name  $Detail" }
}
$Work = Join-Path ([IO.Path]::GetTempPath()) ('rig-m3-ci-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $Work | Out-Null

try {
# ------------------------------------------------------------------------------------------------ parse
$files = @((Join-Path $Vm 'rig-m3-ci.ps1'), (Join-Path $Guest 'm3-ci.ps1'), (Join-Path $Vm 'rig.ps1'), $PSCommandPath)
foreach ($f in $files) {
    $tok = $null; $err = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($f, [ref]$tok, [ref]$err)
    Check "parse $(Split-Path -Leaf $f)" (@($err).Count -eq 0) (@($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ')
    # Windows PowerShell reads a BOM-less script in the ANSI code page: ASCII only.
    if ($f -notmatch 'rig\.ps1$') { Check "ascii $(Split-Path -Leaf $f)" (-not ([IO.File]::ReadAllText($f) -match '[^\x00-\x7F]')) }
}
$rigText = [IO.File]::ReadAllText((Join-Path $Vm 'rig.ps1'))
Check 'rig.ps1 -Mode m3-elevated-ci hands over to rig-m3-ci.ps1' ($rigText -match "Mode -ceq 'm3-elevated-ci'" -and $rigText.Contains("'rig-m3-ci.ps1'"))
Check 'rig.ps1 forwards -AllowDirty and -Threads' ($rigText.Contains('AllowDirty = [bool]$M3AllowDirty; Threads = $M3Threads'))
$rigAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $Vm 'rig.ps1'), [ref]$null, [ref]$null)
$rigAliases = @($rigAst.ParamBlock.Parameters | ForEach-Object { $_.Attributes | Where-Object { $_.TypeName.Name -eq 'Alias' } | ForEach-Object { $_.PositionalArguments.Value } })
Check 'rig.ps1 takes -AllowDirty and -Threads (aliases of prefixed parameters)' ((@('AllowDirty', 'Threads') | Where-Object { $rigAliases -ccontains $_ }).Count -eq 2) ($rigAliases -join ',')
Check 'rig.ps1 refuses -Mode m3-elevated-ci with another -VmName' ($rigText.Contains("if (`$VmName -cne 'Inbound-Win11-Test') { Write-Host ""REFUSED: -Mode m3-elevated-ci"))
$ciAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $Vm 'rig-m3-ci.ps1'), [ref]$null, [ref]$null)
$vmFn = "$(@($ciAst.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-M3CiVm' }, $true))[0].Body.Extent.Text)"
$iBusy = $vmFn.IndexOf('Get-M3CiVmBusy'); $iStarted = $vmFn.IndexOf('$script:CiVmStarted = $true'); $iRestore = $vmFn.IndexOf('Restore-Base -Snapshot')
Check 'vm run: the running-VM check comes again right before Restore-Base, before the cleanup may touch the VM' ($iBusy -ge 0 -and $iBusy -lt $iStarted -and $iStarted -lt $iRestore) "$iBusy $iStarted $iRestore"
Check 'vm run: the step jobs use the capped timeout and the watched job' ($vmFn.Contains('Get-M3CiStepTimeout') -and $vmFn.Contains('$CI.step_cap') -and -not $vmFn.Contains('Invoke-GuestJob -Text (New-M3CiPhaseText'))
$ciText = [IO.File]::ReadAllText((Join-Path $Vm 'rig-m3-ci.ps1'))
Check 'main: refuses on tracked changes only' ($ciText.Contains('$wt0.tracked.Count -and -not $CI.allow_dirty') -and -not $ciText.Contains("status', '--porcelain')"))

& {
    . (Join-Path $Vm 'rig-m3-ci.ps1')
    $ErrorActionPreference = 'Stop'

    # ---------------------------------------------------------------------------- xtask ci coverage (drift check)
    $mainRs = [IO.File]::ReadAllText((Join-Path $Repo 'tools\xtask\src\main.rs'))
    $xs = Get-M3CiXtaskSteps $mainRs
    Check 'xtask: ten cargo steps read from main.rs' (@($xs.cargo).Count -eq 10) (@($xs.cargo) -join ' | ')
    Check 'xtask: the constants are substituted' (@($xs.cargo) -contains 'test --release -p purge-exec --features purge-exec/fault-inject,purge-exec/test-support')
    Check 'xtask: the named steps' ((@($xs.named) -join ',') -eq 'check-deps,notices --check,no-new-walks,baseline-sites,ui-strings,scanner-coverage,kb-lint,gen-dto --check') (@($xs.named) -join ',')
    $miss = @(Get-M3CiUncovered $xs)
    Check 'xtask: every step of ci is run in the guest or listed host-only' ($miss.Count -eq 0) ($miss -join '; ')
    $added = $mainRs.Replace('&["test", "--release", "--workspace"],', '&["test", "--release", "--workspace"], &["test", "-p", "purge-new"],')
    $m2 = @(Get-M3CiUncovered (Get-M3CiXtaskSteps $added))
    Check 'xtask: a new cargo step is reported' ($m2.Count -eq 1 -and $m2[0] -eq 'cargo test -p purge-new') ($m2 -join '; ')
    $named = $mainRs.Replace('println!("xtask ci: scanner-coverage");', 'println!("xtask ci: new-check"); println!("xtask ci: scanner-coverage");')
    $m3 = @(Get-M3CiUncovered (Get-M3CiXtaskSteps $named))
    Check 'xtask: a new named step is reported' ($m3.Count -eq 1 -and $m3[0] -eq 'new-check') ($m3 -join '; ')
    $gone = [regex]::Replace($mainRs, '&\[\s*"test",\s*"--release",\s*"-p",\s*"purge-exec",\s*"--features",\s*EXEC_TEST_FEATURES,?\s*\],' , '')
    $m4 = @(Get-M3CiUncovered (Get-M3CiXtaskSteps $gone))
    Check 'xtask: a step gone from ci is reported' ($m4.Count -eq 1 -and $m4[0] -like 'gone from xtask: *') ($m4 -join '; ')
    $steps = @(Get-M3CiCargoSteps)
    Check 'steps: xtask order, broker toolkit last' ((@($steps | ForEach-Object { $_.id }) -join ',') -eq 'workspace,engine-rig,exec-features,broker-toolkit')
    Check 'steps: each id is its args joined' (-not @($steps | Where-Object { $_.xtask -and ($_.args -join ' ') -cne $_.xtask }).Count)
    Check 'host-only: every entry has a reason' (-not @(Get-M3CiHostOnly | Where-Object { -not $_.why -or -not $_.step }).Count)
    $ex = @(Get-M3CiExclusions)
    Check 'exclusions: each has step, binary, test and reason' (-not @($ex | Where-Object { -not ($_.step -and $_.binary -and $_.test -and $_.reason) }).Count)
    Check 'exclusions: at most 5 (explicit and small)' ($ex.Count -le 5)

    # ---------------------------------------------------------------------------- cargo JSON
    $pk = @{ 'c:\r\crates\a\cargo.toml' = [pscustomobject]@{ name = 'purge-a'; version = '0.1.0' } }
    $lines = @(
        '{"reason":"compiler-artifact","package_id":"path+file:///C:/r/crates/a#purge-a@0.1.0","manifest_path":"C:\\r\\crates\\a\\Cargo.toml","target":{"kind":["lib"],"name":"purge_a"},"profile":{"test":true},"executable":"C:\\r\\target\\debug\\deps\\purge_a-1.exe","fresh":true}'
        '{"reason":"compiler-artifact","package_id":"path+file:///C:/r/crates/a#purge-a@0.1.0","manifest_path":"C:\\r\\crates\\a\\Cargo.toml","target":{"kind":["lib"],"name":"purge_a"},"profile":{"test":false},"executable":null,"fresh":true}'
        '{"reason":"compiler-artifact","package_id":"path+file:///C:/r/crates/a#purge-a@0.1.0","manifest_path":"C:\\r\\crates\\a\\Cargo.toml","target":{"kind":["bin"],"name":"a"},"profile":{"test":false},"executable":"C:\\r\\target\\debug\\a.exe","fresh":true}'
        '{"reason":"compiler-artifact","package_id":"path+file:///C:/r/crates/a#purge-a@0.1.0","manifest_path":"C:\\r\\crates\\a\\Cargo.toml","target":{"kind":["test"],"name":"it"},"profile":{"test":true},"executable":"C:\\r\\target\\debug\\deps\\it-2.exe","fresh":false}'
        '{"reason":"compiler-artifact","package_id":"path+file:///C:/r/crates/a#purge-a@0.1.0","manifest_path":"C:\\r\\crates\\a\\Cargo.toml","target":{"kind":["test"],"name":"it"},"profile":{"test":true},"executable":"C:\\r\\target\\debug\\deps\\IT-2.exe","fresh":false}'
        '{"reason":"build-finished","success":true}'
        'not json at all'
    )
    $arts = @(ConvertFrom-M3CiCargoJson $lines $pk)
    Check 'cargo json: three executables (no lib without one, no duplicate)' ($arts.Count -eq 3) (@($arts | ForEach-Object { $_.exe }) -join ', ')
    Check 'cargo json: kinds test, support, test' ((@($arts | ForEach-Object { $_.kind }) -join ',') -eq 'test,support,test')
    Check 'cargo json: package, version, directory and label' ($arts[0].package -eq 'purge-a' -and $arts[0].version -eq '0.1.0' -and $arts[0].cwd -eq 'C:\r\crates\a' -and $arts[2].label -eq 'purge-a test it')

    # ---------------------------------------------------------------------------- libtest
    $ok = "running 3 tests`r`ntest a::x ... ok`r`ntest a::y ... ignored`r`ntest a::z ... ok`r`n`r`ntest result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 4 filtered out; finished in 0.10s`r`n"
    $r = Get-M3CiLibtestResult $ok
    Check 'libtest: ok summary' ($r.summary -and $r.ok -and $r.passed -eq 2 -and $r.failed -eq 0 -and $r.ignored -eq 1 -and $r.filtered_out -eq 4 -and @($r.failing).Count -eq 0)
    $bad = "running 3 tests`ntest a::x ... ok`ntest a::y ... FAILED`ntest a::p - should panic ... FAILED`n`nfailures:`n`n---- a::y stdout ----`npanicked`n`nfailures:`n    a::p`n    a::y`n`ntest result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s`n"
    $r = Get-M3CiLibtestResult $bad
    Check 'libtest: failed summary with the failing names' ($r.summary -and -not $r.ok -and $r.failed -eq 2 -and (@($r.failing) -join ',') -eq 'a::y,a::p') (@($r.failing) -join ',')
    $r = Get-M3CiLibtestResult "running 1 test`nthread 'main' has overflowed its stack`n"
    Check 'libtest: a crash has no summary' (-not $r.summary -and $r.passed -eq 0)
    $threw = $false; try { Assert-M3CiHostPath 'E:\purge-build\target' 'x' } catch { $threw = $true }
    Check 'paths: another drive is refused' $threw
    $threw = $false; try { Assert-M3CiHostPath '\\server\share\purge' 'x' } catch { $threw = $true }
    Check 'paths: a UNC path is refused' $threw
    $threw = $false; try { Assert-M3CiHostPath "C:\Users\k$([char]0xE9)\purge" 'x' } catch { $threw = $true }
    Check 'paths: a non-ASCII path is refused' $threw
    $threw = $false; try { Assert-M3CiHostPath 'C:\Users\k\purge' 'x' } catch { $threw = $true }
    Check 'paths: C: is taken' (-not $threw)
    Check 'paths: relative with /' ((@(ConvertTo-M3CiRelative @('C:\r\target\debug\a.exe', 'c:\R\Target\debug\deps\b.exe') 'C:\r\target\') -join ',') -eq 'debug/a.exe,debug/deps/b.exe')
    $threw = $false; try { $null = @(ConvertTo-M3CiRelative @('C:\r\targetx\a.exe') 'C:\r\target') } catch { $threw = $true }
    Check 'paths: a file outside the base is refused' $threw
    Check 'job text: step' ((New-M3CiPhaseText 'step' 'engine-rig') -eq "& 'C:\cr\m3ci\m3-ci.ps1' -Phase 'step' -Step 'engine-rig'")
    $threw = $false; try { $null = New-M3CiPhaseText 'step' "x'; Remove-Item C:\" } catch { $threw = $true }
    Check 'job text: a step with quotes is refused' $threw
    $threw = $false; try { Assert-M3CiRunName '..\x' } catch { $threw = $true }
    Check 'run name: a path is refused' $threw
    $threw = $false; try { Assert-M3CiRunName 'x-m3-elevated-ci' } catch { $threw = $true }
    Check 'run name: prefix + m3-elevated-ci is taken' (-not $threw)

    # ---------------------------------------------------------------------------- job timeout, liveness, VM busy
    Check 'step timeout: workspace (67 binaries) is capped at 3 h' ((Get-M3CiStepTimeout 67 1800 10800) -eq 10800)
    Check 'step timeout: a small step keeps its sum' ((Get-M3CiStepTimeout 3 1800 10800) -eq (3 * 1830 + 900))
    Check 'step timeout: no binary counts as one' ((Get-M3CiStepTimeout 0 100 10800) -eq 1030)
    $t0 = [datetime]'2026-11-23T10:00:00'
    Check 'liveness: a fresh heartbeat is alive' ($null -eq (Get-M3CiStaleReason $t0.AddSeconds(899) $t0 $null 900))
    Check 'liveness: a heartbeat unchanged for 900 s is stale' ((Get-M3CiStaleReason $t0.AddSeconds(900) $t0 $null 900) -match 'heartbeat')
    Check 'liveness: guestcontrol failing for 900 s is stale' ((Get-M3CiStaleReason $t0.AddSeconds(1000) $t0.AddSeconds(950) $t0.AddSeconds(100) 900) -match 'guestcontrol')
    Check 'liveness: guestcontrol failing for a short while is not' ($null -eq (Get-M3CiStaleReason $t0.AddSeconds(1000) $t0.AddSeconds(950) $t0.AddSeconds(500) 900))
    $ok0 = [pscustomobject]@{ code = 0; out = @('') }
    Check 'vm busy: nothing running and the VM off or saved is free' ($null -eq (Get-M3CiVmBusy $ok0 'poweroff' 'X') -and $null -eq (Get-M3CiVmBusy $ok0 'saved' 'X'))
    Check 'vm busy: a running VM refuses' ((Get-M3CiVmBusy ([pscustomobject]@{ code = 0; out = @('"Purge-CleanPro" {1234}') }) 'poweroff' 'X') -match 'Purge-CleanPro')
    Check 'vm busy: our VM starting refuses' ((Get-M3CiVmBusy $ok0 'starting' 'X') -match "state 'starting'")
    Check 'vm busy: a failed list refuses' ((Get-M3CiVmBusy ([pscustomobject]@{ code = 1; out = @('VBOX_E_x') }) 'poweroff' 'X') -match 'failed')

    # ---------------------------------------------------------------------------- dirty check (tracked only)
    $g = Join-Path $Work 'git'; New-Item -ItemType Directory -Force $g | Out-Null
    $ErrorActionPreference = 'Continue'
    & git -C $g init -q 2>$null
    [IO.File]::WriteAllText((Join-Path $g 'a.txt'), 'a')
    & git -C $g add a.txt 2>$null
    & git -C $g -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -q -m init 2>$null
    $ErrorActionPreference = 'Stop'
    New-Item -ItemType Directory -Force (Join-Path $g 'out\sub') | Out-Null
    [IO.File]::WriteAllText((Join-Path $g 'out\sub\x.json'), 'x'); [IO.File]::WriteAllText((Join-Path $g 'EngineLink.cs'), 'x')
    $w = Get-M3CiWorktreeState $g
    Check 'dirty: untracked paths are recorded, not counted as tracked changes' ($w.tracked.Count -eq 0 -and (@($w.untracked) -join ',') -eq 'EngineLink.cs,out/') ("tracked=$(@($w.tracked) -join ',') untracked=$(@($w.untracked) -join ',')")
    [IO.File]::WriteAllText((Join-Path $g 'a.txt'), 'b')
    $w = Get-M3CiWorktreeState $g
    Check 'dirty: a modified tracked file is a tracked change' ($w.tracked.Count -eq 1 -and $w.tracked[0] -match 'a\.txt$' -and @($w.untracked).Count -eq 2) ("tracked=$(@($w.tracked) -join ',') untracked=$(@($w.untracked) -join ',')")

    # ---------------------------------------------------------------------------- the guest runner, end to end
    $csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $csc)) { Check 'runner: csc.exe present (needed for the fake executables)' $false $csc; return }
    $src = Join-Path $Work 'src'; New-Item -ItemType Directory -Force $src | Out-Null
    # A libtest stand-in: behaves by CARGO_PKG_NAME (good / bad / hang), prints its working directory, env and arguments.
    [IO.File]::WriteAllText((Join-Path $src 'fake.cs'), @'
using System;
static class FakeTest {
    static int Main(string[] a) {
        Console.WriteLine("cwd=" + Environment.CurrentDirectory);
        Console.WriteLine("manifest=" + Environment.GetEnvironmentVariable("CARGO_MANIFEST_DIR"));
        Console.WriteLine("args=" + string.Join(" ", a));
        string p = Environment.GetEnvironmentVariable("CARGO_PKG_NAME");
        if (p == "hang") { System.Threading.Thread.Sleep(60000); return 0; }
        if (p == "bad") {
            Console.WriteLine("running 2 tests\ntest t::one ... ok\ntest t::two ... FAILED\n");
            Console.Error.WriteLine("thread 't::two' panicked");
            Console.WriteLine("test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s");
            return 101;
        }
        int skips = 0; foreach (string x in a) if (x == "--skip") skips++;
        Console.WriteLine("running 2 tests\ntest t::one ... ok\ntest t::two ... ignored\n");
        Console.WriteLine("test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; " + skips + " filtered out; finished in 0.00s");
        return 0;
    }
}
'@)
    $o = @(& $csc /nologo /target:exe "/out:$(Join-Path $src 'fake.exe')" (Join-Path $src 'fake.cs') 2>&1)
    Check 'runner: csc builds fake.exe' ($LASTEXITCODE -eq 0) ($o -join ' ')
    $root = Join-Path $Work 'root'; $target = Join-Path $Work 'target'; $repo = Join-Path $Work 'repo'
    foreach ($d in $root, (Join-Path $target 'debug\deps'), (Join-Path $repo 'crates\good'), (Join-Path $repo 'crates\bad'), (Join-Path $repo 'crates\hang')) { New-Item -ItemType Directory -Force $d | Out-Null }
    $exes = @{}
    foreach ($n in 'good', 'bad', 'hang') { $exes[$n] = Join-Path $target "debug\deps\$n-1.exe"; Copy-Item (Join-Path $src 'fake.exe') $exes[$n] }
    # Two support executables of step s1 (what CARGO_BIN_EXE_* names): sup.exe as built, sup2.exe with another hash on the host.
    Copy-Item (Join-Path $src 'fake.exe') (Join-Path $target 'debug\sup.exe')
    [IO.File]::WriteAllText((Join-Path $target 'debug\sup2.exe'), 'different support artifact')
    [IO.File]::WriteAllText((Join-Path $repo 'Cargo.toml'), '[workspace]')
    $null = New-M3CiTar (Join-Path $root 'step-s1.tgz') $target @('debug/deps/good-1.exe', 'debug/deps/bad-1.exe', 'debug/deps/hang-1.exe', 'debug/sup.exe', 'debug/sup2.exe')
    $null = New-M3CiTar (Join-Path $root 'repo.tgz') $repo @('Cargo.toml')
    # Remove the executables from the target: the runner must put them back from the step archive.
    Remove-Item -LiteralPath $exes['good'], $exes['bad'], $exes['hang'], (Join-Path $target 'debug\sup.exe'), (Join-Path $target 'debug\sup2.exe') -Force
    Remove-Item -LiteralPath (Join-Path $repo 'Cargo.toml') -Force
    $sha = @{}; foreach ($n in 'good', 'bad', 'hang') { $sha[$n] = (Get-FileHash -LiteralPath (Join-Path $src 'fake.exe') -Algorithm SHA256).Hash.ToLowerInvariant() }
    $bin = { param($n, $i, $skip) [ordered]@{ n = $i; label = "$n test it"; package = $n; version = '0.1.0'; target = 'it'; target_kind = 'test'; exe = $exes[$n]
                                              cwd = (Join-Path $repo "crates\$n"); sha256 = $sha[$n]; bytes = 1; skip = @($skip) } }
    $fakeSha = (Get-FileHash -LiteralPath (Join-Path $src 'fake.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
    $support = @([ordered]@{ exe = (Join-Path $target 'debug\sup.exe'); label = 'p bin sup'; sha256 = $fakeSha },
                 [ordered]@{ exe = (Join-Path $target 'debug\sup2.exe'); label = 'p bin sup2'; sha256 = $fakeSha })
    $man = [ordered]@{ schema = 'purge.rig.m3ci.manifest/1'; commit = 'abc'; dirty = @(); untracked = @('out/'); rustc = 'rustc test'
                       repo = [ordered]@{ archive = 'repo.tgz'; dir = $repo }; target_dir = $target; make_dirs = @((Join-Path $target 'tmp'))
                       steps = @([ordered]@{ id = 's1'; cargo = 'test --release --workspace'; xtask = 'test --release --workspace'; archive = 'step-s1.tgz'; support = $support
                                             binaries = @((& $bin 'good' '001' @('t::x', 't::y')), (& $bin 'bad' '002' @()), (& $bin 'hang' '003' @())) })
                       threads = 2; timeout_bin = 5; heartbeat_sec = 1; host_only = @(Get-M3CiHostOnly); exclusions = @() }
    [IO.File]::WriteAllText((Join-Path $root 'manifest.json'), (ConvertTo-Json -InputObject $man -Depth 8), (New-Object Text.UTF8Encoding($false)))
    $runner = Join-Path $Guest 'm3-ci.ps1'
    $phaseOut = @{}
    foreach ($ph in @(@('unpack', ''), @('step', 's1'), @('pack', ''))) {
        $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $runner, '-Phase', $ph[0], '-Root', $root)
        if ($ph[1]) { $a += @('-Step', $ph[1]) }
        $ErrorActionPreference = 'Continue'
        $o = @(& powershell.exe @a 2>&1 | ForEach-Object { "$_" })
        $ErrorActionPreference = 'Stop'
        $phaseOut[$ph[0]] = $o
        Check "runner: phase $($ph[0]) exits 0 with its M3CI line" ($LASTEXITCODE -eq 0 -and @($o | Where-Object { $_ -match "^M3CI $($ph[0]) " }).Count -eq 1) (($o | Select-Object -Last 4) -join ' | ')
    }
    Check 'runner unpack: repository and scratch directories in place' ((Test-Path (Join-Path $repo 'Cargo.toml')) -and (Test-Path (Join-Path $target 'tmp')))
    $up = Get-Content -LiteralPath (Join-Path $root 'out\unpack.json') -Raw | ConvertFrom-Json
    Check 'runner unpack: records the token' ($null -ne $up.token -and $up.token.integrity -match 'Level')
    Check 'runner step: the step archive put the executables back' ((Test-Path $exes['good']) -and (Test-Path $exes['hang']))
    $o1 = [IO.File]::ReadAllText((Join-Path $root 'out\s1\001.txt'))
    Check 'runner step: working directory = package directory, CARGO_MANIFEST_DIR set' ($o1.Contains("cwd=$(Join-Path $repo 'crates\good')") -and $o1.Contains("manifest=$(Join-Path $repo 'crates\good')")) $o1
    Check 'runner step: --test-threads and the exclusions with --exact' ($o1.Contains('args=--test-threads=2 --skip t::x --skip t::y --exact')) $o1
    $o2 = [IO.File]::ReadAllText((Join-Path $root 'out\s1\002.txt'))
    Check 'runner step: stderr is appended to the output' ($o2.Contains('----- stderr -----') -and $o2.Contains("thread 't::two' panicked"))
    $res = Get-Content -LiteralPath (Join-Path $root 'out\s1\results.json') -Raw | ConvertFrom-Json
    $rows = @($res.binaries)
    Check 'runner step: exit codes 0, 101 and a timeout' ($rows.Count -eq 3 -and $rows[0].exit -eq 0 -and $rows[1].exit -eq 101 -and $rows[2].timed_out -and $null -eq $rows[2].exit) (ConvertTo-Json $rows -Compress)
    Check 'runner step: the hung process tree is gone' (-not @(Get-Process -Name 'hang-1' -ErrorAction SilentlyContinue).Count)
    Check 'runner step: SHA-256 of what ran' ($rows[0].sha256 -eq $sha['good'])
    Check 'runner pack: out.tgz' (Test-Path (Join-Path $root 'out.tgz'))
    Check 'runner: the heartbeat file is written by every phase (last: pack)' ([IO.File]::ReadAllText((Join-Path $root 'heartbeat.txt')) -match ' pack ')
    Check 'runner step: heartbeats while a binary runs (hang, 5 s at 1 s slices)' ($res.heartbeats -ge 5) "$($res.heartbeats)"
    $sup = @($res.support)
    Check 'runner step: the support executables are hashed after the unpack' ($sup.Count -eq 2 -and $sup[0].sha256 -eq $fakeSha -and $sup[1].sha256 -and $sup[1].sha256 -ne $fakeSha) (ConvertTo-Json $sup -Compress)
    # ---------------------------------------------------------------------------- result document and verdict
    $CI.run = 'selftest-m3-elevated-ci'
    $doc = New-M3CiResult ([pscustomobject]$man) (Join-Path $root 'out') 'host' (Get-Date).ToString('o') $null
    $b = @($doc.steps[0].binaries)
    Check 'result: per binary counts and failing names' ($b[0].passed -eq 1 -and $b[0].ignored -eq 1 -and $b[0].pass -and $b[1].failed -eq 1 -and (@($b[1].failing) -join ',') -eq 't::two' -and -not $b[1].pass -and $b[2].timed_out -and -not $b[2].pass)
    Check 'result: SHA-256 bound (host = guest)' ($b[0].sha_match -and $b[0].guest_sha256 -eq $b[0].sha256)
    Check 'result: the excluded tests are listed per binary' ((@($b[0].skipped_by_rig) -join ',') -eq 't::x,t::y')
    Check 'result: totals' ($doc.totals.binaries -eq 3 -and $doc.totals.passed -eq 2 -and $doc.totals.failed -eq 1)
    Check 'result: not a pass (exit 101 and timeout)' (-not $doc.pass -and @($doc.why | Where-Object { $_ -match 'exit 101' }).Count -eq 1 -and @($doc.why | Where-Object { $_ -match 'timed out' }).Count -eq 1) (@($doc.why) -join ' | ')
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Check 'result: admin is what the runner''s token was' ($doc.admin -eq $isAdmin -and ($isAdmin -or @($doc.why | Where-Object { $_ -match 'admin=false' }).Count -eq 1))
    Check 'result: host-only steps carried with reasons' (@($doc.host_only).Count -eq @(Get-M3CiHostOnly).Count)
    Check 'result: filtered_out equals the rig''s skips (2 for good)' ($b[0].filtered_out -eq 2 -and $b[0].pass)
    $ds = @($doc.steps[0].support)
    Check 'result: support hashes host = guest for sup, differ for sup2' ($ds.Count -eq 2 -and $ds[0].sha_match -and -not $ds[1].sha_match -and -not $doc.steps[0].pass)
    Check 'result: a support mismatch is a reason' (@($doc.why | Where-Object { $_ -match 's1 support p bin sup2' }).Count -eq 1) (@($doc.why) -join ' | ')
    Check 'result: untracked paths recorded' ((@($doc.untracked) -join ',') -eq 'out/')
    $isHigh = $doc.integrity -ceq 'High Mandatory Level'
    Check 'result: integrity other than High is a reason' ($isHigh -or @($doc.why | Where-Object { $_ -match 'not High Mandatory Level' }).Count -eq 1) $doc.integrity
    Check 'result: the runner user is the expected one (this shell''s user on the host)' ($doc.expected_user -eq $env:USERNAME -and -not @($doc.why | Where-Object { $_ -match 'not the rig user' }).Count) (@($doc.users) -join ',')
    $json = ConvertTo-Json -InputObject $doc -Depth 10
    Check 'result: schema purge.rig.m3elevatedci/1, serialises' (($json | ConvertFrom-Json).schema -eq 'purge.rig.m3elevatedci/1')

    # The verdict alone: a clean document passes; each defect fails it.
    $mk = {
        [pscustomobject]@{ error = $null; admin = $true; integrity = 'High Mandatory Level'; users = @('INBOUND\tester'); expected_user = 'tester'
            steps = @([pscustomobject]@{ id = 's'; support = @([pscustomobject]@{ label = 'p bin e'; sha_match = $true })
                                         binaries = @([pscustomobject]@{ label = 'p test t'; exit = 0; timed_out = $false; summary = $true; failed = 0; failing = @(); sha_match = $true
                                                                         filtered_out = 1; skipped_by_rig = @('t::x') }) })
        }
    }
    Check 'verdict: a clean document passes' ((Get-M3CiVerdict (& $mk)).pass)
    $cases = @(
        @{ n = 'not admin'; f = { param($d) $d.admin = $false } },
        @{ n = 'an error'; f = { param($d) $d.error = 'x' } },
        @{ n = 'no summary'; f = { param($d) $d.steps[0].binaries[0].summary = $false } },
        @{ n = 'a failed count with exit 0'; f = { param($d) $d.steps[0].binaries[0].failed = 1 } },
        @{ n = 'a sha mismatch'; f = { param($d) $d.steps[0].binaries[0].sha_match = $false } },
        @{ n = 'no binary in a step'; f = { param($d) $d.steps[0].binaries = @() } },
        @{ n = 'Medium integrity'; f = { param($d) $d.integrity = 'Medium Mandatory Level' } },
        @{ n = 'System integrity (LocalSystem is an administrator too)'; f = { param($d) $d.integrity = 'System Mandatory Level'; $d.users = @('NT AUTHORITY\SYSTEM') } },
        @{ n = 'another user'; f = { param($d) $d.users = @('INBOUND\other') } },
        @{ n = 'two users'; f = { param($d) $d.users = @('INBOUND\tester', 'NT AUTHORITY\SYSTEM') } },
        @{ n = 'no user recorded'; f = { param($d) $d.users = @() } },
        @{ n = 'filtered_out above the skips'; f = { param($d) $d.steps[0].binaries[0].filtered_out = 3 } },
        @{ n = 'filtered_out with no skip'; f = { param($d) $d.steps[0].binaries[0].skipped_by_rig = @() } },
        @{ n = 'a support exe hash mismatch'; f = { param($d) $d.steps[0].support[0].sha_match = $false } }
    )
    foreach ($c in $cases) { $d = & $mk; & $c.f $d; Check "verdict: $($c.n) fails" (-not (Get-M3CiVerdict $d).pass) }
}

} catch {
    $script:fails++
    Write-Host "FAIL unexpected error: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
} finally {
    Get-Process -Name 'hang-1' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ("{0} passed, {1} failed" -f $script:passes, $script:fails)
if ($script:fails) { exit 1 }
exit 0
