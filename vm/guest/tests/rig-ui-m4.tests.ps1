# Host self-test for Package A and P0 scripts (vm\rig-task.ps1, vm\rig-ui-m4.ps1,
# vm\guest\ui-m4.ps1, vm\guest\ui-run-provider.ps1, vm\truth\ui-m4-score.ps1).
# Needs no VM, no VBoxManage, no SSH, and registers no scheduled task.
# Windows PowerShell 5.1:
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\guest\tests\rig-ui-m4.tests.ps1
$ErrorActionPreference = 'Stop'
$Vm = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Repo = Split-Path -Parent $Vm
$Guest = Join-Path $Vm 'guest'
$script:passes = 0; $script:fails = 0
function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { $script:passes++; Write-Host "ok   $Name" }
    else { $script:fails++; Write-Host "FAIL $Name  $Detail" }
}

function Expect-Throw([string]$Name, [scriptblock]$Body) {
    $threw = $false
    try { $null = & $Body } catch { $threw = $true }
    Check $Name $threw
}

Write-Host "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"

# ------------------------------------------------------------------------ 1. parse & strict ASCII
$targets = @(
    (Join-Path $Vm 'rig-task.ps1'),
    (Join-Path $Vm 'rig-ui-m4.ps1'),
    (Join-Path $Guest 'ui-m4.ps1'),
    (Join-Path $Guest 'ui-run-provider.ps1'),
    (Join-Path $Vm 'truth\ui-m4-score.ps1'),
    $PSCommandPath
)
foreach ($f in $targets) {
    $tok = $null; $err = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($f, [ref]$tok, [ref]$err)
    $leaf = Split-Path -Leaf $f
    Check "parse $leaf" (@($err).Count -eq 0) (@($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ')
    Check "ascii $leaf" (-not ([IO.File]::ReadAllText($f) -match '[^\x00-\x7F]'))
}

# ------------------------------------------------------------------------ 2. rig-task.ps1 helpers & -File bind
& {
    . (Join-Path $Vm 'rig-task.ps1')
    $ErrorActionPreference = 'Stop'

    Check 'Format-CmdArg plain arg' ((Format-CmdArg '-Setup') -ceq '-Setup')
    Check 'Format-CmdArg spaces quoted' ((Format-CmdArg 'C:\Program Files\x.exe') -ceq '"C:\Program Files\x.exe"')
    Check 'Format-CmdArg parens quoted' ((Format-CmdArg 'C:\foo(1)\x.exe') -ceq '"C:\foo(1)\x.exe"')
    Check 'Format-CmdArg comma quoted' ((Format-CmdArg 'npp,7zip') -ceq '"npp,7zip"')
    Expect-Throw 'Format-CmdArg rejects empty' { Format-CmdArg '' }
    Expect-Throw 'Format-CmdArg rejects double quote' { Format-CmdArg 'a"b' }
    Expect-Throw 'Format-CmdArg rejects percent' { Format-CmdArg '%TEMP%' }
    Expect-Throw 'Format-CmdArg rejects ampersand' { Format-CmdArg 'a&b' }
    Expect-Throw 'Format-CmdArg rejects pipe' { Format-CmdArg 'a|b' }
    Expect-Throw 'Format-CmdArg rejects redirect' { Format-CmdArg 'a>b' }
    Expect-Throw 'Format-CmdArg rejects caret' { Format-CmdArg 'a^b' }
    Expect-Throw 'Format-CmdArg rejects bang' { Format-CmdArg 'a!b' }
    Expect-Throw 'Format-CmdArg rejects newline' { Format-CmdArg "a`nb" }
    Expect-Throw 'Format-CmdArg rejects trailing backslash' { Format-CmdArg 'C:\dir\' }

    $toks = @(Split-RigArgLine "-Setup 'C:\dir with space\Purge-Setup.exe' -Evidence C:\purge-build\m4m6\run1 -DryRun")
    Check 'Split-RigArgLine parses 5 tokens with single-quoted path' (
        $toks.Count -eq 5 -and $toks[0] -ceq '-Setup' -and $toks[1] -ceq 'C:\dir with space\Purge-Setup.exe' -and $toks[4] -ceq '-DryRun'
    ) ($toks -join ' | ')
    $resolved = @(Resolve-RigArgList @() "-Setup 'C:\dir with space\Purge-Setup.exe' -Evidence C:\purge-build\m4m6\run1 -DryRun" 'Driver')
    $formatted = (@($resolved) | ForEach-Object { Format-CmdArg $_ }) -join ' '
    Check 'Resolve-RigArgList + Format-CmdArg emits separate tokens without wrapping all args in one quote' (
        $resolved.Count -eq 5 -and $formatted -ceq '-Setup "C:\dir with space\Purge-Setup.exe" -Evidence C:\purge-build\m4m6\run1 -DryRun'
    ) $formatted
    Expect-Throw 'Split-RigArgLine rejects unterminated quote' { Split-RigArgLine "-Setup 'C:\unterminated" }
    Expect-Throw 'Split-RigArgLine rejects cmd metacharacter' { Split-RigArgLine '-Setup a&b' }
    Expect-Throw 'Resolve-RigArgList rejects both Args and ArgLine' { Resolve-RigArgList @('-DryRun') '-DryRun' 'Driver' }
    Check 'Test-RigLauncherPath rejects newline and trailing slash' ((-not (Test-RigLauncherPath "C:\a`nb")) -and (-not (Test-RigLauncherPath 'C:\a\')))

    # Real child Windows PowerShell 5.1 -File binding test (fails at SSH_CONNECTION check, not parameter binding).
    $prevSsh = $env:SSH_CONNECTION
    $env:SSH_CONNECTION = ''
    try {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Vm 'rig-task.ps1') `
            -RunName 'bind-test' `
            -Driver 'vm\rig-ui-m4.ps1' `
            -DriverArgLine '-Setup C:\purge-build\setup\Purge-Setup-1.0.0.exe -Evidence C:\purge-build\m4m6\bind-test -DryRun' `
            -Scorer 'vm\truth\ui-m4-score.ps1' `
            -ScorerArgLine '-Evidence C:\purge-build\m4m6\bind-test' 2>&1
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        $joined = ($out | ForEach-Object { "$_" }) -join ' '
        Check 'rig-task.ps1 -File binds -DriverArgLine/-ScorerArgLine and reaches SSH_CONNECTION guard' (
            $code -ne 0 -and $joined -match 'Register the laptop task from an SSH session'
        ) $joined
    } finally {
        $env:SSH_CONNECTION = $prevSsh
    }
}

# ------------------------------------------------------------------------ 3. ui-m4.ps1 pure helpers vs Rust fixtures
& {
    . (Join-Path $Guest 'ui-m4.ps1')
    $ErrorActionPreference = 'Stop'

    Check 'ConvertTo-M4SendKeysLiteral escapes Notepad++' ((ConvertTo-M4SendKeysLiteral 'Notepad++') -ceq 'Notepad{+}{+}')
    Check 'ConvertTo-M4SendKeysLiteral escapes SendKeys specials' ((ConvertTo-M4SendKeysLiteral 'a^b%c~d(e)[f]{g}') -ceq 'a{^}b{%}c{~}d{(}e{)}{[}f{]}{{}}'.Replace('{{}}', '{{}g{}}'))

    # Verify ConvertTo-M4ProgramId + Get-M4FingerprintFileName against Rust golden vector fixture.
    $fpFixture = Get-Content -LiteralPath (Join-Path $Repo 'crates\purge-client\fixtures\fingerprint-names.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($entry in @($fpFixture.names)) {
        $file = Get-M4FingerprintFileName "$($entry.program_id)"
        Check "fingerprint hash matches Rust fixture for $($entry.program_id)" ($file -ceq "$($entry.file)") "got=$file want=$($entry.file)"
    }
    Check 'ConvertTo-M4ProgramId 64-bit HKLM' ((ConvertTo-M4ProgramId 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Git_is1') -ceq 'HKLM|64|Git_is1')
    Check 'ConvertTo-M4ProgramId 32-bit WOW6432Node' ((ConvertTo-M4ProgramId 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Helper') -ceq 'HKLM|32|Helper')
    Check 'ConvertTo-M4ProgramId HKU' ((ConvertTo-M4ProgramId 'HKU\S-1-5-21-1-2-3-1000\Software\Microsoft\Windows\CurrentVersion\Uninstall\App1') -ceq 'HKU|S-1-5-21-1-2-3-1000|App1')

    Check 'Get-M4RemovedCheckId index 0 has no _0 suffix' ((Get-M4RemovedCheckId 'RemovedName') -ceq 'RemovedCheck')
    Check 'Get-M4RemovedCheckId index 1 preserves _1' ((Get-M4RemovedCheckId 'RemovedName_1') -ceq 'RemovedCheck_1')
    Check 'Get-M4RemovedCheckId rejects unknown id' ($null -eq (Get-M4RemovedCheckId 'Other'))

    $guid = '{23170F69-40C1-2702-2408-000001000000}'
    Check 'Test-M4SevenZipTruthPath accepts HKU Software\7-Zip' (Test-M4SevenZipTruthPath 'HKU\S-1-5-21-1\Software\7-Zip' $guid)
    Check 'Test-M4SevenZipTruthPath accepts 7ZFM prefetch' (Test-M4SevenZipTruthPath 'C:\WINDOWS\Prefetch\7ZFM.EXE-44040917.pf' $guid)
    Check 'Test-M4SevenZipTruthPath accepts 7-Zip JumpList' (Test-M4SevenZipTruthPath 'C:\Users\tester\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\5bb830f67194431a.automaticDestinations-ms' $guid)
    Check 'Test-M4SevenZipTruthPath rejects unrelated archive.7z' (-not (Test-M4SevenZipTruthPath 'C:\Users\tester\Desktop\archive.7z' $guid))
    Check 'Test-M4SevenZipTruthPath rejects Windows System32' (-not (Test-M4SevenZipTruthPath 'C:\Windows\System32\cmd.exe' $guid))
}

# ------------------------------------------------------------------------ 4. contract regression guards
$provText = [IO.File]::ReadAllText((Join-Path $Guest 'ui-run-provider.ps1'))
Check 'ui-run-provider.ps1 default uses model wire schema' ($provText.Contains('"opinions":[],"places":[],"warnings":[]') -and -not $provText.Contains('purge.assist-out/1'))
$m4Text = [IO.File]::ReadAllText((Join-Path $Guest 'ui-m4.ps1'))
Check 'ui-m4.ps1 has no RemovedCheck_0 or sample-only Windows refusal' ((-not $m4Text.Contains('RemovedCheck_0')) -and (-not $m4Text.Contains("'This is a Windows folder.'")))
Check 'ui-m4.ps1 uses AssistLookButton and wire schema places' ($m4Text.Contains("'AssistLookButton'") -and -not $m4Text.Contains('purge.assist-out/1'))
$drvText = [IO.File]::ReadAllText((Join-Path $Vm 'rig-ui-m4.ps1'))
Check 'rig-ui-m4.ps1 has no case-insensitive RAM substring regex' (-not $drvText.Contains('free-space floor|RAM'))

# ------------------------------------------------------------------------ 5. ui-m4-score.ps1 self-test + 7-row mutation proof
$scorePath = Join-Path $Vm 'truth\ui-m4-score.ps1'
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$stOut = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scorePath --self-test 2>&1
$stCode = $LASTEXITCODE
$ErrorActionPreference = $prevEap
$stSummary = @($stOut | ForEach-Object { "$_" } | Select-Object -Last 1)[0]
Check "ui-m4-score.ps1 --self-test ($stSummary)" ($stCode -eq 0) (($stOut | ForEach-Object { "$_" }) -join '; ')

$src = [IO.File]::ReadAllText($scorePath)
$q = [char]39
$tmpMut = Join-Path ([IO.Path]::GetTempPath()) ('ui-m4-score-mut-' + [guid]::NewGuid().ToString('N') + '.ps1')
$muts = @(
    @{ r = 'evidence';       v = 'evOk' }
    @{ r = 'forced_program'; v = 'fpOk' }
    @{ r = 'forced_folder';  v = 'ffOk' }
    @{ r = 'external';       v = 'exOk' }
    @{ r = 'assist_offline'; v = 'aoOk' }
    @{ r = 'assist_suggest'; v = 'asOk' }
    @{ r = 'safety';         v = 'safeOk' }
)
try {
    foreach ($m in $muts) {
        $pat = "Add-Row $q$($m.r)$q `$$($m.v)"
        $rep = "Add-Row $q$($m.r)$q `$true"
        $found = $src.Contains($pat)
        if ($found) {
            [IO.File]::WriteAllText($tmpMut, $src.Replace($pat, $rep), (New-Object Text.UTF8Encoding($false)))
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $mOut = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmpMut --self-test 2>&1
            $mCode = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            $mFails = @($mOut | Where-Object { "$_" -match '^FAIL ' }).Count
            Check "mutation proof: disabling $($m.r) fails self-test ($mFails FAILs)" ($mCode -ne 0 -and $mFails -ge 1) "exit=$mCode fails=$mFails"
        } else {
            Check "mutation proof pattern present for $($m.r)" $false "missing $pat"
        }
    }
} finally {
    Remove-Item -LiteralPath $tmpMut -Force -ErrorAction SilentlyContinue
}

# ------------------------------------------------------------------------ 6. section 20 version gate (any Purge 1.x release)
& {
    . (Join-Path $Vm 'rig-ui-run.ps1')
    $ErrorActionPreference = 'Stop'
    $haveGate = [bool](Get-Command Test-UiSetupVersion -CommandType Function -ErrorAction SilentlyContinue)
    Check 'ui-run version gate: Test-UiSetupVersion is defined (a release run takes any stable Purge 1.x setup)' $haveGate
    if ($haveGate) {
        Check 'ui-run version gate: a release run takes the stable 1.x setups 1.0.0, 1.1.0 and later' (
            (Test-UiSetupVersion '1.0.0' $false) -and (Test-UiSetupVersion '1.1.0' $false) -and (Test-UiSetupVersion '2.0.0' $false)
        )
        Check 'ui-run version gate: a release run refuses the 0.2.2 base, a pre-release, a 0.x and an unparsable version' (
            -not (Test-UiSetupVersion '0.2.2' $false) -and -not (Test-UiSetupVersion '1.1.0-rc.1' $false) -and
            -not (Test-UiSetupVersion '0.3.0' $false) -and -not (Test-UiSetupVersion '' $false) -and -not (Test-UiSetupVersion '1.1' $false)
        )
        Check 'ui-run version gate: a dry run takes 0.2.2 and the 1.x setups, refuses a pre-release' (
            (Test-UiSetupVersion '0.2.2' $true) -and (Test-UiSetupVersion '1.0.0' $true) -and (Test-UiSetupVersion '1.1.0' $true) -and
            -not (Test-UiSetupVersion '1.1.0-rc.1' $true)
        )
    }
    $drv = [IO.File]::ReadAllText((Join-Path $Vm 'rig-ui-run.ps1'))
    Check 'ui-run driver: Invoke-UiReleaseRun gates through Test-UiSetupVersion; no 1.0.0-only release check is left' (
        $drv.Contains('if (-not (Test-UiSetupVersion $version ([bool]$DryRun))) {') -and -not $drv.Contains("-ne '1.0.0'") -and
        -not $drv.Contains("-notin '0.2.2', '1.0.0'")
    )
    $setupText = [IO.File]::ReadAllText((Join-Path $Guest 'ui-run-setup.ps1'))
    Check 'ui-run-setup.ps1: the Inno 6.7.x provenance check applies to every Purge 1.x upgrade, not only to 1.0.0' (
        $setupText.Contains('$isRelease = ($Version -cmatch ''^(\d+)\.(\d+)\.(\d+)$'' -and [int]$Matches[1] -ge 1)') -and
        $setupText.Contains('if ($Upgrade -and $isRelease -and $record.inno -notmatch ''\b6\.7\.[1-9]\d*\b'')') -and
        -not $setupText.Contains("-eq '1.0.0'")
    )
}

Write-Host "$($script:passes) passed, $($script:fails) failed"
if ($script:fails -ne 0) { exit 1 }
