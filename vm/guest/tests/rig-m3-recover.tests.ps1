# Host self-test of the M3 recovery modes (vm\rig-m3-recover.ps1, vm\guest\m3-recover.ps1, vm\guest\m3rec.cs,
# vm\truth\m3-recover-score.ps1; vm\RIG.md section 15). Needs no VM and starts nothing in one: the host driver is
# dot-sourced for its pure functions, the C# is compiled with the .NET Framework csc.exe when the host has it (into a
# temporary directory, never run), the scorer runs its own self-test. Windows PowerShell 5.1:
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File vm\guest\tests\rig-m3-recover.tests.ps1
# Exit 0 when every check passes. (Not under guest\*.ps1, so nothing copies it to the guest.)
$ErrorActionPreference = 'Stop'
$Vm = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Guest = Join-Path $Vm 'guest'
$Repo = Split-Path -Parent $Vm
$script:passes = 0; $script:fails = 0
function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { $script:passes++; Write-Host "ok   $Name" } else { $script:fails++; Write-Host "FAIL $Name  $Detail" }
}
$Work = Join-Path ([IO.Path]::GetTempPath()) ('rig-m3-recover-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $Work | Out-Null

try {
# ------------------------------------------------------------------------------------------------ parse
$files = @((Join-Path $Vm 'rig-m3-recover.ps1'), (Join-Path $Guest 'm3-recover.ps1'), (Join-Path $Vm 'truth\m3-recover-score.ps1'), $PSCommandPath)
foreach ($f in $files) {
    $tok = $null; $err = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($f, [ref]$tok, [ref]$err)
    Check "parse $(Split-Path -Leaf $f)" (@($err).Count -eq 0) (@($err | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ')
}
foreach ($f in @($files) + @((Join-Path $Guest 'm3rec.cs'), (Join-Path $Guest 'm3sec.cs'), (Join-Path $Vm 'truth\m3-recover-expect.json'))) {
    # Windows PowerShell reads a BOM-less script in the ANSI code page and csc reads the guest's: ASCII only.
    Check "ascii $(Split-Path -Leaf $f)" (-not ([IO.File]::ReadAllText($f) -match '[^\x00-\x7F]'))
}
$x = Get-Content -LiteralPath (Join-Path $Vm 'truth\m3-recover-expect.json') -Raw | ConvertFrom-Json
Check 'expectations parse' ($x.schema -eq 'purge.rig.m3rec.expect/1')

# ------------------------------------------------------------------------------------ host driver (pure)
& {
    . (Join-Path $Vm 'rig-m3-recover.ps1')
    $ErrorActionPreference = 'Stop'
    Check 'phase job text' ((New-RecPhaseText 'recover-start' '3-resume' '' 'ui' 300) -eq "& 'C:\cr\guest\m3-recover.ps1' -Phase 'recover-start' -Tag '3-resume' -Via 'ui' -WaitSec 300")
    Check 'phase job text with a fixture' ((New-RecPhaseText 'fixture' '' 'own') -eq "& 'C:\cr\guest\m3-recover.ps1' -Phase 'fixture' -Fix 'own' -WaitSec 120")
    $threw = $false; try { $null = New-RecPhaseText 'truth' "x'; Remove-Item C:\" } catch { $threw = $true }
    Check 'a tag with quotes is refused' $threw
    Check 'afters' (((Get-RecAfters 'both') -join ',') -eq 'resume,rollback' -and ((Get-RecAfters 'rollback') -join ',') -eq 'rollback')
    Check 'steps: every line 1..N by default' (((Get-RecStepList 4) -join ',') -eq '1,2,3,4')
    Check 'steps: -Steps kept, sorted, unique' (((Get-RecStepList 9 @(5, 2, 5)) -join ',') -eq '2,5')
    $threw = $false; try { $null = Get-RecStepList 4 @(5) } catch { $threw = $true }
    Check 'steps: a step past N is refused' $threw
    $threw = $false; try { $null = Get-RecStepList 0 } catch { $threw = $true }
    Check 'steps: an empty calibration journal is refused' $threw
    $threw = $false; try { $null = Get-RecStepList 4 @(0) } catch { $threw = $true }
    Check 'steps: step 0 (a round k00-...) is refused' $threw
    Check 'round names' ((Get-RecRoundName 3 'resume') -eq 'k03-resume' -and (Get-RecRoundName 12 'rollback') -eq 'k12-rollback')
    # The scorer builds the same names.
    Check 'round names as the scorer spells them' ((Get-RecRoundName 7 'rollback') -eq ('k{0:D2}-{1}' -f 7, 'rollback'))
    $fl = "M3R FOCUS k01-resume-1 refocused=False found=True focused='Cancel' type=ControlType.Button in_dialog=True primary='Finish the cleanup' enabled=True verify=none"
    Check 'keys: Cancel focused -> shift-tab' ((Get-RecKeyChoice $fl) -eq 'shift-tab')
    Check 'keys: the armed primary focused -> space' ((Get-RecKeyChoice ($fl -replace "focused='Cancel'", "focused='Finish the cleanup'")) -eq 'space')
    Check 'keys: the primary focused but disarmed -> wait' ((Get-RecKeyChoice (($fl -replace "focused='Cancel'", "focused='Finish the cleanup'") -replace 'enabled=True', 'enabled=False')) -eq 'wait')
    Check 'keys: an unticked box, not focused -> tab' ((Get-RecKeyChoice ($fl -replace 'verify=none', 'verify=Off')) -eq 'tab')
    Check 'keys: an unticked box focused -> space' ((Get-RecKeyChoice (($fl -replace 'verify=none', 'verify=Off') -replace 'type=ControlType.Button', 'type=ControlType.CheckBox')) -eq 'space')
    Check 'keys: no dialog any more -> done' ((Get-RecKeyChoice ($fl -replace 'found=True', 'found=False')) -eq 'done' -and (Get-RecKeyChoice '') -eq 'done')
    Check 'field reader: quoted values with spaces' ((Get-RecField $fl 'primary') -eq 'Finish the cleanup' -and (Get-RecField $fl 'found') -eq 'True' -and $null -eq (Get-RecField $fl 'nothing'))
    Check 'keys: shift-tab and space scancodes' ((($M3Keys['shift-tab']) -join ' ') -eq '2a 0f 8f aa' -and (($M3Keys['space']) -join ' ') -eq '39 b9')
    $a = Join-Path $Work 'a.bin'; [IO.File]::WriteAllText($a, 'one')
    $h1 = Get-RecPayloadHash @($a, (Join-Path $Work 'missing.bin'))
    Check 'payload hash: stable' ($h1 -eq (Get-RecPayloadHash @((Join-Path $Work 'missing.bin'), $a)) -and $h1 -match '^[0-9a-f]{16}$')
    [IO.File]::WriteAllText($a, 'two')
    Check 'payload hash: follows the content' ($h1 -ne (Get-RecPayloadHash @($a, (Join-Path $Work 'missing.bin'))))
    Check 'dot-sourced: no evidence directory made' (-not (Test-Path -LiteralPath 'unused'))
    Check 'the guest files pushed exist' (@($RecGuestScripts | Where-Object { -not (Test-Path -LiteralPath (Join-Path $Guest $_)) }).Count -eq 0)

    # The laptop reserve (VBoxManage and the guest faked; the overrides stay in this block).
    & {
        $script:vbox = New-Object System.Collections.ArrayList
        function Invoke-VBox([string[]]$A) {
            [void]$script:vbox.Add(($A -join ' '))
            if ($A[0] -eq 'startvm') { throw 'fake: no boot' }
            [pscustomobject]@{ code = 0; out = @('VMState="poweroff"') }
        }
        foreach ($stop in 'RigDiskStop', 'RigRamStop') {
            $script:vbox.Clear(); Set-Variable -Scope Script -Name $stop -Value $true
            $msg = ''; try { Restore-BaseOnce -Snapshot 'rig-base' } catch { $msg = $_.Exception.Message }
            Set-Variable -Scope Script -Name $stop -Value $false
            Check "Restore-BaseOnce: refused after a $stop, nothing powered off or restored" ($msg -match 'refused' -and $script:vbox.Count -eq 0) "$msg; calls: $(@($script:vbox) -join ' | ')"
        }

        $M3.evidence = $Work
        $dest = Join-Path $Work 'rounds\k01-resume\guest'
        $script:guestCalls = New-Object System.Collections.ArrayList
        function Invoke-Guest([string[]]$Sub) { [void]$script:guestCalls.Add(($Sub -join ' ')); [pscustomobject]@{ code = 0; out = @() } }
        function Invoke-RecPhase { $script:RigDiskStop = $true; throw 'E: reached the reserve' }
        $ok = Receive-RecGuest 'k01-resume' $dest
        Check 'Receive-RecGuest: the reserve tripping during the pack falls back to a direct copy' ($ok -eq $true -and (@($script:guestCalls) -join '|') -ceq "copyfrom --recursive C:\cr\out\m3-recover $dest") (@($script:guestCalls) -join ' | ')
        $script:guestCalls.Clear()
        $ok = Receive-RecGuest 'k01-resume' $dest
        Check 'Receive-RecGuest: once stopped, no pack job, the direct copy' ($ok -eq $true -and (@($script:guestCalls) -join '|') -ceq "copyfrom --recursive C:\cr\out\m3-recover $dest")
        $script:RigDiskStop = $false
        function Invoke-RecPhase { throw 'agent gone' }
        $threw = $false; try { $null = Receive-RecGuest 'x' $dest } catch { $threw = $true }
        Check 'Receive-RecGuest: another pack failure is not hidden' $threw
        function Invoke-RecPhase { 'M3R PACK x 1' }
        function Invoke-Guest([string[]]$Sub) { [pscustomobject]@{ code = 1; out = @('fake: copy failed') } }
        Check 'Receive-RecGuest: a failed copy says so' ((Receive-RecGuest 'x' $dest) -eq $false)

        # A round whose evidence was not pulled ends the campaign before the next restore.
        $script:restores = 0
        function Initialize-RecBase { }
        function Restore-RecFixture { $script:restores++ }
        function Save-RecShot { }
        function Write-RecSummary { }
        function Get-VmState { 'running' }
        function Invoke-RecPhase([string]$Phase, [string]$Tag = '') { if ($Tag -eq '0') { 'M3R ARM 0 lines=3' } else { 'M3R ARM 1 state=finished_before_target' } }
        function Receive-RecGuest([string]$Name, [string]$Dest) { $Name -eq 'cal' }
        $RC.no_ui = $true; $RC.rounds = 'k01-resume,k02-resume'; $RC.steps = @()
        $script:RecRounds.Clear()
        $msg = ''; try { Invoke-RecRecover } catch { $msg = $_.Exception.Message }
        Check 'm3-recover: a round not pulled stops the campaign before the next restore' ($msg -match 'not pulled' -and $script:RecRounds.Count -eq 1 -and $script:RecRounds[0].pulled -eq $false -and $script:restores -eq 2) "$msg; rounds $($script:RecRounds.Count), restores $($script:restores)"
        function Receive-RecGuest([string]$Name, [string]$Dest) { $false }
        $script:RecRounds.Clear(); $script:restores = 0
        $msg = ''; try { Invoke-RecRecover } catch { $msg = $_.Exception.Message }
        Check 'm3-recover: calibration evidence not pulled stops before the first round' ($msg -match 'calibration' -and $script:RecRounds.Count -eq 0 -and $script:restores -eq 1) $msg
    }
}

# --------------------------------------------------------------------- host and guest agree on phase names
$hostText = [IO.File]::ReadAllText((Join-Path $Vm 'rig-m3-recover.ps1'))
$guestText = [IO.File]::ReadAllText((Join-Path $Guest 'm3-recover.ps1'))
$tok = $null; $err = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $Guest 'm3-recover.ps1'), [ref]$tok, [ref]$err)
$phaseParam = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'Phase' }
$valid = @($phaseParam.Attributes | Where-Object { $_.TypeName.Name -eq 'ValidateSet' } | ForEach-Object { $_.PositionalArguments | ForEach-Object { $_.Value } })
$called = @([regex]::Matches($hostText, "Invoke-RecPhase '([a-z-]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
Check 'every phase the host calls is a guest phase' (@($called | Where-Object { $valid -notcontains $_ }).Count -eq 0) (@($called | Where-Object { $valid -notcontains $_ }) -join ', ')
$branches = @($valid | Where-Object { $guestText -notmatch ("(?m)^\s+'" + [regex]::Escape($_) + "' \{") })
Check 'every guest phase has its switch branch' ($branches.Count -eq 0) ($branches -join ', ')
$cs = [IO.File]::ReadAllText((Join-Path $Guest 'm3rec.cs'))
$roles = @([regex]::Matches($guestText, "Invoke-Rec @\('([a-z-]+)'|Start-RecDetached @\('([a-z-]+)'") | ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value } } | Sort-Object -Unique)
$m3sec = [IO.File]::ReadAllText((Join-Path $Guest 'm3sec.cs'))
$missing = @($roles | Where-Object { $cs -notmatch ('case "' + [regex]::Escape($_) + '":') -and $m3sec -notmatch ('case "' + [regex]::Escape($_) + '":') })
Check 'every m3rec.exe role the guest runs has a case' ($missing.Count -eq 0) ($missing -join ', ')
$ops = @([regex]::Matches($guestText, "op = '([a-z_]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
$missing = @($ops | Where-Object { $cs -notmatch ('case "' + [regex]::Escape($_) + '":') -and $m3sec -notmatch ('case "' + [regex]::Escape($_) + '":') })
Check 'every client step the guest asks for has a case' ($missing.Count -eq 0) ($missing -join ', ')

# ------------------------------------------------------- guest store truth (Get-StoreTruth on a temporary store)
$fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-StoreTruth' }, $true)
Check 'guest: Get-StoreTruth found' ($null -ne $fn)
if ($fn) {
    & {
        function NowIso { 't' }
        function Read-Json([string]$Path) { if (Test-Path -LiteralPath $Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json } }
        $Sessions = Join-Path $Work 'sessions'; $Quarantine = Join-Path $Work 'quarantine'
        . ([scriptblock]::Create($fn.Extent.Text))
        $truth = {
            param([string[]]$Lines)
            $sd = Join-Path $Sessions 's1'; New-Item -ItemType Directory -Force $sd | Out-Null
            [IO.File]::WriteAllText((Join-Path $sd 'journal.jsonl'), (($Lines -join "`n") + "`n"))
            Get-StoreTruth 's1'
        }
        $head = @('{"rec":"header","v":1}', '{"rec":"intent","op":1}', '{"rec":"done","op":1}')
        $t = & $truth ($head + '{"rec":"group_end","group":1,"ops":1,"registry_flushed":true}')
        Check 'store truth: a marked last group_end is flushed' ($t.last_group_end_flushed -eq $true -and $t.journal_last_rec -eq 'group_end' -and $t.journal_lines -eq 4) "$($t.last_group_end_flushed) $($t.journal_last_rec) $($t.journal_lines)"
        $t = & $truth ($head + '{"rec":"group_end","group":1,"ops":1}')
        Check 'store truth: an unmarked group_end (older journal) is not flushed' ($t.last_group_end_flushed -eq $false)
        $t = & $truth (@('{"rec":"header","v":1}', '{"rec":"group_end","group":1,"ops":1,"registry_flushed":true}', '{"rec":"intent","op":2}', '{"rec":"done","op":2}', '{"rec":"group_end","group":2,"ops":1}'))
        Check 'store truth: the last group_end decides, not an earlier marked one' ($t.last_group_end_flushed -eq $false)
        $t = & $truth $head
        Check 'store truth: no group_end, no flush mark' ($null -eq $t.last_group_end_flushed -and $t.journal_last_rec -eq 'done')
    }
}
$model = [IO.File]::ReadAllText((Join-Path $Repo 'crates\purge-model\src\exec\journal.rs'))
Check 'journal: group_end is written with "registry_flushed":true as the guest matches it' ($model.Contains('"rec":"group_end","group":2,"ops":64,"registry_flushed":true') -and $guestText.Contains("'" + '"registry_flushed":true' + "'"))

# ------------------------------------------------------------- the strings the rig looks for are the product's
$view = [IO.File]::ReadAllText((Join-Path $Repo 'bins\purge-broker\src\consent\view.rs'))
Check 'labels: resume and rollback buttons as the broker draws them' ($view.Contains('"' + $x.recover.labels.resume + '"') -and $view.Contains('"' + $x.recover.labels.rollback + '"') -and $x.owner.resume_label -eq $x.recover.labels.resume)
foreach ($source in @(
    @{ path = 'bins\purge-ui\src\rail.rs'; labels = @('NavHistory') },
    @{ path = 'bins\purge-ui\src\screens\history.rs'; labels = @('Check for interrupted cleanups') },
    @{ path = 'crates\purge-ui-model\src\history\text.rs'; labels = @('The session was not recorded completely.', 'No cleanup was interrupted.', 'Resume', 'Roll back') }
)) {
    $text = [IO.File]::ReadAllText((Join-Path $Repo $source.path))
    foreach ($label in $source.labels) { Check "ui string $label" ($text.Contains('"' + $label + '"')) $source.path }
}
Check 'cs: the UI strings uihist looks for' ($cs.Contains('"NavHistory"') -and $cs.Contains('"CheckInterrupted"') -and $cs.Contains('"The session was not recorded completely."'))
$historyRs = [IO.File]::ReadAllText((Join-Path $Repo 'bins\purge-ui\src\screens\history.rs'))
Check 'ui ids: RecoverResume and RecoverRollBack as History draws them and uihist presses them' ($historyRs.Contains('id("RecoverResume")') -and $historyRs.Contains('id("RecoverRollBack")') -and $cs.Contains('"RecoverResume"') -and $cs.Contains('"RecoverRollBack"'))
$screensRs = [IO.File]::ReadAllText((Join-Path $Repo 'bins\purge-ui\src\screens\mod.rs'))
Check 'ui ids: DialogPrimaryButton is the explanation''s Continue that uihist presses' ($screensRs -match 'id\("DialogPrimaryButton"\),\s*"Continue"' -and $cs.Contains('UiFindId(win, "DialogPrimaryButton")') -and $cs.Contains('button.Current.Name == "Continue"'))
# Only the first sentence: the rest of the banner text is worded elsewhere.
$firstSentence = 'Resume finishes what it started; Roll back puts back what it changed.'
$uiText = [IO.File]::ReadAllText((Join-Path $Repo 'crates\purge-ui-model\src\history\text.rs'))
Check 'ui string: RECOVERY_TEXT starts with the sentence uihist looks for' ($uiText.Contains('RECOVERY_TEXT: &str = "' + $firstSentence) -and $cs.Contains('RecoveryInstructions = "' + $firstSentence + '"'))
# m3-uac: the arming test's label of the uninstall dialog (m3sec.cs arm) is the broker's.
$m3secPs = [IO.File]::ReadAllText((Join-Path $Guest 'm3-sec.ps1'))
$secX = Get-Content -LiteralPath (Join-Path $Vm 'truth\m3-sec-expect.json') -Raw | ConvertFrom-Json
Check 'labels: the uninstall.run primary the arming test clicks is the broker''s' ($secX.uac.uninstall_primary_label -and $view.Contains('"' + $secX.uac.uninstall_primary_label + '"') -and $m3secPs.Contains("`$UninstallPrimaryLabel = '" + $secX.uac.uninstall_primary_label + "'"))
$fault = [IO.File]::ReadAllText((Join-Path $Repo 'crates\purge-exec\src\fault.rs'))
Check 'journal record names the watcher matches (undo_intent)' ($fault.Contains('`undo_intent`') -and $guestText.Contains('"rec":"undo_intent"'))

# --------------------------------------------------------------------------------------- C# (compile only)
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (Test-Path -LiteralPath $csc) {
    $wpf = Join-Path (Split-Path $csc) 'WPF'
    $common = @('/nologo', '/target:winexe', '/platform:x64', '/optimize', "/r:$wpf\UIAutomationClient.dll", "/r:$wpf\UIAutomationTypes.dll", "/r:$wpf\WindowsBase.dll",
                '/r:System.Web.Extensions.dll', '/r:System.Windows.Forms.dll', '/r:System.Drawing.dll')
    $o1 = @(& $csc @common "/out:$Work\m3rec.exe" (Join-Path $Guest 'm3sec.cs') (Join-Path $Guest 'm3rec.cs') 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -match 'error|warning' })
    Check 'csc: m3sec.cs + m3rec.cs build m3rec.exe, no warning' ((Test-Path -LiteralPath "$Work\m3rec.exe") -and $o1.Count -eq 0) ($o1 -join ' | ')
    $o2 = @(& $csc @common "/out:$Work\m3sec.exe" (Join-Path $Guest 'm3sec.cs') 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -match 'error|warning' })
    Check 'csc: m3sec.cs alone still builds m3sec.exe (empty hooks)' ((Test-Path -LiteralPath "$Work\m3sec.exe") -and $o2.Count -eq 0) ($o2 -join ' | ')
} else { Write-Host 'skip csc: no .NET Framework 4 compiler on this host' }

# ------------------------------------------------------------------------------------------------ scorer
$o = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Vm 'truth\m3-recover-score.ps1') --self-test 2>&1 | ForEach-Object { "$_" })
Check 'scorer self-test passes' ($LASTEXITCODE -eq 0) (($o | Where-Object { $_ -match '^FAIL' }) -join ' | ')
$o = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Vm 'truth\m3-recover-score.ps1') 2>&1 | ForEach-Object { "$_" })
Check 'scorer without arguments: usage, exit 2' ($LASTEXITCODE -eq 2)
$empty = Join-Path $Work 'empty-run'; New-Item -ItemType Directory -Force $empty | Out-Null
$null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Vm 'truth\m3-recover-score.ps1') -Mode recover -Evidence $empty 2>&1
Check 'scorer on an empty run: FAIL, exit 1' ($LASTEXITCODE -eq 1)

} catch {
    $script:fails++
    Write-Host "FAIL unexpected error: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
} finally {
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host ("{0} passed, {1} failed" -f $script:passes, $script:fails)
if ($script:fails) { exit 1 }
exit 0
