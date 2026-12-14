# Purge rig, M4 C2: reduced crash rounds for one real app on the m1b-crash pattern (docs/M4M6_VM_PLAN.md section 2 C2).
# Template: the host (vm/rig-m4-c2.ps1 through rig.ps1 New-M2JobText) replaces __RUN__, __MODE__ (m4-app-crash),
# __STAGE__ (start | matrix | after-poweroff) and __OPTS__ (base64 JSON: app, flow, batch, hard_poweroff, points).
# `. m4-app-crash.ps1 -Library` only defines the pure functions (host self-test).
# Windows PowerShell 5.1, strict ASCII.
param([switch]$Library)

# Reduced fault-point matrix for one real app (18 rounds vs 74 in m1b-crash):
#   7 exec points x (resume, rollback) = 14
#   1 exec index.write x (resume)      = 1   (a committed run has no rollback)
#   3 undo points x (resume)           = 3
$M4CrashPoints = @(
    [ordered]@{ point = 'journal.header'; phase = 'exec'; afters = @('resume', 'rollback') }
    [ordered]@{ point = 'backup.written'; phase = 'exec'; afters = @('resume', 'rollback') }
    [ordered]@{ point = 'intent.flushed'; phase = 'exec'; afters = @('resume', 'rollback') }
    [ordered]@{ point = 'act.before';     phase = 'exec'; afters = @('resume', 'rollback') }
    [ordered]@{ point = 'act.after';      phase = 'exec'; afters = @('resume', 'rollback') }
    [ordered]@{ point = 'done.before';    phase = 'exec'; afters = @('resume', 'rollback') }
    [ordered]@{ point = 'commit.before';  phase = 'exec'; afters = @('resume', 'rollback') }
    [ordered]@{ point = 'index.write';    phase = 'exec'; afters = @('resume') }
    [ordered]@{ point = 'undo.intent';    phase = 'undo'; afters = @('resume') }
    [ordered]@{ point = 'undo.act.after'; phase = 'undo'; afters = @('resume') }
    [ordered]@{ point = 'index.write';    phase = 'undo'; afters = @('resume') }
)
$M4PoweroffPoints = @(
    [ordered]@{ point = 'intent.flushed'; phase = 'exec' }
    [ordered]@{ point = 'undo.act.after'; phase = 'undo' }
)
$M4OpenIntentPoints = @('intent.flushed', 'act.before', 'act.after', 'objdelete.after', 'done.before')

# ------------------------------------------------------------------------------------------ pure helpers

function Get-M4CrashPlan([string[]]$Points = @()) {
    $filter = @($Points | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $out = New-Object System.Collections.ArrayList
    foreach ($fp in $M4CrashPoints) {
        if ($filter.Count -and $filter -notcontains $fp.point) { continue }
        foreach ($a in @($fp.afters)) {
            [void]$out.Add([pscustomobject][ordered]@{ point = "$($fp.point)"; phase = "$($fp.phase)"; after = "$a" })
        }
    }
    @($out)
}

function Test-M4CrashPointsDeclared([string[]]$Declared) {
    $want = @($M4CrashPoints | ForEach-Object { "$($_.point)" } | Select-Object -Unique)
    $unknown = @($want | Where-Object { $Declared -cnotcontains $_ })
    [pscustomobject][ordered]@{ wanted = $want; unknown = $unknown; ok = ($want.Count -gt 0 -and $unknown.Count -eq 0) }
}

function Get-M4JournalFacts([string]$Text) {
    $f = [ordered]@{ lines = 0; bad_lines = 0; torn_tail = $false; recs = [ordered]@{}; commit = $false; aborted = $false
        open_intents = @(); open_undo = @(); last = $null }
    if ($null -eq $Text) { return $null }
    $cut = $Text.LastIndexOf("`n")
    $f.torn_tail = ($cut -lt $Text.Length - 1)
    if ($cut -lt 0) { return [pscustomobject]$f }
    $intent = @{}; $done = @{}; $uintent = @{}; $uend = @{}
    foreach ($line in $Text.Substring(0, $cut).Split("`n")) {
        if (-not $line.Trim()) { continue }
        $f.lines++
        $j = $null; try { $j = $line | ConvertFrom-Json } catch { $j = $null }
        if (-not $j -or -not $j.rec) { $f.bad_lines++; continue }
        $r = "$($j.rec)"; $f.last = $r
        if ($f.recs.Contains($r)) { $f.recs[$r]++ } else { $f.recs[$r] = 1 }
        $op = "$($j.op)"
        switch ($r) {
            'commit' { $f.commit = $true }
            'aborted' { $f.aborted = $true }
            'intent' { $intent[$op] = $true }
            'done' { $done[$op] = $true }
            'undo_intent' { $uintent[$op] = $true }
            { $_ -eq 'undo_done' -or $_ -eq 'undo_conflict' } { $uend[$op] = $true }
        }
    }
    $f.open_intents = @($intent.Keys | Where-Object { -not $done.ContainsKey($_) } | Sort-Object)
    $f.open_undo = @($uintent.Keys | Where-Object { -not $uend.ContainsKey($_) } | Sort-Object)
    [pscustomobject]$f
}

function Test-M4CutMidRun($Facts, [string]$Phase, [string]$Point) {
    if (-not $Facts) { return [pscustomobject]@{ ok = $false; why = 'no journal' } }
    if ($Facts.bad_lines) { return [pscustomobject]@{ ok = $false; why = "$($Facts.bad_lines) unreadable journal line(s)" } }
    if ($Phase -eq 'undo') {
        if (-not @($Facts.open_undo).Count) { return [pscustomobject]@{ ok = $false; why = 'no open undo_intent at cut' } }
        return [pscustomobject]@{ ok = $true; why = "open undo op(s): $(@($Facts.open_undo) -join ',')" }
    }
    if ($Facts.commit -or $Facts.aborted) { return [pscustomobject]@{ ok = $false; why = "run already ended (commit=$($Facts.commit), aborted=$($Facts.aborted))" } }
    if (-not $Facts.recs.Contains('intent')) { return [pscustomobject]@{ ok = $false; why = 'no intent in journal' } }
    if ($M4OpenIntentPoints -contains $Point -and -not @($Facts.open_intents).Count) { return [pscustomobject]@{ ok = $false; why = "no open intent at $Point" } }
    [pscustomobject]@{ ok = $true; why = "no commit; open intent(s) [$(@($Facts.open_intents) -join ',')]" }
}

function New-M4CrashRow([int]$N, [string]$App, [string]$Point, [string]$Phase, [string]$After, [string]$Kind = 'abort') {
    [ordered]@{
        n = $N; kind = $Kind; app = $App; point = $Point; phase = $Phase; after = $After; tag = $null
        items = 0; session = $null; hit = $false; fault_exit = $null; crashed = $false
        recover_exit = $null; recover2_exit = $null; recover_idempotent = $null; after_exit = $null
        undo_exit = $null; execdiff_ok = $null; execdiff_unexplained = $null; execdiff_collateral = $null
        cut_mid_run = $null; undone_by_recovery = $null; fidelity_ok = $null
        boot_changed = $null; pfro_unchanged = $null; error = $null; notes = @(); pass = $false
    }
}

# Strict pass rule (same contract as m1b-crash.ps1 Set-XRowPass): unreached point FAILS.
function Set-M4CrashRowPass($Row) {
    if (-not $Row.hit) { $Row.pass = $false; return }
    $Row.pass = ($null -eq $Row.error -and $Row.crashed -and $Row.recover_exit -eq 0 -and $Row.recover2_exit -eq 0 -and $Row.recover_idempotent -eq $true `
            -and $Row.after_exit -eq 0 -and $Row.fidelity_ok -eq $true `
            -and ($Row.phase -ne 'exec' -or $Row.after -ne 'resume' -or ($Row.execdiff_ok -eq $true -and $Row.execdiff_unexplained -is [int] -and $Row.execdiff_unexplained -eq 0 -and $Row.undo_exit -eq 0)) `
            -and ($Row.phase -ne 'undo' -or $Row.undone_by_recovery -eq $true))
    if ($Row.kind -eq 'poweroff') {
        $Row.pass = ($Row.pass -and $Row.boot_changed -eq $true -and $Row.pfro_unchanged -eq $true -and $Row.cut_mid_run -eq $true)
    }
}

function Get-M4CrashSummary($Rows, [string[]]$Points = @(), [switch]$HardPowerOff) {
    $plan = @(Get-M4CrashPlan $Points)
    $rows = @($Rows | Where-Object { $_ })
    $abort = @($rows | Where-Object { "$($_.kind)" -ne 'poweroff' })
    $unreached = New-Object System.Collections.ArrayList
    $failed = New-Object System.Collections.ArrayList
    foreach ($p in $plan) {
        $r = @($abort | Where-Object { "$($_.point)" -eq $p.point -and "$($_.phase)" -eq $p.phase -and "$($_.after)" -eq $p.after })
        $id = "$($p.point)/$($p.phase)/$($p.after)"
        if (-not $r.Count -or ($r | Where-Object { -not $_.hit })) { [void]$unreached.Add($id); continue }
        if ($r | Where-Object { -not $_.pass }) { [void]$failed.Add($id) }
    }
    $po = @($rows | Where-Object { "$($_.kind)" -eq 'poweroff' })
    $poWant = if ($HardPowerOff) { $M4PoweroffPoints.Count } else { 0 }
    $poPassed = @($po | Where-Object { $_.pass }).Count
    $poOk = (-not $HardPowerOff) -or ($po.Count -eq $poWant -and $poPassed -eq $poWant)
    [pscustomobject][ordered]@{
        planned = $plan.Count
        rows = $abort.Count
        unreached = @($unreached)
        failed = @($failed)
        poweroff_wanted = $poWant
        poweroff_passed = $poPassed
        poweroff_ok = $poOk
        complete = ($Points.Count -eq 0)
        pass = ($plan.Count -gt 0 -and -not $unreached.Count -and -not $failed.Count -and $poOk)
    }
}

# Every round checks exact restoration. A package removal (reversibility None) is refused without
# irreversible consent, returns partial success, and can leave the next round without any work.
function Get-M4CrashSelection($Scan, [string[]]$BandIds) {
    @($Scan.items | Where-Object {
        $_.id -and $BandIds -contains "$($_.id)" -and $_.action -ne 'ReportOnly' -and $_.reversibility -eq 'Full'
    } | ForEach-Object { "$($_.id)" })
}

if ($Library) { return }

# ============================================================================================ main
$Run = '__RUN__'
$Mode = '__MODE__'
$Stage = '__STAGE__'
$OptsB64 = '__OPTS__'
if ($Run -eq ('__' + 'RUN__') -or $Run -cnotmatch '^[a-z0-9][a-z0-9_.-]*$') { Write-Host ("m4-app-crash.ps1: bad run name '{0}'" -f $Run); exit 2 }
if ($Mode -ne 'm4-app-crash') { Write-Host ("m4-app-crash.ps1: bad mode '{0}'" -f $Mode); exit 2 }
if ($Stage -eq ('__' + 'STAGE__')) { $Stage = 'start' }
if (@('start', 'matrix', 'after-poweroff') -cnotcontains $Stage) { Write-Host ("m4-app-crash.ps1: bad stage '{0}'" -f $Stage); exit 2 }

. C:\cr\guest\riglib.ps1
Assert-RigVmComputer
. C:\cr\guest\apps.ps1

$Opts = ConvertFrom-M2Opts $OptsB64
$R = Open-M2Run $Run $Mode $Stage
$D = $R.dir
$S = $R.S
$Calls = $S.engine.calls
$StateFile = Join-Path $D 'm4-crash-state.json'
$MatrixFile = Join-Path $D 'crash-matrix.json'
$FpFile = Join-Path $D 'fp-app.json'
$PhaseCount0 = $S.phases.Count
$AppId = "$(Get-M2Opt $Opts 'app' 'npp')"
$AppFlow = "$(Get-M2Opt $Opts 'flow' 'ext')"
$Points = @(@(Get-M2Opt $Opts 'points' @()) | ForEach-Object { "$_" } | Where-Object { $_ })
$HardPO = ((Get-M2Opt $Opts 'hard_poweroff' $false) -eq $true)
$ScanMode = if ($AppFlow -eq 'force') { 'forced' } else { 'external' }

function Q([string]$s) { ConvertTo-EngineArg $s }
function F([string]$n) { Join-Path $D $n }
function Read-Json([string]$p) { if (Test-Path -LiteralPath $p) { [IO.File]::ReadAllText($p) | ConvertFrom-Json } else { $null } }
function Save-State($St) { Write-JsonFile $St $StateFile 10 }
function ConvertTo-Tag([string]$s) { ($s -replace '[^A-Za-z0-9_-]', '_').ToLowerInvariant() }

function Get-M4DeepState([string]$Path) {
    $j = Read-Json $Path
    if (-not $j) { return $null }
    (ConvertTo-Json -InputObject @{ files = $j.files; keys = $j.keys; objects = $j.objects } -Depth 20 -Compress)
}

function Read-M4JournalText([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try { $sr = New-Object IO.StreamReader($fs, (New-Object System.Text.UTF8Encoding($false))); $sr.ReadToEnd() } finally { $fs.Dispose() }
}

function Add-M4MatrixRow($Row) {
    $rows = New-Object System.Collections.ArrayList
    $m = Read-Json $MatrixFile
    if ($m) { foreach ($x in @($m.rows)) { if ($x) { [void]$rows.Add($x) } } }
    [void]$rows.Add($Row)
    Write-JsonFile ([ordered]@{ schema = 'purge.rig.m4-app-crashmatrix/1'; run = $Run; app = $AppId; flow = $AppFlow; points = $script:St.points; filter_points = $Points; rows = @($rows) }) $MatrixFile 10
}

function Get-M4SnapRootsFromTargets($Targets, [switch]$BootStable) {
    $r = New-Object System.Collections.ArrayList
    foreach ($t in @($Targets)) {
        $tg = $t.target
        if (-not $tg) { continue }
        switch ("$($tg.type)") {
            'Path' {
                $p = "$($tg.path)"
                if ($p -and $r -notcontains $p) { [void]$r.Add($p) }
            }
            { $_ -in 'RegKey', 'RegValue', 'RegValueChanged', 'RegMultiSzSegment' } {
                $k = "$($tg.path)"
                if ($k -and $r -notcontains $k) { [void]$r.Add($k) }
            }
        }
    }
    [void]$r.Add($RigPurgeData)
    [void]$r.Add($(if ($BootStable) { "$RigPfroKey\Environment" } else { $RigPfroKey }))
    @($r)
}

# Re-scans the real app's current leftover state using $FpFile, builds selection/confirm/targets, and takes deep A + snap A.
function New-M4AppCrashRound([string]$Tag, [switch]$BootStable) {
    $plan = F "plan-$Tag.json"
    $null = Invoke-M2Engine -Step "scan-$Tag" -Arguments ('scan --fp ' + (Q $FpFile) + ' --mode ' + $ScanMode + ' --app ' + $AppId + ' -o ' + (Q $plan)) -Calls $Calls
    $sc = Read-Json (Get-M2Sidecar $plan)
    $ids = @(Get-M4CrashSelection $sc @(Get-M2BandSelection $plan))
    if (-not $ids.Count) { throw "real app $AppId ($ScanMode) scan has 0 fully reversible removable items for crash round $Tag" }
    $tg = @(@($sc.items) | Where-Object { $_ -and $ids -contains "$($_.id)" } | ForEach-Object {
        $act = $_.action; if ($act -and -not ($act -is [string])) { $act = "$(@($act.PSObject.Properties)[0].Name)" }
        [ordered]@{ id = "$($_.id)"; trap = $Tag; group = 'main'; target = $_.target; action = $act }
    })
    $tFile = F "targets-$Tag.json"
    Write-JsonFile ([ordered]@{ schema = 'purge.rig.targets/0'; source = "m4-app-crash $AppId"; origin = 'ManualUser'; targets = $tg }) $tFile 20
    $ph = Get-M2PlanHash $plan
    $roots = @(Get-M4SnapRootsFromTargets $tg -BootStable:$BootStable)
    $rec = [pscustomobject][ordered]@{
        tag = $Tag; plan = $plan; targets = $tFile; ids = $ids; select = (Write-M2IdFile $ids (F "select-$Tag.json"))
        plan_hash = $ph; confirm = (Get-M2Confirm $ph $ids); roots = $roots
        session = $null; journal = $null; report = $null
        pfro_before = $(if ($BootStable) { , @(Get-PfroList) } else { $null })
    }
    $null = Invoke-M2Deep @($tFile) (F "deep-$Tag-a.json")
    $null = Invoke-M2Snap (F "snap-$Run-$Tag-a.tsv.gz") $roots
    $rec
}

function Invoke-M4CrashExec($Rec, [hashtable]$Environment = @{}) {
    $before = @(Get-M2Sessions)
    $rep = F "report-$($Rec.tag).json"
    $r = Invoke-M2Engine -Step "exec-$($Rec.tag)" -Arguments (New-M2ExecArgs $Rec.plan $Rec.confirm $Rec.select $rep -Fp $FpFile) -Calls $Calls -Environment $Environment -StdoutFile (F "exec-$($Rec.tag).out") -NoThrow
    $s = $null
    if (Test-Path -LiteralPath $rep) { $s = "$((Read-Json $rep).session)" }
    if (-not $s) { $s = Get-M2NewSession $before }
    $Rec.session = $s
    if ($s) { $Rec.journal = Join-Path (Get-M2SessionDir $s) 'journal.jsonl' }
    $Rec.report = $(if (Test-Path -LiteralPath $rep) { $rep } elseif ($s -and (Test-Path -LiteralPath (Join-Path (Get-M2SessionDir $s) 'report.json'))) { Join-Path (Get-M2SessionDir $s) 'report.json' } else { $null })
    $r
}

function Invoke-M4Journal([string]$Verb, [string]$Session, [string]$Tag) {
    Invoke-M2Engine -Step "journal-$Verb-$Tag" -Arguments (New-M2JournalArgs $Verb $Session) -Calls $Calls -StdoutFile (F "journal-$Verb-$Tag.out") -NoThrow
}

function Invoke-M4RecoverTwice($Rec, $Row) {
    $r1 = Invoke-M4Journal 'recover' '' "$($Rec.tag)-1"
    $null = Invoke-M2Deep @($Rec.targets) (F "deep-$($Rec.tag)-r1.json")
    $r2 = Invoke-M4Journal 'recover' '' "$($Rec.tag)-2"
    $null = Invoke-M2Deep @($Rec.targets) (F "deep-$($Rec.tag)-r2.json")
    $Row.recover_exit = $r1.exit
    $Row.recover2_exit = $r2.exit
    $Row.recover_idempotent = ($r2.exit -eq 0 -and (Get-M4DeepState (F "deep-$($Rec.tag)-r1.json")) -eq (Get-M4DeepState (F "deep-$($Rec.tag)-r2.json")))
}

function Complete-M4CrashRound($Rec, $Row, [string]$After) {
    $tag = $Rec.tag
    if ($After -eq 'rollback') {
        $Row.after_exit = (Invoke-M4Journal 'rollback' $Rec.session $tag).exit
    } else {
        $Row.after_exit = (Invoke-M4Journal 'resume' $Rec.session $tag).exit
        if ($Row.phase -eq 'exec') {
            $null = Invoke-M2Snap (F "snap-$Run-$tag-b.tsv.gz") $Rec.roots
            if (-not $Rec.report -and $Rec.session -and (Test-Path -LiteralPath (Join-Path (Get-M2SessionDir $Rec.session) 'report.json'))) {
                $Rec.report = Join-Path (Get-M2SessionDir $Rec.session) 'report.json'
            }
            if ($Rec.report -and $Rec.journal) {
                $v = Invoke-M2Execdiff -Before (F "snap-$Run-$tag-a.tsv.gz") -After (F "snap-$Run-$tag-b.tsv.gz") -Journal $Rec.journal -Report $Rec.report -Out (F "execdiff-$tag.json")
                $Row.execdiff_ok = $v.ok
                $ed = Read-Json (F "execdiff-$tag.json")
                if ($ed -and $ed.counts) {
                    if ($null -ne $ed.counts.unexplained) { $Row.execdiff_unexplained = [int]$ed.counts.unexplained }
                    if ($null -ne $ed.counts.collateral) { $Row.execdiff_collateral = [int]$ed.counts.collateral }
                }
            } else { $Row.execdiff_ok = $null; $Row.notes += 'no report after resume' }
            $u = Invoke-M2Engine -Step "undo-$tag" -Arguments (New-M2UndoArgs $Rec.session '' '' (F "undo-$tag.json")) -Calls $Calls -StdoutFile (F "undo-$tag.out") -NoThrow
            $Row.undo_exit = $u.exit
        } else {
            $st = $null
            try { $o = Read-Json (F "journal-resume-$tag.out"); if ($o) { $st = "$(@($o.sessions)[0].state)" } } catch { $st = $null }
            $Row.undone_by_recovery = ($st -eq 'Undone')
            if (-not $Row.undone_by_recovery) { $Row.notes += "resume left session '$st', not Undone" }
        }
    }
    $null = Copy-M2Session $Rec.session $D "sess-$tag"
    $null = Invoke-M2Deep @($Rec.targets) (F "deep-$tag-c.json")
    $Row.fidelity_ok = (Invoke-M2Fidelity (F "deep-$tag-a.json") (F "deep-$tag-c.json") $Rec.journal (F "fidelity-$tag.json")).ok
}

function Invoke-M4CrashRound($It) {
    $row = New-M4CrashRow $It.n $AppId $It.point $It.phase $It.after
    $tag = ConvertTo-Tag ('r{0:000}-{1}-{2}-{3}' -f $It.n, $It.phase, $It.point, $It.after)
    $row.tag = $tag
    try {
        $rec = New-M4AppCrashRound $tag
        $row.items = $rec.ids.Count
        $fault = @{ PURGE_FAULT_AT = $It.point }
        if ($It.phase -eq 'exec') {
            $x = Invoke-M4CrashExec $rec $fault
        } else {
            $x0 = Invoke-M4CrashExec $rec
            if ($x0.exit -ne 0) { throw "exec before undo fault exited $($x0.exit)" }
            $x = Invoke-M2Engine -Step "undo-fault-$tag" -Arguments (New-M2UndoArgs $rec.session '' '' (F "undo-fault-$tag.json")) -Calls $Calls -Environment $fault -StdoutFile (F "undo-fault-$tag.out") -NoThrow
        }
        $row.session = $rec.session
        $row.fault_exit = $x.exit
        $row.crashed = [bool]$x.crashed
        $row.hit = $row.crashed
        if ($rec.session) { $null = Copy-M2Session $rec.session $D "sess-$tag-crash" }
        if ($row.hit) {
            Invoke-M4RecoverTwice $rec $row
            Complete-M4CrashRound $rec $row $It.after
        } else {
            $row.notes += "point not reached (exit $($x.exit)): FAIL"
            if ($x.exit -eq 0 -and $rec.session -and $It.phase -eq 'exec') {
                $null = Invoke-M2Engine -Step "undo-$tag" -Arguments (New-M2UndoArgs $rec.session '' '' (F "undo-$tag.json")) -Calls $Calls -StdoutFile (F "undo-$tag.out") -NoThrow
            }
        }
    } catch {
        $row.error = "$($_.Exception.Message)"
        Log "!! round $tag`: $($row.error)"
    }
    Set-M4CrashRowPass $row
    Write-JsonFile $row (F "crash-$tag.json") 8
    Add-M4MatrixRow $row
    Log ("round {0}: hit={1} pass={2}" -f $tag, $row.hit, $row.pass)
}

function Start-M4Paused($Rec, [string]$Point, [string]$Phase) {
    $before = @(Get-M2Sessions)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Get-M2EngineExe
    $psi.Arguments = $(if ($Phase -eq 'undo') { New-M2UndoArgs $Rec.session '' '' (F "undo-paused-$($Rec.tag).json") } else { New-M2ExecArgs $Rec.plan $Rec.confirm $Rec.select (F "report-$($Rec.tag).json") -Fp $FpFile })
    Assert-NoNul $psi.Arguments 'engine command line'
    $psi.UseShellExecute = $true
    $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
    $Rec | Add-Member -NotePropertyName durable -NotePropertyValue (Save-RigDurableState) -Force
    $oldPause = $env:PURGE_FAULT_PAUSE
    $env:PURGE_FAULT_PAUSE = "$Point`:600000"
    try { $p = [System.Diagnostics.Process]::Start($psi) } finally { $env:PURGE_FAULT_PAUSE = $oldPause }
    $deadline = (Get-Date).AddSeconds(240); $last = -1; $stable = 0
    $s = $(if ($Phase -eq 'undo') { $Rec.session } else { $null })
    while ((Get-Date) -lt $deadline -and -not $p.HasExited) {
        Start-Sleep -Seconds 1
        if (-not $s) { $s = Get-M2NewSession $before }
        if (-not $s) { continue }
        $j = Join-Path (Get-M2SessionDir $s) 'journal.jsonl'
        $len = $(if (Test-Path -LiteralPath $j) { (Get-Item -LiteralPath $j).Length } else { -1 })
        if ($len -gt 0 -and $len -eq $last) { $stable++ } else { $stable = 0 }
        $last = $len
        if ($stable -ge 6) { break }
    }
    if ($Phase -ne 'undo') { $Rec.session = $s; if ($s) { $Rec.journal = Join-Path (Get-M2SessionDir $s) 'journal.jsonl' } }
    [pscustomobject]@{ process = $p; session = $s; paused = ($stable -ge 6 -and -not $p.HasExited); exited = $p.HasExited; exit = $(if ($p.HasExited) { $p.ExitCode }) }
}

function Request-M4Poweroff {
    $St = $script:St
    while ($St.poweroff_todo.Count) {
        $po = $St.poweroff_todo[0]
        $St.poweroff_todo = @($St.poweroff_todo | Select-Object -Skip 1)
        $n = 900 + $St.poweroff_done.Count
        $tag = ConvertTo-Tag ('p{0:000}-{1}-{2}-poweroff' -f $n, $po.phase, $po.point)
        $rec = $null; $pz = $null; $err = $null
        try {
            $rec = New-M4AppCrashRound $tag -BootStable
            if ("$($po.phase)" -eq 'undo') {
                $x0 = Invoke-M4CrashExec $rec
                if ($x0.exit -ne 0) { throw "exec before paused undo exited $($x0.exit)" }
            }
            $pz = Start-M4Paused $rec "$($po.point)" "$($po.phase)"
        } catch { $err = "$($_.Exception.Message)" }
        if ($pz -and $pz.paused) {
            $St.pending = [ordered]@{ n = $n; point = "$($po.point)"; phase = "$($po.phase)"; tag = $tag; rec = $rec }
            Save-State $St
            $null = Request-RigContinuation $Run 'poweroff' 'after-poweroff' ([ordered]@{ point = "$($po.point)"; tag = $tag; session = $rec.session; pid = $pz.process.Id })
            return $true
        }
        $row = New-M4CrashRow $n $AppId "$($po.point)" "$($po.phase)" 'resume' 'poweroff'
        $row.tag = $tag
        $row.error = $(if ($err) { $err } else { "engine did not pause at $($po.point)" })
        if ($pz -and -not $pz.process.HasExited) { Stop-Process -Id $pz.process.Id -Force -ErrorAction SilentlyContinue }
        Set-M4CrashRowPass $row
        Write-JsonFile $row (F "crash-$tag.json") 8
        Add-M4MatrixRow $row
        $St.poweroff_done += $tag
        Save-State $St
    }
    $false
}

function Complete-M4Poweroff {
    $St = $script:St
    $m = Receive-RigContinuation $Run
    $pd = $St.pending
    if (-not $pd) { throw 'after-poweroff without pending round' }
    $rec = $pd.rec
    $row = New-M4CrashRow ([int]$pd.n) $AppId "$($pd.point)" "$($pd.phase)" 'resume' 'poweroff'
    $row.tag = $pd.tag; $row.session = $rec.session; $row.items = @($rec.ids).Count
    $row.boot_changed = [bool]($m -and $m.boot_before -and $m.boot_after -and $m.boot_before -ne $m.boot_after)
    $facts = Get-M4JournalFacts (Read-M4JournalText $rec.journal)
    $cut = Test-M4CutMidRun $facts "$($pd.phase)" "$($pd.point)"
    $row.cut_mid_run = [bool]($cut -and $cut.ok)
    $row.hit = $row.cut_mid_run
    $row.crashed = $row.boot_changed
    try {
        Invoke-M4RecoverTwice $rec $row
        Complete-M4CrashRound $rec $row 'resume'
    } catch { $row.error = "$($_.Exception.Message)" }
    $pb = @($rec.pfro_before | Where-Object { $null -ne $_ }); $pa = @(Get-PfroList | Where-Object { $null -ne $_ })
    $row.pfro_unchanged = (($pb -join "`n") -ceq ($pa -join "`n"))
    Set-M4CrashRowPass $row
    Write-JsonFile $row (F "crash-$($pd.tag).json") 8
    Add-M4MatrixRow $row
    $St.poweroff_done += "$($pd.tag)"
    $St.pending = $null
    Save-State $St
}

# Installs, launches, harvests, and removes (ext or force) the real app once before the crash rounds begin.
# Honours install_il = 'medium', waits for full process trees + MSI idle (NSIS/Burn), verifies exit codes & ARP
# removal, and validates any force-deleted folder with Test-ForceSafeInstallDir (reviews H1, M5).
function Initialize-M4CrashApp {
    Assert-RigVmComputer
    $app = Get-App $AppId
    $inst = Join-Path $RigInst $app.file
    if (-not (Test-InstallerFile $inst)) { $null = Fetch @(& $app.url) $app.file }
    $e0 = @(UninstallEntries)
    # R3 M1: snapshot existing directories under install parents BEFORE install so force-delete never deletes a pre-existing dir.
    $preInstallDirs = @(Get-PreInstallDirSet)
    $preInst = New-ProcKeySet
    $tInst = Get-Date
    if ($app.install -eq 'msi') {
        $iExe = Join-Path $env:SystemRoot 'System32\msiexec.exe'
        $iArgs = '/i "' + $inst + '" /qn /norestart /L*v "' + (F 'msi-install-setup.log') + '"'
    } else {
        $iExe = $inst
        $iArgs = [Environment]::ExpandEnvironmentVariables("$($app.install)")
    }
    $instExit = $null
    if ($app.install_il -eq 'medium') {
        try {
            $L = LaunchMedium -Exe $iExe -Arguments $iArgs -TaskName 'PurgeRigInstall' -StartTimeoutSec 60
            if (-not $L.found) { throw "crash setup: medium installer $iExe did not start" }
            $proc = $null
            try { $proc = [System.Diagnostics.Process]::GetProcessById([int]$L.pid); $null = $proc.Handle } catch { $proc = $null }
            $wInst = WaitTree -Since $tInst -TimeoutSec 900 -RootPid @([int]$L.pid) -Preexisting $preInst
            if ($wInst.timed_out) { throw "crash setup: medium installer timed out" }
            if ($proc -and $proc.HasExited) { $instExit = $proc.ExitCode }
        } finally {
            Unregister-ScheduledTask -TaskName 'PurgeRigInstall' -Confirm:$false -ErrorAction SilentlyContinue
        }
    } else {
        $p = Start-Native $iExe $iArgs
        if (-not $p.WaitForExit(900000)) { throw "crash setup: installer timed out" }
        $instExit = $p.ExitCode
        $wInst = WaitTree -Since $tInst -TimeoutSec 600 -RootPid @($p.Id) -Preexisting $preInst
        if ($wInst.timed_out) { throw "crash setup: installer process tree timed out" }
    }
    if ($null -ne $instExit -and $instExit -notin 0, 3010) { throw "crash setup: installer exited $instExit" }
    Start-Sleep -Seconds 15
    $e1 = @(UninstallEntries)
    $main = Find-MainEntry $app $e0 $e1
    if (-not $main) { throw "crash setup: no ARP entry matched for $AppId" }
    if ($app.launch) {
        $exe = Resolve-LaunchExe $app $main
        if ($exe) {
            $L = LaunchMedium -Exe $exe -Arguments $app.launch.args -TaskName 'PurgeRigLaunch'
            Start-Sleep -Seconds 15
            $null = Stop-Launch $L -GraceSec 5
            Start-Sleep -Seconds 5
        }
    }
    $invFile = F 'inv-setup.json'
    $null = Invoke-M2Engine -Step 'inventory-setup' -Arguments 'inventory --json' -Calls $Calls -StdoutFile $invFile
    $pid_ = Find-InventoryProgramId ([IO.File]::ReadAllText($invFile) | ConvertFrom-Json) $main.key
    $null = Invoke-M2Engine -Step 'harvest-setup' -Arguments ('harvest ' + (Q $pid_) + ' -o ' + (Q $FpFile)) -Calls $Calls
    if ($AppFlow -eq 'force') {
        $roots = @(Resolve-ForceInstallDirs -FpPath $FpFile -App $app -Main $main -PreExistingDirs $preInstallDirs)
        if (-not $roots.Count) { throw "crash setup (force): no safe newly-created app install dir resolved from $FpFile" }
        foreach ($rt in $roots) {
            $canon = [IO.Path]::GetFullPath($rt.Trim().Trim('"')).TrimEnd('\')
            if (-not (Test-ForceSafeInstallDir $canon)) { throw "crash setup (force): refused unsafe root '$canon'" }
            if (Test-Path -LiteralPath $canon -PathType Container) { Remove-Item -LiteralPath $canon -Recurse -Force -ErrorAction Stop }
            elseif (Test-Path -LiteralPath $canon) { throw "crash setup (force): refused non-directory '$canon'" }
        }
        Start-Sleep -Seconds 10
    } else {
        $c = Build-UninstallCommand $app $main (F 'msi-un-setup.log')
        $preUn = New-ProcKeySet
        $tUn = Get-Date
        $pu = Start-Native $c.exe $c.args
        if (-not $pu.WaitForExit(900000)) { throw "crash setup: vendor uninstaller timed out" }
        if ($pu.ExitCode -notin 0, 3010) { throw "crash setup: vendor uninstaller exited $($pu.ExitCode)" }
        $key = $main.key
        $wUn = WaitTree -Since $tUn -TimeoutSec 600 -Until { -not (Test-RegKey $key) } -IdleGiveUpSec 180 -RootPid @($pu.Id) -Preexisting $preUn
        if ($wUn.timed_out) { throw "crash setup: vendor uninstaller process tree timed out" }
        if (Test-RegKey $key) { throw "crash setup: main ARP entry '$key' still present after vendor uninstall" }
        Start-Sleep -Seconds 20
    }
    Set-M2Result $R 'app_setup' ([ordered]@{ app = $AppId; flow = $AppFlow; program_id = $pid_; main_key = $main.key; install_exit = $instExit })
}

$script:St = $null
try {
    if ($Stage -eq 'start') {
        Phase 'edge-pause' { $S.edge_pause = Suspend-EdgeUpdate } $S
        Phase 'telemetry-pause' { $S.telemetry_pause = Suspend-M2Telemetry } $S
        # DataRootOnly (review H2): install.ps1 -EngineOnly refuses rig-exec builds; Get-M2EngineExe uses C:\cr\bin\purge-engine.exe.
        Phase 'install' {
            $r1 = Invoke-M2Script $RigInstallScript ('-DataRootOnly -ReportPath ' + (Q (F 'install.json')))
            Set-M2Result $R 'install' ([ordered]@{ mode = 'data-root-only'; exit = $r1.exit })
            if ($r1.exit -ne 0) { throw "install.ps1 -DataRootOnly exited $($r1.exit)" }
            $S.engine.exe = Get-M2EngineExe
        } $S
        Phase 'fault-points' {
            $null = Invoke-M2Engine -Step 'fault-points' -Arguments (New-M2JournalArgs 'fault-points') -Calls $Calls -StdoutFile (F 'fault-points.out')
            $declared = @(ConvertFrom-M2FaultPoints ([IO.File]::ReadAllText((F 'fault-points.out'))))
            $chk = Test-M4CrashPointsDeclared $declared
            Set-M2Result $R 'fault_points' ([ordered]@{ declared = $declared; check = $chk })
            if (-not $chk.ok) { throw "undeclared fault point(s): $($chk.unknown -join ', ')" }
        } $S
        Phase 'app-setup' { Initialize-M4CrashApp } $S
        Phase 'plan-rounds' {
            $plan = @(Get-M4CrashPlan $Points)
            if (-not $plan.Count) { throw 'no crash rounds planned' }
            $its = New-Object System.Collections.ArrayList
            $n = 0
            foreach ($p in $plan) { [void]$its.Add([ordered]@{ n = ++$n; point = $p.point; phase = $p.phase; after = $p.after }) }
            $po = @()
            if ($HardPO) {
                $po = @($M4PoweroffPoints | ForEach-Object { [ordered]@{ point = $_.point; phase = $_.phase } })
                $S.boot_policy = Set-RigBootPolicyIgnoreFailures
            }
            $script:St = [ordered]@{ schema = 'purge.rig.m4-crashstate/1'; points = @($M4CrashPoints | ForEach-Object { $_.point } | Select-Object -Unique); todo = @($its); done = 0; poweroff_todo = $po; poweroff_done = @(); pending = $null }
            Save-State $script:St
            Remove-Item -LiteralPath $MatrixFile -Force -ErrorAction SilentlyContinue
        } $S
        if (-not $script:St) { throw 'no crash state (plan-rounds failed)' }
    } else {
        $j = Read-Json $StateFile
        if (-not $j) { throw "no $StateFile" }
        $script:St = [ordered]@{ schema = $j.schema; points = @($j.points); todo = @($j.todo | Where-Object { $_ }); done = [int]$j.done
            poweroff_todo = @($j.poweroff_todo | Where-Object { $_ }); poweroff_done = @($j.poweroff_done | Where-Object { $_ }); pending = $j.pending }
        if ($Stage -eq 'matrix') { $null = Receive-RigContinuation $Run }
    }

    $continued = $false
    if ($Stage -eq 'after-poweroff') {
        Phase 'poweroff-check' { Complete-M4Poweroff } $S
    } else {
        $batch = [int](Get-M2Opt $Opts 'batch' 6)
        $k = 0
        while ($script:St.todo.Count -and ($batch -le 0 -or $k -lt $batch)) {
            $it = $script:St.todo[0]
            Phase ("round-{0}" -f $it.n) { Invoke-M4CrashRound $it } $S
            $script:St.todo = @($script:St.todo | Select-Object -Skip 1)
            $script:St.done++; $k++
            Save-State $script:St
        }
        if ($script:St.todo.Count) {
            $null = Request-RigContinuation $Run 'reboot' 'matrix' ([ordered]@{ left = $script:St.todo.Count })
            $continued = $true
        }
    }
    if (-not $continued -and $script:St.poweroff_todo.Count) {
        Phase 'poweroff-request' { $script:Requested = Request-M4Poweroff } $S
        $continued = [bool]$script:Requested
    }
    if (-not $continued) {
        $m = Read-Json $MatrixFile
        $rows = if ($m) { @($m.rows | Where-Object { $_ }) } else { @() }
        $sum = Get-M4CrashSummary $rows $Points -HardPowerOff:$HardPO
        Set-M2Result $R 'crash' $sum
        Log ("m4-app-crash summary: planned={0} rows={1} unreached={2} failed={3} pass={4}" -f $sum.planned, $sum.rows, $sum.unreached.Count, $sum.failed.Count, $sum.pass)
        Phase 'store' { Set-M2Result $R 'store' (Save-M2Store $D 'final') } $S
    }
} finally {
    Save-M2Run $R -Finished
}
$failed = @(@($S.phases) | Select-Object -Skip $PhaseCount0 | Where-Object { -not $_.ok })
Log "m4-app-crash $Stage done: $($failed.Count) failed phase(s)"
if ($failed.Count) { exit 1 }
exit 0
