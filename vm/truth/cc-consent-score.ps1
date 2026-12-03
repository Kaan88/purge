<#
  Purge rig, consent checks 1 (docs\VM_CONSENT_CHECKS.md): scores the evidence of m3-consent-ime and m3-consent-dpi.

    powershell -NoProfile -File vm\truth\cc-consent-score.ps1 -Mode ime -Evidence <dir>
    powershell -NoProfile -File vm\truth\cc-consent-score.ps1 -Mode dpi -Evidence <dir>

  ime: per renderer (stash-<ui>) and scenario (ime-<scenario>-<k>.json): the scenario ran against a live dialog, an IME layout was
       the foreground thread's layout, nothing approved, the request ended as consent_declined (or was still up and ended by the
       rig's cleanup as consent_declined), the journal is unchanged and the uninstaller did not run. Facts that are not rows
       (the dialog survived or not, IME open, composition / candidate windows seen) are printed as info.
  dpi: per dpi-measure-<k>.json: the dialog was found, it has the DPI of the parent's monitor, it is on the parent's monitor and
       inside its work area, it is centred over the parent window (4 px), and its logical size (pixels at 96 DPI) is the same
       in every measurement (3 %). A pair whose cursor was not on the other monitor is not a mixed test and is listed as such.
  Exit 0 when every row passes (not-run cases are rows that fail), 1 otherwise.
#>
param(
    [Parameter(Mandatory)] [ValidateSet('ime', 'dpi')] [string] $Mode,
    [Parameter(Mandatory)] [string] $Evidence
)
$ErrorActionPreference = 'Stop'
$rows = New-Object System.Collections.ArrayList
function Row([string]$Name, [bool]$Ok, [string]$Detail = '') { [void]$rows.Add([pscustomobject]@{ row = $Name; ok = $Ok; detail = $Detail }) }
function Info([string]$Text) { Write-Host "  info: $Text" }
function Read-J([string]$p) { Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json }

if ($Mode -eq 'ime') {
    $files = @(Get-ChildItem -LiteralPath $Evidence -Recurse -File -Filter 'ime-*-*.json' | Where-Object { $_.Name -match '^ime-(?!drive|cleanup|setup|check)[a-z0-9-]+-\d+\.json$' })
    if (-not $files.Count) { Row 'IME scenario records exist' $false "none under $Evidence" }
    foreach ($f in $files | Sort-Object FullName) {
        $ui = $(if ($f.FullName -match 'stash-(taskdialog|toolkit)') { $Matches[1] } else { '?' })
        $r = Read-J $f.FullName
        $id = "$ui/$($r.scenario)"
        if ($r.not_run) { Row "$id ran" $false "not run: $($r.not_run)"; continue }
        $steps = @($r.drive.steps)
        Row "$id ran against a live dialog" ($r.drive.found_at_start -eq $true -and $steps.Count -ge 2) "steps=$($steps.Count)"
        $withIme = @($r.layouts | Where-Object { "$_" -match '(0411|0804)/' -or "$_" -match '\.ime$' })
        Row "$id IME input method is the foreground layout" ($withIme.Count -gt 0) "layouts=$(@($r.layouts) -join ', ')"
        Row "$id nothing approved" (-not $r.approved) "result_kind=$($r.result_kind)"
        $endedOk = $(if ($r.result_kind) { $r.result_kind -eq 'consent_declined' } else { ($r.cleanup -and $r.cleanup.declined) })
        Row "$id ended only as consent_declined" ([bool]$endedOk) "result_kind=$($r.result_kind) cleanup=$(if ($r.cleanup) { $r.cleanup.result_kind })"
        Row "$id journal unchanged, uninstaller did not run" (-not $r.journal_changed -and -not $r.uninstaller_ran) "journal_changed=$($r.journal_changed) uninstaller_ran=$($r.uninstaller_ran)"
        Info "$id dialog_gone=$($r.effects.dialog_gone) answered=$($r.effects.answered) ime_open_steps=$($r.ime_open_steps) ime_visible_windows=$($r.ime_visible_windows) candidate_windows=$($r.candidate_windows)"
    }
}
else {
    $files = @(Get-ChildItem -LiteralPath $Evidence -Recurse -File -Filter 'dpi-measure-*.json' | Sort-Object FullName)
    if (-not $files.Count) { Row 'DPI measurement records exist' $false "none under $Evidence" }
    $logical = @()
    foreach ($f in $files) {
        $r = Read-J $f.FullName
        $id = "k$($r.k) ui=$($r.consent_ui) park=$($r.arrange.park_monitor) cursor=$($r.arrange.cursor_monitor)"
        if (-not $r.dialog -or -not $r.parent) { Row "$id dialog and parent window found" $false "dialog=$([bool]$r.dialog) parent=$([bool]$r.parent)"; continue }
        $mixed = ($r.arrange.park_monitor -ne $r.arrange.cursor_monitor)
        Info "$id mixed=$mixed parent=$($r.parent.rect.w)x$($r.parent.rect.h) mon=$($r.parent_monitor) ($($r.parent_monitor_dpi) dpi); dialog $($r.dialog.class) $($r.dialog.rect.w)x$($r.dialog.rect.h) dpi=$($r.dialog_dpi) mon=$($r.dialog_monitor) awareness=$($r.dialog.awareness); dx=$($r.dx) dy=$($r.dy); logical $($r.dialog_logical_w)x$($r.dialog_logical_h)"
        Row "$id the dialog's DPI is the parent monitor's" ($r.dialog_dpi -eq $r.parent_monitor_dpi) "dialog=$($r.dialog_dpi) parent monitor=$($r.parent_monitor_dpi)"
        Row "$id the dialog is on the parent's monitor" ($r.dialog_monitor -eq $r.parent_monitor) "dialog=$($r.dialog_monitor) parent=$($r.parent_monitor)"
        Row "$id the dialog is inside the parent monitor's work area" ([bool]$r.in_parent_work_area)
        $wk = @($r.monitors)[[int]$r.parent_monitor].work
        $edge = ($r.dialog.rect.left -eq $wk.left -or $r.dialog.rect.right -eq $wk.right -or $r.dialog.rect.top -eq $wk.top -or $r.dialog.rect.bottom -eq $wk.bottom)
        $centred = ([math]::Abs([double]$r.dx) -le 4 -and [math]::Abs([double]$r.dy) -le 4)
        Row "$id the dialog is centred over the parent window (or clamped to the work area's edge)" ($centred -or $edge) "dx=$($r.dx) dy=$($r.dy) clamped=$(-not $centred -and $edge)"
        $logical += , @($r.dialog_logical_w, $r.dialog_logical_h, $id)
    }
    if ($logical.Count -gt 1) {
        $w = @($logical | ForEach-Object { [double]$_[0] }); $h = @($logical | ForEach-Object { [double]$_[1] })
        $dw = ($w | Measure-Object -Maximum -Minimum); $dh = ($h | Measure-Object -Maximum -Minimum)
        Row 'the dialog has the same logical size in every measurement' (($dw.Maximum - $dw.Minimum) / $dw.Maximum -le 0.03 -and ($dh.Maximum - $dh.Minimum) / $dh.Maximum -le 0.03) "width $($dw.Minimum)..$($dw.Maximum), height $($dh.Minimum)..$($dh.Maximum) (pixels at 96 DPI)"
    }
}
$fail = @($rows | Where-Object { -not $_.ok })
foreach ($r in $rows) { Write-Host ("{0} {1}{2}" -f $(if ($r.ok) { 'PASS' } else { 'FAIL' }), $r.row, $(if ($r.detail) { "  [$($r.detail)]" } else { '' })) }
Write-Host "$($rows.Count - $fail.Count) PASS, $($fail.Count) FAIL"
if ($fail.Count) { exit 1 }
exit 0
