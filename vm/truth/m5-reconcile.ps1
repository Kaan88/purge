<#
  Purge rig, M5 VM run (docs\M5_VM_RUN.md): reconciles a watched uninstall's trace document with what the uninstall
  actually changed. Host side, read-only, Windows PowerShell 5.1 or 7.

    powershell -NoProfile -File vm\truth\m5-reconcile.ps1 -Guest <evidence>\guest -Case broker -Diff diff-npp-before-npp-after.json -Tokens notepad++
    powershell -NoProfile -File vm\truth\m5-reconcile.ps1 -Guest <evidence>\guest -Case medium -Diff diff-obs-before-obs-after.json -Tokens obsidian

  Inputs: <guest>\<case>\fp\fingerprints.json (the fingerprint the broker stored after the run, with its `trace`) and
  <guest>\<diff> (rigtool diff --json of the snapshots taken right before and right after the uninstall).

  Actual removals are grouped by direct parent: a file or directory by its folder, a key by its parent key, a value by
  its key. Only a parent that still exists after the uninstall is judged (a removed container is no leftover, and
  X-TRACE drops it): for every such `cleared` entry the trace's count is set against the number of removed direct
  children the diff shows, and every such group of removals whose parent or items contain one of -Tokens that the trace
  does not name is listed as missed, files and keys apart. Overcounts are checked even for removed containers.
  A parent the trace contract refuses (a hive root such as
  `HKU\<sid>_Classes`; purge-model `canonical_key`) is listed as refused by the contract, not missed. Every `created`
  entry is looked up among the diff's additions. Writes <guest>\<case>\reconcile.json and prints one line per finding.
  Exit 0 when every judged cleared count matches, nothing is missed and there are no overcounts, 1 otherwise.
#>
param(
    [Parameter(Mandatory)] [string] $Guest,
    [Parameter(Mandatory)] [string] $Case,
    [Parameter(Mandatory)] [string] $Diff,
    [string[]] $Tokens = @()
)
$ErrorActionPreference = 'Stop'

function Get-Parent([string]$P) { $i = $P.LastIndexOf('\'); if ($i -lt 0) { '' } else { $P.Substring(0, $i) } }

# Whether the trace contract accepts a key as a target (purge-model trace.rs canonical_key): HKLM\x or HKU\<sid>\x.
function Test-CanonicalKey([string]$K) {
    $p = @($K -split '\\')
    if ($p[0] -eq 'HKLM') { return $p.Count -ge 2 }
    if ($p[0] -eq 'HKU') { return $p.Count -ge 3 }
    $true
}

function Test-Token([string]$S) {
    $l = $S.ToLowerInvariant()
    @($Tokens | Where-Object { $l.Contains($_.ToLowerInvariant()) }).Count -gt 0
}

$fp = Get-Content -LiteralPath (Join-Path $Guest "$Case\fp\fingerprints.json") -Raw | ConvertFrom-Json
$doc = @($fp.traces)[-1].trace
if (-not $doc) { throw "no trace in $Case\fp\fingerprints.json" }
$d = Get-Content -LiteralPath (Join-Path $Guest $Diff) -Raw | ConvertFrom-Json

# Removed direct children by parent (case-insensitive), with their kinds.
$groups = @{}
foreach ($r in @($d.removed)) {
    $parent = $(if ($r.rec -eq 'V') { $r.path } else { Get-Parent $r.path })
    $k = $parent.ToLowerInvariant()
    if (-not $groups.ContainsKey($k)) { $groups[$k] = [ordered]@{ parent = $parent; n = 0; kinds = @{}; items = @() } }
    $g = $groups[$k]; $g.n++
    $g.kinds[$r.rec] = 1 + [int]$g.kinds[$r.rec]
    if ($g.items.Count -lt 12) { $g.items += $(if ($r.rec -eq 'V') { "V $($r.path) [$($r.name)]" } else { "$($r.rec) $($r.path)" }) }
}
$added = @{}
foreach ($a in @($d.added)) { if ($a.rec -ne 'V') { $added[$a.path.ToLowerInvariant()] = $a.rec } }
$removedSet = @{}
foreach ($r in @($d.removed)) { if ($r.rec -ne 'V') { $removedSet[$r.path.ToLowerInvariant()] = $r.rec } }

$cleared = @()
$named = @{}
foreach ($c in @($doc.cleared)) {
    $t = "$($c.target.path)"; $k = $t.ToLowerInvariant(); $named[$k] = $true
    $g = $groups[$k]
    $n = $(if ($g) { $g.n } else { 0 })
    $gone = $removedSet.ContainsKey($k)
    $cleared += [ordered]@{ target = $t; type = "$($c.target.type)"; by = "$($c.by)"; trace_removed = [int]$c.removed; diff_removed = $n
                            container_gone = $gone; judged = (-not $gone); match = ($gone -or [int]$c.removed -eq $n)
                            kinds = $(if ($g) { $g.kinds }); sample = $(if ($g) { $g.items }) }
}
$created = @()
foreach ($c in @($doc.created)) {
    $t = "$($c.target.path)"; $k = $t.ToLowerInvariant()
    $created += [ordered]@{ target = $t; type = "$($c.target.type)"; by = "$($c.by)"; added_in_diff = $added.ContainsKey($k); removed_in_diff = $removedSet.ContainsKey($k) }
}
$overcount = @($cleared | Where-Object { $_.trace_removed -gt $_.diff_removed })
$missed = @(); $refused = @(); $other = @()
foreach ($g in $groups.Values) {
    $pk = $g.parent.ToLowerInvariant()
    if ($named.ContainsKey($pk) -or $removedSet.ContainsKey($pk)) { continue }   # named, or the parent went too
    $isKey = $g.parent -match '^HK'
    $row = [ordered]@{ parent = $g.parent; kind = $(if ($isKey) { 'registry' } else { 'file' }); diff_removed = $g.n; kinds = $g.kinds; sample = $g.items }
    $app = (Test-Token $g.parent) -or @($g.items | Where-Object { Test-Token $_ }).Count -gt 0
    if (-not $app) { $other += $row }
    elseif ($isKey -and -not (Test-CanonicalKey $g.parent)) { $refused += $row }
    else { $missed += $row }
}
$sum = { param($Rows, $Kind) $n = 0; foreach ($r in $Rows) { if ($r.kind -eq $Kind) { $n += [int]$r.diff_removed } }; $n }
$out = [ordered]@{
    schema = 'purge.m5vm.reconcile/1'; case = $Case; diff = $Diff; tokens = $Tokens
    trace = [ordered]@{ state = $doc.state; reason = $doc.reason; route = $doc.route; lost = $doc.lost; processes = $doc.processes; foreign_children = $doc.foreign_children
                        unparsed = $doc.unparsed; unreadable_file_keys = [uint64]$doc.diagnostics.unreadable_file_keys
                        unparsed_file_events = [uint64]$doc.diagnostics.unparsed_file_events
                        file_attribution_stopped = $doc.diagnostics.file_attribution_stopped
                        unresolved = $doc.unresolved; omitted = $doc.omitted; created = @($doc.created).Count; cleared = @($doc.cleared).Count }
    diff_summary = $d.summary
    cleared_judged = @($cleared | Where-Object { $_.judged }).Count
    cleared_match = @($cleared | Where-Object { $_.judged -and $_.match }).Count
    cleared_mismatch = @($cleared | Where-Object { -not $_.match }).Count
    created_persisting = @($created | Where-Object { $_.added_in_diff }).Count
    missed_file_groups = @($missed | Where-Object { $_.kind -eq 'file' }).Count; missed_file_items = (& $sum $missed 'file')
    missed_registry_groups = @($missed | Where-Object { $_.kind -eq 'registry' }).Count; missed_registry_items = (& $sum $missed 'registry')
    refused_groups = $refused.Count
    cleared = $cleared; overcount = $overcount; created = $created; missed = $missed; refused_by_contract = $refused
    other_removal_groups = @($other | Sort-Object { -$_.diff_removed } | Select-Object -First 40)
}
$o = Join-Path $Guest "$Case\reconcile.json"
[IO.File]::WriteAllText($o, (ConvertTo-Json $out -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
"M5R $Case state=$($doc.state) lost=$($doc.lost) processes=$($doc.processes) unparsed=$($doc.unparsed) unreadable_file_keys=$($out.trace.unreadable_file_keys) unparsed_file_events=$($out.trace.unparsed_file_events) file_attribution_stopped=$($out.trace.file_attribution_stopped) unresolved=$($doc.unresolved) cleared=$(@($cleared).Count) judged=$($out.cleared_judged) match=$($out.cleared_match) mismatch=$($out.cleared_mismatch) created=$(@($created).Count) persisting=$($out.created_persisting) missed_file=$($out.missed_file_groups)/$($out.missed_file_items) missed_registry=$($out.missed_registry_groups)/$($out.missed_registry_items) refused=$($refused.Count)"
foreach ($c in $cleared) { "  cleared $(if ($c.trace_removed -gt $c.diff_removed) { 'OVER' } elseif (-not $c.judged) { 'gone' } elseif ($c.match) { 'ok  ' } else { 'BAD ' }) trace=$($c.trace_removed) diff=$($c.diff_removed) by=$($c.by) $($c.target)" }
foreach ($c in $created) { "  created added=$($c.added_in_diff) removed=$($c.removed_in_diff) by=$($c.by) $($c.target)" }
foreach ($m in $missed) { "  MISSED $($m.kind) diff=$($m.diff_removed) $($m.parent)" }
foreach ($m in $refused) { "  refused-by-contract diff=$($m.diff_removed) $($m.parent)" }
exit $(if ($out.cleared_mismatch -or $missed.Count -or $overcount.Count) { 1 } else { 0 })
