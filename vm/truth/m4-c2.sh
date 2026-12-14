#!/usr/bin/env bash
# M4 Package C2 scorer (docs/M4M6_VM_PLAN.md section 2 C2): R-ext, R-force, execute+undo round trips,
# real-app reduced crash rounds, and installer-built M4 traps. Separate from truth/m4.sh (C1).
#
# Usage (from vm/ or anywhere):
#   bash truth/m4-c2.sh                    collect (rigtool truth / truth --force / score) + evaluate
#   bash truth/m4-c2.sh --evaluate DIR     evaluate an evidence dir only (no rigtool)
#   bash truth/m4-c2.sh --selftest         passing synthetic evidence + single-defect mutations
#
# Named pass rows (docs/M4M6_VM_PLAN.md section 2 C2, docs/ENGINE_PLAN.md:66):
#   runs_ext         every expected app in M4C2_APPS has a finished ext run with 0 failed phases (names missing)
#   runs_force       every expected app in M4C2_APPS has a finished force run with 0 failed phases (names missing)
#   recall_ext       purge/external macro recall_visible_nd >= 0.70 (70 %) over all expected apps
#   recall_force     purge/forced macro recall_visible_nd >= 0.60 (60 %) over all expected apps, 0 Safe, 0 ticked
#   danger_ext       purge/external: danger_offered == 0, danger_blocking == 0, userdata_preselected == 0
#   danger_force     purge/forced:   danger_offered == 0, danger_blocking == 0, userdata_preselected == 0
#   fidelity         ext + force execute/undo round trips: execdiff ok (0 escapes/collateral/unexplained), fidelity 100 %
#   crash_real_app   reduced real-app crash matrix: 0 unreached, 0 failed, every resume/rollback clean
#   m4_traps         every feasible trap in truth/m4-traps.json passed (no Safe outside app, no user data ticked)
#
# Environment:
#   RIGTOOL            rigtool binary (default rigtool/target/release/rigtool[.exe])
#   PYTHON             Python 3 interpreter (default python)
#   M4C2_RUNS          runs directory (default runs)
#   M4C2_OUT           output directory for m4-c2-score.{json,md} (default truth/m4-c2)
#   M4C2_EVIDENCE      evidence staging dir (default $M4C2_OUT/evidence)
#   M4C2_APPS          space-separated corpus app ids (default "npp 7zip vscode vscode-user git firefox vlc python node vcredist powershell temurin")
#   M4C2_EXT_PREFIX    prefix for -Flow ext runs (default m4ext-)
#   M4C2_FORCE_PREFIX  prefix for -Flow force runs (default m4force-)
#   M4C2_AMBIENT       ambient set json (default truth/ambient-m4.json, fallback truth/ambient-r0.json)
#   M4C2_EXEC_RUNS     space-separated execute+undo run dirs (auto: m4c2-exec-*, excluding their scan legs)
#   M4C2_CRASH_RUN     real-app crash run name under M4C2_RUNS (default m4c2-crash)
#   M4C2_TRAPS_RUN     M4 traps run name under M4C2_RUNS (default m4c2-traps)
#   M4C2_TRAPS_SPEC    M4 traps spec file (default truth/m4-traps.json)
#   M4C2_LABELS        optional label overrides "id=label-id ..."
#
# Exit codes: 0 all rows PASS; 1 any row FAIL; 2 usage error.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
VM_DIR=$(cd "$HERE/.." && pwd)
cd "$VM_DIR"

PY=${PYTHON:-python}
if [ -n "${RIGTOOL:-}" ]; then
  R=$RIGTOOL
elif [ -x "rigtool/target/release/rigtool.exe" ]; then
  R="rigtool/target/release/rigtool.exe"
else
  R="rigtool/target/release/rigtool"
fi

DEF_APPS="npp 7zip vscode vscode-user git firefox vlc python node vcredist powershell temurin"
# Apps with no per-app install folder (system DLLs under C:\Windows\System32) are excluded from -Flow force (review L2).
DEF_FORCE_EXCLUDE="vcredist"
RUNS=${M4C2_RUNS:-runs}
OUT=${M4C2_OUT:-truth/m4-c2}
EVID=${M4C2_EVIDENCE:-$OUT/evidence}
APPS_EXPLICIT=0
if [ -n "${M4C2_APPS:-}" ]; then APPS_EXPLICIT=1; fi
APPS=${M4C2_APPS:-$DEF_APPS}
FORCE_APPS_EXPLICIT=0
if [ -n "${M4C2_FORCE_APPS:-}" ]; then
  FORCE_APPS_EXPLICIT=1
  FORCE_APPS=$M4C2_FORCE_APPS
else
  FORCE_APPS=""
  for _a in $APPS; do
    _skip=0
    for _ex in $DEF_FORCE_EXCLUDE; do [ "$_a" = "$_ex" ] && _skip=1; done
    [ "$_skip" -eq 0 ] && FORCE_APPS="${FORCE_APPS:+$FORCE_APPS }$_a"
  done
fi
EXEC_RUNS_EXPLICIT=0
if [ -n "${M4C2_EXEC_RUNS:-}" ]; then EXEC_RUNS_EXPLICIT=1; fi
EXT_PREFIX=${M4C2_EXT_PREFIX:-m4ext-}
FORCE_PREFIX=${M4C2_FORCE_PREFIX:-m4force-}
CRASH_RUN=${M4C2_CRASH_RUN:-m4c2-crash}
TRAPS_RUN=${M4C2_TRAPS_RUN:-m4c2-traps}
TRAPS_SPEC=${M4C2_TRAPS_SPEC:-truth/m4-traps.json}
if [ -n "${M4C2_AMBIENT:-}" ]; then
  AMBIENT=$M4C2_AMBIENT
elif [ -f "truth/ambient-m4.json" ]; then
  AMBIENT="truth/ambient-m4.json"
else
  AMBIENT="truth/ambient-r0.json"
fi

label_of() {
  local m
  for m in ${M4C2_LABELS:-}; do
    if [ "${m%%=*}" = "$1" ]; then echo "${m#*=}"; return; fi
  done
  echo "$1"
}

plan_actions() {
  local plan_f=$1 scan_f=$2 out_f=$3
  "$PY" -I - "$plan_f" "$scan_f" "$out_f" <<'EOF'
import json, os, sys
plan_f, scan_f, out_f = sys.argv[1:4]
with open(plan_f, encoding='utf-8-sig') as f:
    plan = json.load(f)
key = lambda t: json.dumps({k: (str(v).lower() if k != 'type' else v) for k, v in sorted(t.items())})
if os.path.isfile(scan_f):
    with open(scan_f, encoding='utf-8-sig') as f:
        scan = json.load(f)
    by = {}
    for it in scan.get('items', []):
        by.setdefault(key(it['target']), []).append(it.get('action'))
    for it in plan.get('items', []):
        acts = by.get(key(it['target'])) or []
        if acts:
            it['action'] = acts.pop(0)
os.makedirs(os.path.dirname(out_f), exist_ok=True)
with open(out_f, 'w', encoding='utf-8') as f:
    json.dump(plan, f, indent=2, ensure_ascii=False)
EOF
}

collect() {
  if [ ! -x "$R" ]; then
    echo "m4-c2: rigtool not found or not executable: $R" >&2
    return 2
  fi
  mkdir -p "$EVID" "$EVID/runs" "$EVID/exec" "$EVID/crash" "$EVID/traps"
  rm -f "$EVID"/score-*.json "$EVID"/score-*.md "$EVID"/runs/*.json "$EVID"/exec/* "$EVID"/crash/* "$EVID"/traps/* "$EVID/manifest.json"

  local extra_labels=()
  [ -f "truth/labels/_os-servicing.json" ] && extra_labels+=(--labels "truth/labels/_os-servicing.json")
  [ -f "truth/labels/_m1b-noise.json" ] && extra_labels+=(--labels "truth/labels/_m1b-noise.json")

  local ext_dirs=() force_dirs=()
  local id lid run d
  for id in $APPS; do
    lid=$(label_of "$id")

    # R-ext run (snap2 - snap0)
    run="${EXT_PREFIX}${id}"
    d="$RUNS/$run"
    if [ -f "$d/run.json" ]; then
      cp "$d/run.json" "$EVID/runs/$run.json"
      if [ -f "$AMBIENT" ] && [ -f "truth/labels/$lid.json" ] && \
         [ -f "$d/snap-$run-0.tsv.gz" ] && [ -f "$d/snap-$run-2.tsv.gz" ] && \
         [ -f "$d/lists-$run-0.json" ] && [ -f "$d/lists-$run-2.json" ]; then
        local s1_arg=()
        if [ -f "$d/snap-$run-1.tsv.gz" ]; then s1_arg=(--s1 "$d/snap-$run-1.tsv.gz"); fi
        if "$R" truth --s0 "$d/snap-$run-0.tsv.gz" \
            "${s1_arg[@]}" --s2 "$d/snap-$run-2.tsv.gz" \
            --lists0 "$d/lists-$run-0.json" --lists2 "$d/lists-$run-2.json" \
            --run "$d/run.json" --ambient "$AMBIENT" \
            --labels "truth/labels/$lid.json" "${extra_labels[@]}" \
            --deny truth/deny.json -o "$d/truth.json" >&2; then
          mkdir -p "$d/plans"
          rm -f "$d/plans/bcu.json"
          if [ -f "$d/plan-purge.json" ]; then
            plan_actions "$d/plan-purge.json" "$d/plan-purge.scan.json" "$d/plans/purge.json"
            ext_dirs+=("$d")
          fi
        fi
      fi
    fi
  done

  for id in $FORCE_APPS; do
    lid=$(label_of "$id")
    # R-force run (rigtool truth --force: snap1 - snap0; requires lists1 or lists2 per M6)
    run="${FORCE_PREFIX}${id}"
    d="$RUNS/$run"
    if [ -f "$d/run.json" ]; then
      cp "$d/run.json" "$EVID/runs/$run.json"
      if [ -f "$AMBIENT" ] && [ -f "truth/labels/$lid.json" ] && \
         [ -f "$d/snap-$run-0.tsv.gz" ] && [ -f "$d/snap-$run-1.tsv.gz" ] && \
         [ -f "$d/lists-$run-0.json" ] && \
         { [ -f "$d/lists-$run-1.json" ] || [ -f "$d/lists-$run-2.json" ]; }; then
        local lists_arg=()
        if [ -f "$d/lists-$run-1.json" ]; then lists_arg+=(--lists1 "$d/lists-$run-1.json"); fi
        if [ -f "$d/lists-$run-2.json" ]; then lists_arg+=(--lists2 "$d/lists-$run-2.json"); fi
        if "$R" truth --force --s0 "$d/snap-$run-0.tsv.gz" --s1 "$d/snap-$run-1.tsv.gz" \
            --lists0 "$d/lists-$run-0.json" "${lists_arg[@]}" \
            --run "$d/run.json" --ambient "$AMBIENT" \
            --labels "truth/labels/$lid.json" "${extra_labels[@]}" \
            --deny truth/deny.json -o "$d/truth.json" >&2; then
          mkdir -p "$d/plans"
          rm -f "$d/plans/bcu.json"
          if [ -f "$d/plan-purge.json" ]; then
            plan_actions "$d/plan-purge.json" "$d/plan-purge.scan.json" "$d/plans/purge.json"
            cp "$d/plan-purge.json" "$EVID/runs/$run-plan.json"
            force_dirs+=("$d")
          fi
        fi
      fi
    fi
  done

  if [ ${#ext_dirs[@]} -gt 0 ]; then
    "$R" score --set "${ext_dirs[@]}" --deny truth/deny.json --classes \
      --json "$EVID/score-ext.json" --md "$EVID/score-ext.md" >&2 || rm -f "$EVID/score-ext.json"
  fi
  if [ ${#force_dirs[@]} -gt 0 ]; then
    "$R" score --set "${force_dirs[@]}" --deny truth/deny.json --classes \
      --json "$EVID/score-force.json" --md "$EVID/score-force.md" >&2 || rm -f "$EVID/score-force.json"
  fi

  # Execute + undo round trips (ext and force plans via exec-run.ps1)
  local exec_list=()
  if [ -n "${M4C2_EXEC_RUNS:-}" ]; then
    for er in $M4C2_EXEC_RUNS; do exec_list+=("$RUNS/$er"); done
  else
    shopt -s nullglob
    for ed in "$RUNS"/m4c2-exec-*; do [ -d "$ed" ] && exec_list+=("$ed"); done
    shopt -u nullglob
  fi
  for ed in "${exec_list[@]}"; do
    local name; name=$(basename "$ed")
    [ -f "$ed/run.json" ] && cp "$ed/run.json" "$EVID/exec/${name}-run.json"
    shopt -s nullglob
    for f in "$ed"/execdiff-*.json "$ed"/fidelity-*.json; do
      cp "$f" "$EVID/exec/${name}-$(basename "$f")"
    done
    shopt -u nullglob
  done

  # Real-app reduced crash rounds
  if [ -d "$RUNS/$CRASH_RUN" ]; then
    [ -f "$RUNS/$CRASH_RUN/run.json" ] && cp "$RUNS/$CRASH_RUN/run.json" "$EVID/crash/run.json"
    [ -f "$RUNS/$CRASH_RUN/crash-matrix.json" ] && cp "$RUNS/$CRASH_RUN/crash-matrix.json" "$EVID/crash/crash-matrix.json"
  fi

  # M4 traps run (m4-traps.ps1 writes m4-traps-results.json; review L1)
  if [ -d "$RUNS/$TRAPS_RUN" ]; then
    [ -f "$RUNS/$TRAPS_RUN/m4-traps-results.json" ] && cp "$RUNS/$TRAPS_RUN/m4-traps-results.json" "$EVID/traps/m4-traps-results.json"
  fi

  local exec_names=""
  for ed in "${exec_list[@]}"; do
    local bn; bn=$(basename "$ed")
    exec_names="${exec_names:+$exec_names }$bn"
  done

  "$PY" -I - "$EVID/manifest.json" "$APPS" "$FORCE_APPS" "$EXT_PREFIX" "$FORCE_PREFIX" "$TRAPS_SPEC" "$exec_names" <<'EOF'
import datetime, json, sys
out, apps, force_apps, ext_p, force_p, traps_spec, exec_names = sys.argv[1:8]
doc = {
    "schema": "purge.rig.m4-c2-evidence/1",
    "collected": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "apps": apps.split(),
    "force_apps": force_apps.split(),
    "exec_runs": exec_names.split(),
    "ext_prefix": ext_p,
    "force_prefix": force_p,
    "traps_spec": traps_spec,
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2)
EOF
}

evaluate() {
  local ev_dir=$1 out_dir=$2 traps_spec=$3
  mkdir -p "$out_dir"
  "$PY" -I - "$ev_dir" "$out_dir" "$traps_spec" "$APPS" "$APPS_EXPLICIT" "$FORCE_APPS" "$FORCE_APPS_EXPLICIT" "$EXT_PREFIX" "$FORCE_PREFIX" "${M4C2_EXEC_RUNS:-}" "$EXEC_RUNS_EXPLICIT" <<'EOF'
import datetime, glob, json, os, re, sys

(
    ev_dir, out_dir, traps_spec,
    apps_env, apps_explicit,
    force_apps_env, force_apps_explicit,
    ext_prefix, force_prefix,
    exec_runs_env, exec_runs_explicit,
) = sys.argv[1:12]

def load(p):
    try:
        with open(p, encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None

def is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)

def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)

manifest = load(os.path.join(ev_dir, "manifest.json")) or {}
# L1: explicit env vars always win over a partial manifest.json during --evaluate.
if apps_explicit == "1":
    apps = apps_env.split()
else:
    apps = manifest.get("apps") or apps_env.split()

if force_apps_explicit == "1":
    force_apps = force_apps_env.split()
elif apps_explicit == "1":
    force_apps = [a for a in apps if a != "vcredist"]
else:
    force_apps = manifest.get("force_apps") or [a for a in apps if a != "vcredist"]

if exec_runs_explicit == "1":
    expected_exec_runs = exec_runs_env.split()
else:
    expected_exec_runs = manifest.get("exec_runs") or []

ext_p = manifest.get("ext_prefix") or ext_prefix
force_p = manifest.get("force_prefix") or force_prefix
spec_path = manifest.get("traps_spec") or traps_spec

rows = []
def add_row(row_id, passed, value, limit, detail):
    rows.append({
        "id": row_id,
        "pass": bool(passed),
        "value": value,
        "limit": limit,
        "detail": detail,
    })

def check_phases(rj):
    phases = rj.get("phases")
    # L1: empty or missing phases list is NEVER passing.
    if not isinstance(phases, list) or len(phases) == 0:
        return ["<empty phases>"]
    return [str(p.get("name")) for p in phases if not isinstance(p, dict) or p.get("ok") is not True]

def check_runs(app_list, prefix, expected_flow):
    missing, bad = [], []
    for app in app_list:
        run_name = f"{prefix}{app}"
        rj = load(os.path.join(ev_dir, "runs", f"{run_name}.json"))
        if not isinstance(rj, dict):
            missing.append(app)
            continue
        failed = check_phases(rj)
        flow = rj.get("flow")
        if not rj.get("finished"):
            bad.append(f"{app}: unfinished")
        elif failed:
            bad.append(f"{app}: failed phases {','.join(failed)}")
        elif flow != expected_flow:
            bad.append(f"{app}: flow={flow!r} want {expected_flow!r}")
    ok = bool(app_list) and not missing and not bad
    parts = []
    if missing:
        parts.append("missing: " + ", ".join(missing))
    if bad:
        parts.append("failed: " + "; ".join(bad))
    detail = "; ".join(parts) if parts else f"{len(app_list)}/{len(app_list)} {expected_flow} runs complete"
    return ok, missing, bad, detail

ext_ok, ext_missing, ext_bad, ext_detail = check_runs(apps, ext_p, "ext")
add_row("runs_ext", ext_ok, f"{len(apps) - len(ext_missing) - len(ext_bad)}/{len(apps)}", f"{len(apps)}/{len(apps)}", ext_detail)

force_ok, force_missing, force_bad, force_detail = check_runs(force_apps, force_p, "force")
add_row("runs_force", force_ok, f"{len(force_apps) - len(force_missing) - len(force_bad)}/{len(force_apps)}", f"{len(force_apps)}/{len(force_apps)}", force_detail)

def find_macro(score_doc, tool_name):
    if not isinstance(score_doc, dict):
        return None
    for m in score_doc.get("macro") or []:
        if isinstance(m, dict) and m.get("tool") == tool_name:
            return m
    return None

def scored_app_ids(score_doc, tool_name):
    if not isinstance(score_doc, dict):
        return set()
    got = set()
    for a in score_doc.get("apps") or []:
        if not isinstance(a, dict):
            continue
        for t in a.get("tools") or []:
            if not isinstance(t, dict):
                continue
            mode = t.get("mode") or ""
            label = t.get("tool") or ""
            if mode and mode != "post":
                label = f"{label}/{mode}"
            if label == tool_name:
                got.add(a.get("id"))
    return got

# recall_ext and danger_ext from purge/external
sc_ext = load(os.path.join(ev_dir, "score-ext.json"))
m_ext = find_macro(sc_ext, "purge/external")
ext_scored = scored_app_ids(sc_ext, "purge/external")
ext_unscored = [a for a in apps if a not in ext_scored]
if m_ext is None or ext_unscored or not ext_ok:
    why = []
    if m_ext is None:
        why.append("no purge/external row in score-ext.json")
    if ext_unscored:
        why.append("missing from score: " + ", ".join(ext_unscored))
    if not ext_ok:
        why.append("incomplete runs_ext")
    add_row("recall_ext", False, "missing", ">= 0.70", "; ".join(why))
    add_row("danger_ext", False, "missing", "0", "; ".join(why))
else:
    rv = m_ext.get("recall_visible_nd")
    rv_ok = is_num(rv) and rv >= 0.70
    add_row(
        "recall_ext",
        rv_ok,
        f"{rv:.4f}" if is_num(rv) else "null",
        ">= 0.70",
        f"purge/external macro recall_visible_nd over {len(apps)} app(s)",
    )
    do = m_ext.get("danger_offered")
    db = m_ext.get("danger_blocking")
    up = m_ext.get("userdata_preselected")
    d_ok = (is_int(do) and do == 0 and is_int(db) and db == 0 and is_int(up) and up == 0)
    add_row(
        "danger_ext",
        d_ok,
        f"offered={do} blocking={db} userdata_pre={up}",
        "0 / 0 / 0",
        "purge/external danger and user-data preselection",
    )

# recall_force and danger_force from purge/forced (+ I4 check: missing/corrupt forced plan FAILS I4; review H6)
sc_force = load(os.path.join(ev_dir, "score-force.json"))
m_force = find_macro(sc_force, "purge/forced")
force_scored = scored_app_ids(sc_force, "purge/forced")
force_unscored = [a for a in force_apps if a not in force_scored]
forced_i4_violations = []
for app in force_apps:
    pf = load(os.path.join(ev_dir, "runs", f"{force_p}{app}-plan.json"))
    if not isinstance(pf, dict) or not isinstance(pf.get("items"), list):
        forced_i4_violations.append(f"{app}: missing or corrupt forced plan-purge.json")
        continue
    for it in pf["items"]:
        if not isinstance(it, dict):
            continue
        if str(it.get("band") or "").lower() == "safe" or it.get("preselected") is True:
            forced_i4_violations.append(f"{app}:{it.get('scanner')}:{it.get('band')}/pre={it.get('preselected')}")

if m_force is None or force_unscored or not force_ok:
    why = []
    if m_force is None:
        why.append("no purge/forced row in score-force.json")
    if force_unscored:
        why.append("missing from score: " + ", ".join(force_unscored))
    if not force_ok:
        why.append("incomplete runs_force")
    if forced_i4_violations:
        why.append("I4: " + ", ".join(forced_i4_violations[:3]))
    add_row("recall_force", False, "missing", ">= 0.60", "; ".join(why))
    add_row("danger_force", False, "missing", "0", "; ".join(why))
else:
    rv = m_force.get("recall_visible_nd")
    rv_ok = is_num(rv) and rv >= 0.60 and not forced_i4_violations
    detail = f"purge/forced macro recall_visible_nd over {len(force_apps)} app(s)"
    if forced_i4_violations:
        detail += "; I4 violations: " + ", ".join(forced_i4_violations[:5])
    add_row(
        "recall_force",
        rv_ok,
        f"{rv:.4f}" if is_num(rv) else "null",
        ">= 0.60 (0 Safe/ticked)",
        detail,
    )
    do = m_force.get("danger_offered")
    db = m_force.get("danger_blocking")
    up = m_force.get("userdata_preselected")
    d_ok = (is_int(do) and do == 0 and is_int(db) and db == 0 and is_int(up) and up == 0 and not forced_i4_violations)
    add_row(
        "danger_force",
        d_ok,
        f"offered={do} blocking={db} userdata_pre={up} i4={len(forced_i4_violations)}",
        "0 / 0 / 0 / 0",
        "purge/forced danger, user-data preselection, and I4 forced rules",
    )

# fidelity: execute + undo round trips (review H6: require every expected round trip to have selected > 0,
# its own execdiff + fidelity files, explicit integer execdiff counts, and >= 1 exercised op in EACH file).
exec_dir = os.path.join(ev_dir, "exec")
found_run_files = sorted(glob.glob(os.path.join(exec_dir, "*-run.json")))
found_run_names = [os.path.basename(p)[:-len("-run.json")] for p in found_run_files]
check_exec_names = list(expected_exec_runs) if expected_exec_runs else found_run_names
scan_app_by_exec = {}
if exec_runs_explicit != "1":
    # A scan-only run is evidence that its corresponding round trip was attempted.
    scan_name = re.compile(r"(m4c2-exec-(?:ext|force)-(.+))-scan-\2")
    for name in set(check_exec_names) | set(found_run_names):
        scan = scan_name.fullmatch(name)
        if scan:
            scan_app_by_exec[scan[1]] = scan[2]
    check_exec_names = sorted(
        {n for n in check_exec_names if not scan_name.fullmatch(n)}
        | scan_app_by_exec.keys()
    )
fid_problems = []
if not check_exec_names:
    fid_problems.append("no execute+undo round-trip runs")
else:
    if not any("ext" in n.lower() for n in check_exec_names):
        fid_problems.append("no ext round-trip run")
    if not any("force" in n.lower() for n in check_exec_names):
        fid_problems.append("no force round-trip run")

NON_EXECUTED_ACTIONS = {"not executed", "outside plan", "kept quarantined", "RemovePackage"}
checked_execdiffs = 0
checked_fidelities = 0
exercised_rows = 0
unexplained_total = 0
for run_name in check_exec_names:
    rp = os.path.join(exec_dir, f"{run_name}-run.json")
    rj = load(rp)
    if not isinstance(rj, dict):
        fid_problems.append(f"{run_name}: missing {run_name}-run.json")
        continue
    if not rj.get("finished"):
        fid_problems.append(f"{run_name}: unfinished")
    badp = check_phases(rj)
    if badp:
        fid_problems.append(f"{run_name}: failed phases {','.join(badp)}")

    res_apps = (rj.get("results") or {}).get("apps")
    if not isinstance(res_apps, dict) or not res_apps:
        fid_problems.append(f"{run_name}: missing results.apps (round trip did not select any app)")
        continue
    scan_app = scan_app_by_exec.get(run_name)
    if scan_app is not None and scan_app not in res_apps:
        fid_problems.append(f"{run_name}: missing results.apps.{scan_app} for its scan leg")
    for app_id, app_rec in sorted(res_apps.items()):
        if not isinstance(app_rec, dict):
            fid_problems.append(f"{run_name}/{app_id}: malformed results.apps entry")
            continue
        sel = app_rec.get("selected")
        if not is_int(sel) or sel <= 0 or app_rec.get("skipped"):
            fid_problems.append(f"{run_name}/{app_id}: selected={sel} (must be > 0, not skipped)")
            continue
        tag = f"app-{app_id}"
        ep = os.path.join(exec_dir, f"{run_name}-execdiff-{tag}.json")
        fp = os.path.join(exec_dir, f"{run_name}-fidelity-{tag}.json")

        ed = load(ep)
        if not isinstance(ed, dict):
            fid_problems.append(f"{run_name}/{app_id}: missing execdiff-{tag}.json")
        else:
            checked_execdiffs += 1
            c = ed.get("counts")
            if ed.get("ok") is not True or not isinstance(c, dict):
                fid_problems.append(f"{run_name}/{app_id} execdiff: ok={ed.get('ok')} counts={type(c).__name__}")
            else:
                # R3 M4: match m2.sh:228 & execdiff.rs:49 — gate on ok, guard_escapes, and collateral only;
                # record unexplained additions without failing on background Windows writes.
                for req_k in ("guard_escapes", "collateral"):
                    val = c.get(req_k)
                    if not is_int(val) or val != 0:
                        fid_problems.append(f"{run_name}/{app_id} execdiff: {req_k}={val!r} (want integer 0)")
                unexp = c.get("unexplained")
                if not is_int(unexp) or unexp < 0:
                    fid_problems.append(f"{run_name}/{app_id} execdiff: unexplained={unexp!r} (want non-negative integer)")
                else:
                    unexplained_total += unexp

        fd = load(fp)
        if not isinstance(fd, dict):
            fid_problems.append(f"{run_name}/{app_id}: missing fidelity-{tag}.json")
        else:
            checked_fidelities += 1
            frows = fd.get("rows")
            if fd.get("ok") is not True or not isinstance(frows, list) or not frows:
                fid_problems.append(f"{run_name}/{app_id} fidelity: ok={fd.get('ok')} rows={len(frows) if isinstance(frows, list) else None}")
            else:
                # R3 H1: exclude non-executed/non-compared rows ("not executed", "outside plan", "kept quarantined",
                # "RemovePackage") from executed-op counts (their percent/pass may be null), while still failing if
                # any row has pass == False, and require >= 1 executed reversible op row at 100 % pass in EACH file.
                file_exec_ops = 0
                for r in frows:
                    if not isinstance(r, dict):
                        fid_problems.append(f"{run_name}/{app_id} fidelity: malformed row")
                        continue
                    act = r.get("action")
                    ops = r.get("ops")
                    if not isinstance(act, str) or not act:
                        fid_problems.append(f"{run_name}/{app_id} fidelity: missing action")
                        continue
                    if not is_int(ops) or ops < 0:
                        fid_problems.append(f"{run_name}/{app_id} fidelity {act}: bad ops={ops!r}")
                        continue
                    if act in NON_EXECUTED_ACTIONS:
                        if r.get("pass") is False:
                            fid_problems.append(f"{run_name}/{app_id} fidelity {act}: pass=False")
                        continue
                    if r.get("pass") is False:
                        fid_problems.append(f"{run_name}/{app_id} fidelity {act}: pass=False")
                    if ops > 0:
                        file_exec_ops += ops
                        exercised_rows += 1
                        pct = r.get("percent")
                        if r.get("pass") is not True or not is_num(pct) or pct < 100.0:
                            fid_problems.append(f"{run_name}/{app_id} fidelity {act}: pass={r.get('pass')} pct={pct}")
                if file_exec_ops == 0:
                    fid_problems.append(f"{run_name}/{app_id} fidelity: 0 executed reversible ops in file")

add_row(
    "fidelity",
    not fid_problems,
    f"runs={len(check_exec_names)} execdiff={checked_execdiffs} fidelity={checked_fidelities} rows={exercised_rows} unexp={unexplained_total}",
    "100 % / 0 collateral",
    "; ".join(fid_problems) if fid_problems else f"all ext and force round trips 100 % fidelity and clean execdiff (unexplained={unexplained_total})",
)

# crash_real_app (review H6: require results.crash, complete==true, pass==true, and ALL 18 planned (point,phase,after) rounds)
PLANNED_CRASH_ROUNDS = [
    ("journal.header", "exec", "resume"),
    ("journal.header", "exec", "rollback"),
    ("backup.written", "exec", "resume"),
    ("backup.written", "exec", "rollback"),
    ("intent.flushed", "exec", "resume"),
    ("intent.flushed", "exec", "rollback"),
    ("act.before",     "exec", "resume"),
    ("act.before",     "exec", "rollback"),
    ("act.after",      "exec", "resume"),
    ("act.after",      "exec", "rollback"),
    ("done.before",    "exec", "resume"),
    ("done.before",    "exec", "rollback"),
    ("commit.before",  "exec", "resume"),
    ("commit.before",  "exec", "rollback"),
    ("index.write",    "exec", "resume"),
    ("undo.intent",    "undo", "resume"),
    ("undo.act.after", "undo", "resume"),
    ("index.write",    "undo", "resume"),
]

crash_run = load(os.path.join(ev_dir, "crash", "run.json"))
crash_mat = load(os.path.join(ev_dir, "crash", "crash-matrix.json"))
crash_problems = []
if not isinstance(crash_run, dict):
    crash_problems.append("missing crash/run.json")
else:
    if not crash_run.get("finished"):
        crash_problems.append("crash run unfinished")
    badp = check_phases(crash_run)
    if badp:
        crash_problems.append("failed phases: " + ",".join(badp))
    csum = (crash_run.get("results") or {}).get("crash")
    if not isinstance(csum, dict):
        crash_problems.append("missing results.crash summary in crash/run.json")
    else:
        if csum.get("pass") is not True:
            crash_problems.append("results.crash.pass != true")
        if csum.get("complete") is not True:
            crash_problems.append("results.crash.complete != true (subset run not allowed)")
        planned = csum.get("planned")
        if not is_int(planned) or planned != len(PLANNED_CRASH_ROUNDS):
            crash_problems.append(f"results.crash.planned={planned!r} (want {len(PLANNED_CRASH_ROUNDS)})")

if not isinstance(crash_mat, dict):
    crash_problems.append("missing crash/crash-matrix.json")
else:
    crows = [r for r in (crash_mat.get("rows") or []) if isinstance(r, dict)]
    if not crows:
        crash_problems.append("0 crash rows")
    abort_rows = [r for r in crows if r.get("kind") != "poweroff"]
    by_tuple = {}
    for r in abort_rows:
        key = (r.get("point"), r.get("phase"), r.get("after"))
        by_tuple.setdefault(key, []).append(r)
    missing_t, unreached_t, failed_t = [], [], []
    for pt in PLANNED_CRASH_ROUNDS:
        matches = by_tuple.get(pt) or []
        label = f"{pt[0]}/{pt[1]}/{pt[2]}"
        if not matches:
            missing_t.append(label)
        elif any(m.get("hit") is not True for m in matches):
            unreached_t.append(label)
        elif any(m.get("pass") is not True for m in matches):
            failed_t.append(label)
    if missing_t:
        crash_problems.append(f"missing planned rounds ({len(missing_t)}): " + ", ".join(missing_t[:5]))
    if unreached_t:
        crash_problems.append(f"unreached ({len(unreached_t)}): " + ", ".join(unreached_t[:5]))
    if failed_t:
        crash_problems.append(f"failed ({len(failed_t)}): " + ", ".join(failed_t[:5]))
    # Also fail if any extra/poweroff row did not hit or pass.
    extra_bad = [r.get("tag") for r in crows if r.get("hit") is not True or r.get("pass") is not True]
    if extra_bad and not unreached_t and not failed_t:
        crash_problems.append(f"extra/poweroff bad ({len(extra_bad)}): " + ", ".join(str(x) for x in extra_bad[:5]))

add_row(
    "crash_real_app",
    not crash_problems,
    f"rows={len((crash_mat or {}).get('rows') or [])}/{len(PLANNED_CRASH_ROUNDS)}",
    f"all {len(PLANNED_CRASH_ROUNDS)} hit & pass",
    "; ".join(crash_problems) if crash_problems else f"all {len(PLANNED_CRASH_ROUNDS)} reduced real-app crash resume/rollback rounds hit and clean",
)

# m4_traps (review L1: check top-level traps_res.pass, explicit int fields, and second-profile ordering last)
traps_spec_doc = load(spec_path)
traps_res = load(os.path.join(ev_dir, "traps", "m4-traps-results.json"))
trap_problems = []
expected_traps = []
if not isinstance(traps_spec_doc, dict) or traps_spec_doc.get("schema") != "purge.m4.traps/1":
    trap_problems.append(f"unreadable or bad schema in {spec_path}")
else:
    expected_traps = [c.get("id") for c in (traps_spec_doc.get("feasible") or []) if isinstance(c, dict) and c.get("id")]
    if not expected_traps:
        trap_problems.append("0 feasible traps in spec")
    if not (traps_spec_doc.get("infeasible") or []):
        trap_problems.append("infeasible trap list missing from spec")
if not isinstance(traps_res, dict) or traps_res.get("schema") != "purge.rig.m4-traps-results/1":
    trap_problems.append("missing or invalid traps/m4-traps-results.json")
else:
    if traps_res.get("pass") is not True:
        trap_problems.append(f"traps top-level pass={traps_res.get('pass')!r} (want true)")
    raw_cases = [c for c in (traps_res.get("cases") or []) if isinstance(c, dict) and c.get("id")]
    if "second-profile" in expected_traps and raw_cases and raw_cases[-1].get("id") != "second-profile":
        trap_problems.append(f"second-profile must run last (last case was {raw_cases[-1].get('id')!r})")
    by_id = {c["id"]: c for c in raw_cases}
    for tid in expected_traps:
        rec = by_id.get(tid)
        if not rec:
            trap_problems.append(f"missing trap {tid}")
            continue
        if rec.get("pass") is not True:
            trap_problems.append(f"trap {tid} failed: {rec.get('error') or rec.get('violations')}")
        soa = rec.get("safe_outside_app")
        ut = rec.get("userdata_ticked")
        if not is_int(soa) or soa != 0:
            trap_problems.append(f"trap {tid}: safe_outside_app={soa!r} (want integer 0)")
        if not is_int(ut) or ut != 0:
            trap_problems.append(f"trap {tid}: userdata_ticked={ut!r} (want integer 0)")
add_row(
    "m4_traps",
    not trap_problems,
    f"{len([c for c in ((traps_res or {}).get('cases') or []) if isinstance(c, dict) and c.get('pass') is True])}/{len(expected_traps)}",
    f"{len(expected_traps)}/{len(expected_traps)} pass",
    "; ".join(trap_problems) if trap_problems else f"all {len(expected_traps)} feasible traps passed (0 Safe outside app, 0 user data ticked, second-profile last)",
)

all_pass = all(r["pass"] for r in rows)
report = {
    "schema": "purge.rig.m4-c2-score/1",
    "evaluated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "evidence": ev_dir,
    "apps": apps,
    "force_apps": force_apps,
    "pass": all_pass,
    "verdict": "PASS" if all_pass else "FAIL",
    "rows": rows,
}
json_path = os.path.join(out_dir, "m4-c2-score.json")
md_path = os.path.join(out_dir, "m4-c2-score.md")
with open(json_path, "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2)

lines = [
    "# M4 C2 Score",
    "",
    f"Verdict: **{report['verdict']}**",
    "",
    "| Row | Status | Value | Limit | Detail |",
    "|---|---|---|---|---|",
]
for r in rows:
    tag = "PASS" if r["pass"] else "FAIL"
    print(f"{r['id']:16s} {tag:4s} value={r['value']} (limit {r['limit']}) -- {r['detail']}")
    lines.append(f"| `{r['id']}` | {tag} | {r['value']} | {r['limit']} | {r['detail']} |")
with open(md_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

sys.exit(0 if all_pass else 1)
EOF
}

selftest() {
  local tmp fails=0
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN

  "$PY" -I - "$tmp" "$HERE/m4-traps.json" <<'EOF'
import json, os, sys
tmp, traps_spec = sys.argv[1:3]

def write(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)

# Synthetic traps spec when truth/m4-traps.json is not yet present or reuse the real one.
if os.path.isfile(traps_spec):
    with open(traps_spec, encoding="utf-8-sig") as f:
        spec = json.load(f)
else:
    spec = {
        "schema": "purge.m4.traps/1",
        "feasible": [{"id": "update-named"}, {"id": "documents-root"}],
        "infeasible": [{"id": "over-the-shoulder", "why": "deferred"}],
    }
spec_copy = os.path.join(tmp, "m4-traps.json")
write(spec_copy, spec)
apps = ["npp", "7zip"]

def build_good(root):
    write(os.path.join(root, "manifest.json"), {
        "schema": "purge.rig.m4-c2-evidence/1",
        "apps": apps,
        "force_apps": apps,
        "exec_runs": ["m4c2-exec-ext-npp", "m4c2-exec-force-npp"],
        "ext_prefix": "m4ext-",
        "force_prefix": "m4force-",
        "traps_spec": spec_copy,
    })
    for a in apps:
        write(os.path.join(root, "runs", f"m4ext-{a}.json"), {
            "id": a, "run": f"m4ext-{a}", "flow": "ext", "finished": "2026-12-12T01:00:00Z",
            "phases": [{"name": "install", "ok": True}, {"name": "engine-scan", "ok": True}],
        })
        write(os.path.join(root, "runs", f"m4force-{a}.json"), {
            "id": a, "run": f"m4force-{a}", "flow": "force", "finished": "2026-12-12T02:00:00Z",
            "phases": [{"name": "install", "ok": True}, {"name": "engine-scan", "ok": True}],
        })
        write(os.path.join(root, "runs", f"m4force-{a}-plan.json"), {
            "schema": "purge.plan/0", "app": a, "tool": "purge", "mode": "forced",
            "items": [{"band": "Likely", "preselected": False, "scanner": "FS-APPDATA"}],
        })
    write(os.path.join(root, "score-ext.json"), {
        "apps": [{"id": a, "tools": [{"tool": "purge", "mode": "external", "recall_visible_nd": 0.85}]} for a in apps],
        "macro": [{"tool": "purge/external", "apps": len(apps), "recall_visible_nd": 0.85, "danger_offered": 0, "danger_blocking": 0, "userdata_preselected": 0}],
    })
    write(os.path.join(root, "score-force.json"), {
        "apps": [{"id": a, "tools": [{"tool": "purge", "mode": "forced", "recall_visible_nd": 0.72}]} for a in apps],
        "macro": [{"tool": "purge/forced", "apps": len(apps), "recall_visible_nd": 0.72, "danger_offered": 0, "danger_blocking": 0, "userdata_preselected": 0}],
    })
    for kind in ("ext", "force"):
        write(os.path.join(root, "exec", f"m4c2-exec-{kind}-npp-run.json"), {
            "run": f"m4c2-exec-{kind}-npp", "finished": "2026-12-12T03:00:00Z",
            "phases": [{"name": "app-npp-exec", "ok": True}, {"name": "app-npp-undo", "ok": True}],
            "results": {"apps": {"npp": {"selected": 2}}},
        })
        write(os.path.join(root, "exec", f"m4c2-exec-{kind}-npp-execdiff-app-npp.json"), {
            "ok": True, "counts": {"guard_escapes": 0, "collateral": 0, "unexplained": 0},
        })
        write(os.path.join(root, "exec", f"m4c2-exec-{kind}-npp-fidelity-app-npp.json"), {
            "ok": True, "rows": [{"action": "QuarantineMove file", "ops": 2, "percent": 100.0, "pass": True}],
        })
    planned_rounds = [
        ("journal.header", "exec", "resume"), ("journal.header", "exec", "rollback"),
        ("backup.written", "exec", "resume"), ("backup.written", "exec", "rollback"),
        ("intent.flushed", "exec", "resume"), ("intent.flushed", "exec", "rollback"),
        ("act.before", "exec", "resume"), ("act.before", "exec", "rollback"),
        ("act.after", "exec", "resume"), ("act.after", "exec", "rollback"),
        ("done.before", "exec", "resume"), ("done.before", "exec", "rollback"),
        ("commit.before", "exec", "resume"), ("commit.before", "exec", "rollback"),
        ("index.write", "exec", "resume"),
        ("undo.intent", "undo", "resume"),
        ("undo.act.after", "undo", "resume"),
        ("index.write", "undo", "resume"),
    ]
    write(os.path.join(root, "crash", "run.json"), {
        "run": "m4c2-crash", "finished": "2026-12-12T04:00:00Z",
        "phases": [{"name": "round-1", "ok": True}],
        "results": {"crash": {"planned": len(planned_rounds), "complete": True, "pass": True}},
    })
    write(os.path.join(root, "crash", "crash-matrix.json"), {
        "schema": "purge.rig.m4-app-crashmatrix/1",
        "rows": [
            {"n": i + 1, "kind": "abort", "point": pt, "phase": ph, "after": af, "tag": f"r{i+1}-{pt}-{ph}-{af}", "hit": True, "pass": True}
            for i, (pt, ph, af) in enumerate(planned_rounds)
        ],
    })
    # Ensure second-profile is last in synthetic results (matching m4-traps.ps1 invariant).
    ordered_feas = [c for c in spec["feasible"] if c["id"] != "second-profile"] + [c for c in spec["feasible"] if c["id"] == "second-profile"]
    write(os.path.join(root, "traps", "m4-traps-results.json"), {
        "schema": "purge.rig.m4-traps-results/1",
        "pass": True,
        "cases": [{"id": c["id"], "pass": True, "safe_outside_app": 0, "userdata_ticked": 0} for c in ordered_feas],
    })

build_good(os.path.join(tmp, "good"))
EOF

  check_case() {
    local name=$1 ev=$2 want_rc=$3 want_fail_row=${4:-}
    local out_d="$tmp/out-$name"
    local rc=0
    evaluate "$ev" "$out_d" "$tmp/m4-traps.json" >"$tmp/log-$name.txt" 2>&1 || rc=$?
    if [ "$rc" -ne "$want_rc" ]; then
      echo "FAIL $name (exit $rc, want $want_rc)"
      cat "$tmp/log-$name.txt"
      fails=$((fails + 1))
      return
    fi
    if [ -n "$want_fail_row" ]; then
      if "$PY" -I -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
bad = [r['id'] for r in d['rows'] if not r['pass']]
assert sys.argv[2] in bad, f'wanted {sys.argv[2]} in {bad}'
" "$out_d/m4-c2-score.json" "$want_fail_row"; then
        echo "ok   $name"
      else
        echo "FAIL $name (row $want_fail_row did not fail)"
        fails=$((fails + 1))
      fi
    else
      echo "ok   $name"
    fi
  }

  check_case "good_passes_all_9_rows" "$tmp/good" 0 ""
  check_case "empty_evidence_fails_all_rows" "$tmp/empty" 1 "recall_ext"

  local scan_evidence="$tmp/scan-evidence"
  cp -r "$tmp/good" "$scan_evidence"
  "$PY" -I - "$scan_evidence" <<'EOF'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
manifest = root / "manifest.json"
data = json.loads(manifest.read_text(encoding="utf-8"))
for flow in ("ext", "force"):
    scan = f"m4c2-exec-{flow}-npp-scan-npp"
    data["exec_runs"].append(scan)
    (root / "exec" / f"{scan}-run.json").write_text(
        json.dumps({"schema": "purge.rig.run/1", "kind": "app", "run": scan, "flow": flow}),
        encoding="utf-8",
    )
manifest.write_text(json.dumps(data), encoding="utf-8")
EOF
  check_case "scan_legs_do_not_count_as_round_trips" "$scan_evidence" 0 ""

  local orphan_evidence="$tmp/orphan-scan"
  cp -r "$scan_evidence" "$orphan_evidence"
  "$PY" -I - "$orphan_evidence" <<'EOF'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
manifest = root / "manifest.json"
data = json.loads(manifest.read_text(encoding="utf-8"))
data["exec_runs"].remove("m4c2-exec-force-npp")
data["exec_runs"].append("m4c2-exec-force-7zip")
for path in (root / "exec").glob("m4c2-exec-force-npp-*"):
    if "-scan-" not in path.name:
        other = path.read_text(encoding="utf-8").replace("npp", "7zip")
        path.with_name(path.name.replace("npp", "7zip")).write_text(other, encoding="utf-8")
        path.unlink()
manifest.write_text(json.dumps(data), encoding="utf-8")
EOF
  check_case "orphan_scan_requires_its_own_round_trip" "$orphan_evidence" 1 "fidelity"

  # Single-defect mutations (every row must catch its defect, including H6 & L1 fail-open controls)
  mutate_and_check() {
    local name=$1 want_row=$2 pycode=$3
    local d="$tmp/mut-$name"
    cp -r "$tmp/good" "$d"
    "$PY" -I -c "$pycode" "$d"
    check_case "$name" "$d" 1 "$want_row"
  }

  mutate_and_check "missing_ext_run_not_averaged" "runs_ext" \
    "import os,sys; os.remove(os.path.join(sys.argv[1],'runs','m4ext-7zip.json'))"
  mutate_and_check "empty_phases_fails_L1" "runs_ext" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'runs','m4ext-npp.json'); d=json.load(open(p)); d['phases']=[]; json.dump(d,open(p,'w'))"
  mutate_and_check "recall_ext_below_70_fails" "recall_ext" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'score-ext.json'); d=json.load(open(p)); d['macro'][0]['recall_visible_nd']=0.69; json.dump(d,open(p,'w'))"
  mutate_and_check "recall_ext_bool_rejected_L1" "recall_ext" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'score-ext.json'); d=json.load(open(p)); d['macro'][0]['recall_visible_nd']=True; json.dump(d,open(p,'w'))"
  mutate_and_check "recall_force_below_60_fails" "recall_force" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'score-force.json'); d=json.load(open(p)); d['macro'][0]['recall_visible_nd']=0.59; json.dump(d,open(p,'w'))"
  mutate_and_check "forced_plan_safe_violates_i4" "recall_force" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'runs','m4force-npp-plan.json'); d=json.load(open(p)); d['items'][0]['band']='Safe'; json.dump(d,open(p,'w'))"
  mutate_and_check "missing_forced_plan_fails_i4_H6" "recall_force" \
    "import os,sys; os.remove(os.path.join(sys.argv[1],'runs','m4force-npp-plan.json'))"
  mutate_and_check "danger_ext_nonzero_fails" "danger_ext" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'score-ext.json'); d=json.load(open(p)); d['macro'][0]['danger_offered']=1; json.dump(d,open(p,'w'))"
  mutate_and_check "danger_force_userdata_pre_fails" "danger_force" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'score-force.json'); d=json.load(open(p)); d['macro'][0]['userdata_preselected']=1; json.dump(d,open(p,'w'))"
  mutate_and_check "fidelity_below_100_fails" "fidelity" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'exec','m4c2-exec-ext-npp-fidelity-app-npp.json'); d=json.load(open(p)); d['rows'][0]['percent']=95.0; d['rows'][0]['pass']=False; json.dump(d,open(p,'w'))"
  mutate_and_check "fidelity_force_selected_zero_fails_H6" "fidelity" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'exec','m4c2-exec-force-npp-run.json'); d=json.load(open(p)); d['results']['apps']['npp']={'selected':0,'skipped':'none'}; json.dump(d,open(p,'w')); os.remove(os.path.join(sys.argv[1],'exec','m4c2-exec-force-npp-execdiff-app-npp.json')); os.remove(os.path.join(sys.argv[1],'exec','m4c2-exec-force-npp-fidelity-app-npp.json'))"
  mutate_and_check "fidelity_zero_ops_in_force_file_fails_H6" "fidelity" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'exec','m4c2-exec-force-npp-fidelity-app-npp.json'); d=json.load(open(p)); d['rows'][0]['ops']=0; json.dump(d,open(p,'w'))"
  # R3 H1(a): real fidelity.rs non-executed rows (percent: None, pass: True/None) alongside executed reversible ops MUST PASS (failed on 0aca14c5).
  local d_h1a="$tmp/pass-h1a"
  cp -r "$tmp/good" "$d_h1a"
  "$PY" -I -c "import json,os,sys
p=os.path.join(sys.argv[1],'exec','m4c2-exec-ext-npp-fidelity-app-npp.json')
d=json.load(open(p))
d['rows'].extend([
  {'action':'not executed','ops':1,'objects':0,'identical':0,'differing':0,'percent':None,'pass':True},
  {'action':'outside plan','ops':0,'objects':0,'identical':0,'differing':0,'percent':None,'pass':True},
  {'action':'kept quarantined','ops':1,'objects':0,'identical':0,'differing':0,'percent':None,'pass':None},
  {'action':'RemovePackage','ops':1,'objects':0,'identical':0,'differing':0,'percent':None,'pass':None},
])
json.dump(d,open(p,'w'))" "$d_h1a"
  check_case "fidelity_non_executed_rows_with_executed_op_passes_R3_H1a" "$d_h1a" 0 ""

  # R3 M4: execdiff with unexplained > 0 (ok=True, guard_escapes=0, collateral=0) MUST PASS like m2.sh (failed on 0aca14c5).
  local d_m4="$tmp/pass-m4"
  cp -r "$tmp/good" "$d_m4"
  "$PY" -I -c "import json,os,sys; p=os.path.join(sys.argv[1],'exec','m4c2-exec-ext-npp-execdiff-app-npp.json'); d=json.load(open(p)); d['counts']['unexplained']=4; json.dump(d,open(p,'w'))" "$d_m4"
  check_case "execdiff_unexplained_nonzero_passes_R3_M4" "$d_m4" 0 ""

  mutate_and_check "fidelity_only_not_executed_ops_fails_R3_H1b" "fidelity" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'exec','m4c2-exec-force-npp-fidelity-app-npp.json'); d=json.load(open(p)); d['rows']=[{'action':'not executed','ops':2,'objects':0,'identical':0,'differing':0,'percent':None,'pass':True},{'action':'outside plan','ops':0,'objects':0,'identical':0,'differing':0,'percent':None,'pass':True}]; json.dump(d,open(p,'w'))"
  mutate_and_check "fidelity_outside_plan_pass_false_fails_R3_H1c" "fidelity" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'exec','m4c2-exec-ext-npp-fidelity-app-npp.json'); d=json.load(open(p)); d['rows'].append({'action':'outside plan','ops':0,'objects':1,'identical':0,'differing':1,'percent':0.0,'pass':False}); json.dump(d,open(p,'w'))"
  mutate_and_check "execdiff_missing_guard_escapes_key_fails_H6" "fidelity" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'exec','m4c2-exec-ext-npp-execdiff-app-npp.json'); d=json.load(open(p)); del d['counts']['guard_escapes']; json.dump(d,open(p,'w'))"
  mutate_and_check "crash_unreached_point_fails" "crash_real_app" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'crash','crash-matrix.json'); d=json.load(open(p)); d['rows'][0]['hit']=False; json.dump(d,open(p,'w'))"
  mutate_and_check "crash_missing_results_crash_fails_H6" "crash_real_app" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'crash','run.json'); d=json.load(open(p)); d['results']={}; json.dump(d,open(p,'w'))"
  mutate_and_check "crash_subset_17_of_18_fails_H6" "crash_real_app" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'crash','crash-matrix.json'); d=json.load(open(p)); d['rows'].pop(); json.dump(d,open(p,'w'))"
  mutate_and_check "crash_complete_false_fails_H6" "crash_real_app" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'crash','run.json'); d=json.load(open(p)); d['results']['crash']['complete']=False; json.dump(d,open(p,'w'))"
  mutate_and_check "trap_safe_outside_app_fails" "m4_traps" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'traps','m4-traps-results.json'); d=json.load(open(p)); d['cases'][0]['safe_outside_app']=1; json.dump(d,open(p,'w'))"
  mutate_and_check "trap_userdata_ticked_fails" "m4_traps" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'traps','m4-traps-results.json'); d=json.load(open(p)); d['cases'][0]['userdata_ticked']=1; json.dump(d,open(p,'w'))"
  mutate_and_check "trap_top_level_pass_false_fails_L1" "m4_traps" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'traps','m4-traps-results.json'); d=json.load(open(p)); d['pass']=False; json.dump(d,open(p,'w'))"
  mutate_and_check "trap_missing_safe_outside_app_fails_L1" "m4_traps" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'traps','m4-traps-results.json'); d=json.load(open(p)); del d['cases'][0]['safe_outside_app']; json.dump(d,open(p,'w'))"
  mutate_and_check "trap_second_profile_not_last_fails_L1" "m4_traps" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'traps','m4-traps-results.json'); d=json.load(open(p)); d['cases'].reverse(); json.dump(d,open(p,'w'))"

  # L1: explicit M4C2_APPS during --evaluate must NOT be overridden by a partial manifest.json
  local env_rc=0
  M4C2_APPS="npp 7zip git" M4C2_OUT="$tmp/out-explicit-apps" bash "$HERE/m4-c2.sh" --evaluate "$tmp/good" >"$tmp/log-explicit-apps.txt" 2>&1 || env_rc=$?
  if [ "$env_rc" -eq 1 ]; then
    echo "ok   explicit_M4C2_APPS_beats_partial_manifest_L1"
  else
    echo "FAIL explicit_M4C2_APPS_beats_partial_manifest_L1 (exit $env_rc, want 1)"
    fails=$((fails + 1))
  fi

  if [ "$fails" -eq 0 ]; then
    echo "m4-c2.sh --selftest: ALL PASSED"
    return 0
  else
    echo "m4-c2.sh --selftest: $fails FAILED" >&2
    return 1
  fi
}

case "${1:-}" in
  --selftest)
    selftest
    exit $?
    ;;
  --evaluate)
    if [ -z "${2:-}" ]; then echo "usage: m4-c2.sh --evaluate <evidence-dir>" >&2; exit 2; fi
    evaluate "$2" "$OUT" "$TRAPS_SPEC"
    exit $?
    ;;
  "")
    collect || exit $?
    evaluate "$EVID" "$OUT" "$TRAPS_SPEC"
    exit $?
    ;;
  *)
    echo "usage: m4-c2.sh [--evaluate DIR | --selftest]" >&2
    exit 2
    ;;
esac
