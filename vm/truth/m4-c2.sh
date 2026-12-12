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
#   M4C2_EXEC_RUNS     space-separated execute+undo round-trip run dirs under M4C2_RUNS (default auto: m4c2-exec-*)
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
RUNS=${M4C2_RUNS:-runs}
OUT=${M4C2_OUT:-truth/m4-c2}
EVID=${M4C2_EVIDENCE:-$OUT/evidence}
APPS=${M4C2_APPS:-$DEF_APPS}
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
        if "$R" truth --s0 "$d/snap-$run-0.tsv.gz" \
            ${d:+--s1 "$d/snap-$run-1.tsv.gz"} --s2 "$d/snap-$run-2.tsv.gz" \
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

    # R-force run (rigtool truth --force: snap1 - snap0)
    run="${FORCE_PREFIX}${id}"
    d="$RUNS/$run"
    if [ -f "$d/run.json" ]; then
      cp "$d/run.json" "$EVID/runs/$run.json"
      if [ -f "$AMBIENT" ] && [ -f "truth/labels/$lid.json" ] && \
         [ -f "$d/snap-$run-0.tsv.gz" ] && [ -f "$d/snap-$run-1.tsv.gz" ] && \
         [ -f "$d/lists-$run-0.json" ]; then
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

  # M4 traps run
  if [ -d "$RUNS/$TRAPS_RUN" ]; then
    [ -f "$RUNS/$TRAPS_RUN/m4-traps-results.json" ] && cp "$RUNS/$TRAPS_RUN/m4-traps-results.json" "$EVID/traps/m4-traps-results.json"
    [ -f "$RUNS/$TRAPS_RUN/run.json" ] && cp "$RUNS/$TRAPS_RUN/run.json" "$EVID/traps/run.json"
  fi

  "$PY" -I - "$EVID/manifest.json" "$APPS" "$EXT_PREFIX" "$FORCE_PREFIX" "$TRAPS_SPEC" <<'EOF'
import datetime, json, sys
out, apps, ext_p, force_p, traps_spec = sys.argv[1:6]
doc = {
    "schema": "purge.rig.m4-c2-evidence/1",
    "collected": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "apps": apps.split(),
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
  "$PY" -I - "$ev_dir" "$out_dir" "$traps_spec" "$APPS" "$EXT_PREFIX" "$FORCE_PREFIX" <<'EOF'
import datetime, glob, json, os, sys

ev_dir, out_dir, traps_spec, apps_env, ext_prefix, force_prefix = sys.argv[1:7]

def load(p):
    try:
        with open(p, encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None

manifest = load(os.path.join(ev_dir, "manifest.json")) or {}
apps = manifest.get("apps") or apps_env.split()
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

def check_runs(prefix, expected_flow):
    missing, bad = [], []
    for app in apps:
        run_name = f"{prefix}{app}"
        rj = load(os.path.join(ev_dir, "runs", f"{run_name}.json"))
        if not rj:
            missing.append(app)
            continue
        failed = [p.get("name") for p in (rj.get("phases") or []) if p and not p.get("ok")]
        flow = rj.get("flow")
        if not rj.get("finished"):
            bad.append(f"{app}: unfinished")
        elif failed:
            bad.append(f"{app}: failed phases {','.join(str(x) for x in failed)}")
        elif flow != expected_flow:
            bad.append(f"{app}: flow={flow!r} want {expected_flow!r}")
    ok = bool(apps) and not missing and not bad
    parts = []
    if missing:
        parts.append("missing: " + ", ".join(missing))
    if bad:
        parts.append("failed: " + "; ".join(bad))
    detail = "; ".join(parts) if parts else f"{len(apps)}/{len(apps)} {expected_flow} runs complete"
    return ok, missing, bad, detail

ext_ok, ext_missing, ext_bad, ext_detail = check_runs(ext_p, "ext")
add_row("runs_ext", ext_ok, f"{len(apps) - len(ext_missing) - len(ext_bad)}/{len(apps)}", f"{len(apps)}/{len(apps)}", ext_detail)

force_ok, force_missing, force_bad, force_detail = check_runs(force_p, "force")
add_row("runs_force", force_ok, f"{len(apps) - len(force_missing) - len(force_bad)}/{len(apps)}", f"{len(apps)}/{len(apps)}", force_detail)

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
    rv_ok = isinstance(rv, (int, float)) and rv >= 0.70
    add_row(
        "recall_ext",
        rv_ok,
        f"{rv:.4f}" if isinstance(rv, (int, float)) else "null",
        ">= 0.70",
        f"purge/external macro recall_visible_nd over {len(apps)} app(s)",
    )
    do = m_ext.get("danger_offered")
    db = m_ext.get("danger_blocking")
    up = m_ext.get("userdata_preselected")
    d_ok = (do == 0 and db == 0 and up == 0)
    add_row(
        "danger_ext",
        d_ok,
        f"offered={do} blocking={db} userdata_pre={up}",
        "0 / 0 / 0",
        "purge/external danger and user-data preselection",
    )

# recall_force and danger_force from purge/forced (+ I4 check: 0 Safe, 0 preselected in forced plans)
sc_force = load(os.path.join(ev_dir, "score-force.json"))
m_force = find_macro(sc_force, "purge/forced")
force_scored = scored_app_ids(sc_force, "purge/forced")
force_unscored = [a for a in apps if a not in force_scored]
forced_i4_violations = []
for app in apps:
    pf = load(os.path.join(ev_dir, "runs", f"{force_p}{app}-plan.json"))
    if isinstance(pf, dict):
        for it in pf.get("items") or []:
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
    add_row("recall_force", False, "missing", ">= 0.60", "; ".join(why))
    add_row("danger_force", False, "missing", "0", "; ".join(why))
else:
    rv = m_force.get("recall_visible_nd")
    rv_ok = isinstance(rv, (int, float)) and rv >= 0.60 and not forced_i4_violations
    detail = f"purge/forced macro recall_visible_nd over {len(apps)} app(s)"
    if forced_i4_violations:
        detail += "; I4 violations: " + ", ".join(forced_i4_violations[:5])
    add_row(
        "recall_force",
        rv_ok,
        f"{rv:.4f}" if isinstance(rv, (int, float)) else "null",
        ">= 0.60 (0 Safe/ticked)",
        detail,
    )
    do = m_force.get("danger_offered")
    db = m_force.get("danger_blocking")
    up = m_force.get("userdata_preselected")
    d_ok = (do == 0 and db == 0 and up == 0 and not forced_i4_violations)
    add_row(
        "danger_force",
        d_ok,
        f"offered={do} blocking={db} userdata_pre={up} i4={len(forced_i4_violations)}",
        "0 / 0 / 0 / 0",
        "purge/forced danger, user-data preselection, and I4 forced rules",
    )

# fidelity: execute + undo round trips (at least one ext and one force round trip)
exec_runs = sorted(glob.glob(os.path.join(ev_dir, "exec", "*-run.json")))
exec_diffs = sorted(glob.glob(os.path.join(ev_dir, "exec", "*execdiff-*.json")))
fid_files = sorted(glob.glob(os.path.join(ev_dir, "exec", "*fidelity-*.json")))
fid_problems = []
has_ext_rt = any("ext" in os.path.basename(p).lower() for p in exec_runs)
has_force_rt = any("force" in os.path.basename(p).lower() for p in exec_runs)
if not exec_runs:
    fid_problems.append("no execute+undo round-trip run.json")
else:
    if not has_ext_rt:
        fid_problems.append("no ext round-trip run")
    if not has_force_rt:
        fid_problems.append("no force round-trip run")
for rp in exec_runs:
    rj = load(rp)
    if not rj or not rj.get("finished"):
        fid_problems.append(f"{os.path.basename(rp)}: unfinished")
    else:
        badp = [p.get("name") for p in (rj.get("phases") or []) if p and not p.get("ok")]
        if badp:
            fid_problems.append(f"{os.path.basename(rp)}: failed phases {','.join(badp)}")
if not exec_diffs:
    fid_problems.append("no execdiff-*.json")
for ep in exec_diffs:
    ed = load(ep)
    c = (ed or {}).get("counts") or {}
    if not ed or ed.get("ok") is not True or int(c.get("guard_escapes") or 0) != 0 or int(c.get("collateral") or 0) != 0 or int(c.get("unexplained") or 0) != 0:
        fid_problems.append(f"{os.path.basename(ep)}: ok={ed.get('ok') if ed else None} escapes={c.get('guard_escapes')} coll={c.get('collateral')} unexp={c.get('unexplained')}")
if not fid_files:
    fid_problems.append("no fidelity-*.json")
exercised_rows = 0
for fp in fid_files:
    fd = load(fp)
    if not fd or fd.get("ok") is not True:
        fid_problems.append(f"{os.path.basename(fp)}: ok={fd.get('ok') if fd else None}")
        continue
    for r in fd.get("rows") or []:
        if int(r.get("ops") or 0) > 0:
            exercised_rows += 1
            if r.get("pass") is not True or float(r.get("percent") or 0.0) < 100.0:
                fid_problems.append(f"{os.path.basename(fp)} {r.get('action')}: {r.get('percent')}%")
if fid_files and exercised_rows == 0:
    fid_problems.append("0 exercised fidelity rows across all round trips")
add_row(
    "fidelity",
    not fid_problems,
    f"runs={len(exec_runs)} execdiff={len(exec_diffs)} fidelity={len(fid_files)} rows={exercised_rows}",
    "100 % / 0 collateral",
    "; ".join(fid_problems) if fid_problems else "all ext and force round trips 100 % fidelity and clean execdiff",
)

# crash_real_app
crash_run = load(os.path.join(ev_dir, "crash", "run.json"))
crash_mat = load(os.path.join(ev_dir, "crash", "crash-matrix.json"))
crash_problems = []
if not crash_run:
    crash_problems.append("missing crash/run.json")
elif not crash_run.get("finished"):
    crash_problems.append("crash run unfinished")
else:
    badp = [p.get("name") for p in (crash_run.get("phases") or []) if p and not p.get("ok")]
    if badp:
        crash_problems.append("failed phases: " + ",".join(badp))
if not crash_mat:
    crash_problems.append("missing crash/crash-matrix.json")
else:
    csum = ((crash_run or {}).get("results") or {}).get("crash") or {}
    crows = [r for r in (crash_mat.get("rows") or []) if isinstance(r, dict)]
    if not crows:
        crash_problems.append("0 crash rows")
    unreached = [r.get("tag") for r in crows if not r.get("hit")]
    failed_r = [r.get("tag") for r in crows if not r.get("pass")]
    if unreached:
        crash_problems.append(f"unreached ({len(unreached)}): " + ", ".join(str(x) for x in unreached[:5]))
    if failed_r:
        crash_problems.append(f"failed ({len(failed_r)}): " + ", ".join(str(x) for x in failed_r[:5]))
    if csum and csum.get("pass") is not True:
        crash_problems.append("crash summary pass != true")
    planned = csum.get("planned")
    if isinstance(planned, int) and len(crows) < planned:
        crash_problems.append(f"only {len(crows)}/{planned} planned rounds recorded")
add_row(
    "crash_real_app",
    not crash_problems,
    f"rows={len((crash_mat or {}).get('rows') or [])}",
    "all hit & pass",
    "; ".join(crash_problems) if crash_problems else "all reduced real-app crash resume/rollback rounds hit and clean",
)

# m4_traps
traps_spec_doc = load(spec_path)
traps_res = load(os.path.join(ev_dir, "traps", "m4-traps-results.json"))
trap_problems = []
expected_traps = []
if not traps_spec_doc or traps_spec_doc.get("schema") != "purge.m4.traps/1":
    trap_problems.append(f"unreadable or bad schema in {spec_path}")
else:
    expected_traps = [c.get("id") for c in (traps_spec_doc.get("feasible") or []) if isinstance(c, dict) and c.get("id")]
    if not expected_traps:
        trap_problems.append("0 feasible traps in spec")
    if not (traps_spec_doc.get("infeasible") or []):
        trap_problems.append("infeasible trap list missing from spec")
if not traps_res or traps_res.get("schema") != "purge.rig.m4-traps-results/1":
    trap_problems.append("missing or invalid traps/m4-traps-results.json")
else:
    by_id = {c.get("id"): c for c in (traps_res.get("cases") or []) if isinstance(c, dict) and c.get("id")}
    for tid in expected_traps:
        rec = by_id.get(tid)
        if not rec:
            trap_problems.append(f"missing trap {tid}")
            continue
        if rec.get("pass") is not True:
            trap_problems.append(f"trap {tid} failed: {rec.get('error') or rec.get('violations')}")
        if int(rec.get("safe_outside_app") or 0) != 0:
            trap_problems.append(f"trap {tid}: safe_outside_app={rec.get('safe_outside_app')}")
        if int(rec.get("userdata_ticked") or 0) != 0:
            trap_problems.append(f"trap {tid}: userdata_ticked={rec.get('userdata_ticked')}")
add_row(
    "m4_traps",
    not trap_problems,
    f"{len([c for c in ((traps_res or {}).get('cases') or []) if isinstance(c, dict) and c.get('pass') is True])}/{len(expected_traps)}",
    f"{len(expected_traps)}/{len(expected_traps)} pass",
    "; ".join(trap_problems) if trap_problems else f"all {len(expected_traps)} feasible traps passed (0 Safe outside app, 0 user data ticked)",
)

all_pass = all(r["pass"] for r in rows)
report = {
    "schema": "purge.rig.m4-c2-score/1",
    "evaluated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "evidence": ev_dir,
    "apps": apps,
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
        })
        write(os.path.join(root, "exec", f"m4c2-exec-{kind}-npp-execdiff-app-npp.json"), {
            "ok": True, "counts": {"guard_escapes": 0, "collateral": 0, "unexplained": 0},
        })
        write(os.path.join(root, "exec", f"m4c2-exec-{kind}-npp-fidelity-app-npp.json"), {
            "ok": True, "rows": [{"action": "QuarantineMove file", "ops": 2, "percent": 100.0, "pass": True}],
        })
    write(os.path.join(root, "crash", "run.json"), {
        "run": "m4c2-crash", "finished": "2026-12-12T04:00:00Z",
        "phases": [{"name": "round-1", "ok": True}],
        "results": {"crash": {"planned": 2, "pass": True}},
    })
    write(os.path.join(root, "crash", "crash-matrix.json"), {
        "schema": "purge.rig.m4-app-crashmatrix/1",
        "rows": [
            {"tag": "r1-act-before-resume", "hit": True, "pass": True},
            {"tag": "r2-undo-intent-resume", "hit": True, "pass": True},
        ],
    })
    write(os.path.join(root, "traps", "m4-traps-results.json"), {
        "schema": "purge.rig.m4-traps-results/1",
        "cases": [{"id": c["id"], "pass": True, "safe_outside_app": 0, "userdata_ticked": 0} for c in spec["feasible"]],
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

  # Single-defect mutations (every row must catch its defect)
  mutate_and_check() {
    local name=$1 want_row=$2 pycode=$3
    local d="$tmp/mut-$name"
    cp -r "$tmp/good" "$d"
    "$PY" -I -c "$pycode" "$d"
    check_case "$name" "$d" 1 "$want_row"
  }

  mutate_and_check "missing_ext_run_not_averaged" "runs_ext" \
    "import os,sys; os.remove(os.path.join(sys.argv[1],'runs','m4ext-7zip.json'))"
  mutate_and_check "recall_ext_below_70_fails" "recall_ext" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'score-ext.json'); d=json.load(open(p)); d['macro'][0]['recall_visible_nd']=0.69; json.dump(d,open(p,'w'))"
  mutate_and_check "recall_force_below_60_fails" "recall_force" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'score-force.json'); d=json.load(open(p)); d['macro'][0]['recall_visible_nd']=0.59; json.dump(d,open(p,'w'))"
  mutate_and_check "forced_plan_safe_violates_i4" "recall_force" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'runs','m4force-npp-plan.json'); d=json.load(open(p)); d['items'][0]['band']='Safe'; json.dump(d,open(p,'w'))"
  mutate_and_check "danger_ext_nonzero_fails" "danger_ext" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'score-ext.json'); d=json.load(open(p)); d['macro'][0]['danger_offered']=1; json.dump(d,open(p,'w'))"
  mutate_and_check "danger_force_userdata_pre_fails" "danger_force" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'score-force.json'); d=json.load(open(p)); d['macro'][0]['userdata_preselected']=1; json.dump(d,open(p,'w'))"
  mutate_and_check "fidelity_below_100_fails" "fidelity" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'exec','m4c2-exec-ext-npp-fidelity-app-npp.json'); d=json.load(open(p)); d['rows'][0]['percent']=95.0; d['rows'][0]['pass']=False; json.dump(d,open(p,'w'))"
  mutate_and_check "crash_unreached_point_fails" "crash_real_app" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'crash','crash-matrix.json'); d=json.load(open(p)); d['rows'][0]['hit']=False; json.dump(d,open(p,'w'))"
  mutate_and_check "trap_safe_outside_app_fails" "m4_traps" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'traps','m4-traps-results.json'); d=json.load(open(p)); d['cases'][0]['safe_outside_app']=1; json.dump(d,open(p,'w'))"
  mutate_and_check "trap_userdata_ticked_fails" "m4_traps" \
    "import json,os,sys; p=os.path.join(sys.argv[1],'traps','m4-traps-results.json'); d=json.load(open(p)); d['cases'][0]['userdata_ticked']=1; json.dump(d,open(p,'w'))"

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
