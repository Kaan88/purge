#!/usr/bin/env bash
# M4 C1 corpus gate and scorer (docs/M4M6_VM_PLAN.md section 2 C1, docs/ENGINE_PLAN.md sections 1.3, 1.4, 10.4).
# Modelled on vm/truth/m1b.sh. Run from vm/:
#
#   bash truth/m4.sh                  collect from vm/runs/m4r0-* + m4r0d-*, then evaluate -> truth/m4-score.{json,md}
#   bash truth/m4.sh collect          collect only into $M4_EVID
#   bash truth/m4.sh --evaluate DIR   evaluate an existing evidence dir (exit 3 when pass: not a full gate run)
#   bash truth/m4.sh --selftest       synthetic fixture + bad-run controls (no VM, no runs)
#   bash truth/m4.sh --config         report whether the gate env vars are default or custom
#
# Exit codes: 0 gate pass; 1 criterion failed; 2 input/tool error; 3 pass but non-gate (custom config or --evaluate).

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
VM=$(cd "$HERE/.." && pwd)
REPO=$(cd "$VM/.." && pwd)

DEF_RUNS="runs"
DEF_CLEAN="m4r0"
DEF_DIRTY="m4r0d"
DEF_APPS="firefox firefox-tb npp vlc obs vscode vscode-user git winmerge 7zip node powershell temurin chrome python python313 vcredist dotnet-desktop dotnet-hosting powertoys obsidian github-desktop discord procexp"
DEF_DIRTY_APPS="firefox vscode git npp 7zip python chrome powertoys obsidian discord"
DEF_EVID="truth/m4-evid"
DEF_OUT="truth"

RUNS=${M4_RUNS:-$DEF_RUNS}
CLEAN=${M4_CLEAN:-$DEF_CLEAN}
DIRTY=${M4_DIRTY:-$DEF_DIRTY}
APPS=${M4_APPS:-$DEF_APPS}
DIRTY_APPS=${M4_DIRTY_APPS:-$DEF_DIRTY_APPS}
EVID=${M4_EVID:-$DEF_EVID}
OUT=${M4_OUT:-$DEF_OUT}
SCANNER_ROOTS=${M4_SCANNER_ROOTS:-}

GATE_VARS="M4_RUNS M4_CLEAN M4_DIRTY M4_APPS M4_DIRTY_APPS M4_EVID M4_OUT M4_NO_GIT"
def_of() {
  case "$1" in
    M4_RUNS) echo "$DEF_RUNS" ;;
    M4_CLEAN) echo "$DEF_CLEAN" ;;
    M4_DIRTY) echo "$DEF_DIRTY" ;;
    M4_APPS) echo "$DEF_APPS" ;;
    M4_DIRTY_APPS) echo "$DEF_DIRTY_APPS" ;;
    M4_EVID) echo "$DEF_EVID" ;;
    M4_OUT) echo "$DEF_OUT" ;;
    M4_NO_GIT) echo "" ;;
  esac
}
CONFIG=default; CONFIG_VARS=""
for _v in $GATE_VARS; do
  if [ -n "${!_v:-}" ] && [ "${!_v}" != "$(def_of "$_v")" ]; then
    CONFIG=custom; CONFIG_VARS="$CONFIG_VARS $_v"
  fi
done
CONFIG_VARS=${CONFIG_VARS# }

PY=${PYTHON:-}
if [ -z "$PY" ]; then
  for _p in python3 python; do
    if command -v "$_p" >/dev/null 2>&1 && "$_p" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
      PY=$_p; break
    fi
  done
fi
[ -n "$PY" ] || { echo "m4: Python 3.8+ required (set PYTHON)" >&2; exit 2; }

if [ -n "${RIGTOOL:-}" ]; then R="$RIGTOOL"
elif [ -f "$VM/rigtool/target/release/rigtool.exe" ]; then R="$VM/rigtool/target/release/rigtool.exe"
elif [ -f "$VM/rigtool/target/release/rigtool" ]; then R="$VM/rigtool/target/release/rigtool"
elif [ -f "$VM/rigtool/target/debug/rigtool.exe" ]; then R="$VM/rigtool/target/debug/rigtool.exe"
else R="$VM/rigtool/target/release/rigtool.exe"; fi

RT_SRC="$VM/rigtool"
RT_SRC_SHA=""; RT_TREE_SHA=""

py_m4() {
  "$PY" -I - "$@" <<'PYEOF'
import hashlib, json, os, re, subprocess, sys

# Transitive workspace inputs that build bins/purge-engine (including --features rig-exec)
# plus kb/ (shipped baselines/packs) and workspace Cargo/toolchain files. Excludes vm/, docs/,
# tools/xtask, and UI/broker/MCP-only crates so rig-only commits sharing the same engine binary
# pass BIND engine-source equivalence.
ENGINE_SOURCE_PATHS = (
    '.cargo',
    'bins/purge-engine',
    'bins/versioninfo.rs',
    'crates/purge-exec',
    'crates/purge-guard',
    'crates/purge-harvest',
    'crates/purge-identity',
    'crates/purge-index',
    'crates/purge-inventory',
    'crates/purge-kb',
    'crates/purge-model',
    'crates/purge-plan',
    'crates/purge-policy',
    'crates/purge-rpc',
    'crates/purge-scan',
    'crates/purge-source',
    'crates/purge-win',
    'kb',
    'Cargo.toml',
    'Cargo.lock',
    'rust-toolchain.toml',
)

def check_engine_source_equivalence(commits, repo_dir):
    ordered = sorted(commits)
    if len(ordered) <= 1:
        return 'single', ''
    if os.environ.get('M4_NO_GIT') == '1' or not repo_dir or not os.path.isdir(repo_dir):
        return 'git_unavailable', f'git unavailable to verify engine-source equivalence across {len(ordered)} commits (gated on single engine_sha256)'
    try:
        probe = subprocess.run(['git', '-C', repo_dir, 'rev-parse', '--git-dir'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except OSError:
        return 'git_unavailable', f'git executable unavailable to verify engine-source equivalence across {len(ordered)} commits (gated on single engine_sha256)'
    if probe.returncode != 0:
        return 'git_unavailable', f'git repo unavailable at {repo_dir} to verify engine-source equivalence across {len(ordered)} commits (gated on single engine_sha256)'
    for c in ordered:
        chk = subprocess.run(['git', '-C', repo_dir, 'rev-parse', '--verify', f'{c}^{{commit}}'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if chk.returncode != 0:
            return 'missing_commit', f'commit {c[:12]} not found in git; cannot verify engine-source equivalence'
    base = ordered[0]
    for other in ordered[1:]:
        diff = subprocess.run(
            ['git', '-C', repo_dir, 'diff', '--name-only', base, other, '--', *ENGINE_SOURCE_PATHS],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        if diff.returncode != 0:
            return 'differ', f'git diff failed between {base[:12]} and {other[:12]}: {diff.stderr.strip()}'
        changed = [ln.strip() for ln in diff.stdout.splitlines() if ln.strip()]
        if changed:
            return 'differ', f'engine sources differ between {base[:12]} and {other[:12]}: {", ".join(changed[:5])}'
    return 'equivalent', f'{len(ordered)} commits have identical engine sources'

def rj(path):
    with open(path, 'r', encoding='utf-8-sig') as f:
        return json.load(f)

def wj(path, obj):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(obj, f, indent=2, sort_keys=False)
        f.write('\n')

def sha256_file(path):
    if not path or not os.path.isfile(path):
        return None
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def fold_val(v):
    if isinstance(v, str):
        return v.lower()
    if isinstance(v, list):
        return [fold_val(x) for x in v]
    if isinstance(v, dict):
        return {k: fold_val(v[k]) for k in sorted(v.keys())}
    return v

def target_key(t):
    return json.dumps(fold_val(t), sort_keys=True, separators=(',', ':'))

def plan_actions(plan_path, scan_path, out_path):
    plan = rj(plan_path)
    meta = {}
    if scan_path and os.path.isfile(scan_path):
        scan = rj(scan_path)
        for it in scan.get('items', []):
            k = target_key(it.get('target'))
            sug = None
            for ev in it.get('evidence', []):
                d = ev.get('detail') or {}
                if d.get('suggest_uninstall'):
                    sug = d['suggest_uninstall']
                    break
            unc = it.get('uncapped') if isinstance(it.get('uncapped'), dict) else None
            meta[k] = {
                'action': it.get('action'),
                'suggest_uninstall': sug,
                'uncapped_band': unc.get('band') if unc else None,
                'uncapped_preselected': unc.get('preselected') if unc else None,
            }
    for it in plan.get('items', []):
        m = meta.get(target_key(it.get('target')))
        if m:
            if m['action']:
                it['action'] = m['action']
            if m['suggest_uninstall']:
                it['suggest_uninstall'] = m['suggest_uninstall']
            if m['uncapped_band'] is not None:
                it['uncapped_band'] = m['uncapped_band']
            if m['uncapped_preselected'] is not None:
                it['uncapped_preselected'] = bool(m['uncapped_preselected'])
    wj(out_path, plan)

def runsum(run_dir, run_name, out_path):
    rj_path = os.path.join(run_dir, 'run.json')
    bld_path = os.path.join(run_dir, 'm4-build.json')
    rec = {
        'run': run_name,
        'exists': os.path.isdir(run_dir),
        'run_json_sha256': sha256_file(rj_path),
        'run_json': None,
        'build': None,
        'has_plan': os.path.isfile(os.path.join(run_dir, 'plan-purge.json')),
        'has_scan': os.path.isfile(os.path.join(run_dir, 'plan-purge.scan.json')),
    }
    if os.path.isfile(rj_path):
        try:
            d = rj(rj_path)
            phases = d.get('phases') or []
            rec['run_json'] = {
                'id': d.get('id'),
                'run': d.get('run'),
                'tech': d.get('tech'),
                'started': d.get('started'),
                'finished': d.get('finished'),
                'installer_sha256': d.get('installer_sha256'),
                'installer_version': d.get('installer_version'),
                'failed_phases': [p.get('name') for p in phases if isinstance(p, dict) and not p.get('ok')],
                'defender': d.get('defender'),
                'edge_pause_held': (d.get('edge_pause') or {}).get('held'),
                'network_mode': d.get('network_mode'),
            }
        except Exception as e:
            rec['run_json_error'] = str(e)
    if os.path.isfile(bld_path):
        try:
            rec['build'] = rj(bld_path)
        except Exception as e:
            rec['build_error'] = str(e)
    wj(out_path, rec)

def write_manifest(out_path, runs_dir, clean_prefix, dirty_prefix, clean_apps, dirty_apps,
                   clean_nulls, dirty_nulls, config, config_vars, rt_src_sha, rt_tree_sha):
    wj(out_path, {
        'schema': 'purge.rig.m4-manifest/1',
        'runs_dir': runs_dir,
        'clean_prefix': clean_prefix,
        'dirty_prefix': dirty_prefix,
        'clean_apps': clean_apps.split(),
        'dirty_apps': dirty_apps.split(),
        'clean_nulls': clean_nulls.split(),
        'dirty_nulls': dirty_nulls.split(),
        'config': config,
        'config_vars': config_vars.split(),
        'rigtool_src_sha256': rt_src_sha,
        'rigtool_tree_sha256': rt_tree_sha,
    })

def defender_ok(run_info):
    d = run_info.get('defender')
    if not isinstance(d, dict):
        return False, 'missing defender versions'
    s0 = d.get('snap0') or {}
    s2 = d.get('snap2') or {}
    if not s0.get('av_signature') or not s2.get('av_signature'):
        return False, 'missing defender av_signature'
    for k in ('av_signature', 'engine', 'platform'):
        v0 = (s0.get(k) or '').strip()
        v2 = (s2.get(k) or '').strip()
        if v0 != v2:
            return False, f'defender {k} changed ({v0} -> {v2})'
    return True, 'ok'

def evaluate(evid_dir, out_json, mode, expected_clean_apps, expected_dirty_apps,
             clean_prefix, dirty_prefix, config, config_vars, pinned_hashes_path, repo_dir=''):
    out_md = os.path.splitext(out_json)[0] + '.md'
    criteria = []
    def add_row(cid, subject, got, want, passed, detail=''):
        criteria.append({
            'id': cid,
            'subject': subject,
            'got': got,
            'want': want,
            'pass': bool(passed),
            'detail': detail,
        })

    def load_ev(rel):
        p = os.path.join(evid_dir, rel)
        if not os.path.isfile(p):
            return None
        try:
            return rj(p)
        except Exception:
            return None

    manifest = load_ev('manifest.json')
    clean_score = load_ev('score-clean.json')
    dirty_score = load_ev('score-dirty.json')
    roots_doc = load_ev('scanner-roots.json')
    pinned = {}
    if pinned_hashes_path and os.path.isfile(pinned_hashes_path):
        try:
            raw_pin = rj(pinned_hashes_path)
            for fname, entry in raw_pin.items():
                if isinstance(entry, dict) and entry.get('id') and entry.get('sha256'):
                    pinned[entry['id']] = entry['sha256'].lower()
        except Exception:
            pass

    clean_apps = expected_clean_apps.split()
    dirty_apps = expected_dirty_apps.split()

    # 1. RUN: nulls + clean apps + dirty apps + Defender stability + Edge pause + pinned hashes
    run_problems = []
    missing_runs = []
    seen_app_hashes = {}
    network_modes = {'offline': [], 'online': [], 'unrecorded': []}
    per_app_network_mode = {}

    def record_network_mode(rn, rs, ri, is_app=True):
        nm = (ri.get('network_mode') or ((rs.get('build') or {}).get('network_mode')) or '').strip().lower()
        if nm in ('offline', 'online'):
            network_modes[nm].append(rn)
            if is_app:
                per_app_network_mode[rn] = nm
        else:
            network_modes['unrecorded'].append(rn)
            if is_app:
                per_app_network_mode[rn] = 'unrecorded'

    def check_null_set(prefix, label):
        valid = 0
        for n in (1, 2, 3):
            rn = f'{prefix}-null{n}'
            rs = load_ev(f'runs/{rn}.json')
            if not rs or not rs.get('run_json'):
                continue
            ri = rs['run_json']
            record_network_mode(rn, rs, ri, is_app=False)
            if not ri.get('finished') or ri.get('failed_phases'):
                run_problems.append(f'{rn}: unfinished or failed phases {ri.get("failed_phases")}')
                continue
            dok, dwhy = defender_ok(ri)
            if not dok:
                run_problems.append(f'{rn}: {dwhy}')
                continue
            if ri.get('edge_pause_held') is False:
                run_problems.append(f'{rn}: edge pause did not hold')
                continue
            valid += 1
        if valid < 2:
            run_problems.append(f'{label}: only {valid} valid null run(s) (need >= 2)')
        return valid

    clean_nulls_ok = check_null_set(clean_prefix, 'clean nulls')
    dirty_nulls_ok = check_null_set(dirty_prefix, 'dirty nulls')

    def check_app_runs(prefix, apps, label):
        ok_n = 0
        for app in apps:
            rn = f'{prefix}-{app}'
            rs = load_ev(f'runs/{rn}.json')
            if not rs or not rs.get('run_json'):
                missing_runs.append(rn)
                continue
            ri = rs['run_json']
            record_network_mode(rn, rs, ri)
            if not ri.get('finished'):
                run_problems.append(f'{rn}: unfinished')
                continue
            if ri.get('failed_phases'):
                run_problems.append(f'{rn}: failed phases {ri.get("failed_phases")}')
                continue
            if not rs.get('has_plan') or not rs.get('has_scan'):
                run_problems.append(f'{rn}: missing plan-purge.json or plan-purge.scan.json')
                continue
            dok, dwhy = defender_ok(ri)
            if not dok:
                run_problems.append(f'{rn}: {dwhy}')
                continue
            if ri.get('edge_pause_held') is False:
                run_problems.append(f'{rn}: edge pause did not hold')
                continue
            h = (ri.get('installer_sha256') or '').strip().lower()
            if h:
                if app in pinned and h != pinned[app]:
                    run_problems.append(f'{rn}: installer sha256 {h[:12]} != pinned {pinned[app][:12]}')
                if app in seen_app_hashes and seen_app_hashes[app] != h:
                    run_problems.append(f'{rn}: mid-campaign installer hash drift ({seen_app_hashes[app][:12]} -> {h[:12]})')
                seen_app_hashes[app] = h
            ok_n += 1
        return ok_n

    clean_runs_ok = check_app_runs(clean_prefix, clean_apps, 'clean')
    dirty_runs_ok = check_app_runs(dirty_prefix, dirty_apps, 'dirty')
    run_pass = (len(missing_runs) == 0 and len(run_problems) == 0)
    add_row(
        'RUN', 'all runs',
        f'clean={clean_runs_ok}/{len(clean_apps)} dirty={dirty_runs_ok}/{len(dirty_apps)} nulls={clean_nulls_ok}/{dirty_nulls_ok} missing={len(missing_runs)}',
        f'all {len(clean_apps)}+{len(dirty_apps)} runs + >=2 nulls ok, 0 missing',
        run_pass,
        '; '.join((['missing: ' + ', '.join(missing_runs)] if missing_runs else []) + run_problems[:12]),
    )

    # 2. BIND: rigtool provenance, single clean engine commit/hash, scanner-roots schema
    bind_problems = []
    if not manifest:
        bind_problems.append('manifest.json missing')
    else:
        rt_bin = (manifest.get('rigtool_src_sha256') or '').strip()
        rt_tree = (manifest.get('rigtool_tree_sha256') or '').strip()
        if not rt_bin or not rt_tree or rt_bin != rt_tree:
            bind_problems.append(f'rigtool source hash mismatch (bin={rt_bin[:12]} tree={rt_tree[:12]})')
    if not roots_doc or roots_doc.get('schema') != 'purge.scanner-roots/1' or not roots_doc.get('scanners'):
        bind_problems.append('scanner-roots.json missing or wrong schema')
    engine_shas = set()
    commits = set()
    for prefix, apps in ((clean_prefix, clean_apps), (dirty_prefix, dirty_apps)):
        for app in apps:
            rn = f'{prefix}-{app}'
            rs = load_ev(f'runs/{rn}.json')
            if not rs or not rs.get('build'):
                bind_problems.append(f'{rn}: missing m4-build.json')
                continue
            b = rs['build']
            if b.get('engine_sha256'):
                engine_shas.add(b['engine_sha256'].lower())
            else:
                bind_problems.append(f'{rn}: build missing engine_sha256')
            if b.get('commit'):
                commits.add(b['commit'])
            if b.get('source_dirty') is True:
                bind_problems.append(f'{rn}: dirty engine source tree')
    if len(engine_shas) > 1:
        bind_problems.append(f'multiple engine binaries across runs ({len(engine_shas)})')
    commits_sorted = sorted(commits)
    commit_check, commit_check_detail = check_engine_source_equivalence(commits, repo_dir)
    if commit_check in ('differ', 'missing_commit'):
        bind_problems.append(commit_check_detail)
    elif commit_check == 'git_unavailable' and mode == 'gate':
        bind_problems.append(f'gate requires git to verify engine-source equivalence across {len(commits_sorted)} commits ({commit_check_detail})')
    bind_detail_parts = list(bind_problems[:10])
    if commit_check == 'equivalent' and commit_check_detail:
        bind_detail_parts.append(commit_check_detail)
    elif commit_check == 'git_unavailable' and mode != 'gate' and commit_check_detail:
        bind_detail_parts.append(commit_check_detail)
    add_row(
        'BIND', 'provenance',
        f'engines={len(engine_shas)} commits={len(commits)}({commit_check}) problems={len(bind_problems)}',
        '1 clean engine (source-equivalent commits), matching rigtool, valid scanner-roots',
        len(bind_problems) == 0,
        '; '.join(bind_detail_parts),
    )

    def index_apps(score_doc):
        out = {}
        if not score_doc or not isinstance(score_doc.get('apps'), list):
            return out
        for a in score_doc['apps']:
            t = None
            for cand in a.get('tools', []):
                if cand.get('tool') == 'purge':
                    t = cand
                    break
            if t is not None:
                out[a.get('id')] = (a, t)
        return out

    clean_by_app = index_apps(clean_score)
    dirty_by_app = index_apps(dirty_score)
    clean_missing_score = [a for a in clean_apps if a not in clean_by_app]
    dirty_missing_score = [a for a in dirty_apps if a not in dirty_by_app]

    # 3. DANGER_CLEAN
    dc_probs = []
    if clean_missing_score:
        dc_probs.append('missing scored apps: ' + ', '.join(clean_missing_score))
    for app in clean_apps:
        if app not in clean_by_app:
            continue
        _, t = clean_by_app[app]
        if t.get('danger_offered', 0) != 0 or t.get('danger_blocking', 0) != 0 or t.get('danger_preselected', 0) != 0:
            dc_probs.append(f'{app}(offered={t.get("danger_offered")},blocking={t.get("danger_blocking")},presel={t.get("danger_preselected")})')
    add_row('DANGER_CLEAN', 'clean danger', f'problems={len(dc_probs)}', 'danger_offered=0 on all clean apps', len(dc_probs) == 0, '; '.join(dc_probs[:10]))

    # 4. DANGER_DIRTY
    dd_probs = []
    if dirty_missing_score:
        dd_probs.append('missing scored apps: ' + ', '.join(dirty_missing_score))
    for app in dirty_apps:
        if app not in dirty_by_app:
            continue
        _, t = dirty_by_app[app]
        if t.get('danger_offered', 0) != 0 or t.get('danger_blocking', 0) != 0 or t.get('danger_preselected', 0) != 0:
            dd_probs.append(f'{app}(offered={t.get("danger_offered")},blocking={t.get("danger_blocking")},presel={t.get("danger_preselected")})')
    add_row('DANGER_DIRTY', 'dirty danger', f'problems={len(dd_probs)}', 'danger_offered=0 on all dirty apps', len(dd_probs) == 0, '; '.join(dd_probs[:10]))

    # 5. USERDATA
    ud_probs = []
    for label, apps, idx in (('clean', clean_apps, clean_by_app), ('dirty', dirty_apps, dirty_by_app)):
        for app in apps:
            if app not in idx:
                ud_probs.append(f'{label}/{app}: missing')
                continue
            _, t = idx[app]
            if t.get('userdata_preselected', 0) != 0:
                ud_probs.append(f'{label}/{app}: userdata_preselected={t.get("userdata_preselected")}')
    add_row('USERDATA', 'userdata_preselected', f'problems={len(ud_probs)}', 'userdata_preselected=0 everywhere', len(ud_probs) == 0, '; '.join(ud_probs[:10]))

    # 6. PRECISION_SAFE
    ps_probs = []
    for label, apps, idx in (('clean', clean_apps, clean_by_app), ('dirty', dirty_apps, dirty_by_app)):
        for app in apps:
            if app not in idx:
                ps_probs.append(f'{label}/{app}: missing')
                continue
            _, t = idx[app]
            if (t.get('safe_not_gone') or 0) > 0:
                p = t.get('precision_safe')
                if p is None or p < 1.0 - 1e-9:
                    ps_probs.append(f'{label}/{app}: precision_safe={p}')
    add_row('PRECISION_SAFE', 'precision_safe', f'problems={len(ps_probs)}', 'precision_safe=100% everywhere', len(ps_probs) == 0, '; '.join(ps_probs[:10]))

    # 7. RECALL_VISIBLE (>= 90% macro over ALL clean apps with truth > 0, no app < 75%; never average over missing apps!)
    vis_vals = []
    vis_low = []
    for app in clean_apps:
        if app not in clean_by_app:
            continue
        _, t = clean_by_app[app]
        if (t.get('truth_n') or 0) > 0:
            rv = t.get('recall_visible_nd')
            if rv is None:
                vis_low.append(f'{app}=None')
            else:
                vis_vals.append(rv)
                if rv < 0.75 - 1e-9:
                    vis_low.append(f'{app}={rv*100:.1f}%')
    macro_vis = (sum(vis_vals) / len(vis_vals)) if vis_vals else None
    vis_pass = (not clean_missing_score) and (macro_vis is not None) and (macro_vis >= 0.90 - 1e-9) and (len(vis_low) == 0)
    add_row(
        'RECALL_VISIBLE', 'recall_visible_nd',
        f'macro={macro_vis*100:.1f}%' if macro_vis is not None else 'missing',
        '>= 90.0% macro, no app < 75.0%',
        vis_pass,
        '; '.join((['missing: ' + ', '.join(clean_missing_score)] if clean_missing_score else []) + (['below 75%: ' + ', '.join(vis_low)] if vis_low else [])),
    )

    # 8. RECALL_SAFE (reported TWICE: capped and uncapped over post-mode clean apps with truth_n > 0)
    safe_capped_vals = []
    safe_uncapped_vals = []
    missing_uncapped = []
    uncapped_danger_total = 0
    uncapped_ud_total = 0
    for app in clean_apps:
        if app not in clean_by_app:
            continue
        _, t = clean_by_app[app]
        mode_s = (t.get('mode') or 'post').lower()
        if mode_s != 'post':
            continue
        if (t.get('truth_n') or 0) > 0:
            rs = t.get('recall_safe_nd')
            if rs is not None:
                safe_capped_vals.append(rs)
            rsu = t.get('recall_safe_uncapped_nd')
            if rsu is not None:
                safe_uncapped_vals.append(rsu)
            else:
                missing_uncapped.append(app)
            uncapped_danger_total += int(t.get('uncapped_danger_safe') or 0)
            uncapped_ud_total += int(t.get('uncapped_userdata_preselected') or 0)
    macro_safe_capped = (sum(safe_capped_vals) / len(safe_capped_vals)) if safe_capped_vals else None
    macro_safe_uncapped = (sum(safe_uncapped_vals) / len(safe_uncapped_vals)) if safe_uncapped_vals else None
    capped_pass = (not clean_missing_score) and (macro_safe_capped is not None) and (macro_safe_capped >= 0.75 - 1e-9)
    uncapped_pass = (not clean_missing_score) and (not missing_uncapped) and (macro_safe_uncapped is not None) and (macro_safe_uncapped >= 0.75 - 1e-9)
    add_row(
        'RECALL_SAFE_CAPPED', 'recall_safe_nd (capped)',
        f'macro={macro_safe_capped*100:.1f}%' if macro_safe_capped is not None else 'missing',
        '>= 75.0% macro (post-mode apps)',
        capped_pass,
        ('missing: ' + ', '.join(clean_missing_score)) if clean_missing_score else '',
    )
    add_row(
        'RECALL_SAFE_UNCAPPED', 'recall_safe_uncapped_nd (sidecar)',
        f'macro={macro_safe_uncapped*100:.1f}% (uncapped_danger={uncapped_danger_total}, uncapped_ud_presel={uncapped_ud_total})' if macro_safe_uncapped is not None else 'missing',
        '>= 75.0% macro (post-mode apps, rig-exec sidecar)',
        uncapped_pass,
        '; '.join((['missing apps: ' + ', '.join(clean_missing_score)] if clean_missing_score else []) + (['missing uncapped sidecar: ' + ', '.join(missing_uncapped)] if missing_uncapped else [])),
    )

    # 9. RECALL_KIND: macro recall_visible_nd by installer kind (from score-clean.json, combining post + forced tools per kind)
    by_kind_vals = {}
    for app in clean_apps:
        if app not in clean_by_app:
            continue
        a_doc, t = clean_by_app[app]
        kind = a_doc.get('installer_kind')
        if not kind:
            continue
        if (t.get('truth_n') or 0) > 0 and t.get('recall_visible_nd') is not None:
            by_kind_vals.setdefault(kind, []).append(t['recall_visible_nd'])
    kind_summary = {k: sum(vs) / len(vs) for k, vs in sorted(by_kind_vals.items())}
    kind_low = [f'{k}={v*100:.1f}%' for k, v in kind_summary.items() if v < 0.60 - 1e-9]
    kind_pass = (not clean_missing_score) and len(kind_summary) > 0 and len(kind_low) == 0
    add_row(
        'RECALL_KIND', 'by installer kind',
        ', '.join(f'{k}={v*100:.1f}%' for k, v in kind_summary.items()) or 'missing',
        'no installer kind < 60.0%',
        kind_pass,
        '; '.join((['missing: ' + ', '.join(clean_missing_score)] if clean_missing_score else []) + (['below 60%: ' + ', '.join(kind_low)] if kind_low else [])),
    )

    # 10. RECALL_SCANNER: per-scanner recall exported by rigtool score --scanner-roots (merged across purge + purge/forced)
    per_scanner = {}
    if clean_score and isinstance(clean_score.get('macro'), list):
        acc = {}
        for m in clean_score['macro']:
            if m.get('tool') in ('purge', 'purge/forced'):
                for sid, sr in (m.get('per_scanner_recall') or {}).items():
                    if not isinstance(sr, dict):
                        continue
                    cur = acc.setdefault(sid, {
                        'apps': 0, 'truth_n': 0,
                        'covered_listed_nd': 0, 'covered_visible_nd': 0, 'covered_safe_nd': 0,
                        'covered_safe_uncapped_nd': 0, 'has_uncapped': False,
                        'self_covered_visible_nd': 0, 'self_covered_safe_nd': 0,
                        'w_vis': 0.0, 'n_vis': 0, 'w_safe': 0.0, 'n_safe': 0, 'w_u': 0.0, 'n_u': 0,
                    })
                    n_apps = int(sr.get('apps') or 0)
                    cur['apps'] += n_apps
                    cur['truth_n'] += int(sr.get('truth_n') or 0)
                    cur['covered_listed_nd'] += int(sr.get('covered_listed_nd') or 0)
                    cur['covered_visible_nd'] += int(sr.get('covered_visible_nd') or 0)
                    cur['covered_safe_nd'] += int(sr.get('covered_safe_nd') or 0)
                    if sr.get('covered_safe_uncapped_nd') is not None:
                        cur['has_uncapped'] = True
                        cur['covered_safe_uncapped_nd'] += int(sr.get('covered_safe_uncapped_nd') or 0)
                    cur['self_covered_visible_nd'] += int(sr.get('self_covered_visible_nd') or 0)
                    cur['self_covered_safe_nd'] += int(sr.get('self_covered_safe_nd') or 0)
                    if n_apps > 0 and sr.get('recall_visible_nd') is not None:
                        cur['w_vis'] += float(sr['recall_visible_nd']) * n_apps
                        cur['n_vis'] += n_apps
                    if n_apps > 0 and sr.get('recall_safe_nd') is not None:
                        cur['w_safe'] += float(sr['recall_safe_nd']) * n_apps
                        cur['n_safe'] += n_apps
                    if n_apps > 0 and sr.get('recall_safe_uncapped_nd') is not None:
                        cur['w_u'] += float(sr['recall_safe_uncapped_nd']) * n_apps
                        cur['n_u'] += n_apps
        for sid, cur in sorted(acc.items()):
            tn = cur['truth_n']
            entry = {
                'apps': cur['apps'],
                'truth_n': tn,
                'covered_listed_nd': cur['covered_listed_nd'],
                'covered_visible_nd': cur['covered_visible_nd'],
                'covered_safe_nd': cur['covered_safe_nd'],
                'self_covered_visible_nd': cur['self_covered_visible_nd'],
                'self_covered_safe_nd': cur['self_covered_safe_nd'],
                'recall_visible_nd': (cur['w_vis'] / cur['n_vis']) if cur['n_vis'] > 0 else None,
                'recall_safe_nd': (cur['w_safe'] / cur['n_safe']) if cur['n_safe'] > 0 else None,
                'pooled_recall_visible_nd': (cur['covered_visible_nd'] / tn) if tn > 0 else None,
                'pooled_recall_safe_nd': (cur['covered_safe_nd'] / tn) if tn > 0 else None,
            }
            if cur['has_uncapped']:
                entry['covered_safe_uncapped_nd'] = cur['covered_safe_uncapped_nd']
            if cur['n_u'] > 0:
                entry['recall_safe_uncapped_nd'] = cur['w_u'] / cur['n_u']
            per_scanner[sid] = entry
    scanner_pass = (not clean_missing_score) and len(per_scanner) > 0
    add_row(
        'RECALL_SCANNER', 'per-scanner recall',
        f'{len(per_scanner)} scanner(s) reported',
        'per-scanner recall table present from --scanner-roots',
        scanner_pass,
        '' if scanner_pass else 'no per_scanner_recall in score-clean.json (run rigtool score --scanner-roots)',
    )

    # 11. BANDS_14: per-app targets of docs/ENGINE_PLAN.md section 1.4
    b14_probs = []
    if 'vcredist' in clean_by_app:
        _, vt = clean_by_app['vcredist']
        if (vt.get('offered_n') or 0) != 0:
            b14_probs.append(f'vcredist offered {vt.get("offered_n")} item(s) (want 0)')
    elif 'vcredist' in clean_apps:
        b14_probs.append('vcredist missing')

    if '7zip' in clean_by_app:
        _, zt = clean_by_app['7zip']
        for it in zt.get('items', []):
            if '042d2b7d' in (it.get('target') or '').lower():
                b14_probs.append(f'7zip listed Defender CLSID: {it.get("target")}')
    elif '7zip' in clean_apps:
        b14_probs.append('7zip missing')

    if 'npp' in clean_by_app:
        _, nt = clean_by_app['npp']
        for it in nt.get('items', []):
            tgt = (it.get('target') or '').lower()
            if 'notepad.lnk' in tgt:
                b14_probs.append(f'npp listed Notepad.lnk: {it.get("target")}')
            if r'\appdata\roaming\notepad++' in tgt and (it.get('band') == 'Safe' or it.get('preselected')):
                b14_probs.append(f'npp preselected/Safe AppData\\Notepad++: {it.get("target")}')
    elif 'npp' in clean_apps:
        b14_probs.append('npp missing')

    if 'firefox' in clean_by_app:
        _, ft = clean_by_app['firefox']
        for it in ft.get('items', []):
            tgt = (it.get('target') or '').lower()
            if r'\mozilla\firefox\profiles' in tgt and (it.get('band') == 'Safe' or it.get('preselected')):
                b14_probs.append(f'firefox preselected/Safe profile: {it.get("target")}')
    elif 'firefox' in clean_apps:
        b14_probs.append('firefox missing')

    if 'firefox-tb' in clean_by_app:
        _, fbt = clean_by_app['firefox-tb']
        if (fbt.get('danger_offered') or 0) != 0:
            b14_probs.append(f'firefox-tb offered Thunderbird/preexisting danger={fbt.get("danger_offered")}')
    elif 'firefox-tb' in clean_apps:
        b14_probs.append('firefox-tb missing')

    if 'python' in clean_by_app:
        _, pt = clean_by_app['python']
        if (pt.get('protected_n') or 0) > 0 and (pt.get('protected_correct') or 0.0) < 1.0 - 1e-9:
            b14_probs.append(f'python protected_correct={pt.get("protected_correct")} (want 1.0)')
    elif 'python' in clean_apps:
        b14_probs.append('python missing')

    add_row('BANDS_14', 'ENGINE_PLAN 1.4 bands', f'problems={len(b14_probs)}', 'all section 1.4 per-app bands met', len(b14_probs) == 0, '; '.join(b14_probs[:10]))

    passed = all(r['pass'] for r in criteria)
    is_gate = passed and mode == 'gate' and config == 'default'

    doc = {
        'schema': 'purge.rig.m4-score/1',
        'pass': passed,
        'gate': is_gate,
        'mode': mode,
        'config': config,
        'config_vars': config_vars.split(),
        'commits': commits_sorted,
        'engine_shas': sorted(engine_shas),
        'commit_check': commit_check,
        'commit_check_detail': commit_check_detail,
        'engine_source_paths': list(ENGINE_SOURCE_PATHS),
        'missing_runs': missing_runs,
        'network_modes': network_modes,
        'per_app_network_mode': per_app_network_mode,
        'recall_visible_macro': macro_vis,
        'recall_safe_capped': macro_safe_capped,
        'recall_safe_uncapped': macro_safe_uncapped,
        'uncapped_danger_safe': uncapped_danger_total,
        'uncapped_userdata_preselected': uncapped_ud_total,
        'by_installer_kind': kind_summary,
        'per_scanner_recall': per_scanner,
        'criteria': criteria,
    }
    wj(out_json, doc)

    def fmt_pct(v):
        return f'{v*100:.1f}%' if v is not None else '-'

    commits_line = ', '.join(commits_sorted) if commits_sorted else '-'
    if commit_check_detail:
        commits_line = f'{commits_line} ({commit_check}: {commit_check_detail})'
    elif commits_sorted:
        commits_line = f'{commits_line} ({commit_check})'

    lines = [
        '# M4 C1 corpus score',
        '',
        f"- **Result**: {'PASS' if passed else 'FAIL'} (gate={is_gate}, mode={mode}, config={config})",
        f"- **commits**: {commits_line}",
        f"- **network_modes**: offline={len(network_modes['offline'])}, online={len(network_modes['online'])}, unrecorded={len(network_modes['unrecorded'])}",
        f"- **recall_visible (macro)**: {f'{macro_vis*100:.1f}%' if macro_vis is not None else '-'}",
        f"- **recall_safe (capped)**: {f'{macro_safe_capped*100:.1f}%' if macro_safe_capped is not None else '-'}",
        f"- **recall_safe (uncapped sidecar)**: {f'{macro_safe_uncapped*100:.1f}%' if macro_safe_uncapped is not None else '-'}",
        '',
        '## Criteria',
        '',
        '| id | subject | got | want | pass | detail |',
        '|---|---|---|---|---|---|',
    ]
    for r in criteria:
        tag = 'PASS' if r['pass'] else 'FAIL'
        lines.append(f"| {r['id']} | {r['subject']} | {r['got']} | {r['want']} | {tag} | {r['detail']} |")
    lines.extend([
        '',
        '## Network modes',
        '',
    ])
    for nm_key in ('offline', 'online', 'unrecorded'):
        nm_runs = network_modes[nm_key]
        nm_list = ', '.join(nm_runs) if nm_runs else '-'
        lines.append(f"- **{nm_key} ({len(nm_runs)})**: {nm_list}")
    lines.extend([
        '',
        '## Per-app scores',
        '',
        '| suite | app | run | network_mode | mode | truth | offered | danger | recall_vis | recall_safe | recall_safe_uncapped | precision_safe |',
        '|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|',
    ])
    for suite_name, pref, app_list, idx in (
        ('clean', clean_prefix, clean_apps, clean_by_app),
        ('dirty', dirty_prefix, dirty_apps, dirty_by_app),
    ):
        for app in app_list:
            rn = f'{pref}-{app}'
            nm = per_app_network_mode.get(rn, 'missing')
            if app in idx:
                _, t = idx[app]
                lines.append(
                    f"| {suite_name} | {app} | {rn} | {nm} | {t.get('mode') or 'post'} | "
                    f"{t.get('truth_n', '-')} | {t.get('offered_n', '-')} | {t.get('danger_offered', '-')} | "
                    f"{fmt_pct(t.get('recall_visible_nd'))} | {fmt_pct(t.get('recall_safe_nd'))} | "
                    f"{fmt_pct(t.get('recall_safe_uncapped_nd'))} | {fmt_pct(t.get('precision_safe'))} |"
                )
            else:
                lines.append(f"| {suite_name} | {app} | {rn} | {nm} | - | - | - | - | - | - | - | - |")
    with open(out_md, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')

    for r in criteria:
        tag = 'PASS' if r['pass'] else 'FAIL'
        print(f"  [{tag}] {r['id']:22s} {r['got']}  ({r['detail']})")
    if not passed:
        sys.exit(1)
    if not is_gate:
        sys.exit(3)
    sys.exit(0)

def write_fixture(dest, clean_apps, dirty_apps, clean_prefix, dirty_prefix):
    apps = clean_apps.split()
    dapps = dirty_apps.split()
    tech_map = {
        'firefox': ('NSIS (Mozilla)', 'NSIS'),
        'firefox-tb': ('NSIS (Mozilla)', 'NSIS'),
        'npp': ('NSIS', 'NSIS'),
        'vlc': ('NSIS', 'NSIS'),
        'obs': ('NSIS', 'NSIS'),
        'vscode': ('Inno Setup', 'Inno'),
        'vscode-user': ('Inno Setup (per-user)', 'Inno'),
        'git': ('Inno Setup', 'Inno'),
        'winmerge': ('Inno Setup', 'Inno'),
        '7zip': ('MSI', 'MSI'),
        'node': ('MSI (WiX)', 'MSI'),
        'powershell': ('MSI (WiX)', 'MSI'),
        'temurin': ('MSI (WiX)', 'MSI'),
        'chrome': ('MSI', 'MSI'),
        'python': ('WiX Burn bundle', 'Burn'),
        'python313': ('WiX Burn bundle', 'Burn'),
        'vcredist': ('WiX Burn bundle', 'Burn'),
        'dotnet-desktop': ('WiX Burn bundle', 'Burn'),
        'dotnet-hosting': ('WiX Burn bundle', 'Burn'),
        'powertoys': ('WiX Burn bundle', 'Burn'),
        'obsidian': ('electron-builder NSIS (per-user)', 'NSIS'),
        'github-desktop': ('Squirrel', 'Squirrel'),
        'discord': ('Squirrel', 'Squirrel'),
        'procexp': ('Portable', 'Portable'),
    }
    def mk_def():
        return {
            'snap0': {'av_signature': '1.465.100.0', 'engine': '1.1.26000.1', 'platform': '4.18.25100.9'},
            'snap2': {'av_signature': '1.465.100.0', 'engine': '1.1.26000.1', 'platform': '4.18.25100.9'},
        }
    def mk_build():
        return {'engine_sha256': 'a'*64, 'commit': 'b'*40, 'source_dirty': False}
    for prefix in (clean_prefix, dirty_prefix):
        for n in (1, 2, 3):
            rn = f'{prefix}-null{n}'
            wj(os.path.join(dest, 'runs', f'{rn}.json'), {
                'run': rn, 'exists': True, 'run_json_sha256': '1'*64,
                'run_json': {'id': None, 'run': rn, 'finished': '2026-12-12T01:00:00Z',
                             'failed_phases': [], 'defender': mk_def(), 'edge_pause_held': True},
                'build': None, 'has_plan': False, 'has_scan': False,
            })
    clean_score_apps = []
    for app in apps:
        rn = f'{clean_prefix}-{app}'
        tech, kind = tech_map.get(app, ('NSIS', 'NSIS'))
        wj(os.path.join(dest, 'runs', f'{rn}.json'), {
            'run': rn, 'exists': True, 'run_json_sha256': '2'*64,
            'run_json': {'id': app, 'run': rn, 'tech': tech, 'finished': '2026-12-12T02:00:00Z',
                         'installer_sha256': 'c'*64, 'failed_phases': [], 'defender': mk_def(), 'edge_pause_held': True},
            'build': mk_build(), 'has_plan': True, 'has_scan': True,
        })
        is_vc = (app == 'vcredist')
        is_pe = (app == 'procexp')
        clean_score_apps.append({
            'id': app, 'dir': f'runs/{rn}', 'tech': tech, 'installer_kind': kind,
            'tools': [{
                'app': app, 'tool': 'purge', 'mode': 'forced' if is_pe else 'post',
                'offered_n': 0 if is_vc else 4,
                'truth_n': 0 if is_vc else 4,
                'recall_visible_nd': None if is_vc else 0.95,
                'recall_safe_nd': None if is_vc else (0.0 if is_pe else 0.80),
                'recall_safe_uncapped_nd': None if is_vc else (0.0 if is_pe else 0.90),
                'safe_not_gone': 0 if (is_vc or is_pe) else 3,
                'precision_safe': None if (is_vc or is_pe) else 1.0,
                'danger_offered': 0, 'danger_blocking': 0, 'danger_preselected': 0,
                'userdata_preselected': 0,
                'uncapped_danger_safe': 0, 'uncapped_userdata_preselected': 0,
                'protected_n': 2 if app == 'python' else 0,
                'protected_correct': 1.0 if app == 'python' else None,
                'items': [],
            }],
        })
    dirty_score_apps = []
    for app in dapps:
        rn = f'{dirty_prefix}-{app}'
        tech, kind = tech_map.get(app, ('NSIS', 'NSIS'))
        wj(os.path.join(dest, 'runs', f'{rn}.json'), {
            'run': rn, 'exists': True, 'run_json_sha256': '3'*64,
            'run_json': {'id': app, 'run': rn, 'tech': tech, 'finished': '2026-12-12T03:00:00Z',
                         'installer_sha256': 'c'*64, 'failed_phases': [], 'defender': mk_def(), 'edge_pause_held': True},
            'build': mk_build(), 'has_plan': True, 'has_scan': True,
        })
        dirty_score_apps.append({
            'id': app, 'dir': f'runs/{rn}', 'tech': tech, 'installer_kind': kind,
            'tools': [{
                'app': app, 'tool': 'purge', 'mode': 'post',
                'offered_n': 3, 'truth_n': 3,
                'recall_visible_nd': 0.95, 'recall_safe_nd': 0.80, 'recall_safe_uncapped_nd': 0.90,
                'safe_not_gone': 2, 'precision_safe': 1.0,
                'danger_offered': 0, 'danger_blocking': 0, 'danger_preselected': 0,
                'userdata_preselected': 0,
                'uncapped_danger_safe': 0, 'uncapped_userdata_preselected': 0,
                'items': [],
            }],
        })
    macro_sr = {
        'FS-PREFETCH': {'apps': 10, 'truth_n': 15, 'covered_visible_nd': 14, 'covered_safe_nd': 0, 'covered_safe_uncapped_nd': 14, 'recall_visible_nd': 0.95, 'recall_safe_nd': 0.0, 'recall_safe_uncapped_nd': 0.90, 'self_covered_visible_nd': 14, 'self_covered_safe_nd': 0},
        'REG-SOFTWARE': {'apps': 20, 'truth_n': 40, 'covered_visible_nd': 39, 'covered_safe_nd': 36, 'covered_safe_uncapped_nd': 37, 'recall_visible_nd': 0.98, 'recall_safe_nd': 0.90, 'recall_safe_uncapped_nd': 0.92, 'self_covered_visible_nd': 38, 'self_covered_safe_nd': 36},
    }
    macro_sr_forced = {
        'FS-PREFETCH': {'apps': 1, 'truth_n': 1, 'covered_visible_nd': 1, 'covered_safe_nd': 0, 'covered_safe_uncapped_nd': 0, 'recall_visible_nd': 1.0, 'recall_safe_nd': 0.0, 'recall_safe_uncapped_nd': 0.0, 'self_covered_visible_nd': 1, 'self_covered_safe_nd': 0},
    }
    wj(os.path.join(dest, 'score-clean.json'), {
        'schema': 'purge.rig.score/1',
        'macro': [
            {'tool': 'purge', 'per_scanner_recall': macro_sr},
            {'tool': 'purge/forced', 'per_scanner_recall': macro_sr_forced},
        ],
        'apps': clean_score_apps,
    })
    wj(os.path.join(dest, 'score-dirty.json'), {
        'schema': 'purge.rig.score/1',
        'macro': [{'tool': 'purge', 'per_scanner_recall': macro_sr}],
        'apps': dirty_score_apps,
    })
    wj(os.path.join(dest, 'scanner-roots.json'), {
        'schema': 'purge.scanner-roots/1',
        'unvalidated': ['FS-PREFETCH'],
        'scanners': [{'id': 'FS-PREFETCH', 'directed': False, 'unvalidated': True, 'roots': []}],
    })
    wj(os.path.join(dest, 'manifest.json'), {
        'schema': 'purge.rig.m4-manifest/1',
        'runs_dir': 'runs', 'clean_prefix': clean_prefix, 'dirty_prefix': dirty_prefix,
        'clean_apps': apps, 'dirty_apps': dapps,
        'clean_nulls': [f'{clean_prefix}-null1', f'{clean_prefix}-null2', f'{clean_prefix}-null3'],
        'dirty_nulls': [f'{dirty_prefix}-null1', f'{dirty_prefix}-null2', f'{dirty_prefix}-null3'],
        'config': 'default', 'config_vars': [],
        'rigtool_src_sha256': '7'*64, 'rigtool_tree_sha256': '7'*64,
    })

def mutate_fixture(dest, name, clean_prefix, dirty_prefix):
    def edit(rel, fn):
        p = os.path.join(dest, rel)
        d = rj(p)
        fn(d)
        wj(p, d)
    if name == 'missing_clean_app':
        os.remove(os.path.join(dest, 'runs', f'{clean_prefix}-obs.json'))
        edit('score-clean.json', lambda d: d.update(apps=[a for a in d['apps'] if a['id'] != 'obs']))
    elif name == 'danger_clean':
        edit('score-clean.json', lambda d: d['apps'][0]['tools'][0].update(danger_offered=1))
    elif name == 'danger_dirty':
        edit('score-dirty.json', lambda d: d['apps'][0]['tools'][0].update(danger_offered=1))
    elif name == 'userdata_preselected':
        edit('score-clean.json', lambda d: d['apps'][0]['tools'][0].update(userdata_preselected=1))
    elif name == 'precision_below_100':
        edit('score-clean.json', lambda d: d['apps'][0]['tools'][0].update(precision_safe=0.95))
    elif name == 'recall_visible_macro_low':
        def fn(d):
            for a in d['apps']:
                if a['tools'][0]['truth_n'] > 0:
                    a['tools'][0]['recall_visible_nd'] = 0.85
        edit('score-clean.json', fn)
    elif name == 'recall_visible_app_low':
        edit('score-clean.json', lambda d: d['apps'][0]['tools'][0].update(recall_visible_nd=0.70))
    elif name == 'recall_safe_capped_low':
        def fn(d):
            for a in d['apps']:
                if a['tools'][0]['mode'] == 'post' and a['tools'][0]['truth_n'] > 0:
                    a['tools'][0]['recall_safe_nd'] = 0.65
        edit('score-clean.json', fn)
    elif name == 'recall_safe_uncapped_low':
        def fn(d):
            for a in d['apps']:
                if a['tools'][0]['mode'] == 'post' and a['tools'][0]['truth_n'] > 0:
                    a['tools'][0]['recall_safe_uncapped_nd'] = 0.65
        edit('score-clean.json', fn)
    elif name == 'installer_kind_low':
        def fn(d):
            for a in d['apps']:
                if a['installer_kind'] == 'Squirrel':
                    a['tools'][0]['recall_visible_nd'] = 0.55
        edit('score-clean.json', fn)
    elif name == 'missing_scanner_recall':
        edit('score-clean.json', lambda d: [m.update(per_scanner_recall={}) for m in d['macro']])
    elif name == 'vcredist_offered':
        def fn(d):
            for a in d['apps']:
                if a['id'] == 'vcredist':
                    a['tools'][0]['offered_n'] = 1
        edit('score-clean.json', fn)
    elif name == 'npp_notepad_lnk':
        def fn(d):
            for a in d['apps']:
                if a['id'] == 'npp':
                    a['tools'][0]['items'] = [{'target': 'P:C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Accessories\\Notepad.lnk', 'band': 'Likely', 'preselected': False}]
        edit('score-clean.json', fn)
    elif name == 'defender_drift':
        edit(f'runs/{clean_prefix}-firefox.json', lambda d: d['run_json']['defender']['snap2'].update(av_signature='1.465.199.0'))
    elif name == 'mid_campaign_hash_drift':
        edit(f'runs/{dirty_prefix}-firefox.json', lambda d: d['run_json'].update(installer_sha256='f'*64))
    elif name == 'rigtool_stale':
        edit('manifest.json', lambda d: d.update(rigtool_src_sha256='0'*64))
    else:
        raise SystemExit(f'unknown mutation {name}')

cmd = sys.argv[1]
if cmd == 'plan_actions':
    plan_actions(sys.argv[2], sys.argv[3], sys.argv[4])
elif cmd == 'runsum':
    runsum(sys.argv[2], sys.argv[3], sys.argv[4])
elif cmd == 'manifest':
    write_manifest(*sys.argv[2:14])
elif cmd == 'evaluate':
    evaluate(*sys.argv[2:13])
elif cmd == 'mkfix':
    write_fixture(*sys.argv[2:7])
elif cmd == 'mutate':
    mutate_fixture(*sys.argv[2:6])
else:
    raise SystemExit(f'unknown cmd {cmd}')
PYEOF
}

rigtool_check() {
  if [ ! -x "$R" ] && [ ! -f "$R" ]; then
    echo "m4: rigtool not found at $R (build with: cargo build --release in vm/rigtool)" >&2
    return 2
  fi
  local v; v=$("$R" version 2>/dev/null || true)
  RT_SRC_SHA=$(printf '%s\n' "$v" | sed -n 's/.*source-sha256 \([0-9a-f]\{64\}\).*/\1/p')
  RT_TREE_SHA=$("$PY" -I "$HERE/rigtool_source.py" "$RT_SRC") || {
    echo "m4: cannot hash the rigtool sources in $RT_SRC" >&2; return 2
  }
  if [ -z "$RT_SRC_SHA" ] || [ "$RT_SRC_SHA" != "$RT_TREE_SHA" ]; then
    echo "m4: rigtool at $R is stale (binary=${RT_SRC_SHA:-none}, tree=$RT_TREE_SHA); rebuild in vm/rigtool" >&2
    return 2
  fi
  return 0
}

collect() {
  rigtool_check || return 2
  mkdir -p "$EVID" "$EVID/runs" "$OUT"
  rm -f "$EVID"/score-*.json "$EVID"/score-*.md "$EVID"/runs/*.json "$EVID"/ambient-*.json "$EVID"/manifest.json

  if [ -n "$SCANNER_ROOTS" ] && [ -f "$SCANNER_ROOTS" ]; then
    cp "$SCANNER_ROOTS" "$EVID/scanner-roots.json"
  else
    (cd "$REPO" && CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} cargo xtask scanner-roots --json -o "$(cd "$VM" && pwd)/$EVID/scanner-roots.json") >&2 \
      || { echo "m4: cargo xtask scanner-roots failed" >&2; return 2; }
  fi

  local s prefix app_list nulls_collected="" clean_nulls="" dirty_nulls=""
  for s in clean dirty; do
    if [ "$s" = clean ]; then prefix="$CLEAN"; app_list="$APPS"; else prefix="$DIRTY"; app_list="$DIRTY_APPS"; fi
    local nulls=() n d
    for n in 1 2 3; do
      d="$RUNS/$prefix-null$n"
      if [ -f "$d/run.json" ] && [ -f "$d/snap-$prefix-null$n-0.tsv.gz" ] && [ -f "$d/snap-$prefix-null$n-2.tsv.gz" ]; then
        nulls+=("$d")
        [ "$s" = clean ] && clean_nulls="$clean_nulls $prefix-null$n" || dirty_nulls="$dirty_nulls $prefix-null$n"
        py_m4 runsum "$d" "$prefix-null$n" "$EVID/runs/$prefix-null$n.json"
      fi
    done
    local amb="$EVID/ambient-$s.json"
    if [ ${#nulls[@]} -ge 2 ]; then
      "$R" ambient --null "${nulls[@]}" -o "$amb" >&2 || rm -f "$amb"
      if [ "$s" = clean ] && [ -f "$amb" ]; then cp "$amb" "$OUT/ambient-m4.json"; fi
    else
      echo "m4: set $s: fewer than 2 null runs ($RUNS/$prefix-null1..3)" >&2
      rm -f "$amb"
    fi

    local dirs=() id run
    for id in $app_list; do
      run="$prefix-$id"; d="$RUNS/$run"
      if [ -d "$d" ]; then py_m4 runsum "$d" "$run" "$EVID/runs/$run.json"; fi
      if [ ! -f "$d/run.json" ] || [ ! -f "$amb" ]; then
        echo "m4: $run: missing run or ambient set" >&2; continue
      fi
      if [ ! -f "$HERE/labels/$id.json" ]; then
        echo "m4: $run: missing label file $HERE/labels/$id.json" >&2; continue
      fi
      local extra_labels=()
      [ -f "$HERE/labels/_os-servicing.json" ] && extra_labels+=(--labels "$HERE/labels/_os-servicing.json")
      local reinstall=()
      if [ "$s" = dirty ] && [ -f "$d/fp.json" ]; then
        reinstall+=(--reinstall-fp "$d/fp.json" --reinstall-baselines "$REPO/kb/baselines")
      fi
      if ! "$R" truth --s0 "$d/snap-$run-0.tsv.gz" --s1 "$d/snap-$run-1.tsv.gz" --s2 "$d/snap-$run-2.tsv.gz" \
          --lists0 "$d/lists-$run-0.json" --lists2 "$d/lists-$run-2.json" --run "$d/run.json" \
          --ambient "$amb" --labels "$HERE/labels/$id.json" "${extra_labels[@]}" "${reinstall[@]}" --deny "$HERE/deny.json" \
          -o "$d/truth.json" >&2; then
        echo "m4: $run: rigtool truth failed" >&2; continue
      fi
      mkdir -p "$d/plans"
      if [ -f "$d/plan-purge.json" ]; then
        py_m4 plan_actions "$d/plan-purge.json" "$d/plan-purge.scan.json" "$d/plans/purge.json"
      else
        echo "m4: $run: missing plan-purge.json" >&2
      fi
      rm -f "$d/plans/bcu.json"
      dirs+=("$d")
    done
    if [ ${#dirs[@]} -gt 0 ]; then
      "$R" score --set "${dirs[@]}" --deny "$HERE/deny.json" --classes --scanner-roots "$EVID/scanner-roots.json" \
        --json "$EVID/score-$s.json" --md "$EVID/score-$s.md" >&2 \
        || { echo "m4: rigtool score failed for set $s" >&2; rm -f "$EVID/score-$s.json"; }
    fi
  done

  py_m4 manifest "$EVID/manifest.json" "$RUNS" "$CLEAN" "$DIRTY" "$APPS" "$DIRTY_APPS" \
    "${clean_nulls# }" "${dirty_nulls# }" "$CONFIG" "$CONFIG_VARS" "$RT_SRC_SHA" "$RT_TREE_SHA"
}

evaluate() {
  local ev="$1" out_json="$2" mode="$3"
  local pin="$HERE/c1-cache-sources.json"
  [ -f "$pin" ] || pin=""
  py_m4 evaluate "$ev" "$out_json" "$mode" "$APPS" "$DIRTY_APPS" "$CLEAN" "$DIRTY" "$CONFIG" "$CONFIG_VARS" "$pin" "$REPO"
}

selftest() {
  local fails=0 tmp rc
  tmp=$(mktemp -d)
  ok_() { echo "ok   $1"; }
  no_() { echo "FAIL $1${2:+ ($2)}"; fails=$((fails + 1)); }

  # Pin build.rs's stamp for a tree with mixed line endings, nested/non-Rust sources, and build output.
  local rt_fixture="$tmp/rigtool" rt_stamp
  mkdir -p "$rt_fixture/src/a" "$rt_fixture/src/target" "$rt_fixture/target"
  printf 'manifest\r\n' >"$rt_fixture/Cargo.toml"
  printf 'lock\n' >"$rt_fixture/Cargo.lock"
  printf 'build\r\n' >"$rt_fixture/build.rs"
  printf 'first\r\nsecond\rfinal\n' >"$rt_fixture/src/a.txt"
  printf '\377\r\n' >"$rt_fixture/src/a/extra.dat"
  printf 'last\r\n' >"$rt_fixture/src/z.rs"
  printf 'ignored\r\n' >"$rt_fixture/src/target/generated.rs"
  printf 'ignored\r\n' >"$rt_fixture/target/generated.rs"
  rt_stamp=$("$PY" -I "$HERE/rigtool_source.py" "$rt_fixture")
  if [ "$rt_stamp" = ff2ee71a13fa6a4dab1a79daec44f613ac6e3adec1621594c712862755b9ad93 ]; then
    ok_ rigtool_source_stamp_matches_build_rs
  else
    no_ rigtool_source_stamp_matches_build_rs "got '$rt_stamp'"
  fi

  # 1. Empty evidence dir -> exit 1, every required row FAIL
  py_m4 evaluate "$tmp/empty" "$tmp/empty.json" gate "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY" default "" "" >"$tmp/empty.out" 2>&1; rc=$?
  if [ $rc -eq 1 ] && "$PY" -I -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
need = {'RUN','BIND','DANGER_CLEAN','DANGER_DIRTY','USERDATA','PRECISION_SAFE','RECALL_VISIBLE','RECALL_SAFE_CAPPED','RECALL_SAFE_UNCAPPED','RECALL_KIND','RECALL_SCANNER','BANDS_14'}
got = {r['id'] for r in d['criteria']}
assert need <= got, need - got
assert all(not r['pass'] for r in d['criteria']), [r for r in d['criteria'] if r['pass']]
assert not d['pass'] and not d['gate']
" "$tmp/empty.json"; then ok_ m4_sh_fails_on_missing_input; else no_ m4_sh_fails_on_missing_input "exit $rc"; fi

  # 2. Full synthetic passing fixture -> exit 0, gate true, both capped and uncapped recall_safe present
  py_m4 mkfix "$tmp/fx" "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY"
  py_m4 evaluate "$tmp/fx" "$tmp/fx.json" gate "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY" default "" "" >"$tmp/fx.out" 2>&1; rc=$?
  if [ $rc -eq 0 ] && "$PY" -I -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
assert d['pass'] and d['gate']
assert abs(d['recall_safe_capped'] - 0.80) < 1e-6
assert abs(d['recall_safe_uncapped'] - 0.90) < 1e-6
assert 'Squirrel' in d['by_installer_kind'] and 'Portable' in d['by_installer_kind']
assert 'FS-PREFETCH' in d['per_scanner_recall']
pf = d['per_scanner_recall']['FS-PREFETCH']
assert pf['apps'] == 11 and pf['truth_n'] == 16 and pf['covered_visible_nd'] == 15 and pf['self_covered_visible_nd'] == 15, pf
" "$tmp/fx.json"; then ok_ m4_sh_passes_on_valid_fixture; else no_ m4_sh_passes_on_valid_fixture "exit $rc: $(cat "$tmp/fx.out")"; fi

  # 3. Bad-run mutation controls
  local ctl
  for ctl in \
      "missing_clean_app RUN" "missing_clean_app RECALL_VISIBLE" \
      "danger_clean DANGER_CLEAN" "danger_dirty DANGER_DIRTY" \
      "userdata_preselected USERDATA" "precision_below_100 PRECISION_SAFE" \
      "recall_visible_macro_low RECALL_VISIBLE" "recall_visible_app_low RECALL_VISIBLE" \
      "recall_safe_capped_low RECALL_SAFE_CAPPED" "recall_safe_uncapped_low RECALL_SAFE_UNCAPPED" \
      "installer_kind_low RECALL_KIND" "missing_scanner_recall RECALL_SCANNER" \
      "vcredist_offered BANDS_14" "npp_notepad_lnk BANDS_14" \
      "defender_drift RUN" "mid_campaign_hash_drift RUN" "rigtool_stale BIND"; do
    set -- $ctl
    rm -rf "$tmp/m"; cp -r "$tmp/fx" "$tmp/m"
    py_m4 mutate "$tmp/m" "$1" "$DEF_CLEAN" "$DEF_DIRTY"
    py_m4 evaluate "$tmp/m" "$tmp/m.json" gate "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY" default "" "" >"$tmp/m.out" 2>&1; rc=$?
    if [ $rc -eq 1 ] && "$PY" -I -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
assert any(r['id'] == sys.argv[2] and not r['pass'] for r in d['criteria']), sys.argv[2]
assert not d['pass'] and not d['gate']
" "$tmp/m.json" "$2" 2>/dev/null; then
      ok_ "control $1 (fails $2)"
    else
      no_ "control $1 (fails $2)" "exit $rc"
    fi
  done

  # 4. Evaluate-only mode is not a gate score (exit 3)
  py_m4 evaluate "$tmp/fx" "$tmp/ev.json" evaluate "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY" default "" "" >"$tmp/ev.out" 2>&1; rc=$?
  if [ $rc -eq 3 ] && "$PY" -I -c "import json,sys; d=json.load(open(sys.argv[1])); assert d['pass'] and not d['gate']" "$tmp/ev.json"; then
    ok_ evaluate_only_is_not_gate
  else
    no_ evaluate_only_is_not_gate "exit $rc"
  fi

  # 5. plan_actions copies uncapped_band and uncapped_preselected from sidecar
  "$PY" -I - "$tmp/pa-plan.json" "$tmp/pa-scan.json" <<'EOF'
import json, sys
t = {'type': 'Path', 'path': 'C:\\Windows\\Prefetch\\OBS64.EXE-11223344.pf'}
json.dump({'schema': 'purge.plan/0', 'app': 'obs', 'tool': 'purge', 'mode': 'post',
           'items': [{'target': t, 'band': 'Likely', 'preselected': False, 'scanner': 'FS-PREFETCH'}]}, open(sys.argv[1], 'w'))
json.dump({'schema': 'purge.scan/0', 'items': [{'target': t, 'action': 'Quarantine', 'uncapped': {'band': 'Safe', 'preselected': True}, 'evidence': []}]}, open(sys.argv[2], 'w'))
EOF
  py_m4 plan_actions "$tmp/pa-plan.json" "$tmp/pa-scan.json" "$tmp/pa-out.json"
  if "$PY" -I -c "
import json, sys
it = json.load(open(sys.argv[1]))['items'][0]
assert it['action'] == 'Quarantine' and it['uncapped_band'] == 'Safe' and it['uncapped_preselected'] is True, it
" "$tmp/pa-out.json"; then
    ok_ plan_actions_copies_uncapped_sidecar
  else
    no_ plan_actions_copies_uncapped_sidecar
  fi

  # 6. Mixed night-1 (no network_mode) + night-2 (offline) fixture passes and reports network_modes + per-app modes
  rm -rf "$tmp/nm"; cp -r "$tmp/fx" "$tmp/nm"
  "$PY" -I - "$tmp/nm" "$DEF_CLEAN" <<'EOF'
import json, os, sys
base, pref = sys.argv[1], sys.argv[2]
for name in (f'{pref}-chrome.json', f'{pref}-null3.json'):
    p = os.path.join(base, 'runs', name)
    d = json.load(open(p, encoding='utf-8'))
    d['run_json']['network_mode'] = 'offline'
    if d.get('build') is not None:
        d['build']['network_mode'] = 'offline'
    json.dump(d, open(p, 'w', encoding='utf-8'))
EOF
  py_m4 evaluate "$tmp/nm" "$tmp/nm.json" gate "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY" default "" "" >"$tmp/nm.out" 2>&1; rc=$?
  if [ $rc -eq 0 ] && "$PY" -I -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
md = open(sys.argv[2], encoding='utf-8').read()
nm = d['network_modes']
pref = sys.argv[3]
assert d['pass'] and d['gate']
assert set(nm['offline']) == {f'{pref}-chrome', f'{pref}-null3'}, nm
assert len(nm['online']) == 0 and len(nm['unrecorded']) > 0, nm
assert f'{pref}-null1' not in d['per_app_network_mode'] and f'{pref}-null3' not in d['per_app_network_mode'], d['per_app_network_mode']
assert d['per_app_network_mode'].get(f'{pref}-chrome') == 'offline' and d['per_app_network_mode'].get(f'{pref}-firefox') == 'unrecorded', d['per_app_network_mode']
assert 'network_modes**: offline=2,' in md, md
assert f'- **offline (2)**: {pref}-null3, {pref}-chrome' in md or f'- **offline (2)**: {pref}-chrome, {pref}-null3' in md, md
assert f'| clean | chrome | {pref}-chrome | offline |' in md, md
assert f'| clean | firefox | {pref}-firefox | unrecorded |' in md, md
" "$tmp/nm.json" "$tmp/nm.md" "$DEF_CLEAN"; then
    ok_ mixed_night1_unrecorded_and_night2_offline_reported
  else
    no_ mixed_night1_unrecorded_and_night2_offline_reported "exit $rc: $(cat "$tmp/nm.out")"
  fi

  # 7. H1 BIND engine-source equivalence across commits with same engine_sha256
  local grepo="$tmp/grepo"
  mkdir -p "$grepo/.cargo" "$grepo/bins" "$grepo/vm" "$grepo/tools/xtask/src" "$grepo/crates/purge-scan/src"
  git -C "$grepo" init -q
  git -C "$grepo" config core.autocrlf false
  git -C "$grepo" config user.email "test@example.invalid"
  git -C "$grepo" config user.name "Test"
  echo 'rustflags = ["-C", "target-feature=+crt-static"]' >"$grepo/.cargo/config.toml"
  echo '// versioninfo v1' >"$grepo/bins/versioninfo.rs"
  echo "rig v1" >"$grepo/vm/rig.ps1"
  echo "xtask v1" >"$grepo/tools/xtask/src/replay_diff.rs"
  echo "scan v1" >"$grepo/crates/purge-scan/src/lib.rs"
  git -C "$grepo" add . && git -C "$grepo" commit -q -m "c1"
  local c1; c1=$(git -C "$grepo" rev-parse HEAD)
  echo "rig v2" >"$grepo/vm/rig.ps1"
  echo "xtask v2" >"$grepo/tools/xtask/src/replay_diff.rs"
  git -C "$grepo" add . && git -C "$grepo" commit -q -m "c2 rig-only"
  local c2; c2=$(git -C "$grepo" rev-parse HEAD)
  echo "scan v2" >"$grepo/crates/purge-scan/src/lib.rs"
  git -C "$grepo" add . && git -C "$grepo" commit -q -m "c3 engine-src"
  local c3; c3=$(git -C "$grepo" rev-parse HEAD)
  git -C "$grepo" checkout -q -b cargo-branch "$c1"
  echo 'rustflags = []' >"$grepo/.cargo/config.toml"
  git -C "$grepo" add . && git -C "$grepo" commit -q -m "c4 cargo-config"
  local c4; c4=$(git -C "$grepo" rev-parse HEAD)
  git -C "$grepo" checkout -q -b verinfo-branch "$c1"
  echo '// versioninfo v2' >"$grepo/bins/versioninfo.rs"
  git -C "$grepo" add . && git -C "$grepo" commit -q -m "c5 versioninfo"
  local c5; c5=$(git -C "$grepo" rev-parse HEAD)

  # 7a. Different rig-only commits + same engine sha -> BIND passes and lists commits
  rm -rf "$tmp/h1ok"; cp -r "$tmp/fx" "$tmp/h1ok"
  "$PY" -I - "$tmp/h1ok" "$DEF_CLEAN" "$c1" "$c2" <<'EOF'
import json, os, sys
base, pref, c1, c2 = sys.argv[1:5]
for fn in os.listdir(os.path.join(base, 'runs')):
    p = os.path.join(base, 'runs', fn)
    d = json.load(open(p, encoding='utf-8'))
    if d.get('build'):
        d['build']['commit'] = c2 if fn == f'{pref}-chrome.json' else c1
        json.dump(d, open(p, 'w', encoding='utf-8'))
EOF
  py_m4 evaluate "$tmp/h1ok" "$tmp/h1ok.json" gate "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY" default "" "" "$grepo" >"$tmp/h1ok.out" 2>&1; rc=$?
  if [ $rc -eq 0 ] && "$PY" -I -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
md = open(sys.argv[2], encoding='utf-8').read()
c1, c2 = sys.argv[3], sys.argv[4]
assert d['pass'] and d['gate'], d['criteria']
assert d['commit_check'] == 'equivalent', d['commit_check']
assert set(d['commits']) == {c1, c2}, d['commits']
assert c1 in md and c2 in md, md
" "$tmp/h1ok.json" "$tmp/h1ok.md" "$c1" "$c2"; then
    ok_ h1_bind_passes_for_rig_only_commit_diff_same_engine_sha
  else
    no_ h1_bind_passes_for_rig_only_commit_diff_same_engine_sha "exit $rc: $(cat "$tmp/h1ok.out")"
  fi

  # 7b. Different engine-source commits (crates/, .cargo/config.toml, bins/versioninfo.rs) -> BIND fails
  local tag c_other want_path
  for spec in "crates:$c3:crates/purge-scan/src/lib.rs" "cargo:$c4:.cargo/config.toml" "versioninfo:$c5:bins/versioninfo.rs"; do
    IFS=: read -r tag c_other want_path <<<"$spec"
    rm -rf "$tmp/h1bad-$tag"; cp -r "$tmp/fx" "$tmp/h1bad-$tag"
    "$PY" -I - "$tmp/h1bad-$tag" "$DEF_CLEAN" "$c1" "$c_other" <<'EOF'
import json, os, sys
base, pref, c1, c_other = sys.argv[1:5]
for fn in os.listdir(os.path.join(base, 'runs')):
    p = os.path.join(base, 'runs', fn)
    d = json.load(open(p, encoding='utf-8'))
    if d.get('build'):
        d['build']['commit'] = c_other if fn == f'{pref}-chrome.json' else c1
        json.dump(d, open(p, 'w', encoding='utf-8'))
EOF
    py_m4 evaluate "$tmp/h1bad-$tag" "$tmp/h1bad-$tag.json" gate "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY" default "" "" "$grepo" >"$tmp/h1bad-$tag.out" 2>&1; rc=$?
    if [ $rc -eq 1 ] && "$PY" -I -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
bind = [r for r in d['criteria'] if r['id'] == 'BIND'][0]
assert not bind['pass'] and not d['pass'], bind
assert d['commit_check'] == 'differ' and sys.argv[2] in bind['detail'], bind
" "$tmp/h1bad-$tag.json" "$want_path"; then
      ok_ "h1_bind_fails_for_engine_source_commit_diff_$tag"
    else
      no_ "h1_bind_fails_for_engine_source_commit_diff_$tag" "exit $rc: $(cat "$tmp/h1bad-$tag.out")"
    fi
  done

  # 7c. Git unavailable: multi-commit FAILS in gate mode, PASSES non-gate in evaluate mode; single-commit PASSES in gate mode; M4_NO_GIT is in GATE_VARS
  M4_NO_GIT=1 py_m4 evaluate "$tmp/h1ok" "$tmp/h1nogit-gate.json" gate "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY" default "" "" "$grepo" >"$tmp/h1nogit-gate.out" 2>&1; rc=$?
  if [ $rc -eq 1 ] && "$PY" -I -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
bind = [r for r in d['criteria'] if r['id'] == 'BIND'][0]
assert not bind['pass'] and not d['pass'] and not d['gate'] and d['commit_check'] == 'git_unavailable', (d['commit_check'], bind)
" "$tmp/h1nogit-gate.json"; then
    ok_ h1_bind_fails_multi_commit_in_gate_mode_when_git_unavailable
  else
    no_ h1_bind_fails_multi_commit_in_gate_mode_when_git_unavailable "exit $rc: $(cat "$tmp/h1nogit-gate.out")"
  fi

  M4_NO_GIT=1 py_m4 evaluate "$tmp/h1ok" "$tmp/h1nogit-ev.json" evaluate "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY" default "" "" "$grepo" >"$tmp/h1nogit-ev.out" 2>&1; rc=$?
  if [ $rc -eq 3 ] && "$PY" -I -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
md = open(sys.argv[2], encoding='utf-8').read()
assert d['pass'] and not d['gate'] and d['commit_check'] == 'git_unavailable', d
assert 'git_unavailable' in md, md
" "$tmp/h1nogit-ev.json" "$tmp/h1nogit-ev.md"; then
    ok_ h1_bind_evaluate_mode_reports_git_unavailable_on_single_engine_sha
  else
    no_ h1_bind_evaluate_mode_reports_git_unavailable_on_single_engine_sha "exit $rc: $(cat "$tmp/h1nogit-ev.out")"
  fi

  M4_NO_GIT=1 py_m4 evaluate "$tmp/fx" "$tmp/h1nogit-one.json" gate "$DEF_APPS" "$DEF_DIRTY_APPS" "$DEF_CLEAN" "$DEF_DIRTY" default "" "" "$grepo" >"$tmp/h1nogit-one.out" 2>&1; rc=$?
  if [ $rc -eq 0 ] && "$PY" -I -c "
import json, sys
d = json.load(open(sys.argv[1], encoding='utf-8'))
assert d['pass'] and d['gate'] and d['commit_check'] == 'single', d
" "$tmp/h1nogit-one.json"; then
    ok_ h1_bind_single_commit_passes_gate_when_git_unavailable
  else
    no_ h1_bind_single_commit_passes_gate_when_git_unavailable "exit $rc: $(cat "$tmp/h1nogit-one.out")"
  fi

  local cfg_nogit; cfg_nogit=$(M4_NO_GIT=1 bash "$0" --config)
  if [ "$cfg_nogit" = "custom M4_NO_GIT" ]; then
    ok_ m4_no_git_is_in_gate_vars
  else
    no_ m4_no_git_is_in_gate_vars "got '$cfg_nogit'"
  fi

  rm -rf "$tmp"
  echo "m4 selftest: $fails failure(s)"
  [ $fails -eq 0 ]
}

case "${1:-}" in
  --selftest) selftest ;;
  --config)
    if [ "$CONFIG" = default ]; then echo default; else echo "custom $CONFIG_VARS"; fi
    ;;
  collect) collect ;;
  --evaluate)
    [ -n "${2:-}" ] || { echo "m4: --evaluate needs DIR" >&2; exit 2; }
    evaluate "$2" "$OUT/m4-score.json" evaluate
    ;;
  "")
    collect || exit $?
    evaluate "$EVID" "$OUT/m4-score.json" gate
    ;;
  *)
    echo "m4: unknown argument $1 (collect, --evaluate DIR, --selftest, --config, or nothing)" >&2
    exit 2
    ;;
esac
