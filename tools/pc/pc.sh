#!/usr/bin/env bash
# Build on this PC while the laptop is out (user 2026-11-29: "run it here -j 8").
#
#   tools/pc/pc.sh <worktree> <cargo args...>     run cargo in the worktree, two Purge cargos at a time, -j 8 each
#   tools/pc/pc.sh <worktree> --fetch <exe>...    copy release exes to E:\purge-target\lt\<name>\ (same place lt.sh used)
#   tools/pc/pc.sh <worktree> --clean             delete the worktree's target dir
#
# Same calling shape as tools/laptop/lt.sh, so a job can swap one for the other. Each worktree has its own
# target dir, C:\purge-pc\t\<name>. Lock directories (C:\purge-pc\lock, lock.2) let two jobs build at once and make the rest wait,
# because the PC also carries other projects' builds. Runs unelevated (Claude Code's own session), so the tests
# that failed over the laptop's elevated ssh (no_privilege_or_impersonation_outlives_a_request, the four
# purge-exec ACL tests) are expected to pass here.
set -euo pipefail
[ $# -ge 2 ] || { sed -n 2,11p "$0"; exit 2; }
WT=$(cd "$1" && pwd); shift
NAME=$(basename "$WT"); [ "$WT" = "$(cd /c/Users/kaank/Desktop/uninstall/purge && pwd)" ] && NAME=main
TGT="/c/purge-pc/t/$NAME"; LOCK=/c/purge-pc/lock
mkdir -p /c/purge-pc/t

if [ "$1" = "--clean" ]; then rm -rf "$TGT"; echo "removed $TGT"; exit 0; fi
if [ "$1" = "--fetch" ]; then
  shift; OUT="/e/purge-target/lt/$NAME"; mkdir -p "$OUT"
  for f in "$@"; do cp "$TGT/release/$f" "$OUT/$f"; echo "fetched $OUT/$f"; done
  exit 0
fi

# Two Purge cargos at a time (user 2026-12-02: "2"; it was one): each takes a free slot, a lock
# directory. The first slot keeps the old name, so jobs started before the change still count. A
# lock older than 3 hours is taken as stale (its holder died).
SLOTS="$LOCK $LOCK.2"
HELD=
while [ -z "$HELD" ]; do
  for L in $SLOTS; do
    if mkdir "$L" 2>/dev/null; then HELD="$L"; break; fi
    if [ -n "$(find "$L" -maxdepth 0 -mmin +180 2>/dev/null)" ]; then rm -rf "$L"; fi
  done
  [ -n "$HELD" ] || sleep 10
done
trap 'rm -rf "$HELD"' EXIT
echo "$$ $NAME $*" > "$HELD/owner"

export CARGO_TARGET_DIR="$TGT"
cd "$WT"
# -j 8 goes right after the subcommand; `cargo xtask ...` (an alias) gets it via CARGO_BUILD_JOBS instead.
export CARGO_BUILD_JOBS=8
cargo "$@"
