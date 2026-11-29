#!/usr/bin/env bash
# Build on the laptop, run on the PC (user rule 2026-11-28: Rust builds go to the laptop; the app runs here).
#
#   tools/laptop/lt.sh <worktree> <cargo args...>         sync the worktree, run cargo there
#   tools/laptop/lt.sh <worktree> --fetch <exe>...        copy release exes back to E:\purge-target\lt\<name>\
#   tools/laptop/lt.sh <worktree> --clean                 delete the worktree's source copy and target dir there
#
# <worktree> is a checkout on this PC (the main checkout or E:\purge-ui-wt\<name>). Its tracked and untracked,
# non-ignored files are sent to the laptop as a tar with their mtimes, into a fresh E:\purge-lt\src\<name>, so
# deleted files don't linger and cargo stays incremental (same path, same mtimes). Each worktree has its OWN
# target dir (a shared one let parallel worktrees leak into each other's builds): E:\ or C:\purge-lt\t\<name>,
# on whichever drive had more room when it was made (tools/laptop/lt-target.ps1). Run --clean when a worktree is
# done; the laptop has little disk. Cargo's exit code is passed through. The ssh session there is elevated, so a
# test that needs an unelevated process fails there (undo_tests::no_privilege_or_impersonation_outlives_a_request),
# and so do four purge-exec ACL tests, because admin rights get past the denials they set up
# (act_fs::tests::{a_recorded_owner_the_token_cannot_assign_falls_back_to_the_default_owner,
# a_recreated_directory_has_its_recorded_times_attributes_and_whole_descriptor,
# nested_delete_child_then_empty_parent_and_undo_parent_first}, gate::tests::a_directory_whose_delete_is_denied_is_locked_not_failed).
# Run purge-exec unelevated (CI) to judge it. Checked 2026-11-29 at ecef4a7: the lib test exe built here (--no-run),
# copied to the PC and run unelevated passes all four (507 of 508; the one other failure reads the crate's source
# from the laptop path, fault::tests::every_literal_point_in_the_crate_is_declared, and is an artefact of moving the exe).
#   tools/laptop/lt.sh . build --release -p purge-ui
#   tools/laptop/lt.sh E:/purge-ui-wt/m4 test --release -p purge-scan
#   tools/laptop/lt.sh E:/purge-ui-wt/m4 --fetch Purge.exe purge-engine.exe purge-broker.exe
set -euo pipefail
HOST=${PURGE_LAPTOP:-192.168.1.161}
HERE=$(cd "$(dirname "$0")" && pwd)
[ $# -ge 2 ] || { sed -n 2,19p "$0"; exit 2; }
WT=$(cd "$1" && pwd); shift
NAME=$(basename "$WT"); [ "$WT" = "$(cd /c/Users/kaank/Desktop/uninstall/purge && pwd)" ] && NAME=main
SRC="E:\\purge-lt\\src\\$NAME"

scp -q "$HERE/lt-target.ps1" "$HOST:E:/purge-lt/lt-target.ps1" 2>/dev/null || {
  ssh -o BatchMode=yes "$HOST" "powershell -NoProfile -Command \"New-Item -ItemType Directory -Force E:\\purge-lt | Out-Null\""
  scp -q "$HERE/lt-target.ps1" "$HOST:E:/purge-lt/lt-target.ps1"; }
target() { ssh -o BatchMode=yes "$HOST" "powershell -NoProfile -ExecutionPolicy Bypass -File E:\\purge-lt\\lt-target.ps1 -Name $NAME $*" | tr -d '\r'; }

if [ "$1" = "--clean" ]; then target -Clean; exit 0; fi
TGT=$(target); [ -n "$TGT" ] || { echo "lt.sh: no target dir from the laptop" >&2; exit 3; }

if [ "$1" = "--fetch" ]; then
  shift; OUT="/e/purge-target/lt/$NAME"; mkdir -p "$OUT"
  for f in "$@"; do scp -q "$HOST:$(printf '%s' "$TGT" | tr '\\' /)/release/$f" "$OUT/$f"; echo "fetched $OUT/$f"; done
  exit 0
fi

# Sync: fresh source dir, files from git (tracked + untracked, not ignored), mtimes kept.
ssh -o BatchMode=yes "$HOST" "powershell -NoProfile -Command \"if (Test-Path '$SRC') { Remove-Item '$SRC' -Recurse -Force }; New-Item -ItemType Directory -Force '$SRC' | Out-Null\""
(cd "$WT" && git ls-files -co --exclude-standard -z | tar --null -T - -cf -) | ssh -o BatchMode=yes "$HOST" "tar -xf - -C $SRC"

# Build: rustup's cargo (not on the ssh PATH), rust-toolchain.toml picks 1.99.1.
ARGS=$(printf ' %q' "$@")
ssh -o BatchMode=yes "$HOST" "powershell -NoProfile -Command \"\$env:Path = \\\"\$env:USERPROFILE\\.cargo\\bin;\$env:Path\\\"; \$env:CARGO_TARGET_DIR = '$TGT'; \$env:CARGO_HOME = 'E:\\cargo-home'; Set-Location '$SRC'; & cargo$ARGS 2>&1 | ForEach-Object { \\\"\$_\\\" }; exit \$LASTEXITCODE\""
