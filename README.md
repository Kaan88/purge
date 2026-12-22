# Purge

Purge is a Windows uninstaller and leftover cleaner. For a standard uninstall, the program's own uninstaller runs first. Afterwards,
review leftovers before approving their move to quarantine. Put back restores items still in quarantine and
available backups; it does not reinstall the program or recover permanently deleted files. Permanent deletion
after quarantine or from Quarantine requires separate approval and cannot be undone.
Purge uses evidence of what the program registered before removal to identify its leftovers.

The engine plan is in `docs/ENGINE_PLAN.md`. The product UI runs from `bins/purge-ui`.

## Layout

| Path | What |
|---|---|
| `crates/` | Engine libraries (Rust): `purge-model` (shared types), `purge-win` (Win32; feature `write` for the executor only), `purge-source`, `purge-inventory`, `purge-identity`, `purge-harvest`, `purge-index`, `purge-scan`, `purge-guard`, `purge-policy`, `purge-plan`, `purge-exec`, `purge-kb`, `purge-rpc`. Each `lib.rs` states its job and milestone. |
| `bins/purge-engine` | The medium engine: `--stdio` server and CLI verbs (ENGINE_PLAN.md §3.4) |
| `bins/purge-broker` | The elevated broker: harvest, uninstall, scan, consent, execute and undo (M3) |
| `bins/purge-mcp` | AI-agent MCP server (M6). Never links the executor. |
| `tools/xtask` | `cargo xtask ui-strings \| check-deps \| ci` |
| `kb/` | Knowledge base: packs, clean-Windows baselines, vendor and shared-component data |
| `bins/purge-ui` | Product UI (Rust, built as `Purge.exe`) |
| `install/` | Deployment script and Inno Setup release installer |
| `vm/` | VM rig that measures real leftovers and scores plans; contract in `vm/RIG.md`. `vm/rigtool` and `vm/harness` are separate Cargo projects, outside the workspace. |
| `docs/` | `ENGINE_PLAN.md` (the plan), `PARITY.md` (feature parity), `COMPARISON.md`, `ENGINE_RESEARCH.md` |

## Build

Needs Rust 1.99.1 (pinned in `rust-toolchain.toml`) on x86_64 Windows. Binaries link the static CRT
(`.cargo/config.toml`).

```
cargo build --workspace
cargo run -p purge-engine -- --version
cargo xtask ci          # fmt, clippy -D warnings, debug and release tests, repository checks
```

The gate's release tests leave out the slow link-time settings of the shipped programs (`CI_RELEASE` in
`tools/xtask/src/main.rs` says how to turn them on; do so for one run before a release). The gate leaves its own builds in
`target\release`, one of them the engine with the test executor: build the four programs again before an
installer run with `-SkipBuild` or a rig run.

`ui-strings` compares our string literals with a local copy of the reference product's English language
file, given by the `PURGE_UT_STRINGS` environment variable. That file is never committed or copied into
the repo. Without the variable the check is skipped.

Run `cargo xtask gen-dto` to update the JSON schemas in `crates/purge-rpc/schema`. The gate checks those
schemas against the Rust RPC types. See `install/README.md` for the release build and Inno installer.

## Hub

This app is installed and updated by Hub (`Kaan88/mdhub`). What a release, the installer and the exe
must do for that is in https://github.com/Kaan88/mdhub/blob/main/docs/COMPLIANCE.md. Before changing
the release workflow, the installer, the exe's version resource or `tools/write-hub-txt.ps1`, read it.

In this repository: the one version is `[workspace.package] version` in `Cargo.toml` (the exes'
version resources and the setup take it from there; `install/inno/check-version.ps1`
fails the build on a difference), the setup is `install/inno/purge.iss`, the release is
`.github/workflows/release.yml` (tag `v<version>`), and `tools/write-hub-txt.ps1` is a copy of Hub's
script: re-sync it, do not edit it. Purge has no updater of its own, so COMPLIANCE section 6 does not
apply.

**v0.1.0 and Hub.** The v0.1.0 `Purge.exe` reports a file version of 1.0.0.0, so Hub sees it as 1.0.0
and won't offer an update to that version. If you have v0.1.0, install the current Purge by hand.
Hub can offer later updates after that.

## Licence

Purge is licensed under the MIT License (`LICENSE`). Code ported from Bulk Crap Uninstaller stays under
the Apache License 2.0; its attribution is in `NOTICE` and `THIRD_PARTY.md`.
