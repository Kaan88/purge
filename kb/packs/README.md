# kb/packs

One JSON file per app family (ENGINE_PLAN.md §5.9, docs/M4_PLAN.md §4.2 packages 3 and 12). The format, the
loader and the lint are `crates/purge-kb`; the matcher that applies a pack to a fingerprint is `X-KB` (package
M4-KB-MATCH, `crates/purge-scan/src/x_kb.rs`), which also wrote the first packs (see "The shipped packs").

## Shipping a pack

A pack is compiled into the engine, never read from disk at run time (invariants I6 and I10): add the file
here **and** a line to `crates/purge-kb/src/shipped.rs`, in file-name order. `cargo test -p purge-kb` fails
when the folder and that table disagree, and when any pack fails the lint. Run the lint by hand with

    purge-engine kb lint kb/packs/<file>.json --baselines kb/baselines

(exit code 0 when every file passes, 2 when one fails, conflicts with a baseline or footprint, or cannot be
read, one line per problem on stderr). Pass `--fp <fp.json>` (repeatable) to also check that no pack rule
matches another app's harvested footprint. `cargo xtask kb-lint` (also part of `cargo xtask ci`) runs the
baseline conflict check over every file in `kb/packs`.

## Format

Every field is known; any other field, at any level, fails the lint.

```json
{
  "id": "notepad-plus-plus",
  "version": 1,
  "title": "Notepad++",
  "match": [{ "program": "Notepad++", "arp_name": "Notepad++*", "publisher": ["Notepad++ Team"],
              "signer": [], "installer": ["Nsis"] }],
  "vendor_aliases": [],
  "leftovers": [{ "at": "%APPDATA%\Notepad++" }, { "at": "HKCU\Software\Notepad++" }],
  "parent_if_empty": [],
  "protect": [],
  "user_data": ["%APPDATA%\Notepad++\backup"],
  "file_assoc": [{ "progid_prefix": "Notepad++_file" }],
  "max_weight": 4
}
```

| Field | Kind | Meaning |
|---|---|---|
| `id` | | `[a-z0-9-]`, 2 to 48 characters; the why-line says "knowledge pack <id> v<n>" |
| `version` | | 1 or more, raised with every change |
| `title` | | the name the Settings card "Knowledge packs" shows |
| `match` | | the pack applies when any one rule holds. `program` is the name `kb.list` shows; `arp_name` is a `*` glob over the whole ARP display name, case-insensitive (at least 3 literal characters); `publisher`, `signer` and `installer` (`Msi`, `Inno`, `Nsis`, `Burn`, `Unknown`) constrain it when given |
| `vendor_aliases` | raising | more spellings of the vendor, for the identity |
| `leftovers` | raising | locations the app leaves behind; `value` names one value of a key |
| `parent_if_empty` | raising | containers removed only if empty once the leftovers are gone |
| `file_assoc` | raising | the ProgID prefix of the app's file associations |
| `protect` | protective | locations blocked for a candidate of any scanner |
| `user_data` | protective | locations that hold the user's data: never preselected |
| `max_weight` | | the weight a rule contributes, 1 to 4 (the weight of `KnowledgeRule` evidence: a pack only suggests) |

A pack never ticks anything in M4 (I6): its rules are Tier B evidence, whatever the pack says.

## Templates

A location is a place token, then segments: `%LOCALAPPDATA%\Mozilla\updates\{install_hash}`.

- **Place tokens** (the one table, `purge_model::PlaceToken`, shared with M6's redacted view):
  `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`, `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`,
  `%COMMONPROGRAMFILES%`, `%USERPROFILE%`, `%PUBLIC%`, `HKCU\Software`, `HKCU\Software\Classes`,
  `HKLM\SOFTWARE`, `HKLM\SOFTWARE\WOW6432Node`, `HKLM\SOFTWARE\Classes`. Spelled exactly so. `%TEMP%` and the
  redaction markers are in the table but not for packs; anything else (`%WINDIR%`, a drive, `HKCR`, `HKU`) is
  refused.
- **Placeholders**, filled from the app's fingerprint, each only with a value of its shape: `{guid}` (a braced
  GUID), `{sid}`, `{ver}` (one to four numbers with dots), `{install_hash}` (16 hex digits). A literal braced
  GUID is literal text.
- **One wildcard** `*` at most (one or more characters inside one segment), not in the first segment below the
  token, and not beside a placeholder.
- No `.`/`..` segment, no trailing dot or space, no `:`, `/`, `<`, `>`, `"`, `|`, `?`, `%`, control
  characters or 8.3 short names; at most 12 segments and 260 characters.

## What the lint refuses

- A raising template (`leftovers`, `parent_if_empty`, `file_assoc`) that resolves into a deny rule of
  `purge-guard` (built-in or `kb/deny.json`), a secrets store (`fs.secrets`, `fs.dotfiles`), a place no app root
  may be (a user-content folder, a Package Cache), or a value container as a key. Wildcards and placeholders
  are tried with every name a deny rule spells, so a bare trailing `*` (which could match `steamapps`) never
  passes: name folders with a glob that has text (`Code*`) or put the `*` above a named leaf (`*\Cache`).
- A `leftovers` rule naming one of `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`, `.gitconfig`,
  `.git-credentials`, `.npmrc`, `.pypirc`, `.netrc`, at any depth, by name or by a glob with text.
- More than one wildcard, a wildcard at depth 1, a token outside the list, an unknown field.
- A bad id, version, title or name, an empty `match`, an `arp_name` or alias with fewer than 3 literal
  characters, `max_weight` outside 1 to 4, more than 64 rules in a list, a ProgID prefix that is an
  extension or a Windows namespace (`CLSID`, `Microsoft.`, …).

Protective rules are held to the form only, not to the deny list: they never make a row Safe or ticked. (A Weak
vendor-product folder row they mark as user data is shown Likely by the policy's product-data-folder rule, still
unticked.)

## What X-KB does with a pack

- A pack applies only when one `match` rule holds for the fingerprint: the ARP display name matches, and the
  publishers and signers given are among the vendor strings the harvest recorded (Publisher, signer CN,
  CompanyName); the fingerprint cannot show NSIS, so an `installer` list naming only `Nsis` never holds.
- `leftovers` and `parent_if_empty` add rows only where no other scanner has one; every such row is a Tier B
  suggestion, never Safe, never ticked.
- `user_data`: a row at, inside, or containing the place (while it exists) becomes unticked user data.
- `protect`: a row at or inside the place is Blocked ("Kept: knowledge pack <id> protects this location"); a
  row that contains it becomes unticked user data.
- `vendor_aliases` join the scan's identity, which validated scanners (FS-APPDATA, REG-SOFTWARE) match vendor
  folders and keys on with full evidence: an uncapped raising path. **Shipped packs may not use aliases** until
  alias-derived evidence is stamped as a suggestion (`crates/purge-scan/tests/kb/shipped.rs`).
- `signer` is compared with the same vendor strings as `publisher`, not with a signature: for now it is a
  synonym of `publisher` and gives no signer assurance, so **shipped packs may not use it** either.
- When another scanner has any row on a target the pack names, the pack's row is dropped, whatever its action:
  a pack quarantine row gives way to another scanner's delete-if-empty row there (errs safe).
- `file_assoc` and `{ver}` are not used in M4.

## The shipped packs

Written from the frozen truth data in this repository (`vm/truth/frozen`, `vm/truth/labels`) and the plan's own
examples (docs/M4_PLAN.md F6); nothing from Winapp2 or BleachBit.

| Pack | Rule | Source |
|---|---|---|
| `mozilla-firefox` | leftover `%PROGRAMDATA%\Mozilla-1de4eec8-…\updates\{install_hash}`, its two parents delete-if-empty | `vm/truth/frozen/firefox` (`ProgramData\Mozilla-<guid>` is a leftover; `updates\308046B0AF4A39CB` inside it) |
| | user data `%APPDATA%\Mozilla\Firefox\Profiles`, `profiles.ini`, `installs.ini` (v2: kept by default, removable with the profiles; v1 protected the two files, which left them naming deleted profiles when the user ticked the profiles) | `vm/truth/labels/firefox.json` (the profile store is user data); F6 |
| `vscode`, `vscode-insiders` | user data `%APPDATA%\Code\User`, `Backups`, `%USERPROFILE%\.vscode` (the Insiders build: its own folders) | `vm/truth/labels/vscode.json` (`Roaming\Code`: settings, hot-exit backups; `~\.vscode`: extensions); F6 |
| `notepad-plus-plus` | user data `%APPDATA%\Notepad++\backup` | `vm/truth/labels/npp.json` (`backup\` holds unsaved documents); F6 |
| `git` | user data `~\.bash_history`, `.minttyrc`, `.lesshst`, `.viminfo` | `vm/truth/labels/git.json` (Git Bash and mintty dotfiles are user data) |

## Sources

Packs are written from the frozen truth data in this repository and the licence-clean sources of §5.9
(winget-pkgs, Scoop Main, the chocolatey-community packages, BCU deny data). Winapp2 and BleachBit are
reference reading only.
