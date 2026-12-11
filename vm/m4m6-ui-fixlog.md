# Package A + P0 Fix Log (`vm/m4m6-ui`)

One line per finding addressed: finding id | changed file:line | product proof file:line.

- **F02-provider** (glm54 New#2): `vm/guest/ui-run-provider.ps1:31-35` restored default Ollama reply to `{opinions,places,warnings,answer}` and removed `__SCAN_ID__` substitution | `crates/purge-assist/src/check.rs:247-261`, `crates/purge-assist/src/prompt.rs:248-254`
- **F20-argline** (glm54 R1#14): `vm/rig-task.ps1:9-14, 21-25, 59-104, 173, 212-215` added `-DriverArgLine`/`-ScorerArgLine` with `Split-RigArgLine` + `Resolve-RigArgList` so `powershell.exe -File vm\rig-task.ps1` binds `-`-prefixed driver/scorer args cleanly | Windows PowerShell 5.1 `-File` parameter binding (tested with `powershell.exe -NoProfile -File`), `vm/rig-post-recover-task.ps1:35-38`
- **F20-cmd-quoting** (glm54 R1#23): `vm/rig-task.ps1:51-57, 106-109, 182-184, 208-210, 275-282` rejects `[\r\n"%&|<>^!]` and trailing `\`, quotes `[\s();,=]`, requires drive-rooted `^[A-Za-z]:\\` `EvidenceRoot`, and cleans up `$launcher` if `Register-ScheduledTask` throws | `vm/rig-post-recover-task.ps1:9-10, 40-44`
