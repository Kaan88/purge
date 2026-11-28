# Prints the laptop target dir for one worktree name (used by lt.sh): an existing one on either drive, else one
# on the drive with more free space. With -Clean it deletes that dir and the worktree's source copy instead.
param([Parameter(Mandatory)][string]$Name, [switch]$Clean)
$found = foreach ($d in 'E:', 'C:') { $p = "$d\purge-lt\t\$Name"; if (Test-Path $p) { $p } }
$tgt = if ($found) { @($found)[0] } else {
    $d = if ((Get-PSDrive C).Free -gt (Get-PSDrive E).Free) { 'C:' } else { 'E:' }
    "$d\purge-lt\t\$Name"
}
if ($Clean) {
    foreach ($p in @($found) + "E:\purge-lt\src\$Name") { if ($p -and (Test-Path $p)) { Remove-Item $p -Recurse -Force; "removed $p" } }
} else { $tgt }
