# Shared by the clean-install gate and the release-upgrade rig.
function Get-RigInnoSilentArguments([string]$Log) {
    "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=`"$Log`""
}
