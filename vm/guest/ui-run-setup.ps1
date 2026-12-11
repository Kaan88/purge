param(
    [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Sha256,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedBaseSha,
    [switch]$VerifyBase, [switch]$Upgrade
)
$ErrorActionPreference = 'Stop'
. C:\cr\guest\riglib.ps1
. C:\cr\guest\inno-setup.ps1
$out = 'C:\cr\out\ui-run'
$null = New-Item -ItemType Directory -Force $out
$log = Join-Path $out 'inno.log'
$setup = 'C:\cr\ui-run\setup.exe'
$root = 'C:\Program Files\Purge'
$key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{7C1B9E64-2D58-4F1A-9B03-6E4C5A8D7F21}_is1'
$record = [ordered]@{ version = $Version; sha256 = $(if (-not $VerifyBase) { $Sha256 }); upgrade = [bool]$Upgrade; ok = $false }
try {
    $record.before = @(UninstallEntries | Where-Object { $_.name -eq 'Purge' -or $_.key -eq $key })
    if ($Upgrade -or $VerifyBase) {
        if ($record.before.Count -ne 1 -or $record.before[0].key -ne $key -or
            $record.before[0].version -ne '0.2.2' -or $record.before[0].loc.TrimEnd('\') -ne $root) {
            throw 'Expected one released 0.2.2 install in Program Files before upgrade'
        }
        $record.before_ui = (Get-FileHash -LiteralPath "$root\Purge.exe").Hash
        $record.expected_base_ui = $ExpectedBaseSha
        if ($record.before_ui -ne $ExpectedBaseSha) { throw 'Installed 0.2.2 UI hash differs from snapshot-prep evidence' }
        if ($VerifyBase) {
            $record.ok = $true
            'UIRUN OK base'
            return
        }
    } elseif ($record.before.Count -ne 0) { throw 'Base already contains Purge' }
    if ((Get-FileHash -LiteralPath $setup).Hash -ne $Sha256) { throw 'Installer hash mismatch in guest' }
    $p = Start-Native $setup (Get-RigInnoSilentArguments $log)
    if (-not $p.WaitForExit(600000)) { throw 'Purge Setup exceeded ten minutes' }
    $record.exit = $p.ExitCode
    if ($p.ExitCode -ne 0) { throw "Purge Setup exited $($p.ExitCode)" }
    $record.after = @(UninstallEntries | Where-Object { $_.name -eq 'Purge' -or $_.key -eq $key })
    if ($record.after.Count -ne 1 -or $record.after[0].key -ne $key -or
        $record.after[0].version -ne $Version -or $record.after[0].loc.TrimEnd('\') -ne $root) {
        throw 'Expected one Purge Installed apps entry with the requested version and location'
    }
    $record.files = [ordered]@{}
    foreach ($name in 'Purge.exe', 'purge-engine.exe', 'purge-broker.exe', 'purge-mcp.exe') {
        $file = Get-Item -LiteralPath (Join-Path $root $name)
        $record.files[$name] = @{ path = $file.FullName; sha256 = (Get-FileHash -LiteralPath $file.FullName).Hash
                                  product_version = $file.VersionInfo.ProductVersion }
        if ($file.VersionInfo.ProductVersion.Trim() -ne $Version) { throw "Unexpected product version for $name" }
    }
    if ($Upgrade -and $record.before_ui -eq $record.files['Purge.exe'].sha256) { throw 'Installed UI binary was unchanged by upgrade' }
    $record.inno = Get-Content -LiteralPath $log | Select-String 'Setup version:' | Select-Object -First 1 -ExpandProperty Line
    # Every Purge 1.x setup is built with Inno Setup 6.7.x (install/inno/purge.iss; vm/RIG.md section 20), whatever
    # release it is: the provenance check is not tied to one version.
    $isRelease = ($Version -cmatch '^(\d+)\.(\d+)\.(\d+)$' -and [int]$Matches[1] -ge 1)
    if ($Upgrade -and $isRelease -and $record.inno -notmatch '\b6\.7\.[1-9]\d*\b') { throw "Expected Inno Setup 6.7.x (got: $($record.inno))" }
    $record.ok = $true
    'UIRUN OK setup'
} finally {
    $recordName = if ($VerifyBase) { 'base-check.json' } else { 'setup.json' }
    Write-JsonFile $record (Join-Path $out $recordName)
}
