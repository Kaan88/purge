$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$path = Join-Path $PSScriptRoot 'run-hidden.ps1'
$runner = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }

# Exercise the runner's actual parameter defaults without starting a desktop or process.
$parameters = [scriptblock]::Create($runner.ParamBlock.Extent.Text + "`n`$TimeoutSec")
if ((& $parameters -Exe 'unused.exe' -ArgList '--sample --script --size 1080x700') -ne 1740) {
    throw 'The hidden walk should allow 1740 seconds.'
}
if ((& $parameters -Exe 'unused.exe' -ArgList '--sample --seconds 1') -ne 900) {
    throw 'The non-walk default should allow 900 seconds.'
}
if ((& $parameters -Exe 'unused.exe' -ArgList '--script' -TimeoutSec 18) -ne 18) {
    throw 'An explicit timeout should override the walk default.'
}
