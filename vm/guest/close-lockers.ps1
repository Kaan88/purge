[CmdletBinding()]
param([Parameter(Mandatory)] [string] $Case)

. (Join-Path $PSScriptRoot 'riglib.ps1')
$ErrorActionPreference = 'Stop'
$outRoot = Join-Path $PSScriptRoot 'out'
$out = Join-Path $outRoot $Case
$tools = 'C:\Program Files\PurgeCloseLockersRig'
$owned = 'C:\Program Files\PurgeCloseLockersCases'
$userCases = Join-Path $env:LOCALAPPDATA 'PurgeCloseLockersCases'
$store = Join-Path $env:ProgramData 'Purge'
$installed = 'C:\Program Files\Purge'
$client = Join-Path $installed 'Purge.exe'
$broker = Join-Path $installed 'purge-broker.exe'
$fixture = Join-Path $tools 'PurgeCloseHolder.exe'
$policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
New-Item -ItemType Directory -Force $out | Out-Null

function Write-Record([string]$Name, $Value) {
    Write-JsonFile $Value (Join-Path $out "$Name.json") 28
}

function Read-Record([string]$Path) {
    Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
}

function Wait-Record([string]$Path, [int]$Seconds = 45, [string]$AbortPath = '') {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (Test-Path -LiteralPath $Path) {
            try { return (Read-Record $Path) } catch { }
        }
        if ($AbortPath -and (Test-Path -LiteralPath $AbortPath)) {
            throw "Client finished before writing $Path; see $AbortPath"
        }
        Start-Sleep -Milliseconds 100
    } while ($timer.Elapsed.TotalSeconds -lt $Seconds)
    throw "Timed out waiting for $Path"
}

function Invoke-Driver([string]$Command, [string]$Spec, [switch]$Async) {
    $p = Start-Process -FilePath $client -ArgumentList $Command, ('"{0}"' -f $Spec) -PassThru
    if ($Async) { return $p }
    if (-not $p.WaitForExit(35000)) {
        $p.Kill()
        throw "Consent driver timed out in $Command"
    }
    if ($p.ExitCode -ne 0) { throw "Consent driver $Command exited $($p.ExitCode)" }
}

function Write-Spec([string]$Path, $Value) { Write-JsonFile $Value $Path 20 }
function Test-Process([int]$Id) { [bool](Get-Process -Id $Id -ErrorAction SilentlyContinue) }
function Get-Sessions {
    @(Get-ChildItem -LiteralPath "$store\sessions" -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'journal.jsonl') } |
        Select-Object -ExpandProperty Name)
}

function Copy-Journal([string]$Session, [string]$Label) {
    if ($Session) { Copy-Item -LiteralPath "$store\sessions\$Session\journal.jsonl" -Destination (Join-Path $out "$Label.jsonl") }
}

function Start-Client($Steps, [string]$Label, $Variables = @{}) {
    $dir = Join-Path $out $Label
    New-Item -ItemType Directory $dir | Out-Null
    & icacls.exe $dir /grant '*S-1-5-32-545:(OI)(CI)(M)' | Out-Null
    if ($LASTEXITCODE) { throw 'Could not grant client evidence access' }
    $spec = Join-Path $dir 'spec.json'
    Write-Spec $spec @{
        broker = $broker
        args = '--pipe {pipe} --parent {pid} --parent-ctime {ctime} --consent taskdialog'
        out = $dir
        window = $true
        connect_wait_ms = 20000
        exit_wait_ms = 2500
        go_wait_ms = 90000
        steps = @($Steps)
        vars = $Variables
    }
    $taskName = 'PurgeCloseLockersClient'
    $null = LaunchMedium -Exe $client -Arguments ('client "{0}"' -f $spec) -TaskName $taskName -StartTimeoutSec 0
    $dir
}

function Stop-ClientTask {
    Unregister-ScheduledTask -TaskName 'PurgeCloseLockersClient' -Confirm:$false -ErrorAction SilentlyContinue
}

function Wait-Client([string]$Dir) {
    $result = Wait-Record (Join-Path $Dir 'client.json') 30
    Stop-ClientTask
    $result
}

function Start-Approval([string]$Dir, [scriptblock]$BeforePress, [int]$Button = 100) {
    $end = Join-Path $Dir 'client.json'
    $req = Wait-Record (Join-Path $Dir 'ready-1.json') 135 $end
    [IO.File]::WriteAllText((Join-Path $Dir 'go-1'), [datetime]::UtcNow.ToString('o'))
    $observe = Join-Path $Dir 'dialog.json'
    $observeProc = Start-Process -FilePath $client -ArgumentList 'observe', $req.broker_pid, ('"{0}"' -f $observe), 12000 -PassThru
    if (-not $observeProc.WaitForExit(15000)) { $observeProc.Kill(); throw 'Dialog observer timed out' }
    $dialog = Wait-Record $observe 3
    if (-not $dialog.found) { throw "Consent dialog missing for broker $($req.broker_pid)" }
    if ($BeforePress) { & $BeforePress }
    # The security prompt has an attention page with Next, then a page with the verification box and the
    # primary button. A background job answers each page in turn until the dialog is gone.
    $job = Start-Job -ArgumentList $client, $Dir, $req.broker_pid, $Button -ScriptBlock {
        param($Client, $Dir, $BrokerPid, $Button)
        for ($n = 1; $n -le 4; $n++) {
            $spec = Join-Path $Dir "press-spec-$n.json"
            $outFile = Join-Path $Dir "press-$n.json"
            [ordered]@{ out = $outFile; broker_pid = $BrokerPid; tick = ($Button -eq 100); button = $Button
                        arm_wait_ms = 1650; wait_ms = 12000 } | ConvertTo-Json | Set-Content -LiteralPath $spec
            $p = Start-Process -FilePath $Client -ArgumentList 'press', ('"{0}"' -f $spec) -PassThru
            if (-not $p.WaitForExit(40000)) { $p.Kill(); break }
            try { $r = Get-Content -LiteralPath $outFile -Raw | ConvertFrom-Json } catch { break }
            if (-not $r.found -or -not $r.dialog_alive_after -or $Button -ne 100) { break }
        }
    }
    $req
}

function Start-Plan([string]$Root, [string]$Select, [bool]$Close, [scriptblock]$BeforePress, [switch]$KillBroker,
                    [int]$Button = 100, [hashtable]$ScanParams = @{}, [string]$Program = '', [string]$KillTrace = '') {
    $before = @(Get-Sessions)
    if (-not $ScanParams.Count) { $ScanParams = @{ path = $Root } }
    $steps = @()
    if ($Program) { $steps += @{ op = 'prepare'; program = $Program } }
    $steps += @(
        @{ op = 'close_lockers_plan'; params = $ScanParams; select = $Select }
        @{ op = 'consent'; method = 'plan.execute'; params = @{ plan_id = '{plan}'; restore_point = 'off'; close_lockers = $Close } }
        @{ op = 'shutdown' }
    )
    $dir = Start-Client $steps 'execute'
    try {
        $request = Start-Approval $dir $BeforePress $Button
        $session = $null
        if ($KillBroker) {
            $watch = [Diagnostics.Stopwatch]::StartNew()
            do {
                $new = @(Get-Sessions | Where-Object { $_ -notin $before })
                if ($new.Count -eq 1) {
                    $session = $new[0]
                    $journal = Get-Content -LiteralPath "$store\sessions\$session\journal.jsonl" -Raw -ErrorAction SilentlyContinue
                    if ($KillTrace -and (Test-Path -LiteralPath $KillTrace) -and ((Get-Content -LiteralPath $KillTrace -Raw -ErrorAction SilentlyContinue) -match 'SERVICE_STOP_ENTER')) {
                        Stop-Process -Id $request.broker_pid -Force
                        Write-Record 'broker-killed' @{ session = $session; broker_pid = $request.broker_pid; elapsed_ms = $watch.ElapsedMilliseconds }
                        break
                    }
                }
                Start-Sleep -Milliseconds 30
            } while ($watch.Elapsed.TotalSeconds -lt 22)
            if (-not (Test-Path -LiteralPath (Join-Path $out 'broker-killed.json'))) { throw 'No live closure attempt observed for broker kill' }
        }
        $result = Wait-Record (Join-Path $dir 'consent-result-1.json') 110
        $null = Wait-Client $dir
        $session = $result.response.result.session
        if (-not $session) { $session = @(Get-Sessions | Where-Object { $_ -notin $before }) | Select-Object -First 1 }
        Copy-Journal $session 'execute-journal'
        if (-not $session -and $Button -eq 100) { throw "Execution did not create a session: $($result.kind)" }
        [pscustomobject]@{ Session = $session; Reply = $result; Plan = (Read-Record (Join-Path $dir 'plan.json')) }
    } finally { Stop-ClientTask }
}

function Invoke-Session([string]$Session, [string]$Label, [string]$Method = '') {
    $read = @(
        @{ op = 'call'; method = 'history.get'; params = @{ session = $Session }; save = 'history-before.json' }
        @{ op = 'call'; method = 'journal.pending'; params = @{}; save = 'pending-before.json' }
    )
    if ($Method) { $read += @{ op = 'consent'; method = $Method; params = @{ session = $Session } } }
    $dir = Start-Client ($read + @(@{ op = 'shutdown' })) $Label
    try {
        if ($Method) {
            $null = Start-Approval $dir
            $null = Wait-Record (Join-Path $dir 'consent-result-1.json') 110
        }
        $null = Wait-Client $dir
        Copy-Journal $Session "$Label-journal"
    } finally { Stop-ClientTask }
}

function New-Root([string]$Name, [switch]$Writable) {
    if ($Writable) { $parent = $userCases } else { $parent = $owned }
    [string]$root = Join-Path $parent $Name
    New-Item -ItemType Directory -Force $root | Out-Null
    Copy-Item -LiteralPath $fixture -Destination (Join-Path $root 'PurgeCloseHolder.exe')
    [IO.File]::WriteAllText((Join-Path $root 'rig-data.dat'), "Locked fixture $Name")
    return [string]$root
}

function Start-Holder([string]$Root, [string]$Mode, [string]$Label, [switch]$High, [string]$Image = '', [string]$Target = '') {
    if (-not $Image) { $Image = Join-Path $Root 'PurgeCloseHolder.exe' }
    if (-not $Target) { $Target = Join-Path $Root 'rig-data.dat' }
    $log = Join-Path $out "$Label.trace"
    New-Item -ItemType File $log | Out-Null
    & icacls.exe $log /grant '*S-1-5-32-545:(M)' | Out-Null
    $args = '{0} "{1}" "{2}"' -f $Mode, $Target, $log
    $task = "PurgeCloseHolder-$Label"
    if ($High) { $null = Start-Process -FilePath $Image -ArgumentList $args -PassThru }
    else { $null = LaunchMedium -Exe $Image -Arguments $args -TaskName $task -StartTimeoutSec 0 }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $line = Get-Content -LiteralPath $log -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($line -match 'pid=(\d+) session=(\d+) READY') {
            $id = [int]$Matches[1]; $session = [int]$Matches[2]
            $proc = Get-Process -Id $id
            $created = $proc.StartTime.ToUniversalTime().ToString('o')
            # A live handle here would keep the PID reserved after the process ends (PID-reuse cases).
            $proc.Dispose()
            return [pscustomobject]@{ pid = $id; session = $session; created = $created; label = $Label; image = $Image; target = $Target }
        }
        Start-Sleep -Milliseconds 100
    } while ($timer.Elapsed.TotalSeconds -lt 35)
    throw "Fixture $Label did not acquire $Target"
}

function Invoke-Sc([string[]]$Arguments) {
    $lines = & sc.exe @Arguments | Out-String
    if ($LASTEXITCODE) { throw "sc.exe $($Arguments -join ' ') exited ${LASTEXITCODE}: $lines" }
}

function New-RigService([string]$Name, [string]$Root, [string]$Spelling = 'quoted', [int]$Delay = 0,
                        [string]$Depends = '', [string]$Target = '', [string]$Image = '') {
    if (-not $Target) { $Target = Join-Path $Root 'rig-data.dat' }
    if (-not $Image) { $Image = Join-Path $Root 'PurgeCloseHolder.exe' }
    $display = if ($Spelling -eq 'quoted') { '"' + $Image + '"' } else { $Image }
    if ($Spelling -eq 'systemroot') { $display = $Image -replace '^C:\\Windows', '%SystemRoot%' }
    # Expanded spellings under Program Files: REG_EXPAND_SZ with %SystemDrive% or %ProgramFiles%, quoted or not.
    $expandKind = ''
    if ($Spelling -match '^(sysdrive|programfiles)-(quoted|unquoted)$') {
        $expandKind = $Matches[1]
        $quoteKind = $Matches[2]
        $var = if ($expandKind -eq 'sysdrive') { '%SystemDrive%\Program Files' } else { '%ProgramFiles%' }
        $bare = $Image -replace '^C:\\Program Files', $var.Replace('$', '$$')
        $display = if ($quoteKind -eq 'quoted') { '"' + $bare + '"' } else { $bare }
    }
    $log = Join-Path $out "$Name.trace"
    $command = '{0} service {1} "{2}" "{3}" {4}' -f $display, $Name, $Target, $log, $Delay
    $extra = @{}
    if ($Depends) { $extra.DependsOn = @($Depends) }
    $null = New-Service -Name $Name -BinaryPathName $command -DisplayName "Purge fixture $Name" -StartupType Manual @extra
    if ($Spelling -eq 'systemroot' -or $expandKind) {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
        Set-ItemProperty -LiteralPath $key -Name ImagePath -Value $command -Type ExpandString
    }
    $command
}

function Get-ServiceEvidence([string[]]$Names) {
    foreach ($name in $Names) {
        $s = Get-CimInstance Win32_Service -Filter "Name='$name'"
        $key = Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
        [pscustomobject]@{
            name = $name; pid = $s.ProcessId; state = $s.State; start_mode = $s.StartMode
            image_path = $key.GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames')
            image_kind = "$($key.GetValueKind('ImagePath'))"
        }
    }
}

function Save-ServiceEvidence([string]$Label, [string[]]$Names) {
    Write-Record $Label @(Get-ServiceEvidence $Names)
}

function Wait-ServiceStop([string]$Name, [int]$Seconds = 30) {
    (Get-Service -Name $Name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds($Seconds))
}

function Stop-RigHolders {
    Get-ScheduledTask -TaskName 'PurgeCloseHolder-*' -ErrorAction SilentlyContinue | ForEach-Object {
        Stop-ScheduledTask -InputObject $_ -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -InputObject $_ -Confirm:$false -ErrorAction SilentlyContinue
    }
    Get-Process -Name 'PurgeCloseHolder', 'PurgeCloseHolderAlt' -ErrorAction SilentlyContinue |
        Stop-Process -Force -ErrorAction SilentlyContinue
}

function Save-Boot([string]$Label, [string]$Source) {
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $pending = (Get-ItemProperty -LiteralPath $key -ErrorAction Stop).PendingFileRenameOperations
    $exists = Test-Path -LiteralPath $Source
    $hash = if ($exists) { (Get-FileHash -LiteralPath $Source).Hash }
    Write-Record $Label @{ source = $Source; exists = $exists; sha256 = $hash; pending = @($pending); boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o') }
}

function New-FileSelection([string]$Label, [switch]$Boot) {
    $root = 'C:\Program Files\PurgeCloseFileFixture'
    $programs = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs"
    if ($Boot) { $link = Join-Path $programs "PurgeCloseBoot\PurgeClose-boot-$Label.lnk" }
    else { $link = Join-Path $programs "PurgeClose-$Label.lnk" }
    if (-not (Test-Path -LiteralPath $link -PathType Leaf)) { throw "Fixture shortcut is missing: $link" }
    [pscustomobject]@{ Root = $root; File = $link; Program = 'HKLM|64|PurgeCloseFileFixture_is1' }
}

switch ($Case) {
    'setup' {
        New-Item -ItemType Directory -Force $tools, $owned, $userCases | Out-Null
        # Same layout as the M3 recovery rig: the rig client is built here and installed as Purge.exe by the
        # product's own install.ps1, so the broker's install and store checks see a protected install.
        $stage = Join-Path $PSScriptRoot 'stage'
        $clientDir = Join-Path $stage 'client'
        New-Item -ItemType Directory -Force $clientDir | Out-Null
        Expand-Archive -LiteralPath (Join-Path $PSScriptRoot 'kb.zip') -DestinationPath $stage -Force
        $fw = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319'
        $wpf = Join-Path $fw 'WPF'
        $csc = Join-Path $fw 'csc.exe'
        & $csc /nologo /target:winexe /platform:x64 /optimize "/out:$clientDir\Purge.exe" "/r:$wpf\UIAutomationClient.dll" "/r:$wpf\UIAutomationTypes.dll" `
            "/r:$wpf\WindowsBase.dll" /r:System.Web.Extensions.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll `
            (Join-Path $PSScriptRoot 'm3sec.cs') (Join-Path $PSScriptRoot 'm3rec.cs')
        if ($LASTEXITCODE) { throw 'Could not compile existing RPC/consent driver' }
        & $csc /nologo /target:winexe /platform:x64 /optimize "/out:$fixture" /r:System.ServiceProcess.dll /r:System.Windows.Forms.dll `
            (Join-Path $PSScriptRoot 'close-lockers-fixture.cs')
        if ($LASTEXITCODE) { throw 'Could not compile holder fixture' }
        & $csc /nologo /target:exe /platform:x64 /optimize "/out:$tools\pidspin.exe" (Join-Path $PSScriptRoot 'close-lockers-pidspin.cs')
        if ($LASTEXITCODE) { throw 'Could not compile PID-reuse driver' }
        $installLog = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'install.ps1') -SkipBuild `
            -Engine (Join-Path $PSScriptRoot 'purge-engine.exe') -Broker (Join-Path $PSScriptRoot 'purge-broker.exe') `
            -Kb (Join-Path $stage 'kb') -Ui (Join-Path $clientDir 'Purge.exe') 2>&1 | ForEach-Object { "$_" })
        $installExit = $LASTEXITCODE
        $installLog | Set-Content -LiteralPath (Join-Path $out 'install.log')
        $checkLog = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'install.ps1') -Check 2>&1 | ForEach-Object { "$_" })
        $checkExit = $LASTEXITCODE
        $checkLog | Set-Content -LiteralPath (Join-Path $out 'install-check.log')
        if ($installExit -or $checkExit) { throw "Purge install failed: install exit $installExit, check exit $checkExit" }
        $fileSetup = Join-Path $PSScriptRoot 'close-lockers-files.exe'
        if (Test-Path -LiteralPath $fileSetup) {
            $installerLog = Join-Path $out 'file-fixture-install.log'
            $run = Start-Process -FilePath $fileSetup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$installerLog" -PassThru -Wait
            if ($run.ExitCode -ne 0) { throw "File fixture installer exited $($run.ExitCode)" }
        }
        $bootDir = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\PurgeCloseBoot"
        if (Test-Path -LiteralPath $bootDir) {
            $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            # On this VM the Start Menu root carries an inherit-only grant of delete rights to the logged-on user, so every
            # shortcut under it is mutable by a medium process and can never take the boot-time move. Remove that grant
            # (the snapshot restore brings it back) so the shortcut's ancestry is administrator-only like a standard install.
            $startMenu = "$env:ProgramData\Microsoft\Windows\Start Menu"
            Write-Record 'startmenu-acl-before' @{ sddl = (Get-Acl -LiteralPath $startMenu).Sddl; programs = (Get-Acl -LiteralPath "$startMenu\Programs").Sddl }
            & icacls.exe $startMenu /remove:g "*$me" | Out-Null
            Write-Record 'boot-dir-acl' @{ dir = $bootDir; start_menu = (Get-Acl -LiteralPath $startMenu).Sddl; programs = (Get-Acl -LiteralPath "$startMenu\Programs").Sddl; sddl = (Get-Acl -LiteralPath $bootDir).Sddl; file_sddl = (Get-Acl -LiteralPath (Join-Path $bootDir 'PurgeClose-boot-cap.lnk')).Sddl }
        }
        $old = (Get-ItemProperty -LiteralPath $policy).ConsentPromptBehaviorAdmin
        Write-Record 'setup' @{ original_uac = $old; session = (Get-Process -Id $PID).SessionId; windows = (Get-CimInstance Win32_OperatingSystem).Version }
        # The VM's UAC launcher is unattended. Purge's own broker security prompt stays active.
        Set-ItemProperty -LiteralPath $policy -Name ConsentPromptBehaviorAdmin -Value 0
    }
    'apps' {
        $root = New-Root 'PCR-AppKinds' -Writable
        $holders = @(foreach ($mode in 'window', 'windowless', 'console', 'save', 'hung') { Start-Holder $root $mode $mode })
        Write-Record 'before' $holders
        $null = Start-Plan $root $root $true
        Write-Record 'after' @($holders | Select-Object *, @{ n = 'alive'; e = { Test-Process $_.pid } })
        Stop-RigHolders
    }
    'writable' {
        $root = New-Root 'PCR-Writable' -Writable
        $holders = @(Start-Holder $root 'window' 'medium'; Start-Holder $root 'window' 'elevated' -High)
        $other = 'PCRWritableOther'
        $null = New-RigService $other $root -Image $fixture
        Start-Service $other
        Save-ServiceEvidence 'other-session-before' @($other)
        Write-Record 'before' $holders
        $null = Start-Plan $root $root $true
        Write-Record 'after' @($holders | Select-Object *, @{ n = 'alive'; e = { Test-Process $_.pid } })
        Save-ServiceEvidence 'other-session-after' @($other)
        Stop-Service $other
        Stop-RigHolders
    }
    'services' {
        $root = New-Root 'PCR-Vendor'
        $names = 'PCRQuoted', 'PCRUnquoted', 'PCRSlow'
        $null = New-RigService $names[0] $root
        $null = New-RigService $names[1] $root -Spelling unquoted
        $null = New-RigService $names[2] $root -Delay 14000
        foreach ($name in $names) { Start-Service $name }
        Save-ServiceEvidence 'before' $names
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $null = Start-Plan $root $root $true
        Save-ServiceEvidence 'after' $names
        Write-Record 'timing' @{ elapsed_ms = $timer.ElapsedMilliseconds; root_exists = (Test-Path -LiteralPath $root) }
        Wait-ServiceStop $names[2]
        Save-ServiceEvidence 'settled' $names
    }
    'watchdog' {
        $root = New-Root 'PCR-Watchdog'
        $names = 'PCRWatchTarget', 'PCRWatchSlow'
        $null = New-RigService $names[0] $root
        $null = New-RigService $names[1] $root -Delay 14000
        foreach ($name in $names) { Start-Service $name }
        Save-ServiceEvidence 'before' $names
        $watch = Start-Job -ArgumentList $names[0], (Join-Path $out 'watchdog.trace') -ScriptBlock {
            param($Name, $Trace)
            $service = Get-Service -Name $Name
            [IO.File]::WriteAllText($Trace, "$([datetime]::UtcNow.ToString('o')) WATCHING`r`n")
            $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(130))
            [IO.File]::AppendAllText($Trace, "$([datetime]::UtcNow.ToString('o')) SAW_STOP`r`n")
            Start-Service -Name $Name -ErrorAction Stop
            [IO.File]::AppendAllText($Trace, "$([datetime]::UtcNow.ToString('o')) RESTARTED`r`n")
        }
        try {
            $null = Start-Plan $root $root $true
            Save-ServiceEvidence 'after' $names
            Write-Record 'path-after' @{ present = (Test-Path -LiteralPath $root) }
        } finally {
            Stop-Job -Job $watch
            Receive-Job -Job $watch -ErrorAction Continue | Out-Host
            Remove-Job -Job $watch
        }
        Stop-Service $names[0] -ErrorAction SilentlyContinue
        Wait-ServiceStop $names[1]
    }
    'msi' {
        $installer = Join-Path $PSScriptRoot 'msi-center.exe'
        $signature = Get-AuthenticodeSignature -LiteralPath $installer
        Write-Record 'installer' @{
            sha256 = (Get-FileHash -LiteralPath $installer).Hash
            signer = $signature.SignerCertificate.Subject; signature = "$($signature.Status)"
            version = (Get-Item -LiteralPath $installer).VersionInfo.FileVersion
        }
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'MICRO-STAR INTERNATIONAL') {
            throw 'MSI installer signature check failed in the guest'
        }
        $log = Join-Path $out 'installer.log'
        $p = Start-Process -FilePath $installer -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$log" -PassThru
        if (-not $p.WaitForExit(270000)) { $p.Kill(); throw 'MSI Center did not finish its unattended installation' }
        Write-Record 'installer-exit' @{ exit = $p.ExitCode }
        $apps = @(Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' |
            Where-Object DisplayName -Match '^MSI Center' |
            Select-Object DisplayName, DisplayVersion, InstallLocation, UninstallString, PSChildName, PSPath)
        Write-Record 'inventory' $apps
        $services = @(Get-CimInstance Win32_Service | Where-Object { $_.PathName -match '\\MSI\\|MSI Center' } |
            Select-Object Name, DisplayName, State, StartMode, ProcessId, PathName)
        Write-Record 'services' $services
        $app = $apps | Where-Object { $_.DisplayName -eq 'MSI Center' } | Select-Object -First 1
        if ($p.ExitCode -ne 0 -or -not $app -or -not @($services | Where-Object State -EQ 'Running').Count) {
            throw 'MSI Center did not provide running service holders on this VM'
        }
        $root = $app.InstallLocation.TrimEnd('\')
        if (-not $root) { throw 'MSI Center did not publish its install directory' }
        $view = if ($app.PSPath -match 'WOW6432Node') { 32 } else { 64 }
        $program = "HKLM|$view|$($app.PSChildName)"
        $null = Start-Plan $root $root $true -Program $program -ScanParams @{ session_id = 'prepared'; forced = $true }
        Save-ServiceEvidence 'after' @($services.Name)
    }
    'systemroot' {
        $root = New-Root 'PCR-SystemRoot'
        $winDir = 'C:\Windows\PurgeCloseLockersRig'
        New-Item -ItemType Directory -Force $winDir | Out-Null
        $image = Join-Path $winDir 'PurgeCloseHolder.exe'
        Copy-Item -LiteralPath $fixture -Destination $image
        $null = New-RigService 'PCRSystemRoot' $root -Spelling systemroot -Image $image
        Start-Service 'PCRSystemRoot'
        $holder = Start-Holder $root 'hung' 'windows-directory' -Image $image
        Write-Record 'holder' $holder
        Save-ServiceEvidence 'before' @('PCRSystemRoot')
        $null = Start-Plan $root $root $true
        Save-ServiceEvidence 'after' @('PCRSystemRoot')
        Write-Record 'holder-after' @{ alive = (Test-Process $holder.pid) }
        Stop-Service 'PCRSystemRoot'
        Stop-RigHolders
    }
    { $_ -in 'restart-same', 'restart-binary', 'restart-start', 'restart-folder', 'dependent' } {
        $root = New-Root "PCR-$Case"
        $name = 'PCR' + ($Case -replace '-', '')
        $null = New-RigService $name $root
        $dependency = $name + 'Child'
        if ($Case -eq 'dependent') {
            $outside = New-Root 'PCR-Child'
            $null = New-RigService $dependency $outside -Depends $name
        }
        $altRoot = if ($Case -eq 'restart-folder') { New-Root 'PCR-NewFolder' } else { $root }
        $altImage = Join-Path $altRoot 'PurgeCloseHolderAlt.exe'
        Copy-Item -LiteralPath $fixture -Destination $altImage
        Start-Service $name
        Save-ServiceEvidence 'before' @($name)
        $null = Start-Plan $root $root $true {
            if ($Case -eq 'dependent') {
                Start-Service $dependency
                Save-ServiceEvidence 'before-press' @($name, $dependency)
                return
            }
            Stop-Service $name
            Wait-ServiceStop $name
            if ($Case -in 'restart-binary', 'restart-folder') {
                $command = '"{0}" service {1} "{2}" "{3}" 0' -f $altImage, $name, (Join-Path $root 'rig-data.dat'), (Join-Path $out "$name.trace")
                # ChangeServiceConfig is the same interface used by sc.exe. Embedded quotes must
                # survive Windows PowerShell's native-command argument serialization.
                Invoke-Sc @('config', $name, 'binPath=', ($command -replace '"', '\"'))
            }
            if ($Case -eq 'restart-start') { Set-Service -Name $name -StartupType Automatic }
            Start-Service $name
            Save-ServiceEvidence 'before-press' @($name)
        }
        Save-ServiceEvidence 'after' @($name)
        if ($Case -eq 'dependent') { Stop-Service $dependency }
        Stop-Service $name -ErrorAction SilentlyContinue
    }
    'late' {
        $root = New-Root 'PCR-Late' -Writable
        $first = Start-Holder $root 'window' 'consented'
        Write-Record 'before' $first
        $null = Start-Plan $root $root $true {
            $late = Start-Holder $root 'window' 'late'
            Write-Record 'late-created' $late
        }
        $late = Read-Record (Join-Path $out 'late-created.json')
        Write-Record 'after' @{ original_alive = (Test-Process $first.pid); late_alive = (Test-Process $late.pid) }
        Stop-RigHolders
    }
    'crash' {
        $root = New-Root 'PCR-Crash'
        $null = New-RigService 'PCRCrash' $root -Delay 20000
        Start-Service 'PCRCrash'
        Save-ServiceEvidence 'before' @('PCRCrash')
        $run = Start-Plan $root $root $true -KillBroker -KillTrace (Join-Path $out 'PCRCrash.trace')
        Wait-ServiceStop 'PCRCrash'
        if (Test-Path -LiteralPath $root) { Start-Service 'PCRCrash' }
        Save-ServiceEvidence 'before-resume' @('PCRCrash')
        Invoke-Session $run.Session 'resume' 'journal.resume'
        Invoke-Session $run.Session 'after-resume'
        Save-ServiceEvidence 'after-resume' @('PCRCrash')
        Stop-Service 'PCRCrash'
    }
    'decline' {
        $root = New-Root 'PCR-Decline' -Writable
        $holder = Start-Holder $root 'window' 'declined'
        $run = Start-Plan $root $root $true -Button 2
        Write-Record 'after' @{ alive = (Test-Process $holder.pid); path_exists = (Test-Path -LiteralPath $root); result = $run.Reply }
        Stop-RigHolders
    }
    'single-file' {
        # A shared folder (the Start Menu) with a service that holds only the selected shortcut, not its own binary.
        $selection = New-FileSelection $Case
        $name = 'PCRsinglefile'
        $image = Join-Path (Split-Path -Parent $selection.File) 'PurgeCloseHolder.exe'
        if (-not (Test-Path -LiteralPath $image)) { Copy-Item -LiteralPath $fixture -Destination $image }
        $null = New-RigService $name $selection.Root -Target $selection.File -Image $image
        Start-Service $name
        Save-ServiceEvidence 'before' @($name)
        Save-Boot 'before' $selection.File
        $run = Start-Plan $selection.Root $selection.File $true -Program $selection.Program -ScanParams @{ session_id = 'prepared'; forced = $true }
        Save-Boot 'executed' $selection.File
        Save-ServiceEvidence 'after-execute' @($name)
        Stop-Service $name
        Remove-Item -LiteralPath $image -Force -ErrorAction SilentlyContinue
    }
    { $_ -in 'undo-before', 'undo-stage' } {
        # A single file under an administrator-only ancestry held by a program Restart Manager cannot close
        # (windowless: application type unknown), so the restart fallback registers a boot-time move.
        $selection = New-FileSelection $Case -Boot
        $holder = Start-Holder $selection.Root 'windowless' 'boot-holder' -Target $selection.File -Image $fixture
        Write-Record 'holder' $holder
        Save-Boot 'before' $selection.File
        $run = Start-Plan $selection.Root $selection.File $true -Program $selection.Program -ScanParams @{ session_id = 'prepared'; forced = $true }
        Save-Boot 'executed' $selection.File
        Write-Record 'holder-after' @{ alive = (Test-Process $holder.pid) }
        if ($Case -eq 'undo-stage') {
            Write-Record 'continuation' @{ file = $selection.File; session = $run.Session }
        } else {
            Invoke-Session $run.Session 'undo' 'undo.run'
            Save-Boot 'undone' $selection.File
            Stop-RigHolders
        }
    }
    'undo-after' {
        $state = Read-Record (Join-Path $outRoot 'undo-stage\continuation.json')
        Save-Boot 'after-reboot' $state.file
        Invoke-Session $state.session 'undo' 'undo.run'
        Save-Boot 'undone' $state.file
    }
    'cap' {
        $selection = New-FileSelection $Case -Boot
        $traces = Join-Path $out 'traces'
        New-Item -ItemType Directory -Path $traces | Out-Null
        & icacls.exe $traces /grant '*S-1-5-32-545:(OI)(CI)(M)' | Out-Null
        $log = Join-Path $traces 'batch.trace'
        $arguments = 'batch "{0}" "{1}" 97' -f $selection.File, $log
        $null = LaunchMedium -Exe $fixture -Arguments $arguments -TaskName 'PurgeCloseHolder-Cap' -StartTimeoutSec 0
        $cap = [Diagnostics.Stopwatch]::StartNew()
        do {
            $ready = @(Get-Content -LiteralPath $log -ErrorAction SilentlyContinue | Where-Object { $_ -match '^READY-HOLDER ' })
            if ($ready.Count -ge 97) { break }
            Start-Sleep -Milliseconds 200
        } while ($cap.Elapsed.TotalSeconds -lt 70)
        if ($ready.Count -ne 97) { throw "Expected 97 ready cap holders, found $($ready.Count)" }
        $ids = @($ready | ForEach-Object { [int]($_ -replace '^READY-HOLDER ', '') })
        $null = Start-Plan $selection.Root $selection.File $true -Program $selection.Program -ScanParams @{ session_id = 'prepared'; forced = $true }
        Write-Record 'after' @{ count_before = $ids.Count; count_after = @($ids | Where-Object { Test-Process $_ }).Count; ids = $ids }
        Save-Boot 'executed' $selection.File
        Stop-RigHolders
    }
    'acl' {
        $dirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs", "$env:ProgramData\Microsoft\Windows\Start Menu",
                  "$env:ProgramData\Microsoft\Windows", "$env:ProgramData\Microsoft", $env:ProgramData, 'C:\Users\Public\Desktop',
                  'C:\Users\Public', 'C:\Program Files\PurgeCloseFileFixture')
        $rows = foreach ($d in $dirs) { [pscustomobject]@{ path = $d; sddl = (Get-Acl -LiteralPath $d -ErrorAction SilentlyContinue).Sddl; icacls = @(& icacls.exe $d 2>&1) } }
        Write-Record 'acl' @($rows)
    }
    { $_ -in 'expand-sysdrive', 'expand-programfiles' } {
        # REG_EXPAND_SZ ImagePath under a selected admin-only folder: the SCM expands it (QueryServiceConfigW), the
        # stop path then judges the expanded file. Quoted and unquoted-with-spaces spellings, all holding rig-data.dat.
        $kind = $Case -replace '^expand-', ''
        $root = New-Root "PCR-$Case"
        $names = "PCRX$($kind)Quoted", "PCRX$($kind)Unquoted"
        $null = New-RigService $names[0] $root -Spelling "$kind-quoted"
        $null = New-RigService $names[1] $root -Spelling "$kind-unquoted"
        foreach ($name in $names) { Start-Service $name }
        Save-ServiceEvidence 'before' $names
        $null = Start-Plan $root $root $true
        Save-ServiceEvidence 'after' $names
        Write-Record 'root-after' @{ root_exists = (Test-Path -LiteralPath $root) }
        foreach ($name in $names) { Stop-Service $name -ErrorAction SilentlyContinue }
    }
    { $_ -in 'pid-probe', 'pid-control', 'pid-reuse', 'pid-reuse-nohold' } {
        # Writable same-user root, window holder H. After the consent prompt and before the press the rig kills H and
        # creates processes until one gets H's PID; that process (the window fixture, started from the tools folder so
        # the root's own files are not held by its image) opens the picked file (pid-reuse) or another file
        # (pid-reuse-nohold). pid-control: no reuse. pid-probe: the reuse loop alone, no consent.
        $root = New-Root "PCR-$Case" -Writable
        $other = Join-Path $userCases "PCR-$Case-other.dat"
        [IO.File]::WriteAllText($other, 'not a picked file')
        $holder = Start-Holder $root 'window' 'original' -Image $fixture
        Write-Record 'before' $holder
        $spin = Join-Path $out 'spin.json'
        $newTrace = Join-Path $out 'reused.trace'
        New-Item -ItemType File $newTrace | Out-Null
        & icacls.exe $newTrace /grant '*S-1-5-32-545:(M)' | Out-Null
        $spinTarget = if ($Case -eq 'pid-reuse-nohold') { $other } else { Join-Path $root 'rig-data.dat' }
        $spinCap = if ($Case -eq 'pid-probe') { 60 } else { 600 }
        $spinner = {
            # The driver runs at medium integrity: it can only overwrite files the rig created and granted.
            foreach ($f in $spin, "$spin.progress") {
                $null = New-Item -ItemType File $f
                & icacls.exe $f /grant '*S-1-5-32-545:(M)' | Out-Null
            }
            $arguments = '{0} "{1}" 200000 {5} "{2}" "window \"{3}\" \"{4}\""' -f $holder.pid, $spin, $fixture, $spinTarget, $newTrace, $spinCap
            $null = LaunchMedium -Exe (Join-Path $tools 'pidspin.exe') -Arguments $arguments -TaskName 'PurgeCloseHolder-Spin' -StartTimeoutSec 0
            $wait = [Diagnostics.Stopwatch]::StartNew()
            while ((Get-Item -LiteralPath $spin).Length -eq 0 -and $wait.Elapsed.TotalSeconds -lt ($spinCap + 60)) { Start-Sleep -Milliseconds 500 }
            if ((Get-Item -LiteralPath $spin).Length -eq 0) { Write-Record 'spin-progress' @{ text = (Get-Content -LiteralPath "$spin.progress" -Raw) }; throw 'PID-reuse driver wrote no result' }
            Start-Sleep -Milliseconds 300
            $stage = Join-Path $out 'stage.log'
            $result = Read-Record $spin
            Write-Record 'spin-record' $result
            Add-Content -LiteralPath $stage "spin result read $([datetime]::UtcNow.ToString('o'))"
            if (-not $result.matched) { throw "PID $($holder.pid) was not reused: $($result.tries) tries in $($result.elapsed_ms) ms" }
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $ready = $false
            while (-not $ready -and $timer.Elapsed.TotalSeconds -lt 40) {
                try { $ready = ([IO.File]::ReadAllText($newTrace) -match 'READY') } catch { }
                if (-not $ready) { Start-Sleep -Milliseconds 200 }
            }
            Add-Content -LiteralPath $stage "reused ready=$ready after $($timer.ElapsedMilliseconds) ms"
            $p = [Diagnostics.Process]::GetProcessById([int]$holder.pid)
            Write-Record 'reused' @{ pid = $p.Id; created = $p.StartTime.ToUniversalTime().ToString('o'); original_created = $holder.created
                                     ready = $ready; holds_picked_file = ($Case -ne 'pid-reuse-nohold') }
            Add-Content -LiteralPath $stage "reused recorded"
            $p.Dispose()
        }
        if ($Case -eq 'pid-probe') {
            & $spinner
            Stop-RigHolders
        } else {
            $before = if ($Case -eq 'pid-control') { $null } else { $spinner }
            $null = Start-Plan $root $root $true $before
            $alive = @(Get-Process -Id $holder.pid -ErrorAction SilentlyContinue)
            Write-Record 'after' @{ pid = $holder.pid; pid_alive = [bool]$alive.Count; root_exists = (Test-Path -LiteralPath $root)
                                    file_exists = (Test-Path -LiteralPath (Join-Path $root 'rig-data.dat')); other_exists = (Test-Path -LiteralPath $other) }
            Stop-RigHolders
        }
    }
    'cleanup' {
        Stop-ClientTask
        Stop-RigHolders
        $setup = Join-Path $outRoot 'setup\setup.json'
        if (Test-Path -LiteralPath $setup) {
            $old = (Read-Record $setup).original_uac
            Set-ItemProperty -LiteralPath $policy -Name ConsentPromptBehaviorAdmin -Value $old
        }
        Write-Record 'remaining-tasks' @(Get-ScheduledTask -TaskName 'PurgeClose*' -ErrorAction SilentlyContinue |
            Select-Object TaskName, State)
    }
    default { throw "Unknown close-lockers phase $Case" }
}
"CLOSE-LOCKERS $Case completed"
