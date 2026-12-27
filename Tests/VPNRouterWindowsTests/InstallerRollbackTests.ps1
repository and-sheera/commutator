$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$suite = Join-Path $root ('local\windows-routing-review\update-' + [guid]::NewGuid().ToString('N'))

# Load just the maintenance functions beside a synthetic payload. Never enter setup or UAC.
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'scripts\windows-package.ps1'), [ref]$null, [ref]$errors)
if ($errors) { throw $errors[0] }
$definitions = $ast.EndBlock.Statements |
    Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] } |
    ForEach-Object { $_.Extent.Text }

function Get-CimInstance($ClassName, $Filter) {
    if ($ClassName -eq 'Win32_Process') { return }
    if ($ClassName -ne 'Win32_Service') { throw 'Unexpected system query.' }
    @{ PathName = '"{0}" --service' -f $appExe; State = $scm.Status; ExitCode = $scm.ExitCode }
}
function Get-Service($Name) {
    if ($Fail -eq 'Handle') { throw 'No service handle.' }
    $scm
}
function Get-ItemProperty($LiteralPath) { $registry[$LiteralPath].Clone() }
function Set-ItemProperty($LiteralPath, $Name, $Value) {
    if ($Value -eq '2.0' -and (!$scm.Active -and !$Off)) { $scm.Premature = $true }
    if ($Fail -in 'Registry', 'ProtocolCleanup' -and $LiteralPath -eq 'uninstall') { throw 'Registry access denied.' }
    $registry[$LiteralPath][$Name] = $Value
}
function Remove-ItemProperty($LiteralPath, $Name) { $registry[$LiteralPath].Remove($Name) }
function New-Object($ComObject) {
    if ($ComObject -ne 'WScript.Shell') { throw 'Unexpected COM object.' }
    $shell = [pscustomobject]@{}
    $shell | Add-Member ScriptMethod CreateShortcut {
        $link = [pscustomobject]@{ Path = $args[0]; TargetPath = ''; WorkingDirectory = ''; IconLocation = '' }
        $link | Add-Member ScriptMethod Save { [IO.File]::WriteAllText($this.Path, 'new-Commutator.lnk') }
        $link
    }
    $shell
}

class TestLegacyGuard {
    static [bool]$Protected
    static [hashtable]$Wcm
    static [void] RestoreWcmAfterRollback() {
        $state = [TestLegacyGuard]::Wcm
        if ($state.Service.Status -ne 'Stopped' -or [IO.File]::ReadAllText($state.Exe) -ne 'new-Commutator.exe') {
            throw 'WCM was restored outside the stopped candidate.'
        }
        $state.Calls++
        if ($state.Denied) { throw 'WCM recovery denied.' }
    }
    static [void] Protect() { [TestLegacyGuard]::Protected = $true }
    static [void] ConfirmOff() { [TestLegacyGuard]::Protected = $false }
    static [void] Resume([Action]$wait) {
        $wait.Invoke()
        [TestLegacyGuard]::Protected = $false
    }
}

function Get-TestFiles($Directory) {
    $files = @{ 'Commutator.lnk' = Join-Path $Directory 'StartMenu.lnk' }
    foreach ($name in 'Commutator.exe', 'commutator_routing.dll', 'CommutatorDesktop.exe', 'setup-windows.ps1') {
        $files[$name] = Join-Path $Directory "App\$name"
    }
    foreach ($name in 'windows-package.ps1', 'LICENSE', 'LICENSE-Slint.md', 'THIRD_PARTY_NOTICES.md', 'THIRD_PARTY_LICENSES.txt') {
        $files[$name] = Join-Path $Directory "Maintenance\$name"
    }
    $files
}

function Test-Update([string]$Locked, [string]$Fail, [switch]$Off, [switch]$Legacy, [switch]$Mihomo,
                     [switch]$Embedded, [switch]$SameEngine, [switch]$PriorWcm) {
    $work = Join-Path $suite ([guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($work)
    $functions = Join-Path $work 'functions.ps1'
    [IO.File]::WriteAllLines($functions, [string[]]$definitions, [Text.Encoding]::UTF8)
    . $functions
    function Set-NotificationShortcut($Path) {
        if ([IO.File]::ReadAllText($Path) -ne 'new-Commutator.lnk') { throw 'Wrong notification shortcut.' }
        $registry.Shortcut = $true
    }
    function Register-OverviewProtocol { $registry.Protocol = $true; return $true }
    function Unregister-OverviewProtocol {
        if ($Fail -eq 'ProtocolCleanup') { throw 'Protocol key locked.' }
        $registry.Protocol = $false
    }
    function Write-Step {}
    function Assert-SameEngineFiles($Archive, $Names, $Directory) {
        if ($Mihomo -and ((Split-Path -Leaf $Archive) -ne 'EngineFiles.zip' -or
            ($Names -join ',') -ne 'OpenVPN/openvpn.exe,TapDriver/tap0901.cat')) {
            throw 'Mihomo required unused external binaries.'
        }
    }
    function Set-MihomoRecovery {
        if (!$Mihomo -or $scm.Status -ne 'Running' -or $scm.Active -eq [bool]$Off) { throw 'Premature recovery configuration.' }
        $registry.Recovery = $true
        if ($Fail -in 'Recovery', 'Wcm') { throw 'SCM configuration failed.' }
    }
    function Get-LegacyRoutingRollback { [TestLegacyGuard] }
    [TestLegacyGuard]::Protected = $false
    $appDirectory = Join-Path $work 'App'
    $maintenance = Join-Path $work 'Maintenance'
    $profilesDirectory = Join-Path $appDirectory 'Profiles'
    $rollback = Join-Path $work 'Rollback'
    foreach ($directory in $profilesDirectory, $maintenance, $rollback) {
        $null = [IO.Directory]::CreateDirectory($directory)
    }
    $files = Get-TestFiles $work
    if ($Mihomo) { $files['mihomo.exe'] = Join-Path $profilesDirectory 'mihomo.exe' }
    $appExe = $files['Commutator.exe']
    $desktopExe = $files['CommutatorDesktop.exe']
    $appSetup = $files['setup-windows.ps1']
    $maintenanceScript = $files['windows-package.ps1']
    $shortcut = $files['Commutator.lnk']
    $routingUpdate = Join-Path $profilesDirectory 'routing-update.v1'
    $serviceName = 'TestService'
    $packageKey = 'package'
    $uninstallKey = 'uninstall'
    $updateVersion = [version]'2.0.0.0'
    $publisher = 'pin'
    if ($Fail -eq 'Registry') {
        # Manual upgrades can change the publisher before an uninstall key write fails.
        $updateVersion = $null
        $publisher = 'new-pin'
    }
    $id = [guid]::NewGuid()
    $registry = @{
        package = @{ InstallLocation = $appDirectory; PackageId = "$id"; DisplayVersion = '1.0'; UpdatePublisher = 'pin' }
        uninstall = @{ DisplayVersion = '1.0' }
    }
    [IO.File]::WriteAllText((Join-Path $appDirectory "package-$id"), '')
    $profile = Join-Path $profilesDirectory 'test-profile'
    [IO.File]::WriteAllText($profile, 'unchanged')
    $enabled = Join-Path $profilesDirectory 'routing-enabled'
    if (!$Off) { [IO.File]::WriteAllText($enabled, 'boot') }
    $old = @{}
    foreach ($name in $files.Keys) {
        $old[$name] = "old-$name"
        if ($name -eq 'setup-windows.ps1' -and !$Legacy) { $old[$name] += ' --recover-network' }
        if ($name -eq 'setup-windows.ps1' -and $PriorWcm) { $old[$name] += ' OwnsWcmBadStateTracking' }
        [IO.File]::WriteAllText($files[$name], $old[$name])
        [IO.File]::WriteAllText((Join-Path $work $name), "new-$name")
    }
    if ($Embedded) { [IO.File]::Delete($files['mihomo.exe']) }
    if ($SameEngine) { [IO.File]::WriteAllText($files['mihomo.exe'], 'new-mihomo.exe') }
    if ($Fail -eq 'MissingSetup') { [IO.File]::Delete($appSetup) }
    $scm = [pscustomobject]@{ Status = 'Running'; Active = !$Off; Lock = $null; Premature = $false; Mixed = $false; Stopped = $false; ExitCode = 0 }
    [TestLegacyGuard]::Wcm = @{ Service = $scm; Exe = $appExe; Calls = 0; Started = $false; Denied = $Fail -eq 'Wcm' }
    $scm | Add-Member ScriptMethod Refresh {
        if ($this.Status -eq 'Running' -and [IO.File]::Exists($routingUpdate) -and
            [IO.File]::ReadAllText($routingUpdate) -eq 'starting') {
            $this.Active = $true
            [IO.File]::WriteAllText($routingUpdate, 'restored')
        }
    }
    $scm | Add-Member ScriptMethod Dispose {}
    $scm | Add-Member ScriptMethod WaitForStatus { if ($this.Status -ne $args[0]) { throw 'Wrong service status.' } }
    $scm | Add-Member ScriptMethod Stop {
        $this.Stopped = $true
        if ($Legacy -and ![TestLegacyGuard]::Protected) { throw 'Stopped legacy service without a guard.' }
        if ([IO.File]::Exists($routingUpdate) -and [IO.File]::ReadAllText($routingUpdate) -eq 'prepare') {
            $result = if ($this.Active) { 'active' } else { 'off' }
            [IO.File]::WriteAllText($routingUpdate, $result)
        }
        $this.Active = $false
        $this.Status = 'Stopped'
    }
    $scm | Add-Member ScriptMethod Start {
        $candidate = [IO.File]::ReadAllText($appExe) -eq 'new-Commutator.exe'
        if ($candidate) { [TestLegacyGuard]::Wcm.Started = $true }
        foreach ($name in $files.Keys) {
            if ($Embedded -and !$candidate -and $name -eq 'mihomo.exe') {
                if ([IO.File]::Exists($files[$name])) { $this.Mixed = $true }
                continue
            }
            $expected = if ($candidate) { "new-$name" } else { $old[$name] }
            if ([IO.File]::ReadAllText($files[$name]) -cne $expected) { $this.Mixed = $true }
        }
        $this.Status = 'Running'
        if ($candidate -and $Fail -in 'Rollback', 'CrashRollback') {
            $this.Lock = [IO.File]::Open($files['commutator_routing.dll'], 'Open', 'Read', 'Read')
        }
        if ($args[0] -eq 'resume-directions') {
            if ($candidate -and $Fail -in 'Rollback', 'Resume') {
                [IO.File]::WriteAllText($routingUpdate, 'failed')
                return
            }
            if ($candidate -and $Fail -in 'Crash', 'CrashRollback') {
                [IO.File]::WriteAllText($routingUpdate, 'restored')
                $this.ExitCode = 1067
                [IO.File]::WriteAllText((Join-Path $profilesDirectory 'dns-policy.v1'), 'pending')
                $this.Status = 'Stopped'
            }
        }
    }
    if ($Locked) { $scm.Lock = [IO.File]::Open($files[$Locked], 'Open', 'Read', 'Read') }
    $failure = $null
    $deps = if ($Mihomo) { @{ Mihomo = $true } } else { @{ Xray = @{ File = 'Xray.zip' } } }
    if ($Mihomo) { $deps.MihomoSha256 = (Get-FileHash -LiteralPath (Join-Path $work 'mihomo.exe')).Hash }
    if ($Fail -eq 'MinimalActive') { $deps.Minimal = $true }
    try { Update-Package $registry.package.Clone() '2.0' $deps $publisher $rollback }
    catch { $failure = $_ }
    finally { if ($scm.Lock) { $scm.Lock.Dispose() } }
    if ($scm.Mixed -or $scm.Premature -or [TestLegacyGuard]::Protected -or [IO.File]::ReadAllText($profile) -ne 'unchanged' -or
        [IO.File]::Exists($enabled) -eq [bool]$Off -or [IO.File]::Exists($routingUpdate) -or
        (Get-ChildItem -LiteralPath $work -Recurse -Filter '*.tmp')) {
        throw "Mixed start, premature commit, changed profiles or leftover staging files. $failure"
    }
    $keep = Test-Path (Join-Path $rollback 'KeepRollback')
    $shouldRestoreWcm = $failure -and [TestLegacyGuard]::Wcm.Started -and !$PriorWcm
    if ([TestLegacyGuard]::Wcm.Calls -ne [int]$shouldRestoreWcm) {
        throw "Unexpected WCM rollback for '$Locked $Fail', prior support=$PriorWcm. $failure"
    }
    if ($Fail -eq 'Wcm') {
        if (!$failure -or !$keep -or $scm.Status -ne 'Stopped' -or
            [IO.File]::ReadAllText($appExe) -ne 'new-Commutator.exe' -or
            [IO.File]::ReadAllText((Join-Path $rollback 'Commutator.exe')) -ne 'old-Commutator.exe') {
            throw "Failed WCM recovery lost the service or its backup. $failure"
        }
        return
    }
    if ($Fail -eq 'ProtocolCleanup') {
        if (!$failure -or !$keep -or !$scm.Active -or $scm.Status -ne 'Running' -or
            [IO.File]::ReadAllText($appExe) -ne 'old-Commutator.exe' -or $registry.package.DisplayVersion -ne '1.0') {
            throw "Protocol cleanup interrupted service recovery. $failure"
        }
        return
    }
    if ($Fail -in 'MissingSetup', 'Handle', 'MinimalActive') {
        if (!$failure -or $scm.Stopped -or $keep) { throw "Unsafe preflight failure for $Fail. $failure" }
        return
    }
    if ($Fail -in 'Rollback', 'CrashRollback') {
        if (!$keep -or $scm.Status -ne 'Stopped' -or [IO.File]::Exists($appExe) -or
            "$failure" -notmatch 'повтор' -or !("$failure".Contains($rollback))) {
            throw "Failed rollback left an executable beside the wrong DLL or lost recovery instructions. $failure"
        }
        foreach ($name in $files.Keys) {
            if ([IO.File]::ReadAllText((Join-Path $rollback $name)) -cne $old[$name]) { throw "Lost backup of $name." }
        }
        $Fail = ''
        $updateVersion = $null
        $retry = Join-Path $work 'Retry'
        $null = [IO.Directory]::CreateDirectory($retry)
        Update-Package $registry.package.Clone() '2.0' @{ Xray = @{ File = 'Xray.zip' } } 'pin' $retry
        if ($scm.Premature -or !$scm.Active -or [IO.File]::Exists($routingUpdate)) {
            throw 'Retry did not confirm routing before committing the version.'
        }
        return
    }
    $success = (!$Locked -or $SameEngine) -and !$Fail
    if ([bool]$registry.Recovery -ne ($Mihomo -and ($success -or $Fail -eq 'Recovery'))) {
        throw "Unexpected recovery policy change. $failure"
    }
    if ([bool]$registry.Protocol -ne $success -or ($success -and !$registry.Shortcut)) {
        throw 'Notification activation did not follow the update transaction.'
    }
    $version = if ($success) { '2.0' } else { '1.0' }
    if ([bool]$failure -eq $success -or ($Locked -and !$SameEngine -and "$failure" -notmatch 'Replace|Move') -or
        $keep -or $scm.Active -eq [bool]$Off -or $scm.Status -ne 'Running' -or
        $registry.package.DisplayVersion -ne $version -or $registry.uninstall.DisplayVersion -ne $version -or
        $registry.package.UpdatePublisher -ne 'pin') {
        throw "Case '$Locked $Fail' left service $($scm.Status), active=$($scm.Active). $failure"
    }
    foreach ($name in $files.Keys) {
        if ($Embedded -and !$success -and $name -eq 'mihomo.exe') {
            if ([IO.File]::Exists($files[$name])) { throw 'New engine left after rollback to embedded Mihomo.' }
            continue
        }
        $expected = if ($success) { "new-$name" } else { $old[$name] }
        if ([IO.File]::ReadAllText($files[$name]) -cne $expected) { throw "Wrong version of $name." }
    }
}

function Test-DelayedRestore {
    $null = [IO.Directory]::CreateDirectory($suite)
    $functions = Join-Path $suite 'restore.ps1'
    [IO.File]::WriteAllLines($functions, [string[]]$definitions, [Text.Encoding]::UTF8)
    . $functions
    $backupFile = Join-Path $suite 'backup.bin'
    $installedFile = Join-Path $suite 'installed.bin'
    [IO.File]::WriteAllText($backupFile, 'old')
    [IO.File]::WriteAllText($installedFile, 'new')
    $held = [IO.File]::Open($installedFile, 'Open', 'Read', 'Read')
    $waits = @{ Count = 0 }
    # Release past the normal six waits, without relying on wall-clock timing.
    function Start-Sleep([int]$Milliseconds) {
        if ($Milliseconds -gt 320) { throw 'Unbounded delay' }
        $waits.Count++
        if ($waits.Count -eq 7) { $held.Dispose() }
        Microsoft.PowerShell.Utility\Start-Sleep -Milliseconds $Milliseconds
    }
    try { Set-PackageFile $backupFile $installedFile -Restoring }
    finally { $held.Dispose() }
    if ($waits.Count -lt 7 -or [IO.File]::ReadAllText($installedFile) -ne 'old' -or
        [IO.File]::ReadAllText($backupFile) -ne 'old') { throw 'Incomplete delayed restore' }
}

try {
    Test-DelayedRestore
    Test-Update -Mihomo -Embedded
    Test-Update -Mihomo -Embedded -Fail Resume
    Test-Update -Mihomo -Locked mihomo.exe
    Test-Update -Mihomo -Locked mihomo.exe -SameEngine
    Test-Update -Mihomo
    Test-Update -Mihomo -Off
    Test-Update -Mihomo -Fail MinimalActive
    Test-Update -Mihomo -Fail Recovery
    Test-Update -Mihomo -Fail Recovery -PriorWcm
    Test-Update -Mihomo -Fail Recovery -Legacy
    Test-Update -Mihomo -Fail Wcm
    Test-Update -Mihomo -Fail Resume
    Test-Update -Fail Registry
    Test-Update -Fail ProtocolCleanup
    Test-Update -Fail MissingSetup
    Test-Update -Fail Handle
    Test-Update -Fail CrashRollback
    Test-Update -Legacy -Off -Locked commutator_routing.dll
    foreach ($name in (Get-TestFiles $suite).Keys) {
        Test-Update -Locked $name
        Test-Update -Locked $name -Off
    }
    Test-Update
    Test-Update -Off
    Test-Update -Fail Resume
    Test-Update -Fail Crash
    Test-Update -Legacy -Locked commutator_routing.dll
    Test-Update -Fail Rollback
    'OK: update, locked components, routing, WCM, registry and incomplete rollback.'
}
finally {
    if ([IO.Directory]::Exists($suite)) { [IO.Directory]::Delete($suite, $true) }
}
