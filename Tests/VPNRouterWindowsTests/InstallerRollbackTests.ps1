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
    @{ PathName = '"{0}" --service' -f $appExe; State = $scm.Status; ExitCode = 0 }
}
function Get-Service($Name) { $scm }
function Get-ItemProperty($LiteralPath) { $registry[$LiteralPath].Clone() }
function Set-ItemProperty($LiteralPath, $Name, $Value) {
    if ($Value -eq '2.0' -and (!$scm.Active -and !$Off)) { $scm.Premature = $true }
    if ($Fail -eq 'Registry' -and $LiteralPath -eq 'uninstall' -and $Value -eq '2.0') { throw 'Registry failure.' }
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
    static [void] Protect() { [TestLegacyGuard]::Protected = $true }
    static [void] Resume([Action]$wait) {
        $wait.Invoke()
        [TestLegacyGuard]::Protected = $false
    }
}

function Test-Update([string]$Locked, [string]$Fail, [switch]$Off, [switch]$Legacy) {
    $work = Join-Path $suite ([guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($work)
    $functions = Join-Path $work 'functions.ps1'
    [IO.File]::WriteAllLines($functions, [string[]]$definitions, [Text.Encoding]::UTF8)
    . $functions
    function Write-Step {}
    function Assert-SameEngineFiles {}
    function Get-LegacyRoutingRollback { [TestLegacyGuard] }
    [TestLegacyGuard]::Protected = $false
    $appDirectory = Join-Path $work 'App'
    $maintenance = Join-Path $work 'Maintenance'
    $profilesDirectory = Join-Path $appDirectory 'Profiles'
    $rollback = Join-Path $work 'Rollback'
    foreach ($directory in $profilesDirectory, $maintenance, $rollback) {
        $null = [IO.Directory]::CreateDirectory($directory)
    }
    $appExe = Join-Path $appDirectory 'Commutator.exe'
    $desktopExe = Join-Path $appDirectory 'CommutatorDesktop.exe'
    $appSetup = Join-Path $appDirectory 'setup-windows.ps1'
    $maintenanceScript = Join-Path $maintenance 'windows-package.ps1'
    $shortcut = Join-Path $work 'StartMenu.lnk'
    $routingUpdate = Join-Path $profilesDirectory 'routing-update.v1'
    $serviceName = 'TestService'
    $packageKey = 'package'
    $uninstallKey = 'uninstall'
    $updateVersion = [version]'2.0.0.0'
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
    $files = @{
        'Commutator.exe' = $appExe
        'commutator_routing.dll' = Join-Path $appDirectory 'commutator_routing.dll'
        'CommutatorDesktop.exe' = $desktopExe
        'Commutator.lnk' = $shortcut
        'setup-windows.ps1' = $appSetup
    }
    foreach ($name in 'windows-package.ps1', 'LICENSE', 'LICENSE-Slint.md', 'THIRD_PARTY_NOTICES.md', 'THIRD_PARTY_LICENSES.txt') {
        $files[$name] = Join-Path $maintenance $name
    }
    $old = @{}
    foreach ($name in $files.Keys) {
        $old[$name] = "old-$name"
        if ($name -eq 'setup-windows.ps1' -and !$Legacy) { $old[$name] += ' --recover-network' }
        [IO.File]::WriteAllText($files[$name], $old[$name])
        [IO.File]::WriteAllText((Join-Path $work $name), "new-$name")
    }
    $scm = [pscustomobject]@{ Status = 'Running'; Active = !$Off; Lock = $null; Premature = $false; Mixed = $false }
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
        foreach ($name in $files.Keys) {
            $expected = if ($candidate) { "new-$name" } else { $old[$name] }
            if ([IO.File]::ReadAllText($files[$name]) -cne $expected) { $this.Mixed = $true }
        }
        $this.Status = 'Running'
        if ($candidate -and $Fail -eq 'Rollback') {
            $this.Lock = [IO.File]::Open($files['commutator_routing.dll'], 'Open', 'Read', 'Read')
        }
        if ($args[0] -eq 'resume-directions') {
            if ($candidate -and $Fail -in 'Rollback', 'Resume') {
                [IO.File]::WriteAllText($routingUpdate, 'failed')
                return
            }
            if ($candidate -and $Fail -eq 'Crash') {
                [IO.File]::WriteAllText($routingUpdate, 'restored')
                $this.Status = 'Stopped'
            }
        }
    }
    if ($Locked) { $scm.Lock = [IO.File]::Open($files[$Locked], 'Open', 'Read', 'Read') }
    $failure = $null
    try { Update-Package $registry.package.Clone() '2.0' @{ Xray = @{ File = 'Xray.zip' } } 'pin' $rollback }
    catch { $failure = $_ }
    finally { if ($scm.Lock) { $scm.Lock.Dispose() } }
    if ($scm.Mixed -or $scm.Premature -or [TestLegacyGuard]::Protected -or [IO.File]::ReadAllText($profile) -ne 'unchanged' -or
        [IO.File]::Exists($enabled) -eq [bool]$Off -or [IO.File]::Exists($routingUpdate) -or
        (Get-ChildItem -LiteralPath $work -Recurse -Filter '*.tmp')) {
        throw "Mixed start, premature commit, changed profiles or leftover staging files. $failure"
    }
    $keep = Test-Path (Join-Path $rollback 'KeepRollback')
    if ($Fail -eq 'Rollback') {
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
    $success = !$Locked -and !$Fail
    $version = if ($success) { '2.0' } else { '1.0' }
    if ([bool]$failure -eq $success -or ($Locked -and "$failure" -notmatch 'Replace|Move') -or
        $keep -or $scm.Active -eq [bool]$Off -or $scm.Status -ne 'Running' -or
        $registry.package.DisplayVersion -ne $version -or $registry.uninstall.DisplayVersion -ne $version -or
        $registry.package.UpdatePublisher -ne 'pin') {
        throw "Case '$Locked $Fail' left service $($scm.Status), active=$($scm.Active). $failure"
    }
    foreach ($name in $files.Keys) {
        $expected = if ($success) { "new-$name" } else { $old[$name] }
        if ([IO.File]::ReadAllText($files[$name]) -cne $expected) { throw "Wrong version of $name." }
    }
}

try {
    foreach ($name in 'Commutator.exe', 'commutator_routing.dll', 'CommutatorDesktop.exe', 'Commutator.lnk',
        'setup-windows.ps1', 'windows-package.ps1', 'LICENSE', 'LICENSE-Slint.md', 'THIRD_PARTY_NOTICES.md', 'THIRD_PARTY_LICENSES.txt') {
        Test-Update -Locked $name
        Test-Update -Locked $name -Off
    }
    Test-Update
    Test-Update -Off
    Test-Update -Fail Resume
    Test-Update -Fail Crash
    Test-Update -Fail Registry
    Test-Update -Legacy -Locked commutator_routing.dll
    Test-Update -Fail Rollback
    'OK: update, locked components, routing, registry and incomplete rollback.'
}
finally {
    if ([IO.Directory]::Exists($suite)) { [IO.Directory]::Delete($suite, $true) }
}
