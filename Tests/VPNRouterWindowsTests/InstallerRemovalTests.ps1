$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$suite = Join-Path $root ('local\windows-routing-review\remove-' + [guid]::NewGuid().ToString('N'))

# Load the real transactions without running the elevation, mutex or installation entry points.
foreach ($file in 'windows-package.ps1', 'setup-windows.ps1') {
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $root "scripts\$file"), [ref]$null, [ref]$errors)
    if ($errors) { throw $errors[0] }
    foreach ($statement in $ast.EndBlock.Statements) {
        if ($statement -is [Management.Automation.Language.FunctionDefinitionAst]) {
            . ([scriptblock]::Create($statement.Extent.Text))
        }
    }
}

function Get-ChildItem($LiteralPath, [switch]$Force, [switch]$File, $Filter) {
    if ($LiteralPath -eq 'Registry::HKEY_USERS') { return }
    Microsoft.PowerShell.Management\Get-ChildItem @PSBoundParameters
}
function Get-ItemProperty($LiteralPath) { $registry[$LiteralPath] }
function Remove-Item($LiteralPath) {
    if ($LiteralPath -ne $packageKey) { throw 'Unexpected registry deletion.' }
    if ($fault -eq 'Registry') { throw 'Registry locked.' }
    $registry.Remove($LiteralPath)
}
function Get-CimInstance($ClassName, $Filter) {
    if ($ClassName -eq 'Win32_Process') {
        if ($fault -eq 'Open') { @{ ExecutablePath = $desktopExe } }
        return
    }
    if ($ClassName -ne 'Win32_Service' -or $Filter -ne "Name='$serviceName'") { throw 'Unexpected system query.' }
    if ($scm.Registered) { @{ PathName = $serviceCommand; State = $scm.Status; ExitCode = 0 } }
}
function Get-Service($Name) { $scm }
function Start-Service($Name) { $scm.Status = 'Running' }
function New-Object($ComObject) {
    if ($ComObject -ne 'WScript.Shell') { throw 'Unexpected COM object.' }
    $shell = [pscustomobject]@{}
    $shell | Add-Member ScriptMethod CreateShortcut { @{ TargetPath = [IO.File]::ReadAllText($args[0]) } }
    $shell
}
function Start-Process($FilePath, $ArgumentList, $WindowStyle, [switch]$Wait, [switch]$PassThru) {
    if ($FilePath -ne $exe -or $ArgumentList -ne '--recover-network' -or $scm.Status -ne 'Stopped') {
        throw 'Unexpected process launch.'
    }
    if ($fault -ne 'WFP') { $scm.Guard = $false }
    if (!$scm.Guard -and $fault -notin 'InitialRollback', 'WcmPending') {
        $registry[$serviceKey].Remove('OwnsWcmBadStateTracking')
    }
    $result = [pscustomobject]@{ ExitCode = [int]($scm.Guard -or $fault -eq 'InitialRollback') }
    $result | Add-Member ScriptMethod Dispose {}
    $result
}
function Invoke-TestServiceControl($Action, $Name) {
    $global:LASTEXITCODE = 0
    switch ($Action) {
        stop {
            $scm.Status = 'Stopped'
            if ($fault -ne 'DNS') {
                $scm.Dns = '192.0.2.1'
                [IO.File]::Delete($journal)
            }
        }
        delete {
            if ($fault -eq 'Delete') { $global:LASTEXITCODE = 5 }
            elseif ($fault -ne 'Pending') { $scm.Registered = $false }
        }
        default { throw 'Unexpected service command.' }
    }
}

function Test-Removal($Case) {
    function Unregister-OverviewProtocol {
        if ($scm.Registered -or [IO.Directory]::Exists($install)) { throw 'Premature protocol removal.' }
        $registry.ProtocolRemoved = $true
    }
    $work = Join-Path $suite $Case
    $maintenance = Join-Path $work 'Maintenance'
    $maintenanceScript = Join-Path $maintenance 'windows-package.ps1'
    $appDirectory = $install = Join-Path $work 'App'
    $appSetup = $installedSetup = Join-Path $install 'setup-windows.ps1'
    $appExe = $exe = Join-Path $install 'Commutator.exe'
    $desktopExe = Join-Path $install 'CommutatorDesktop.exe'
    $catalog = Join-Path $install 'Profiles'
    $serviceName = 'TestService'
    $serviceCommand = '"{0}" --service' -f $exe
    $scm = [pscustomobject]@{ Registered = $true; Status = 'Running'; Dns = '127.0.0.1'; Guard = $true }
    $scm | Add-Member ScriptMethod Refresh {}
    $scm | Add-Member ScriptMethod Dispose {}
    $scm | Add-Member ScriptMethod WaitForStatus { if ($this.Status -ne $args[0]) { throw 'Unexpected status.' } }
    $packageKey = 'test-package'
    $packageId = [guid]::NewGuid()
    $sc = 'Invoke-TestServiceControl'
    $registry = @{ $packageKey = @{ PackageId = "$packageId"; InstallLocation = $install } }
    $serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
    $registry[$serviceKey] = @{ OwnsWcmBadStateTracking = 1 }
    $quiet = $true
    $null = [IO.Directory]::CreateDirectory($maintenance)
    [IO.File]::WriteAllText($maintenanceScript, 'maintenance')
    if ($Case -in 'Registry', 'Maintenance', 'MaintenanceDirectory') {
        $scm.Registered = $false
        $fault = $Case
        $lock = $null
        $previous = [Environment]::CurrentDirectory
        $failure = $null
        try {
            if ($Case -eq 'Maintenance') { $lock = [IO.File]::OpenRead($maintenanceScript) }
            if ($Case -eq 'MaintenanceDirectory') { [Environment]::CurrentDirectory = $maintenance }
            try { Remove-Package } catch { $failure = $_ }
        }
        finally {
            [Environment]::CurrentDirectory = $previous
            if ($lock) { $lock.Dispose() }
        }
        if (!$failure -or !$registry[$packageKey] -or [IO.File]::ReadAllText($maintenanceScript) -ne 'maintenance') {
            throw "$Case lost recovery after failed deregistration. $failure"
        }
        $fault = ''
        Remove-Package
        if ($registry[$packageKey] -or [IO.Directory]::Exists($maintenance)) { throw 'Incomplete cleanup.' }
        return
    }
    if ($Case -ne 'ServiceOnly') {
        $null = [IO.Directory]::CreateDirectory($catalog)
        [IO.File]::WriteAllText($appSetup, 'throw "Unexpected setup call."')
        [IO.File]::WriteAllText($exe, 'foreign')
        $marker = Join-Path $install "package-$packageId"
        switch ($Case) {
            DirectoryOnly { $scm.Registered = $false }
            Wrong { [IO.File]::WriteAllText((Join-Path $install "package-$([guid]::NewGuid())"), '') }
            Extra {
                [IO.File]::WriteAllText($marker, '')
                [IO.File]::WriteAllText((Join-Path $install "package-$([guid]::NewGuid())"), '')
            }
            DirectoryMarker { $null = [IO.Directory]::CreateDirectory($marker) }
            Replaced { [IO.File]::WriteAllText($marker, 'foreign') }
        }
    }
    if ($Case -in 'Missing', 'Wrong', 'Extra', 'DirectoryOnly', 'ServiceOnly', 'DirectoryMarker', 'Replaced') {
        $failure = $null
        try { Remove-Package $true } catch { $failure = $_ }
        if (!$failure -or !$registry[$packageKey] -or ![IO.File]::Exists($maintenanceScript) -or
            ($Case -ne 'ServiceOnly' -and [IO.File]::ReadAllText($exe) -ne 'foreign') -or
            "$failure" -like '*Unexpected*') {
            throw "$Case lost registration, touched foreign files or reported success. $failure"
        }
        if ($Case -ne 'ServiceOnly') {
            $failure = $null
            try { Remove-Installation } catch { $failure = $_ }
            if ("$failure" -notlike '*принадлежность*' -or $scm.Status -ne 'Running' -or
                [IO.File]::ReadAllText($exe) -ne 'foreign') {
                throw "$Case bypassed the setup ownership check. $failure"
            }
        }
        return
    }

    $fault = $Case
    $routingLibrary = Join-Path $install 'commutator_routing.dll'
    $shortcut = Join-Path $work 'StartMenu.lnk'
    $foreignShortcut = $Case -eq 'Profiles'
    $target = if ($foreignShortcut) { 'other.exe' } else { $desktopExe }
    [IO.File]::WriteAllText($shortcut, $target)
    $stagedShortcut = Join-Path $install 'Commutator.lnk'
    $adapters = [Collections.Generic.List[guid]]::new()
    $journal = Join-Path $catalog 'dns-policy.v1'
    $profile = Join-Path $catalog 'test-profile'
    [IO.File]::WriteAllText($appSetup, 'param([switch]$Uninstall, [guid]$PackageId) Remove-Installation')
    [IO.File]::WriteAllText($marker, '')
    [IO.File]::WriteAllText($exe, 'service')
    [IO.File]::WriteAllText($profile, 'profile')
    [IO.File]::WriteAllText((Join-Path $catalog 'mihomo.exe'), 'installed engine')
    [IO.File]::WriteAllText($journal, '192.0.2.1')
    if ($Case -eq 'ManualZero') {
        # A pre-existing zero is not proof of ownership and does not require recovery.
        $registry[$serviceKey].Clear()
        $wcmKey = 'HKLM:\SOFTWARE\Microsoft\WcmSvc'
        $registry[$wcmKey] = @{ EnableBadStateTracking = 0 }
        $scm.Guard = $false
        function Start-Process { throw 'Unexpected network recovery without a WCM marker.' }
        Remove-Installation -Rollback
        if ($scm.Registered -or $registry[$wcmKey].EnableBadStateTracking -ne 0) {
            throw 'Failed rollback with a manual WCM setting.'
        }
        return
    }
    $lock = $null
    if ($Case -eq 'Profiles') { $lock = [IO.File]::OpenRead($profile) }
    if ($Case -eq 'Setup') { $lock = [IO.File]::OpenRead($appSetup) }
    if ($Case -eq 'Marker') { $lock = [IO.File]::OpenRead($marker) }
    $previous = [Environment]::CurrentDirectory
    $failure = $null
    try {
        if ($Case -eq 'Directory') { [Environment]::CurrentDirectory = $install }
        try {
            if ($Case -eq 'InitialRollback') { Remove-Installation -Rollback }
            else { Remove-Package $true }
        }
        catch { $failure = $_ }
    }
    finally {
        [Environment]::CurrentDirectory = $previous
        if ($lock) { $lock.Dispose() }
    }
    $filesRemoved = $Case -in 'Setup', 'Marker', 'Directory'
    if (!$failure) { throw "Removal unexpectedly succeeded for $Case." }
    $code = Get-RemovalErrorCode $failure.Exception
    if (($Case -eq 'Open' -and $code -ne 32) -or
        ($Case -in 'Setup', 'Marker', 'Profiles', 'Directory' -and $code -ne 145) -or
        ($Case -in 'DNS', 'WFP', 'Delete', 'Pending', 'InitialRollback', 'WcmPending' -and $code -ne 1)) {
        throw "Unexpected removal status for $Case ($code)."
    }
    if (!$registry[$packageKey] -or ![IO.File]::Exists($maintenanceScript) -or
        ![IO.File]::Exists($marker) -or ($Case -notin 'Marker', 'Directory' -and ![IO.File]::Exists($appSetup)) -or
        [IO.File]::Exists($exe) -eq $filesRemoved -or [IO.File]::Exists($profile) -eq $filesRemoved -or
        $scm.Registered -ne (!$filesRemoved -and $Case -ne 'Profiles') -or
        $registry[$serviceKey].ContainsKey('OwnsWcmBadStateTracking') -ne ($Case -in 'Open', 'DNS', 'WFP', 'InitialRollback', 'WcmPending') -or
        $scm.Guard -ne ($Case -in 'Open', 'DNS', 'WFP') -or [IO.File]::Exists($journal) -ne ($Case -in 'Open', 'DNS')) {
        throw "$Case did not leave a retryable installation. $scm $failure"
    }
    $fault = ''
    Remove-Package $true
    if (!$registry.ProtocolRemoved) { throw 'The overview protocol survived uninstall.' }
    if ([IO.File]::Exists($shortcut) -ne $foreignShortcut -or
        ($foreignShortcut -and [IO.File]::ReadAllText($shortcut) -ne 'other.exe')) {
        throw "$Case removed the wrong shortcut."
    }
    if ($scm.Registered -or $scm.Guard -or $scm.Dns -ne '192.0.2.1' -or $registry[$packageKey] -or
        $registry[$serviceKey].ContainsKey('OwnsWcmBadStateTracking') -or
        [IO.Directory]::Exists($install) -or ![IO.File]::Exists($maintenanceScript)) {
        throw "$Case failed to finish removal after retry."
    }
}

$priorExitCode = $global:LASTEXITCODE
try {
    foreach ($case in 'Missing', 'Wrong', 'Extra', 'DirectoryOnly', 'ServiceOnly', 'DirectoryMarker', 'Replaced',
        'Open', 'DNS', 'WFP', 'Delete', 'Pending', 'Profiles', 'Registry', 'Setup', 'Marker', 'Directory',
        'Maintenance', 'MaintenanceDirectory', 'ManualZero', 'InitialRollback', 'WcmPending') {
        Test-Removal $case
    }
    'OK: package ownership, service removal, DNS, WFP, WCM, profiles and retry.'
}
finally {
    $global:LASTEXITCODE = $priorExitCode
    if ([IO.Directory]::Exists($suite)) { [IO.Directory]::Delete($suite, $true) }
}
