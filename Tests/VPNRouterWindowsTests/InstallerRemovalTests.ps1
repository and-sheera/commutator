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
    if ($ClassName -eq 'Win32_Process') { return }
    if ($ClassName -ne 'Win32_Service' -or $Filter -ne "Name='$serviceName'") { throw 'Unexpected system query.' }
    if ($scm.Registered) { @{ PathName = $serviceCommand; State = $scm.Status; ExitCode = 0 } }
}
function Get-Service($Name) { $scm }
function Start-Service($Name) { $scm.Status = 'Running' }
function Start-Process($FilePath, $ArgumentList, $WindowStyle, [switch]$Wait, [switch]$PassThru) {
    if ($FilePath -ne $exe -or $ArgumentList -ne '--recover-network' -or $scm.Status -ne 'Stopped') {
        throw 'Unexpected process launch.'
    }
    if ($fault -ne 'WFP') { $scm.Guard = $false }
    $result = [pscustomobject]@{ ExitCode = [int]$scm.Guard }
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
    $id = [guid]::NewGuid()
    $registry = @{ $packageKey = @{ PackageId = "$id"; InstallLocation = $install } }
    $quiet = $true
    $null = [IO.Directory]::CreateDirectory($maintenance)
    [IO.File]::WriteAllText($maintenanceScript, 'maintenance')
    if ($Case -eq 'Registry') {
        $scm.Registered = $false
        $fault = 'Registry'
        $failure = $null
        try { Remove-Package } catch { $failure = $_ }
        if ("$failure" -ne 'Registry locked.' -or !$registry[$packageKey] -or ![IO.File]::Exists($maintenanceScript)) {
            throw "Lost recovery after failed deregistration. $failure"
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
        $marker = Join-Path $install "package-$id"
        switch ($Case) {
            DirectoryOnly { $scm.Registered = $false }
            Wrong { [IO.File]::WriteAllText((Join-Path $install "package-$([guid]::NewGuid())"), '') }
            DirectoryMarker { $null = [IO.Directory]::CreateDirectory($marker) }
            Replaced { [IO.File]::WriteAllText($marker, 'foreign') }
        }
    }
    if ($Case -in 'Missing', 'Wrong', 'DirectoryOnly', 'ServiceOnly', 'DirectoryMarker', 'Replaced') {
        $failure = $null
        try { Remove-Package $true } catch { $failure = $_ }
        if (!$failure -or !$registry[$packageKey] -or ![IO.File]::Exists($maintenanceScript) -or
            ($Case -ne 'ServiceOnly' -and [IO.File]::ReadAllText($exe) -ne 'foreign') -or
            "$failure" -like '*Unexpected*') {
            throw "$Case lost registration, touched foreign files or reported success. $failure"
        }
        return
    }

    $fault = $Case
    $sc = 'Invoke-TestServiceControl'
    $routingLibrary = Join-Path $install 'commutator_routing.dll'
    $shortcut = Join-Path $work 'StartMenu.lnk'
    $stagedShortcut = Join-Path $install 'Commutator.lnk'
    $adapters = [Collections.Generic.List[guid]]::new()
    $journal = Join-Path $catalog 'dns-policy.v1'
    $profile = Join-Path $catalog 'test-profile'
    [IO.File]::WriteAllText($appSetup, 'param([switch]$Uninstall, [guid]$PackageId) Remove-Installation')
    [IO.File]::WriteAllText($marker, '')
    [IO.File]::WriteAllText($exe, 'service')
    [IO.File]::WriteAllText($profile, 'profile')
    [IO.File]::WriteAllText($journal, '192.0.2.1')
    $lock = $null
    if ($Case -eq 'Profiles') { $lock = [IO.File]::OpenRead($profile) }
    if ($Case -eq 'Setup') { $lock = [IO.File]::OpenRead($appSetup) }
    if ($Case -eq 'Marker') { $lock = [IO.File]::OpenRead($marker) }
    $failure = $null
    try { Remove-Package $true } catch { $failure = $_ }
    finally { if ($lock) { $lock.Dispose() } }
    $filesRemoved = $Case -in 'Setup', 'Marker'
    if (!$failure -or !$registry[$packageKey] -or ![IO.File]::Exists($maintenanceScript) -or
        ![IO.File]::Exists($marker) -or ($Case -ne 'Marker' -and ![IO.File]::Exists($appSetup)) -or
        [IO.File]::Exists($exe) -eq $filesRemoved -or [IO.File]::Exists($profile) -eq $filesRemoved -or
        $scm.Registered -ne ($Case -notin 'Profiles', 'Setup', 'Marker') -or
        $scm.Guard -ne ($Case -in 'DNS', 'WFP') -or [IO.File]::Exists($journal) -ne ($Case -eq 'DNS')) {
        throw "$Case did not leave a retryable installation. $scm $failure"
    }
    $fault = ''
    Remove-Package $true
    if ($scm.Registered -or $scm.Guard -or $scm.Dns -ne '192.0.2.1' -or $registry[$packageKey] -or
        [IO.Directory]::Exists($install) -or ![IO.File]::Exists($maintenanceScript)) {
        throw "$Case failed to finish removal after retry."
    }
}

$priorExitCode = $global:LASTEXITCODE
try {
    foreach ($case in 'Missing', 'Wrong', 'DirectoryOnly', 'ServiceOnly', 'DirectoryMarker', 'Replaced',
        'DNS', 'WFP', 'Delete', 'Pending', 'Profiles', 'Registry', 'Setup', 'Marker') {
        Test-Removal $case
    }
    'OK: package ownership, service removal, DNS, WFP, profiles and retry.'
}
finally {
    $global:LASTEXITCODE = $priorExitCode
    if ([IO.Directory]::Exists($suite)) { [IO.Directory]::Delete($suite, $true) }
}
