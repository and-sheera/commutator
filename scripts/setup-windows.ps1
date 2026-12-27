[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$Operator,
    [Parameter(ParameterSetName = 'Install')][ValidateRange(1, 128)][int]$OpenVpnConnections = 2,
    [Parameter(ParameterSetName = 'Install')][string]$XrayArchive,
    [Parameter(ParameterSetName = 'Install')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$XraySha256,
    [Parameter(ParameterSetName = 'Install')][string]$VpnToolsArchive,
    [Parameter(ParameterSetName = 'Install')][switch]$Mihomo,
    [Parameter(ParameterSetName = 'Install')][switch]$Desktop,
    [guid]$PackageId = [guid]::Empty,
    [Parameter(Mandatory, ParameterSetName = 'Uninstall')][switch]$Uninstall,
    [Parameter(Mandatory, ParameterSetName = 'Restore')][switch]$RestoreAdapters
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or
    [Environment]::GetEnvironmentVariable('PROCESSOR_ARCHITECTURE', 'Process') -ne 'AMD64') {
    throw 'Откройте 64-разрядный Windows PowerShell на компьютере x64.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Откройте Windows PowerShell от имени администратора.'
    }
}
finally { $identity.Dispose() }

$serviceName = 'CommutatorRouting'
$openVpnServiceName = 'OpenVPNServiceInteractive'
$groupName = 'Commutator Operators'
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$install = Join-Path $programFiles 'Commutator'
$exe = Join-Path $install 'Commutator.exe'
$routingLibrary = Join-Path $install 'commutator_routing.dll'
$desktopExe = Join-Path $install 'CommutatorDesktop.exe'
$serviceCommand = '"{0}" --service' -f $exe
$catalog = Join-Path $install 'Profiles'
$installedSetup = Join-Path $install 'setup-windows.ps1'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Коммутатор.lnk'
$stagedShortcut = Join-Path $install 'Commutator.lnk'
$engineMarker = Join-Path $catalog 'private-engines'
$tapctl = if ($VpnToolsArchive -or (Test-Path -LiteralPath $engineMarker)) {
    Join-Path $catalog 'OpenVPN\tapctl.exe'
} else { Join-Path $programFiles 'OpenVPN\bin\tapctl.exe' }
$pnp = Join-Path ([Environment]::SystemDirectory) 'pnputil.exe'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$adapters = [Collections.Generic.List[guid]]::new()
$createdGroup = $null
$tapRestartRequired = $false

function Get-InstalledTapAdapters {
    $rows = & $tapctl list --hwid 'root\tap0901'
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось получить список адаптеров TAP-Windows6.' }
    foreach ($row in $rows) {
        $id = [guid]::Empty
        if ([guid]::TryParse(($row -split '\s+', 2)[0], [ref]$id)) { $id }
        else { throw 'Не удалось прочитать идентификатор адаптера TAP-Windows6.' }
    }
}

function Install-TapDriver {
    $inf = Join-Path $catalog 'TapDriver\OemVista.inf'
    $before = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'INF') -File -Filter 'oem*.inf' |
        Select-Object -ExpandProperty Name)
    $result = & $pnp /add-driver $inf
    $code = $LASTEXITCODE
    $published = @([regex]::Matches(($result -join ' '), '\boem[0-9]+\.inf\b', 'IgnoreCase') |
        ForEach-Object Value | Select-Object -Unique)
    if ($published.Count -eq 1 -and $published[0] -notin $before) {
        [IO.File]::Create((Join-Path $install "driver-$($published[0])")).Dispose()
    }
    if ($code -notin 0,3010) { throw "Windows не приняла подписанный драйвер TAP-Windows6 (код $code)." }
    if ($code -eq 3010) { $script:tapRestartRequired = $true }
}

function Invoke-Tapctl {
    param([string[]]$TapArguments)

    # Windows PowerShell wraps a native program's redirected stderr in error records.
    $ErrorActionPreference = 'Continue'
    $output = & $tapctl @TapArguments 2>&1
    $exitCode = $LASTEXITCODE
    $message = $output -join "`n"
    if ($message -match 'A system reboot is required') {
        $script:tapRestartRequired = $true
        Write-Warning 'Windows требует перезагрузку для завершения изменений TAP-Windows6.'
    }
    [pscustomobject]@{ ExitCode = $exitCode; Output = $output; Message = $message }
}

function New-CommutatorTapAdapter {
    param([string]$Name)

    $result = Invoke-Tapctl @('create', '--hwid', 'root\tap0901', '--name', $Name)
    if ($result.ExitCode -eq 0) {
        $id = [guid]::Parse((($result.Output | Where-Object { $_ -is [string] }) -join '').Trim())
    } else {
        # OpenVPN can leave the new adapter behind if renaming fails.
        $renameFailure = [regex]::Match($result.Message, 'Renaming TUN/TAP adapter (\{[0-9a-fA-F-]+\})')
        if ($renameFailure.Success) { $id = [guid]::Parse($renameFailure.Groups[1].Value) }
    }
    if ($id) {
        $adapters.Add($id)
        [IO.File]::Create((Join-Path $install "tap-$id")).Dispose()
    }
    if ($result.ExitCode -ne 0) { throw "Не удалось создать адаптер «$Name». $($result.Message)" }
}

function Get-CommutatorTapNames([int]$Count) {
    'Commutator TAP'
    for ($number = 2; $number -le $Count; $number++) { "Commutator TAP $number" }
}

function Restore-CommutatorTapAdapters {
    $count = 0
    if (-not (Test-Path -LiteralPath $engineMarker -PathType Leaf) -or
        -not [int]::TryParse([IO.File]::ReadAllText($engineMarker), [ref]$count) -or $count -notin (1..128) -or
        -not (Test-Path -LiteralPath $tapctl -PathType Leaf)) {
        throw 'Автономная установка Коммутатора повреждена.'
    }
    $existing = @(Get-NetAdapter -IncludeHidden | Select-Object -ExpandProperty Name)
    $missing = @(Get-CommutatorTapNames $count | Where-Object { $_ -notin $existing })
    if ($missing) {
        Install-TapDriver
        foreach ($name in $missing) { New-CommutatorTapAdapter -Name $name }
    }
}

function Test-WcmRecoveryPending {
    # SCM deletes the ownership marker with the service. Only the service can
    # distinguish its WCM change from an administrator's pre-existing value.
    $state = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName"
    return $null -ne $state.OwnsWcmBadStateTracking
}

function Remove-Installation {
    param([switch]$Rollback)

    $root = Get-Item -LiteralPath $install -Force
    if (-not $root.PSIsContainer -or $root.FullName -ne $install -or
        ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Каталог установки Коммутатора имеет неожиданный путь или тип.'
    }

    # Recheck ownership under the setup mutex. This script also ships separately in the manual ZIP.
    if (!$Rollback) {
        $markers = @(Get-ChildItem -LiteralPath $install -Force -Filter 'package-*')
        if (($markers -or $PackageId -ne [guid]::Empty) -and
            ($markers.Count -ne 1 -or $markers[0].Name -ne "package-$PackageId" -or
            $markers[0].PSIsContainer -or ($markers[0].Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $markers[0].Length -ne 0)) {
            throw 'Не удалось подтвердить принадлежность папки Коммутатору. Используйте удаление из списка приложений Windows.'
        }
    }

    $profiles = $null
    if (Test-Path -LiteralPath $catalog) {
        $profiles = Get-Item -LiteralPath $catalog -Force
        if (-not $profiles.PSIsContainer -or $profiles.FullName -ne $catalog -or
            ($profiles.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Каталог профилей Коммутатора имеет неожиданный путь или тип.'
        }
    }

    $registration = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($registration) {
        if ($registration.PathName -ne $serviceCommand) {
            throw 'Путь зарегистрированной службы отличается от пути установки Коммутатора.'
        }
        $service = Get-Service -Name $serviceName
        try {
            # Startup retries cleanup of persistent routes and NRPT after an unclean stop.
            if (-not $Rollback -and $service.Status -eq 'Stopped') { Start-Service -Name $serviceName }
            $service.Refresh()
            if ($service.Status -notin 'Stopped', 'StopPending') {
                & $sc stop $serviceName | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'Не удалось запросить остановку службы Коммутатора.' }
            }
            $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
        }
        finally { $service.Dispose() }
        if (-not $Rollback) {
            # An unexpected service exit also reports Stopped. Preserve its recovery data.
            $stopped = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
            if ($stopped.State -ne 'Stopped' -or $stopped.ExitCode -ne 0) {
                throw 'Служба не подтвердила штатную остановку. Повторите удаление для восстановления сети.'
            }
        }
    }

    if (Test-Path -LiteralPath (Join-Path $catalog 'dns-policy.v1')) {
        throw 'Служба не завершила восстановление правил DNS Windows. Повторите удаление после восстановления сети.'
    }
    # A service stop keeps the guard for restart and update. Only removal releases it.
    # A failed first install can have started the service before rollback.
    if ($profiles -and (!$Rollback -or ($registration -and (Test-WcmRecoveryPending)))) {
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf) -or
            ((Get-Item -LiteralPath $exe -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Восстановите файл службы Коммутатора и повторите удаление.'
        }
        $recovery = Start-Process -FilePath $exe -ArgumentList '--recover-network' -WindowStyle Hidden -Wait -PassThru
        try {
            if ($recovery.ExitCode -ne 0) {
                throw 'Не удалось восстановить сеть. Повторите удаление после остановки службы Коммутатора.'
            }
        }
        finally { $recovery.Dispose() }
    }
    if ($registration) {
        if (Test-WcmRecoveryPending) {
            throw 'Не удалось восстановить параметры подключения Windows. Повторите удаление после восстановления сети.'
        }
        & $sc delete $serviceName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось удалить регистрацию службы Коммутатора.' }
        # Windows can defer deletion until the last open service handle is closed.
        if (Get-CimInstance Win32_Service -Filter "Name='$serviceName'") {
            throw 'Windows ещё не удалила службу Коммутатора. Перезагрузите компьютер и повторите удаление.'
        }
    }

    # Keep identifiers in the file names so an interrupted write cannot leave a partial record.
    $tapRecords = @(Get-ChildItem -LiteralPath $install -File -Filter 'tap-*')
    foreach ($record in $tapRecords) {
        $adapters.Add([guid]::ParseExact($record.Name.Substring(4), 'D'))
    }
    if ($adapters.Count) {
        $installedAdapters = @(Get-InstalledTapAdapters)
        foreach ($id in ($adapters | Select-Object -Unique)) {
            if ($id -notin $installedAdapters) { continue }
            $result = Invoke-Tapctl @('delete', $id.ToString('B'))
            if ($result.ExitCode -ne 0) { throw "Не удалось удалить адаптер TAP-Windows6 $id. $($result.Message)" }
        }
    }
    $driverRecords = @(Get-ChildItem -LiteralPath $install -File -Filter 'driver-oem*.inf')
    foreach ($record in $driverRecords) {
        if ($record.Name -notmatch '\Adriver-(oem[0-9]+\.inf)\z') { continue }
        $published = $Matches[1]
        $installedInf = Join-Path $env:SystemRoot "INF\$published"
        $sourceInf = Join-Path $catalog 'TapDriver\OemVista.inf'
        if ((Test-Path -LiteralPath $installedInf) -and (Test-Path -LiteralPath $sourceInf) -and
            (Get-FileHash -LiteralPath $installedInf).Hash -eq (Get-FileHash -LiteralPath $sourceInf).Hash) {
            # Never remove a driver package from devices belonging to another application.
            if (-not (Get-CimInstance Win32_PnPSignedDriver -Filter "InfName='$published'")) {
                & $pnp /delete-driver $published | Out-Null
                if ($LASTEXITCODE -eq 3010) { $script:tapRestartRequired = $true }
                elseif ($LASTEXITCODE -ne 0) { throw "Не удалось удалить драйвер TAP-Windows6 $published." }
            }
        }
    }

    $groupRecords = @(Get-ChildItem -LiteralPath $install -File -Filter 'operator-S-1-*')
    $groupSids = @($groupRecords | ForEach-Object { $_.Name.Substring(9) })
    if ($createdGroup) { $groupSids += $createdGroup.Value }
    foreach ($sid in ($groupSids | Select-Object -Unique)) {
        $operatorGroupSid = [Security.Principal.SecurityIdentifier]::new($sid)
        if (Get-LocalGroup -SID $operatorGroupSid -ErrorAction SilentlyContinue) {
            Remove-LocalGroup -SID $operatorGroupSid
        }
    }

    if (Test-Path -LiteralPath $shortcut) {
        [IO.File]::Copy($shortcut, $stagedShortcut, $true)
        $link = (New-Object -ComObject WScript.Shell).CreateShortcut($stagedShortcut)
        if ($link.TargetPath -in $exe, $desktopExe) { [IO.File]::Delete($shortcut) }
    }
    [IO.File]::Delete($stagedShortcut)
    # Keep the maintenance entry point available if a running window still locks the executable.
    [IO.File]::Delete($desktopExe)
    # A partial profile deletion can remove tapctl. Never replay completed adapter work without it.
    foreach ($record in ($tapRecords + $groupRecords + $driverRecords)) { [IO.File]::Delete($record.FullName) }
    if ($profiles) { [IO.Directory]::Delete($profiles.FullName, $true) }
    # A retry with remaining profiles still needs the recovery executable and its library.
    [IO.File]::Delete($exe)
    [IO.File]::Delete($routingLibrary)
    $packageMarker = Join-Path $install "package-$PackageId"
    $remaining = @(Get-ChildItem -LiteralPath $root.FullName -Force)
    if ($remaining | Where-Object { $_.FullName -notin $installedSetup, $packageMarker }) {
        throw [IO.IOException]::new('В каталоге установки остались дополнительные файлы. Проверьте их и повторите удаление.')
    }
    [IO.File]::Delete($installedSetup)
    # The package owner removes its marker and can restore it if the directory is locked.
    if ($PackageId -ne [guid]::Empty -and (Test-Path -LiteralPath $packageMarker)) { return }
    [IO.File]::Delete($packageMarker)
    [IO.Directory]::Delete($root.FullName)
}

function Install-Commutator {
    $windows = Get-CimInstance Win32_OperatingSystem
    if ($windows.ProductType -ne 1 -or [int]$windows.BuildNumber -lt 19044 -or
        (Get-CimInstance Win32_Processor | Where-Object Architecture -ne 9)) {
        throw 'Для этого пакета нужна Windows 10 21H2 (сборка 19044) или новее, x64.'
    }
    $sourceExe = Join-Path $PSScriptRoot 'Commutator.exe'
    $sourceRoutingLibrary = Join-Path $PSScriptRoot 'commutator_routing.dll'
    if (-not (Test-Path -LiteralPath $sourceExe -PathType Leaf) -or
        -not (Test-Path -LiteralPath $sourceRoutingLibrary -PathType Leaf)) {
        throw 'Распакуйте пакет целиком: нужны Commutator.exe и commutator_routing.dll.'
    }
    $sourceDesktop = Join-Path $PSScriptRoot 'CommutatorDesktop.exe'
    if ($Desktop -and -not (Test-Path -LiteralPath $sourceDesktop -PathType Leaf)) {
        throw 'В пакете отсутствует оболочка Коммутатора.'
    }
    if ((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $shortcut) -or
        (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -or
        (Get-LocalGroup -Name $groupName -ErrorAction SilentlyContinue)) {
        throw 'Найдены компоненты прежней установки Коммутатора. Удалите её штатным способом.'
    }
    if (-not $VpnToolsArchive) {
        $openVpn = Get-CimInstance Win32_Service -Filter "Name='$openVpnServiceName'"
        if (-not $openVpn -or $openVpn.State -ne 'Running' -or
            -not (Test-Path -LiteralPath $tapctl -PathType Leaf)) {
            throw 'Установите или восстановите OpenVPN Community x64 с OpenVPN Interactive Service и драйвером TAP-Windows6.'
        }
    }
    $operatorSid = ([Security.Principal.NTAccount]::new($Operator)).Translate([Security.Principal.SecurityIdentifier])
    $existingAdapters = @(Get-NetAdapter -IncludeHidden | Select-Object -ExpandProperty Name)
    if ($existingAdapters -match '\ACommutator(?: Work| [0-9]+)?\z') {
        throw 'Найдены прежние адаптеры Wintun Коммутатора. Удалите адаптеры прежней установки.'
    }
    $tapNames = @(Get-CommutatorTapNames $OpenVpnConnections)
    foreach ($name in $tapNames) {
        if ($name -in $existingAdapters) { throw "Адаптер «$name» уже существует." }
    }

    $archive = $null
    try {
        if ($XrayArchive -or $XraySha256) {
            if (-not ($XrayArchive -and $XraySha256)) { throw 'Укажите архив Xray и его SHA-256.' }
            $path = (Resolve-Path -LiteralPath $XrayArchive).ProviderPath
            # Hash and extract from the same open stream.
            Add-Type -AssemblyName System.IO.Compression
            $stream = [IO.File]::OpenRead($path)
            try {
                if ((Get-FileHash -InputStream $stream).Hash -ne $XraySha256) {
                    throw 'SHA-256 архива Xray не совпадает.'
                }
                $stream.Position = 0
                $archive = [IO.Compression.ZipArchive]::new($stream)
            }
            catch { $stream.Dispose(); throw }
            foreach ($name in 'xray.exe', 'wintun.dll') {
                if (-not $archive.GetEntry($name)) { throw "В архиве Xray отсутствует $name." }
            }
        }

        # Program Files grants users read/execute only. Protect Profiles before writing any secrets or tools.
        $appAcl = [Security.AccessControl.DirectorySecurity]::new()
        $appAcl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)')
        $catalogAcl = [Security.AccessControl.DirectorySecurity]::new()
        $catalogAcl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        $null = [IO.Directory]::CreateDirectory($install, $appAcl)
        try {
            Copy-Item -LiteralPath $PSCommandPath -Destination $installedSetup
            if ($PackageId -ne [guid]::Empty) {
                [IO.File]::Create((Join-Path $install "package-$PackageId")).Dispose()
            }
            $null = [IO.Directory]::CreateDirectory($catalog, $catalogAcl)
            Copy-Item -LiteralPath $sourceExe -Destination $exe
            Copy-Item -LiteralPath $sourceRoutingLibrary -Destination $routingLibrary
            if ($Desktop) { Copy-Item -LiteralPath $sourceDesktop -Destination $desktopExe }
            if ($Mihomo) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'mihomo.exe') -Destination $catalog }
            if ($VpnToolsArchive) {
                Expand-Archive -LiteralPath $VpnToolsArchive -DestinationPath $catalog
                [IO.File]::WriteAllText($engineMarker, $OpenVpnConnections.ToString([Globalization.CultureInfo]::InvariantCulture))
                Install-TapDriver
            }
            if ($archive) {
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                $xray = Join-Path $catalog 'Xray'
                $null = [IO.Directory]::CreateDirectory($xray)
                foreach ($name in 'xray.exe', 'wintun.dll') {
                    [IO.Compression.ZipFileExtensions]::ExtractToFile($archive.GetEntry($name), (Join-Path $xray $name))
                }
            }

            $script:createdGroup = (New-LocalGroup -Name $groupName -Description 'Управление маршрутизацией Коммутатора').SID
            [IO.File]::Create((Join-Path $install "operator-$($createdGroup.Value)")).Dispose()
            Add-LocalGroupMember -SID $createdGroup -Member $operatorSid.Value
            foreach ($name in $tapNames) { New-CommutatorTapAdapter -Name $name }

            $registration = @{
                Name = $serviceName
                BinaryPathName = $serviceCommand
                DisplayName = 'Коммутатор'
                Description = 'Управляет VPN, DNS и маршрутизацией.'
                StartupType = 'Automatic'
            }
            if (-not $VpnToolsArchive) { $registration.DependsOn = $openVpnServiceName }
            $service = New-Service @registration
            $service.Dispose()
            # WScript.Shell cannot save a path with characters outside the system ANSI code page.
            $link = (New-Object -ComObject WScript.Shell).CreateShortcut($stagedShortcut)
            $link.TargetPath = if ($Desktop) { $desktopExe } else { $exe }
            if ($Desktop) { $link.IconLocation = "$exe,0" }
            $link.WorkingDirectory = $install
            $link.Save()
            [IO.File]::Move($stagedShortcut, $shortcut)
            Start-Service -Name $serviceName
        }
        catch {
            $failure = $_
            try { Remove-Installation -Rollback }
            catch { throw "Установка прервана: $failure. Откат не завершился: $_. Повторите удаление через -Uninstall." }
            throw $failure
        }
        Write-Output 'Коммутатор установлен. Откройте «Коммутатор» из меню «Пуск».'
    }
    finally { if ($archive) { $archive.Dispose() } }
}

$mutex = [Threading.Mutex]::new($false, 'Global\Commutator.Setup')
try {
    try { $locked = $mutex.WaitOne(0) }
    catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Установка или удаление Коммутатора уже выполняется.' }
    try {
        if ($Uninstall) {
            if (-not (Test-Path -LiteralPath $installedSetup -PathType Leaf)) {
                throw 'Установка, созданная этим пакетом, не найдена.'
            }
            Remove-Installation
            if ($PackageId -eq [guid]::Empty) { Write-Output 'Коммутатор удалён.' }
        }
        elseif ($RestoreAdapters) { Restore-CommutatorTapAdapters }
        else { Install-Commutator }
    }
    finally { $mutex.ReleaseMutex() }
}
finally { $mutex.Dispose() }
if ($PackageId -ne [guid]::Empty) {
    [pscustomobject]@{ RestartRequired = $tapRestartRequired }
}
