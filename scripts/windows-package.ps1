[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')][switch]$Install,
    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$OperatorSid,
    [Parameter(Mandatory, ParameterSetName = 'Uninstall')][switch]$Uninstall,
    [Parameter(ParameterSetName = 'Uninstall')][switch]$Quiet
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$maintenance = Join-Path $programFiles 'Commutator Maintenance'
$maintenanceScript = Join-Path $maintenance 'windows-package.ps1'
$appDirectory = Join-Path $programFiles 'Commutator'
$appSetup = Join-Path $appDirectory 'setup-windows.ps1'
$appExe = Join-Path $appDirectory 'Commutator.exe'
$desktopExe = Join-Path $appDirectory 'CommutatorDesktop.exe'
$serviceName = 'CommutatorRouting'
$profilesDirectory = Join-Path $appDirectory 'Profiles'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Коммутатор.lnk'
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Commutator'
$powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $administrator = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}
finally { $identity.Dispose() }

if ($Uninstall -and -not $Quiet) {
    Add-Type -AssemblyName System.Windows.Forms
    if (-not $administrator) {
        try {
            $null = Start-Process -FilePath $powershell -Verb RunAs -WindowStyle Hidden -ArgumentList @(
                '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $maintenanceScript), '-Uninstall')
        }
        catch {
            if ($_.Exception.NativeErrorCode -ne 1223) {
                $null = [Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Удаление Коммутатора')
            }
        }
        exit
    }
    $confirmation = [Windows.Forms.MessageBox]::Show(
        'Удалить Коммутатор, профили VPN и правила маршрутизации? Сначала выберите «Выйти из приложения» в системном трее.',
        'Удаление Коммутатора', 'YesNo', 'Question', 'Button2')
    if ($confirmation -ne 'Yes') { exit }
}
elseif (-not $administrator) { throw 'Нужны права администратора.' }

function Write-Step([string]$Message) {
    [Console]::WriteLine($Message)
}

function Assert-DesktopClosed {
    if (Get-CimInstance Win32_Process -Filter "SessionId <> 0 AND (Name='Commutator.exe' OR Name='CommutatorDesktop.exe')" |
        Where-Object { $_.ExecutablePath -in $appExe, $desktopExe }) {
        throw 'Закройте окно прежней версии или выберите «Выйти из приложения» в системном трее и повторите.'
    }
}

function Assert-InstalledDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or $item.FullName -ne $Path -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Каталог установки Коммутатора имеет неожиданный путь или тип.'
    }
}

function Remove-Package {
    Assert-InstalledDirectory $maintenance
    $record = Get-ItemProperty -LiteralPath $uninstallKey
    $packageId = [guid]::ParseExact($record.PackageId, 'D')
    if (Test-Path -LiteralPath (Join-Path $appDirectory "package-$packageId")) {
        Assert-DesktopClosed
        Write-Step 'Остановка и удаление Коммутатора…'
        $result = & $appSetup -Uninstall -PackageId $packageId
        if ($result.RestartRequired) { $script:restart = $true }
    }
    # UAC can run the uninstaller under a different account from the operator.
    $startupCommand = '"{0}"' -f $desktopExe
    foreach ($profile in Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue) {
        if ($profile.PSChildName -notmatch '^S-1-[0-9]+(?:-[0-9]+)+$') { continue }
        $run = Join-Path -Path ("Registry::{0}" -f $profile.Name) -ChildPath 'Software\Microsoft\Windows\CurrentVersion\Run'
        if ((Get-ItemProperty -LiteralPath $run -Name 'Commutator' -ErrorAction SilentlyContinue).Commutator -eq $startupCommand) {
            Remove-ItemProperty -LiteralPath $run -Name 'Commutator' -ErrorAction SilentlyContinue
        }
    }
    foreach ($file in 'LICENSE', 'LICENSE-Slint.md', 'THIRD_PARTY_NOTICES.md', 'windows-package.ps1') {
        [IO.File]::Delete((Join-Path $maintenance $file))
    }
    [IO.Directory]::Delete($maintenance)
    Remove-Item -LiteralPath $uninstallKey
}

function Assert-SameEngineFiles([string]$Archive, [string[]]$Names, [string]$Directory) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        foreach ($name in $Names) {
            $entry = $zip.GetEntry($name)
            if (-not $entry) { $entry = $zip.GetEntry($name.Replace('/', '\')) }
            $installed = Join-Path $Directory $name
            if (-not $entry -or -not (Test-Path -LiteralPath $installed -PathType Leaf)) {
                throw 'Состав VPN-движков отличается от установленного.'
            }
            $stream = $entry.Open()
            try {
                if ((Get-FileHash -InputStream $stream).Hash -ne (Get-FileHash -LiteralPath $installed).Hash) {
                    throw 'Версии VPN-движков отличаются от установленных. Этот пакет обновляет окно и службу.'
                }
            }
            finally { $stream.Dispose() }
        }
    }
    finally { $zip.Dispose() }
}

function Update-Package($Record, [string]$Version, $Dependencies) {
    Assert-InstalledDirectory $maintenance
    Assert-InstalledDirectory $appDirectory
    Assert-InstalledDirectory $profilesDirectory
    $packageId = [guid]::ParseExact($Record.PackageId, 'D')
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($Record.InstallLocation -ne $appDirectory -or
        -not (Test-Path -LiteralPath (Join-Path $appDirectory "package-$packageId") -PathType Leaf) -or
        $service.PathName -ne ('"{0}" --service' -f $appExe)) {
        throw 'Не удалось подтвердить, что прежняя установка принадлежит пакету Коммутатора.'
    }
    if ([version]$Version -lt [version]$Record.DisplayVersion) { throw 'Уже установлена более новая версия Коммутатора.' }
    Assert-DesktopClosed
    Assert-SameEngineFiles (Join-Path $PSScriptRoot 'EngineFiles.zip') @(
        'OpenVPN/openvpn.exe', 'AmneziaWG/amneziawg.exe', 'AmneziaWG/awg.exe', 'TapDriver/tap0901.cat'
    ) $profilesDirectory
    Assert-SameEngineFiles (Join-Path $PSScriptRoot $Dependencies.Xray.File) @('xray.exe', 'wintun.dll') (Join-Path $profilesDirectory 'Xray')

    $newShortcut = Join-Path $PSScriptRoot 'Commutator.lnk'
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($newShortcut)
    $link.TargetPath = $desktopExe
    $link.WorkingDirectory = $appDirectory
    $link.IconLocation = "$appExe,0"
    $link.Save()
    $updates = [ordered]@{
        'Commutator.exe' = $appExe
        'commutator_routing.dll' = Join-Path $appDirectory 'commutator_routing.dll'
        'CommutatorDesktop.exe' = $desktopExe
        'Commutator.lnk' = $shortcut
        'setup-windows.ps1' = $appSetup
        'windows-package.ps1' = $maintenanceScript
        'LICENSE' = Join-Path $maintenance 'LICENSE'
        'LICENSE-Slint.md' = Join-Path $maintenance 'LICENSE-Slint.md'
        'THIRD_PARTY_NOTICES.md' = Join-Path $maintenance 'THIRD_PARTY_NOTICES.md'
    }
    foreach ($name in $updates.Keys) {
        $path = $updates[$name]
        if (Test-Path -LiteralPath $path) {
            $file = Get-Item -LiteralPath $path -Force
            if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Неожиданный тип файла $name."
            }
            [IO.File]::Copy($path, (Join-Path $PSScriptRoot ("previous-" + $name)))
        }
    }

    Write-Step 'Обновление окна и системной службы…'
    $changed = [Collections.Generic.List[string]]::new()
    $restartOld = $service.State -eq 'Running'
    $handle = Get-Service -Name $serviceName
    try {
        if ($restartOld) { Stop-Service -Name $serviceName }
        $handle.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
        $stopped = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        if ($stopped.ExitCode -ne 0 -or (Test-Path -LiteralPath (Join-Path $profilesDirectory 'dns-policy.v1'))) {
            throw 'Служба не подтвердила штатную остановку. Повторите после восстановления сети.'
        }
        Assert-DesktopClosed
        foreach ($name in $updates.Keys) {
            $changed.Add($name)
            [IO.File]::Copy((Join-Path $PSScriptRoot $name), $updates[$name], $true)
        }
        Start-Service -Name $serviceName
        Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayVersion -Value $Version
        Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayIcon -Value $desktopExe
    }
    catch {
        $failure = $_
        try {
            if ($changed.Count) {
                $handle.Refresh()
                if ($handle.Status -eq 'Running') { Stop-Service -Name $serviceName }
                $handle.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
                foreach ($name in $changed) {
                    $backup = Join-Path $PSScriptRoot ("previous-" + $name)
                    if (Test-Path -LiteralPath $backup) { [IO.File]::Copy($backup, $updates[$name], $true) }
                    else { [IO.File]::Delete($updates[$name]) }
                }
                Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayVersion -Value $Record.DisplayVersion
                Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayIcon -Value $Record.DisplayIcon
            }
            $handle.Refresh()
            if ($restartOld -and $handle.Status -eq 'Stopped') { Start-Service -Name $serviceName }
        }
        catch {
            [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'KeepRollback'), '')
            throw "$failure Откат обновления не завершился: $_. Резервные копии сохранены в $PSScriptRoot."
        }
        throw $failure
    }
    finally { $handle.Dispose() }
}

function Install-Package {
    $system = Get-CimInstance Win32_OperatingSystem
    if ($system.ProductType -ne 1 -or [int]$system.BuildNumber -lt 22000 -or
        (Get-CimInstance Win32_Processor | Where-Object Architecture -ne 9)) {
        throw 'Для этого пакета нужна Windows 11 x64.'
    }
    $appInfo = [xml][IO.File]::ReadAllText((Join-Path $PSScriptRoot 'AppInfo.plist'))
    $version = $appInfo.SelectSingleNode("/plist/dict/key[.='CFBundleShortVersionString']/following-sibling::string[1]").InnerText
    if ($version -notmatch '\A\d+(?:\.\d+){1,3}\z') { throw 'В пакете не указана версия Коммутатора.' }
    $dependencies = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'windows-package-dependencies.psd1')
    if ((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $dependencies.Xray.File) -Algorithm SHA256).Hash -ne $dependencies.Xray.Sha256) {
        throw 'Архив Xray повреждён. Получите установщик заново.'
    }
    if (Test-Path -LiteralPath $uninstallKey) {
        Update-Package (Get-ItemProperty -LiteralPath $uninstallKey) $version $dependencies
        return
    }
    if ((Test-Path -LiteralPath $maintenance) -or (Test-Path -LiteralPath $appDirectory) -or
        (Get-Service $serviceName -ErrorAction SilentlyContinue) -or
        (Get-LocalGroup 'Commutator Operators' -ErrorAction SilentlyContinue)) {
        throw 'Найдена ручная установка Коммутатора. Удалите её штатным способом перед установкой пакета.'
    }
    $operatorAccount = [Security.Principal.SecurityIdentifier]::new($OperatorSid).Translate([Security.Principal.NTAccount]).Value

    $packageId = [guid]::NewGuid().ToString()
    $permissions = [Security.AccessControl.DirectorySecurity]::new()
    $permissions.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)')
    $null = [IO.Directory]::CreateDirectory($maintenance, $permissions)
    try {
        foreach ($file in 'LICENSE', 'LICENSE-Slint.md', 'THIRD_PARTY_NOTICES.md', 'windows-package.ps1') {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $maintenance
        }
        $null = New-Item -Path $uninstallKey
        $properties = @{
            DisplayName = 'Коммутатор'
            DisplayVersion = $version
            DisplayIcon = $desktopExe
            InstallLocation = $appDirectory
            PackageId = $packageId
            Desktop = $true
        }
        $properties.UninstallString = '"{0}" -WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -File "{1}" -Uninstall' -f $powershell, $maintenanceScript
        $properties.QuietUninstallString = $properties.UninstallString + ' -Quiet'
        foreach ($property in $properties.GetEnumerator()) {
            $null = New-ItemProperty -LiteralPath $uninstallKey -Name $property.Key -Value $property.Value -PropertyType String
        }
        foreach ($property in 'NoModify', 'NoRepair') {
            $null = New-ItemProperty -LiteralPath $uninstallKey -Name $property -Value 1 -PropertyType DWord
        }
        Write-Step 'Установка движков, драйвера и службы…'
        $registration = @{
            Operator = $operatorAccount
            PackageId = $packageId
            VpnToolsArchive = Join-Path $PSScriptRoot 'EngineFiles.zip'
            XrayArchive = Join-Path $PSScriptRoot $dependencies.Xray.File
            XraySha256 = $dependencies.Xray.Sha256
        }
        $result = & (Join-Path $PSScriptRoot 'setup-windows.ps1') @registration
        if ($result.RestartRequired) { $script:restart = $true }
    }
    catch {
        $failure = $_
        try {
            if ((Get-ItemProperty -LiteralPath $uninstallKey -Name PackageId -ErrorAction SilentlyContinue).PackageId -eq $packageId) {
                Remove-Package
            }
            else {
                foreach ($file in 'LICENSE', 'LICENSE-Slint.md', 'THIRD_PARTY_NOTICES.md', 'windows-package.ps1') {
                    [IO.File]::Delete((Join-Path $maintenance $file))
                }
                if (Test-Path -LiteralPath $uninstallKey) { Remove-Item -LiteralPath $uninstallKey }
                [IO.Directory]::Delete($maintenance)
            }
        }
        catch { throw "$failure Откат не завершился. Откройте список установленных приложений Windows и повторите удаление. $_" }
        throw $failure
    }
}

$restart = $false
$mutex = [Threading.Mutex]::new($false, 'Global\Commutator.Package')
try {
    try { $locked = $mutex.WaitOne(0) }
    catch [Threading.AbandonedMutexException] { $locked = $true }
    if (-not $locked) { throw 'Установка или удаление Коммутатора уже выполняется.' }
    try {
        if ($Install) { Install-Package }
        else { Remove-Package }
    }
    finally { $mutex.ReleaseMutex() }
}
catch {
    $message = $_.Exception.Message
    if ($restart) { $message += ' Windows требует перезагрузку для завершения изменений драйверов.' }
    if ($Install -or $Quiet) { [Console]::Error.WriteLine($message) }
    else { $null = [Windows.Forms.MessageBox]::Show($message, 'Удаление Коммутатора', 'OK', 'Error') }
    exit 1
}
finally { $mutex.Dispose() }
if ($Uninstall -and -not $Quiet) {
    $message = 'Коммутатор удалён.'
    if ($restart) { $message += ' Перезагрузите компьютер для завершения удаления драйверов.' }
    $null = [Windows.Forms.MessageBox]::Show($message, 'Удаление Коммутатора')
}
if ($restart) { exit 3010 }
