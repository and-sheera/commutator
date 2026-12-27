[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Install')][switch]$Install,
    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$PublisherSource,
    [Parameter(ParameterSetName = 'Install')]
    [Parameter(Mandatory, ParameterSetName = 'VerifyUpdate')]
    [Parameter(Mandatory, ParameterSetName = 'ApplyUpdate')]
    [version]$UpdateVersion,
    [Parameter(Mandatory, ParameterSetName = 'VerifyUpdate')][switch]$VerifyUpdate,
    [Parameter(Mandatory, ParameterSetName = 'ApplyUpdate')][switch]$ApplyUpdate,
    [Parameter(Mandatory, ParameterSetName = 'VerifyUpdate')]
    [Parameter(Mandatory, ParameterSetName = 'ApplyUpdate')][string]$UpdatePath,
    [Parameter(Mandatory, ParameterSetName = 'ApplyUpdate')][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$UpdateSha256,
    [Parameter(Mandatory, ParameterSetName = 'ApplyUpdate')][int]$DesktopProcess,
    [Parameter(Mandatory, ParameterSetName = 'ApplyUpdate')][int]$ClientProcess,
    [Parameter(Mandatory, ParameterSetName = 'Uninstall')][switch]$Uninstall,
    [Parameter(ParameterSetName = 'Uninstall')][switch]$KeepMaintenance,
    [Parameter(ParameterSetName = 'Uninstall')][switch]$Quiet
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
# A process elevated over a standard user's session must load only inbox PowerShell modules.
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$maintenance = Join-Path $programFiles 'Commutator Maintenance'
$maintenanceScript = Join-Path $maintenance 'windows-package.ps1'
$appDirectory = Join-Path $programFiles 'Commutator'
$appSetup = Join-Path $appDirectory 'setup-windows.ps1'
$appExe = Join-Path $appDirectory 'Commutator.exe'
$desktopExe = Join-Path $appDirectory 'CommutatorDesktop.exe'
$serviceName = 'CommutatorRouting'
$profilesDirectory = Join-Path $appDirectory 'Profiles'
$routingUpdate = Join-Path $profilesDirectory 'routing-update.v1'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Коммутатор.lnk'
$packageKey = 'HKLM:\SOFTWARE\Commutator'
$protocolKey = 'HKLM:\SOFTWARE\Classes\commutator-overview'
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Commutator_is1'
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
        'Удалить Коммутатор, профили VPN и правила маршрутизации? Если Коммутатор открыт, выберите «Выйти» в меню значка рядом с часами.',
        'Удаление Коммутатора', 'YesNo', 'Question', 'Button2')
    if ($confirmation -ne 'Yes') { exit }
}
elseif (-not $administrator -and -not $VerifyUpdate) { throw 'Нужны права администратора.' }

function Write-Step([string]$Message) {
    [Console]::WriteLine($Message)
}

function Set-NotificationShortcut([string]$Path) {
    # Commit closes the property store even if Windows cannot replace the file.
    # Reopen it and write both properties again, with the same backoff as Set-PackageFile.
    for ($delay = 10; ; $delay *= 2) {
        try {
            Write-NotificationShortcutProperties $Path
            return
        }
        catch [Runtime.InteropServices.COMException] {
            if ($_.Exception.HResult -ne 0x80070497 -or $delay -gt 320) { throw }
            Start-Sleep -Milliseconds $delay
        }
    }
}

function Write-NotificationShortcutProperties([string]$Path) {
    # WScript.Shell cannot set the two AppUserModel properties. A stub CLSID keeps
    # protocol-only notifications actionable in the notification center without a COM server.
    if (-not ('CommutatorShortcut' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class CommutatorShortcut {
    [StructLayout(LayoutKind.Sequential)]
    struct Key { public Guid Format; public uint Id; }
    [StructLayout(LayoutKind.Explicit, Size = 24)]
    struct Variant {
        [FieldOffset(0)] public ushort Type;
        [FieldOffset(8)] public IntPtr Value;
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IPropertyStore {
        void GetCount(out uint count);
        void GetAt(uint index, out Key key);
        void GetValue(ref Key key, out Variant value);
        void SetValue(ref Key key, ref Variant value);
        void Commit();
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, PreserveSig = false)]
    static extern void SHGetPropertyStoreFromParsingName(string path, IntPtr context, uint flags,
        ref Guid iid, out IPropertyStore store);

    public static void Set(string path) {
        Guid iid = typeof(IPropertyStore).GUID;
        IPropertyStore store;
        SHGetPropertyStoreFromParsingName(path, IntPtr.Zero, 2, ref iid, out store); // GPS_READWRITE
        try {
            var key = new Key { Format = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), Id = 5 };
            var value = new Variant { Type = 31, Value = Marshal.StringToCoTaskMemUni("Commutator.Desktop") };
            try { store.SetValue(ref key, ref value); }
            finally { Marshal.FreeCoTaskMem(value.Value); }
            key.Id = 26;
            value = new Variant { Type = 72, Value = Marshal.AllocCoTaskMem(16) };
            try {
                Marshal.Copy(new Guid("C78A7618-90A6-4DC6-BAC0-50582BDBB57A").ToByteArray(), 0, value.Value, 16);
                store.SetValue(ref key, ref value);
            }
            finally { Marshal.FreeCoTaskMem(value.Value); }
            store.Commit();
        }
        finally { Marshal.ReleaseComObject(store); }
    }
}
'@
    }
    [CommutatorShortcut]::Set($Path)
}

function Get-OverviewCommand {
    @{ Path = "$protocolKey\shell\open\command"; Value = '"{0}" --overview' -f $desktopExe }
}

function Test-OverviewProtocol {
    $command = Get-OverviewCommand
    (Test-Path -LiteralPath $command.Path) -and
        (Get-Item -LiteralPath $command.Path).GetValue('') -eq $command.Value
}

function Register-OverviewProtocol {
    if (Test-Path -LiteralPath $protocolKey) {
        if (Test-OverviewProtocol) { return $false }
        throw 'Протокол открытия «Обзора» уже занят другим приложением.'
    }
    $null = New-Item -Path $protocolKey
    try {
        Set-Item -LiteralPath $protocolKey -Value 'URL:Коммутатор'
        $null = New-ItemProperty -LiteralPath $protocolKey -Name 'URL Protocol' -Value '' -PropertyType String
        $command = Get-OverviewCommand
        $null = New-Item -Path $command.Path -Force
        # Never pass the incoming URI or its arguments to the desktop process.
        Set-Item -LiteralPath $command.Path -Value $command.Value
        return $true
    }
    catch {
        Remove-Item -LiteralPath $protocolKey -Recurse
        throw
    }
}

function Unregister-OverviewProtocol {
    if (Test-OverviewProtocol) { Remove-Item -LiteralPath $protocolKey -Recurse }
}

function Assert-DesktopClosed {
    if (Get-CimInstance Win32_Process -Filter "SessionId <> 0 AND (Name='Commutator.exe' OR Name='CommutatorDesktop.exe')" |
        Where-Object { $_.ExecutablePath -in $appExe, $desktopExe }) {
        $failure = [InvalidOperationException]::new('Коммутатор ещё открыт. Выберите «Выйти» в меню значка рядом с часами и повторите попытку.')
        $failure.Data['DesktopOpen'] = $true
        throw $failure
    }
}

function Get-RemovalErrorCode([Exception]$Failure) {
    if ($Failure.Data['DesktopOpen']) { return 32 }
    # A locked profile or file after service removal leaves a retryable partial installation.
    if ($Failure.GetBaseException() -is [IO.IOException] -and
        !(Get-CimInstance Win32_Service -Filter "Name='$serviceName'")) { return 145 }
    return 1
}

function Assert-InstalledDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or $item.FullName -ne $Path -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Каталог установки Коммутатора имеет неожиданный путь или тип.'
    }
}

function Get-NormalizedVersion([version]$Version) {
    [version]::new($Version.Major, $Version.Minor, [Math]::Max(0, $Version.Build), [Math]::Max(0, $Version.Revision))
}

function New-PrivatePackageDirectory([string]$Purpose) {
    $directory = Join-Path $programFiles ("Commutator-$Purpose-" + [guid]::NewGuid().ToString('N'))
    $permissions = [Security.AccessControl.DirectorySecurity]::new()
    $permissions.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    $null = [IO.Directory]::CreateDirectory($directory, $permissions)
    $directory
}

function Get-PackagePublisher([string]$Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -eq 'NotSigned') { return '' }
    if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode') {
        throw 'Не удалось подтвердить подпись пакета Коммутатора.'
    }
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha256.ComputeHash($signature.SignerCertificate.RawData)).Replace('-', '') }
    finally { $sha256.Dispose() }
}

function Assert-UpdateVersion($Record, [version]$Version) {
    if ($Record.InstallLocation -ne $appDirectory -or $Version -le (Get-NormalizedVersion $Record.DisplayVersion)) {
        throw 'Для обновления нужна более новая версия официального пакета Коммутатора.'
    }
}

function Assert-UpdatePackage([string]$Path) {
    $record = Get-ItemProperty -LiteralPath $packageKey
    Assert-UpdateVersion $record $UpdateVersion
    if (-not $record.UpdatePublisher -or (Get-PackagePublisher $Path) -cne $record.UpdatePublisher) {
        throw 'Подпись пакета не совпадает с подписью установленного издателя.'
    }
    $metadata = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    $version = [version]::new($metadata.FileMajorPart, $metadata.FileMinorPart, $metadata.FileBuildPart, $metadata.FilePrivatePart)
    if (-not $metadata.OriginalFilename -or $metadata.OriginalFilename.TrimEnd() -cne 'Commutator-Setup-x64.exe' -or
        $version -ne $UpdateVersion) {
        throw 'Версия скачанного пакета не совпадает с версией выпуска.'
    }
}

function Invoke-VerifiedUpdate {
    Assert-InstalledDirectory $maintenance
    if ($UpdatePath -notmatch '\A[A-Za-z]:\\[^:]+\\Commutator-Setup-x64\.exe\z') {
        throw 'Не удалось найти скачанный установщик.'
    }
    $stage = New-PrivatePackageDirectory 'Update'
    $package = Join-Path $stage 'Commutator-Setup-x64.exe'
    try {
        # Validate the protected copy that will run. The downloaded file belongs to the operator.
        $source = [IO.File]::Open($UpdatePath, 'Open', 'Read', 'Read')
        try {
            if ($source.Length -le 0 -or $source.Length -gt 256MB) { throw 'Недопустимый размер пакета обновления.' }
            $destination = [IO.File]::Open($package, 'CreateNew', 'Write', 'None')
            try { $source.CopyTo($destination) }
            finally { $destination.Dispose() }
        }
        finally { $source.Dispose() }
        # A different build can have the same publisher and version as the confirmed download.
        if ((Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash -ne $UpdateSha256) {
            throw 'Пакет обновления изменился. Скачайте его заново.'
        }
        Assert-UpdatePackage $package

        # Wait only for this window and its client. Setup also checks other sessions under the package mutex.
        foreach ($process in @(Get-Process -Id $DesktopProcess, $ClientProcess -ErrorAction SilentlyContinue)) {
            if ($process.Path -in $appExe, $desktopExe -and -not $process.WaitForExit(15000)) {
                throw 'Выберите «Выйти» в меню значка рядом с часами и повторите обновление.'
            }
        }
        $process = Start-Process -FilePath $package -WorkingDirectory $stage -ArgumentList @(
            "/UPDATEVERSION=$($UpdateVersion.ToString(4))", '/NORESTART', '/RESTARTEXITCODE=3010') -Wait -PassThru
        try { return $process.ExitCode }
        finally { $process.Dispose() }
    }
    finally {
        [IO.File]::Delete($package)
        [IO.Directory]::Delete($stage)
    }
}

if ($VerifyUpdate) {
    try { Assert-UpdatePackage $UpdatePath; exit 0 }
    catch { exit 1 }
}
if ($ApplyUpdate) {
    try { exit (Invoke-VerifiedUpdate) }
    catch {
        Add-Type -AssemblyName System.Windows.Forms
        $null = [Windows.Forms.MessageBox]::Show(
            "$($_.Exception.Message) Откройте «Коммутатор» из меню «Пуск».", 'Обновление Коммутатора', 'OK', 'Error')
        exit 1
    }
}

function Remove-PackageApplication([guid]$PackageId) {
    Assert-InstalledDirectory $appDirectory
    $files = @(Get-ChildItem -LiteralPath $appDirectory -Force)
    $markers = @($files | Where-Object Name -Like 'package-*')
    if ($PackageId -eq [guid]::Empty -or $markers.Count -ne 1 -or $markers[0].Name -ne "package-$PackageId" -or
        $markers[0].PSIsContainer -or ($markers[0].Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $markers[0].Length -ne 0) {
        throw 'Не удалось подтвердить принадлежность папки Коммутатору. Восстановите исходную установку и повторите удаление.'
    }
    if ($files.Count -gt 1) {
        Assert-PackageFile $appSetup
        Assert-DesktopClosed
        Write-Step 'Останавливаем службу и восстанавливаем настройки сети…'
        $result = & $appSetup -Uninstall -PackageId $PackageId
        if ($result.RestartRequired) { $script:restart = $true }
    }
    # Older setup scripts remove the directory themselves.
    if (!(Test-Path -LiteralPath $appDirectory)) { return }
    Assert-InstalledDirectory $appDirectory
    $remaining = @(Get-ChildItem -LiteralPath $appDirectory -Force)
    if ($remaining.Count -ne 1 -or $remaining[0].FullName -ne $markers[0].FullName -or
        (Get-CimInstance Win32_Service -Filter "Name='$serviceName'")) {
        throw [IO.IOException]::new('Остались файлы или служба Коммутатора. Повторите удаление.')
    }
    [IO.File]::Delete($markers[0].FullName)
    try { [IO.Directory]::Delete($appDirectory) }
    catch {
        # A shell can hold an empty directory open after the last file has gone.
        Assert-InstalledDirectory $appDirectory
        if (!(Get-ChildItem -LiteralPath $appDirectory -Force)) {
            [IO.File]::Open($markers[0].FullName, 'CreateNew').Dispose()
        }
        throw
    }
}

function Remove-Package([bool]$PreserveMaintenance = $false) {
    if ($PreserveMaintenance) { Write-Step 'Проверяем установку Коммутатора…' }
    Assert-InstalledDirectory $maintenance
    $licenses = 'LICENSE', 'LICENSE-Slint.md', 'THIRD_PARTY_NOTICES.md', 'THIRD_PARTY_LICENSES.txt'
    if (Get-ChildItem -LiteralPath $maintenance -Force | Where-Object { $_.Name -notin ($licenses + 'windows-package.ps1') }) {
        throw 'В каталоге обслуживания остались дополнительные файлы. Проверьте их и повторите удаление.'
    }
    $record = Get-ItemProperty -LiteralPath $packageKey
    if ($record.InstallLocation -ne $appDirectory) { throw 'Путь установки Коммутатора не совпадает с зарегистрированным.' }
    if (Test-Path -LiteralPath $appDirectory) {
        Remove-PackageApplication ([guid]::ParseExact($record.PackageId, 'D'))
    }
    # A previous attempt can have finished setup but failed to remove the package registration.
    if ((Test-Path -LiteralPath $appDirectory) -or (Get-CimInstance Win32_Service -Filter "Name='$serviceName'")) {
        throw 'Остались файлы или служба Коммутатора. Устраните причину ошибки и повторите удаление.'
    }
    if ($PreserveMaintenance) { Write-Step 'Удаляем настройки автозапуска и файлы обслуживания…' }
    Unregister-OverviewProtocol
    # UAC can run the uninstaller under a different account from the operator.
    $startupCommand = '"{0}"' -f $desktopExe
    foreach ($profile in Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue) {
        if ($profile.PSChildName -notmatch '^S-1-[0-9]+(?:-[0-9]+)+$') { continue }
        $run = Join-Path -Path ("Registry::{0}" -f $profile.Name) -ChildPath 'Software\Microsoft\Windows\CurrentVersion\Run'
        if ((Get-ItemProperty -LiteralPath $run -Name 'Commutator' -ErrorAction SilentlyContinue).Commutator -eq $startupCommand) {
            Remove-ItemProperty -LiteralPath $run -Name 'Commutator' -ErrorAction SilentlyContinue
        }
    }
    foreach ($file in $licenses) {
        [IO.File]::Delete((Join-Path $maintenance $file))
    }
    if ($PreserveMaintenance) {
        Remove-Item -LiteralPath $packageKey
        return
    }

    # First-install rollback has no Inno entry point. Keep the script recoverable until deregistration.
    Assert-PackageFile $maintenanceScript
    $scriptBytes = [IO.File]::ReadAllBytes($maintenanceScript)
    $permissions = [IO.Directory]::GetAccessControl($maintenance)
    [IO.File]::Delete($maintenanceScript)
    try {
        [IO.Directory]::Delete($maintenance)
        Remove-Item -LiteralPath $packageKey
    }
    catch {
        $null = [IO.Directory]::CreateDirectory($maintenance, $permissions)
        Assert-InstalledDirectory $maintenance
        $stream = [IO.File]::Open($maintenanceScript, 'CreateNew', 'Write', 'None')
        try { $stream.Write($scriptBytes, 0, $scriptBytes.Length) }
        finally { $stream.Dispose() }
        throw
    }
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

function Start-InstalledService($Handle, [bool]$Resume) {
    if ($Resume) {
        [IO.File]::WriteAllText($routingUpdate, 'starting')
        $Handle.Start([string[]]@('resume-directions'))
    }
    else { $Handle.Start() }
    $Handle.WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    if (-not $Resume) { return }

    Write-Step 'Восстановление маршрутизации…'
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    do {
        $state = [IO.File]::ReadAllText($routingUpdate)
        $Handle.Refresh()
        if ($state -eq 'failed' -or $Handle.Status -ne 'Running') {
            throw 'Служба не смогла восстановить маршрутизацию.'
        }
        if ($state -eq 'restored') { return }
        Start-Sleep -Milliseconds 250
    } while ($elapsed.Elapsed -lt [TimeSpan]::FromMinutes(5))
    throw 'Служба не подтвердила восстановление маршрутизации.'
}

function Stop-InstalledService($Handle) {
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    $Handle.Refresh()
    while ($Handle.Status -eq 'StartPending') {
        if ($elapsed.Elapsed -ge [TimeSpan]::FromSeconds(60)) { throw 'Служба не завершила запуск.' }
        Start-Sleep -Milliseconds 250
        $Handle.Refresh()
    }
    if ($Handle.Status -notin 'Stopped', 'StopPending') { $Handle.Stop() }
    $Handle.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
}

function Set-PackageFile([string]$Source, [string]$Destination, [switch]$Restoring) {
    # Stage on the destination volume. Even rollback must leave the backup intact.
    $temporary = $Destination + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::Copy($Source, $temporary)
        if (![IO.File]::Exists($Destination)) {
            [IO.File]::Move($temporary, $Destination)
            return
        }
        # A scanner can still hold the new file when a different component
        # forces rollback. Give restoration a longer, bounded wait before
        # leaving the service stopped and the entire backup set intact.
        $retries = if ($Restoring) { 13 } else { 6 }
        for ($delay = 10; ; $delay = [Math]::Min(2 * $delay, 320)) {
            try {
                [IO.File]::Replace($temporary, $Destination, [NullString]::Value)
                return
            }
            catch [IO.IOException] {
                if ($retries -le 0 -or ($_.Exception.HResult -band 0xffff) -notin 32, 33, 1175) { throw }
                $retries--
                Start-Sleep -Milliseconds $delay
            }
        }
    }
    catch {
        [IO.File]::Delete($temporary)
        throw
    }
}

function Get-LegacyRoutingRollback {
    $candidate = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'Commutator.exe')))
    $candidate.GetType('Commutator.LegacyRoutingRollback', $true)
}

function Set-MihomoRecovery {
    $candidate = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'Commutator.exe')))
    $recovery = $candidate.GetType('Commutator.MihomoServiceRecovery', $true)
    $recovery::Configure()
}

function Assert-PackageFile([string]$Path) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Неожиданный тип файла $($file.Name)."
    }
}

function Update-Package($Record, [string]$Version, $Dependencies, [string]$Publisher, [string]$Rollback) {
    Assert-InstalledDirectory $maintenance
    Assert-InstalledDirectory $appDirectory
    Assert-InstalledDirectory $profilesDirectory
    $packageId = [guid]::ParseExact($Record.PackageId, 'D')
    $uninstallRecord = Get-ItemProperty -LiteralPath $uninstallKey -ErrorAction SilentlyContinue
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if ($Record.InstallLocation -ne $appDirectory -or
        -not (Test-Path -LiteralPath (Join-Path $appDirectory "package-$packageId") -PathType Leaf) -or
        $service.PathName -ne ('"{0}" --service' -f $appExe)) {
        throw 'Не удалось подтвердить, что прежняя установка принадлежит пакету Коммутатора.'
    }
    if ($service.State -notin 'Running', 'Stopped') {
        throw 'Дождитесь завершения запуска или остановки службы Коммутатора и повторите обновление.'
    }
    $packageVersion = Get-NormalizedVersion $Version
    if ($UpdateVersion) {
        Assert-UpdateVersion $Record $UpdateVersion
        if ($packageVersion -ne $UpdateVersion -or -not $Publisher -or $Publisher -cne $Record.UpdatePublisher) {
            throw 'Издатель или версия пакета изменились. Повторите проверку обновлений.'
        }
    }
    elseif ($packageVersion -lt (Get-NormalizedVersion $Record.DisplayVersion)) {
        throw 'Уже установлена более новая версия Коммутатора.'
    }
    Assert-DesktopClosed
    $engines = @('OpenVPN/openvpn.exe', 'TapDriver/tap0901.cat')
    if (!$Dependencies.Mihomo) {
        $engines += @('AmneziaWG/amneziawg.exe', 'AmneziaWG/awg.exe')
        Assert-SameEngineFiles (Join-Path $PSScriptRoot $Dependencies.Xray.File) @('xray.exe', 'wintun.dll') (Join-Path $profilesDirectory 'Xray')
    }
    Assert-SameEngineFiles (Join-Path $PSScriptRoot 'EngineFiles.zip') $engines $profilesDirectory

    $newShortcut = Join-Path $PSScriptRoot 'Commutator.lnk'
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($newShortcut)
    $link.TargetPath = $desktopExe
    $link.WorkingDirectory = $appDirectory
    $link.IconLocation = "$appExe,0"
    $link.Save()
    Set-NotificationShortcut $newShortcut
    $updates = [ordered]@{
        'commutator_routing.dll' = Join-Path $appDirectory 'commutator_routing.dll'
        'CommutatorDesktop.exe' = $desktopExe
        'Commutator.lnk' = $shortcut
        'setup-windows.ps1' = $appSetup
        'windows-package.ps1' = $maintenanceScript
        'LICENSE' = Join-Path $maintenance 'LICENSE'
        'LICENSE-Slint.md' = Join-Path $maintenance 'LICENSE-Slint.md'
        'THIRD_PARTY_NOTICES.md' = Join-Path $maintenance 'THIRD_PARTY_NOTICES.md'
        'THIRD_PARTY_LICENSES.txt' = Join-Path $maintenance 'THIRD_PARTY_LICENSES.txt'
    }
    if ($Dependencies.Mihomo) {
        $engine = Join-Path $profilesDirectory 'mihomo.exe'
        if (Test-Path -LiteralPath $engine) { Assert-PackageFile $engine }
        if (![IO.File]::Exists($engine) -or (Get-FileHash -LiteralPath $engine).Hash -ne $Dependencies.MihomoSha256) {
            $updates['mihomo.exe'] = $engine
        }
    }
    $backups = @{}
    foreach ($name in $updates.Keys) {
        $path = $updates[$name]
        if (Test-Path -LiteralPath $path) {
            Assert-PackageFile $path
            $backups[$name] = Join-Path $Rollback $name
            [IO.File]::Copy($path, $backups[$name])
        }
    }

    if ($service.State -eq 'Running' -and !$backups.ContainsKey('setup-windows.ps1')) {
        throw 'Не удалось определить версию защиты службы. Восстановите файл setup-windows.ps1 и повторите обновление.'
    }
    Write-Step 'Обновление окна и системной службы…'
    $changed = [Collections.Generic.List[string]]::new()
    $restartOld = $service.State -eq 'Running'
    $captureRouting = $restartOld -and $null -ne $UpdateVersion
    $enabledPath = Join-Path $profilesDirectory 'routing-enabled'
    if ($Dependencies.ContainsKey('Minimal') -and $Dependencies.Minimal -and (Test-Path -LiteralPath $enabledPath)) {
        throw 'Тестовая версия работает без защиты. Выключите VPN в Коммутаторе и повторите установку.'
    }
    $priorSetup = if ($backups.ContainsKey('setup-windows.ps1')) {
        [IO.File]::ReadAllText($backups['setup-windows.ps1'])
    }
    $legacy = $null -ne $priorSetup -and !$priorSetup.Contains('--recover-network')
    $priorWcm = $null -ne $priorSetup -and $priorSetup.Contains('OwnsWcmBadStateTracking')
    $handoff = $null
    $savedExe = Join-Path $Rollback 'Commutator.exe'
    $keep = Join-Path $Rollback 'KeepRollback'
    $withdrawn = $false
    $candidatePublished = $false
    $protocolAdded = $false
    $registration = @(
        @{ Key = $packageKey; Name = 'DisplayVersion'; Value = $Version; Previous = $Record.DisplayVersion }
        @{ Key = $packageKey; Name = 'UpdatePublisher'; Value = $Publisher; Previous = $Record.UpdatePublisher }
        if ($uninstallRecord) {
            @{ Key = $uninstallKey; Name = 'DisplayVersion'; Value = $Version; Previous = $uninstallRecord.DisplayVersion }
        }
    )
    $published = [Collections.Generic.List[object]]::new()
    $resume = $false
    $handle = Get-Service -Name $serviceName
    try {
        # Reserve the backup before any changes, even if a later error leaves the disk full.
        [IO.File]::WriteAllText($keep, '')
        if ($captureRouting) { [IO.File]::WriteAllText($routingUpdate, 'prepare') }
        # A final operator command can still enable routing until the legacy service stops.
        if ($legacy -and $restartOld) {
            $handoff = Get-LegacyRoutingRollback
            $handoff::Protect()
        }
        Stop-InstalledService $handle
        if ($captureRouting) {
            $state = [IO.File]::ReadAllText($routingUpdate)
            if ($state -notin 'active', 'off') { throw 'Служба не сохранила состояние маршрутизации.' }
            $resume = $state -eq 'active'
        }
        $stopped = Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
        # A manual retry can find the service stopped and the previous routing intent still protected.
        if (Test-Path -LiteralPath $enabledPath -PathType Leaf) { $resume = $true }
        # Without the EXE, only a fully republished service can clean up after a crash on startup.
        $repair = !$restartOld -and !$UpdateVersion -and !(Test-Path -LiteralPath $appExe)
        $clean = $stopped.ExitCode -eq 0 -and !(Test-Path -LiteralPath (Join-Path $profilesDirectory 'dns-policy.v1'))
        if ($stopped.State -ne 'Stopped' -or (!$repair -and !$clean)) {
            throw 'Служба не подтвердила штатную остановку. Повторите после восстановления сети.'
        }
        if ($handoff -and !$resume) {
            $handoff::ConfirmOff()
            $handoff = $null
        }
        Assert-DesktopClosed
        # Both SCM and the desktop use this entry point. Publish it last in either direction.
        if (Test-Path -LiteralPath $appExe) {
            Assert-PackageFile $appExe
            [IO.File]::Move($appExe, $savedExe)
            $withdrawn = $true
        }
        foreach ($name in $updates.Keys) {
            Set-PackageFile (Join-Path $PSScriptRoot $name) $updates[$name]
            $changed.Add($name)
        }
        Set-PackageFile (Join-Path $PSScriptRoot 'Commutator.exe') $appExe
        $candidatePublished = $true
        Start-InstalledService $handle $resume
        $protocolAdded = Register-OverviewProtocol
        foreach ($entry in $registration) {
            Set-ItemProperty -LiteralPath $entry.Key -Name $entry.Name -Value $entry.Value
            $published.Add($entry)
        }
        if ($Dependencies.Mihomo) { Set-MihomoRecovery }
        [IO.File]::Delete($keep)
    }
    catch {
        $failure = $_
        try {
            if ($candidatePublished) {
                Stop-InstalledService $handle
                # Leave WFP and routing intent intact. A previous service without WCM
                # support cannot release a setting acquired by this candidate.
                if (!$priorWcm) {
                    $recovery = Get-LegacyRoutingRollback
                    $recovery::RestoreWcmAfterRollback()
                }
                [IO.File]::Delete($appExe)
            }
            foreach ($entry in $published) {
                if ($null -eq $entry.Previous) {
                    Remove-ItemProperty -LiteralPath $entry.Key -Name $entry.Name
                }
                else { Set-ItemProperty -LiteralPath $entry.Key -Name $entry.Name -Value $entry.Previous }
            }
            foreach ($name in $updates.Keys) {
                # Replace can also fail after removing the destination. Never publish an incomplete set.
                if ($backups.ContainsKey($name)) {
                    if ($changed.Contains($name) -or ![IO.File]::Exists($updates[$name])) {
                        Set-PackageFile $backups[$name] $updates[$name] -Restoring
                    }
                }
                elseif ($changed.Contains($name)) { [IO.File]::Delete($updates[$name]) }
            }
            if ($withdrawn) { Set-PackageFile $savedExe $appExe -Restoring }
            if (![IO.File]::Exists($appExe)) { throw 'Файл службы отсутствует.' }
            $handle.Refresh()
            if ($restartOld -and $handle.Status -eq 'Stopped') {
                if ($legacy -and (Test-Path -LiteralPath $enabledPath -PathType Leaf)) {
                    if (!$handoff) { $handoff = Get-LegacyRoutingRollback }
                    $captureRouting = $true
                    $handoff::Resume([Action]{ Start-InstalledService $handle $true })
                }
                else { Start-InstalledService $handle $resume }
            }
            elseif ($restartOld -and ($handoff -or $handle.Status -ne 'Running')) {
                throw 'Служба не подтвердила восстановление после остановки.'
            }
            # A locked protocol key must not interrupt restoration of the previous service.
            if ($protocolAdded) { Unregister-OverviewProtocol }
            [IO.File]::Delete($keep)
        }
        catch {
            throw "$failure Откат обновления не завершился. $_ Резервные копии сохранены в $Rollback. Устраните причину ошибки и повторно запустите установщик."
        }
        throw "$failure Прежняя версия сохранена. Откройте «Коммутатор» из меню «Пуск»."
    }
    finally {
        $handle.Dispose()
        if ($captureRouting -or $resume) { Remove-Item -LiteralPath $routingUpdate -Force -ErrorAction SilentlyContinue }
    }
}

function Get-OperatorAccount {
    # UAC can start the wizard as a different administrator in the operator's session.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class CommutatorSession
{
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)]
    private static extern bool WTSQuerySessionInformation(IntPtr server, int session, int field,
        out IntPtr buffer, out int bytes);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr buffer);

    public static string Query(int field)
    {
        IntPtr buffer;
        int bytes;
        if (!WTSQuerySessionInformation(IntPtr.Zero, -1, field, out buffer, out bytes))
            return "";
        try { return Marshal.PtrToStringUni(buffer); }
        finally { WTSFreeMemory(buffer); }
    }
}
'@
    $user = [CommutatorSession]::Query(5) # WTSUserName
    $domain = [CommutatorSession]::Query(7) # WTSDomainName
    if (-not $user -or -not $domain) { throw 'Запустите установщик из сеанса пользователя Коммутатора.' }
    return "$domain\$user"
}

function Install-Package {
    $system = Get-CimInstance Win32_OperatingSystem
    if ($system.ProductType -ne 1 -or [int]$system.BuildNumber -lt 19044 -or
        (Get-CimInstance Win32_Processor | Where-Object Architecture -ne 9)) {
        throw 'Для этого пакета нужна Windows 10 21H2 (сборка 19044) или новее, x64.'
    }
    $appInfo = [xml][IO.File]::ReadAllText((Join-Path $PSScriptRoot 'AppInfo.plist'))
    $version = $appInfo.SelectSingleNode("/plist/dict/key[.='CFBundleShortVersionString']/following-sibling::string[1]").InnerText
    if ($version -notmatch '\A\d+(?:\.\d+){1,3}\z') { throw 'В пакете не указана версия Коммутатора.' }
    $publisher = Get-PackagePublisher $PublisherSource
    $dependencies = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'windows-package-dependencies.psd1')
    if ($dependencies.Mihomo -and
        (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'mihomo.exe')).Hash -ne $dependencies.MihomoSha256) {
        throw 'Файл Mihomo повреждён. Получите установщик заново.'
    }
    if (!$dependencies.Mihomo -and
        (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $dependencies.Xray.File) -Algorithm SHA256).Hash -ne $dependencies.Xray.Sha256) {
        throw 'Архив Xray повреждён. Получите установщик заново.'
    }
    if (Test-Path -LiteralPath $packageKey) {
        # Inno always deletes its temporary directory, including on an unsuccessful rollback.
        $rollback = New-PrivatePackageDirectory 'Rollback'
        try { Update-Package (Get-ItemProperty -LiteralPath $packageKey) $version $dependencies $publisher $rollback }
        finally {
            if (-not (Test-Path -LiteralPath (Join-Path $rollback 'KeepRollback'))) {
                foreach ($file in [IO.Directory]::EnumerateFiles($rollback)) { [IO.File]::Delete($file) }
                [IO.Directory]::Delete($rollback)
            }
        }
        return
    }
    if ($UpdateVersion) { throw 'Прежняя установка Коммутатора не найдена. Запустите установщик вручную.' }
    if ((Test-Path -LiteralPath $maintenance) -or (Test-Path -LiteralPath $appDirectory) -or
        (Get-Service $serviceName -ErrorAction SilentlyContinue) -or
        (Get-LocalGroup 'Commutator Operators' -ErrorAction SilentlyContinue)) {
        throw 'Найдена ручная установка Коммутатора. Удалите её штатным способом перед установкой пакета.'
    }
    $operatorAccount = Get-OperatorAccount

    $packageId = [guid]::NewGuid().ToString()
    $permissions = [Security.AccessControl.DirectorySecurity]::new()
    $permissions.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)')
    $null = [IO.Directory]::CreateDirectory($maintenance, $permissions)
    try {
        foreach ($file in 'LICENSE', 'LICENSE-Slint.md', 'THIRD_PARTY_NOTICES.md', 'THIRD_PARTY_LICENSES.txt', 'windows-package.ps1') {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $maintenance
        }
        $null = New-Item -Path $packageKey
        $properties = @{
            DisplayVersion = $version
            UpdatePublisher = $publisher
            InstallLocation = $appDirectory
            PackageId = $packageId
        }
        foreach ($property in $properties.GetEnumerator()) {
            $null = New-ItemProperty -LiteralPath $packageKey -Name $property.Key -Value $property.Value -PropertyType String
        }
        Write-Step 'Установка движков, драйвера и службы…'
        $registration = @{
            Operator = $operatorAccount
            PackageId = $packageId
            Desktop = $true
            VpnToolsArchive = Join-Path $PSScriptRoot 'EngineFiles.zip'
        }
        if ($dependencies.Mihomo) {
            $registration.Mihomo = $true
        } else {
            $registration.XrayArchive = Join-Path $PSScriptRoot $dependencies.Xray.File
            $registration.XraySha256 = $dependencies.Xray.Sha256
        }
        $result = & (Join-Path $PSScriptRoot 'setup-windows.ps1') @registration
        Set-NotificationShortcut $shortcut
        $null = Register-OverviewProtocol
        if ($dependencies.Mihomo) { Set-MihomoRecovery }
        if ($result.RestartRequired) { $script:restart = $true }
    }
    catch {
        $failure = $_
        try {
            if ((Get-ItemProperty -LiteralPath $packageKey -Name PackageId -ErrorAction SilentlyContinue).PackageId -eq $packageId) {
                Remove-Package
            }
            else {
                foreach ($file in 'LICENSE', 'LICENSE-Slint.md', 'THIRD_PARTY_NOTICES.md', 'THIRD_PARTY_LICENSES.txt', 'windows-package.ps1') {
                    [IO.File]::Delete((Join-Path $maintenance $file))
                }
                if (Test-Path -LiteralPath $packageKey) { Remove-Item -LiteralPath $packageKey }
                [IO.Directory]::Delete($maintenance)
            }
        }
        catch { throw "$failure Откат не завершился. $_" }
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
        else { Remove-Package ([bool]$KeepMaintenance) }
    }
    finally { $mutex.ReleaseMutex() }
}
catch {
    $message = $_.Exception.Message
    $failureCode = 1
    if ($Uninstall -and $KeepMaintenance) {
        $failureCode = Get-RemovalErrorCode $_.Exception
        if ($failureCode -eq 145 -and $_.Exception.InnerException) {
            $message = 'Не удалось удалить все файлы Коммутатора. Закройте приложения, которые могут использовать эти файлы, и перезагрузите компьютер.'
        }
    }
    if ($restart) { $message += ' Windows требует перезагрузку для завершения изменений драйверов.' }
    if ($Install -or $Quiet) { [Console]::Error.WriteLine($message) }
    else { $null = [Windows.Forms.MessageBox]::Show($message, 'Удаление Коммутатора', 'OK', 'Error') }
    exit $failureCode
}
finally { $mutex.Dispose() }
if ($Uninstall -and -not $Quiet) {
    $message = 'Коммутатор удалён.'
    if ($restart) { $message += ' Перезагрузите компьютер для завершения удаления драйверов.' }
    $null = [Windows.Forms.MessageBox]::Show($message, 'Удаление Коммутатора')
}
if ($restart) { exit 3010 }
