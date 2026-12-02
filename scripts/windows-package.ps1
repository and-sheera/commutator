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
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Commutator'
$powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$msiexec = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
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
        'Удалить Коммутатор, профили VPN и правила маршрутизации? Перед удалением закройте окно приложения.',
        'Удаление Коммутатора', 'YesNo', 'Question', 'Button2')
    if ($confirmation -ne 'Yes') { exit }
}
elseif (-not $administrator) { throw 'Нужны права администратора.' }

function Write-Step([string]$Message) {
    [Console]::WriteLine($Message)
}

function Get-MsiValue([string]$Property, [string]$Code) {
    $installer.GetType().InvokeMember($Property, [Reflection.BindingFlags]::GetProperty, $null, $installer, @($Code))
}

function Invoke-Msi([string[]]$Arguments, [string]$Name) {
    $process = Start-Process -FilePath $msiexec -ArgumentList ($Arguments + @('/qn', '/norestart')) -WindowStyle Hidden -Wait -PassThru
    try {
        if ($process.ExitCode -notin 0, 3010) {
            throw "Windows Installer завершил операцию для $Name с кодом $($process.ExitCode)."
        }
        if ($process.ExitCode -eq 3010) { $script:restart = $true }
    }
    finally { $process.Dispose() }
}

function Remove-Package {
    $directory = Get-Item -LiteralPath $maintenance -Force
    if (-not $directory.PSIsContainer -or $directory.FullName -ne $maintenance -or
        ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Каталог обслуживания Коммутатора имеет неожиданный путь или тип.'
    }
    $record = Get-ItemProperty -LiteralPath $uninstallKey
    $packageId = [guid]::ParseExact($record.PackageId, 'D')
    if (Test-Path -LiteralPath (Join-Path $appDirectory "package-$packageId")) {
        if (Get-CimInstance Win32_Process -Filter "Name='Commutator.exe' AND SessionId <> 0" |
            Where-Object ExecutablePath -eq $appExe) {
            throw 'Закройте окно Коммутатора и повторите удаление.'
        }
        Write-Step 'Остановка и удаление Коммутатора…'
        $result = & $appSetup -Uninstall -PackageId $packageId
        if ($result.RestartRequired) { $script:restart = $true }
    }
    foreach ($key in 'AmneziaWG', 'OpenVPN') {
        $value = $record."Owned$key"
        if (-not $value) { continue }
        $code = [guid]::ParseExact($value, 'B').ToString('B')
        if ((Get-MsiValue ProductState $code) -eq 5) {
            Write-Step "Удаление $key…"
            Invoke-Msi @('/x', $code) $key
        }
        Remove-ItemProperty -LiteralPath $uninstallKey -Name "Owned$key"
    }
    foreach ($file in 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'windows-package.ps1') {
        [IO.File]::Delete((Join-Path $directory.FullName $file))
    }
    [IO.Directory]::Delete($directory.FullName)
    Remove-Item -LiteralPath $uninstallKey
}

function Install-Package {
    $system = Get-CimInstance Win32_OperatingSystem
    if ($system.ProductType -ne 1 -or [int]$system.BuildNumber -lt 22000 -or
        (Get-CimInstance Win32_Processor | Where-Object Architecture -ne 9)) {
        throw 'Для этого пакета нужна Windows 11 x64.'
    }
    if ((Test-Path -LiteralPath $maintenance) -or (Test-Path -LiteralPath $appDirectory) -or
        (Test-Path -LiteralPath $uninstallKey) -or
        (Get-Service CommutatorRouting -ErrorAction SilentlyContinue) -or
        (Get-LocalGroup 'Commutator Operators' -ErrorAction SilentlyContinue)) {
        throw 'Найдена прежняя установка Коммутатора. Удалите её перед установкой.'
    }
    $operatorAccount = [Security.Principal.SecurityIdentifier]::new($OperatorSid).Translate([Security.Principal.NTAccount]).Value
    $appInfo = [xml][IO.File]::ReadAllText((Join-Path $PSScriptRoot 'AppInfo.plist'))
    $version = $appInfo.SelectSingleNode("/plist/dict/key[.='CFBundleShortVersionString']/following-sibling::string[1]").InnerText
    if ($version -notmatch '\A\d+(?:\.\d+){1,3}\z') { throw 'В пакете не указана версия Коммутатора.' }
    $dependencies = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'windows-package-dependencies.psd1')
    $toInstall = @()
    foreach ($key in 'OpenVPN', 'AmneziaWG') {
        $component = $dependencies[$key]
        $path = Join-Path $PSScriptRoot $component.File
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $component.Sha256) {
            throw "Файл $key повреждён. Получите установщик заново."
        }
        if ((Get-MsiValue ProductState $component.Product) -eq 5) { continue }
        if (@(Get-MsiValue RelatedProducts $component.Family).Count -ne 0) {
            throw "Найдена другая версия $key. Удалите её или установите версию из инструкции Коммутатора."
        }
        $toInstall += $key
    }
    if ((Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $dependencies.Xray.File) -Algorithm SHA256).Hash -ne $dependencies.Xray.Sha256) {
        throw 'Архив Xray повреждён. Получите установщик заново.'
    }

    $packageId = [guid]::NewGuid().ToString()
    $permissions = [Security.AccessControl.DirectorySecurity]::new()
    $permissions.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)')
    $null = [IO.Directory]::CreateDirectory($maintenance, $permissions)
    try {
        foreach ($file in 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'windows-package.ps1') {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $maintenance
        }
        $null = New-Item -Path $uninstallKey
        $properties = @{
            DisplayName = 'Коммутатор'
            DisplayVersion = $version
            DisplayIcon = $appExe
            InstallLocation = $appDirectory
            PackageId = $packageId
        }
        $properties.UninstallString = '"{0}" -WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -File "{1}" -Uninstall' -f $powershell, $maintenanceScript
        $properties.QuietUninstallString = $properties.UninstallString + ' -Quiet'
        foreach ($property in $properties.GetEnumerator()) {
            $null = New-ItemProperty -LiteralPath $uninstallKey -Name $property.Key -Value $property.Value -PropertyType String
        }
        foreach ($property in 'NoModify', 'NoRepair') {
            $null = New-ItemProperty -LiteralPath $uninstallKey -Name $property -Value 1 -PropertyType DWord
        }
        foreach ($key in $toInstall) {
            $component = $dependencies[$key]
            Write-Step "Установка $key…"
            $null = New-ItemProperty -LiteralPath $uninstallKey -Name "Owned$key" -Value $component.Product -PropertyType String
            $arguments = @('/i', ('"{0}"' -f (Join-Path $PSScriptRoot $component.File)), 'ALLUSERS=1')
            if ($component.Features) { $arguments += $component.Features }
            Invoke-Msi $arguments $key
        }
        Write-Step 'Установка службы и ярлыка Коммутатора…'
        $registration = @{
            Operator = $operatorAccount
            PackageId = $packageId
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
                foreach ($file in 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'windows-package.ps1') {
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
        $installer = New-Object -ComObject WindowsInstaller.Installer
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
