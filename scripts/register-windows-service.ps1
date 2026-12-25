param(
    [Parameter(Mandatory)][string]$Operator,
    [string[]]$Profile = @()
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
    throw 'Запустите сценарий в 64-разрядном Windows PowerShell.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Откройте 64-разрядный Windows PowerShell от имени администратора стенда.'
    }
}
finally { $identity.Dispose() }

$service = 'CommutatorRouting'
$openVpnService = 'OpenVPNServiceInteractive'
$groupName = 'Commutator Operators'
$project = Split-Path -Parent $PSScriptRoot
$build = Join-Path $project 'Build\WindowsMihomoIndependent'
$binary = Join-Path $build 'Commutator.exe'
$routingLibrary = Join-Path $build 'commutator_routing.dll'
$engine = Join-Path $build 'mihomo.exe'
$install = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Commutator'
$catalog = Join-Path $install 'Profiles'
$executable = Join-Path $install 'Commutator.exe'

if (Get-Service -Name $service -ErrorAction SilentlyContinue) {
    throw 'Служба Коммутатора уже зарегистрирована.'
}
if (Test-Path -LiteralPath $install) {
    throw 'Каталог установки уже существует. Проверьте прежнюю установку Коммутатора.'
}
if (-not (Test-Path -LiteralPath $binary -PathType Leaf) -or
    -not (Test-Path -LiteralPath $engine -PathType Leaf) -or
    -not (Test-Path -LiteralPath $routingLibrary -PathType Leaf)) {
    throw 'Сначала соберите Commutator.exe.'
}
$null = Get-Service -Name $openVpnService
$operatorSid = ([Security.Principal.NTAccount]::new($Operator)).Translate([Security.Principal.SecurityIdentifier])
$files = @{}
foreach ($path in $Profile) {
    $item = Get-Item -LiteralPath $path
    if ($item.PSIsContainer -or $item.PSProvider.Name -ne 'FileSystem' -or
        $item.Name -cnotmatch '(?i:\A[a-z0-9][a-z0-9_-]{0,63}\.ovpn\z)' -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Выберите обычные файлы .ovpn с латинскими буквами, цифрами, дефисом или подчёркиванием в имени.'
    }
    if ($files.ContainsKey($item.Name)) { throw 'Имена профилей должны различаться.' }
    $files[$item.Name] = $item.FullName
}

# Set protected ACLs before copying executables or profiles into either directory.
$appAcl = [Security.AccessControl.DirectorySecurity]::new()
$appAcl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)')
$catalogAcl = [Security.AccessControl.DirectorySecurity]::new()
$catalogAcl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
$null = [IO.Directory]::CreateDirectory($install, $appAcl)
$null = [IO.Directory]::CreateDirectory($catalog, $catalogAcl)
Copy-Item -LiteralPath $binary -Destination $executable
Copy-Item -LiteralPath $routingLibrary -Destination $install
Copy-Item -LiteralPath $engine -Destination $catalog
foreach ($name in $files.Keys) {
    Copy-Item -LiteralPath $files[$name] -Destination (Join-Path $catalog $name)
}

$group = Get-LocalGroup -Name $groupName -ErrorAction SilentlyContinue
if (-not $group) {
    $group = New-LocalGroup -Name $groupName -Description 'Управление маршрутизацией Коммутатора'
}
if ($operatorSid -notin (Get-LocalGroupMember -Group $group).SID) {
    Add-LocalGroupMember -Group $group -Member $operatorSid.Value
}

$registration = @{
    Name = $service
    BinaryPathName = '"{0}" --service' -f $executable
    DisplayName = 'Коммутатор'
    Description = 'Управляет VPN, DNS и маршрутизацией на стенде.'
    StartupType = 'Automatic'
    DependsOn = $openVpnService
}
$null = New-Service @registration
Start-Service -Name $service
Write-Output $executable
