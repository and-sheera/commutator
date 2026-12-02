param(
    [Parameter(Mandatory)][string]$OpenVpnMsi,
    [Parameter(Mandatory)][string]$AmneziaWgMsi,
    [Parameter(Mandatory)][string]$XrayArchive
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
    throw 'Запустите сборку в 64-разрядном Windows PowerShell.'
}
$project = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $PSScriptRoot 'windows-package-dependencies.psd1'
$dependencies = Import-PowerShellDataFile -LiteralPath $manifest
$inputs = @{ OpenVPN = $OpenVpnMsi; AmneziaWG = $AmneziaWgMsi; Xray = $XrayArchive }
$resources = @()
foreach ($key in 'OpenVPN', 'AmneziaWG', 'Xray') {
    $component = $dependencies[$key]
    $file = (Resolve-Path -LiteralPath $inputs[$key]).ProviderPath
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $component.Sha256) {
        throw "SHA-256 файла $key не совпадает с закреплённой версией."
    }
    if ($component.Publisher) {
        $signature = Get-AuthenticodeSignature -LiteralPath $file
        if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate.Subject.StartsWith($component.Publisher, [StringComparison]::Ordinal)) {
            throw "Не удалось подтвердить подпись официального установщика $key."
        }
    }
    $resources += "/resource:$file,$($component.File)"
}

$application = & (Join-Path $PSScriptRoot 'build-windows.ps1')
$output = Join-Path (Split-Path -Parent $application) 'Commutator-Setup-x64.exe'
$compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
$resources += @(
    "/resource:$application,Commutator.exe"
    "/resource:$manifest,windows-package-dependencies.psd1"
    "/resource:$PSScriptRoot\setup-windows.ps1,setup-windows.ps1"
    "/resource:$PSScriptRoot\windows-package.ps1,windows-package.ps1"
    "/resource:$project\Config\AppInfo.plist,AppInfo.plist"
    "/resource:$project\LICENSE,LICENSE"
    "/resource:$project\THIRD_PARTY_NOTICES.md,THIRD_PARTY_NOTICES.md"
)
$source = Join-Path $project 'Sources\VPNRouterWindowsInstaller\Program.cs'
$appManifest = Join-Path $project 'Sources\VPNRouterWindowsInstaller\App.manifest'
$arguments = @('/nologo', '/target:winexe', '/platform:x64', '/optimize+', '/warnaserror+', '/codepage:65001',
    '/reference:System.Windows.Forms.dll', '/reference:System.Drawing.dll', "/win32manifest:$appManifest", "/out:$output")
& $compiler @arguments @resources $source
if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать установщик Коммутатора.' }
$hash = (Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash
Set-Content -LiteralPath "$output.sha256" -Encoding ASCII -Value "$hash  Commutator-Setup-x64.exe"
Write-Output $output, "$output.sha256"
