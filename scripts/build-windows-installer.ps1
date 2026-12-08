param(
    [Parameter(Mandatory)][string]$OpenVpnMsi,
    [Parameter(Mandatory)][string]$AmneziaWgMsi,
    [Parameter(Mandatory)][string]$XrayArchive,
    [Parameter(Mandatory)][string]$TapArchive,
    [ValidateSet('x86_64-pc-windows-msvc', 'x86_64-pc-windows-gnu')]
    [string]$DesktopTarget = 'x86_64-pc-windows-msvc'
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
    throw 'Запустите сборку в 64-разрядном Windows PowerShell.'
}
$project = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $PSScriptRoot 'windows-package-dependencies.psd1'
$dependencies = Import-PowerShellDataFile -LiteralPath $manifest
$inputs = @{ OpenVPN = $OpenVpnMsi; AmneziaWG = $AmneziaWgMsi; Xray = $XrayArchive; TAP = $TapArchive }
foreach ($key in 'OpenVPN', 'AmneziaWG', 'Xray', 'TAP') {
    $component = $dependencies[$key]
    $file = (Resolve-Path -LiteralPath $inputs[$key]).ProviderPath
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $component.Sha256) {
        throw "SHA-256 файла $key не совпадает с закреплённой версией."
    }
    if ($key -in 'OpenVPN', 'AmneziaWG') {
        $signature = Get-AuthenticodeSignature -LiteralPath $file
        if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate.Subject.StartsWith($component.Publisher, [StringComparison]::Ordinal)) {
            throw "Не удалось подтвердить подпись официального установщика $key."
        }
    }
    $inputs[$key] = $file
}

$application = & (Join-Path $PSScriptRoot 'build-windows.ps1') -Target $DesktopTarget
$desktop = & (Join-Path $PSScriptRoot 'build-desktop-windows.ps1') -Target $DesktopTarget
$build = Split-Path -Parent $application
$output = Join-Path $build 'Commutator-Setup-x64.exe'
$compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
$stage = Join-Path $build ('installer-input-' + [guid]::NewGuid().ToString('N'))
$openVpn = Join-Path $stage 'OpenVPN'
$amnezia = Join-Path $stage 'AmneziaWG'
$tap = Join-Path $stage 'TapDriver'
$payload = Join-Path $stage 'EngineFiles.zip'
$msiexec = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'

function Copy-EngineFiles([string]$Msi, [string]$Image, [string]$Destination, [string[]]$Names) {
    # Administrative extraction only writes files to the build directory.
    $args = @('/a', ('"{0}"' -f $Msi), '/qn', '/norestart', ('TARGETDIR="{0}"' -f $Image))
    $process = Start-Process -FilePath $msiexec -ArgumentList $args -WindowStyle Hidden -Wait -PassThru
    try { if ($process.ExitCode -ne 0) { throw "Не удалось извлечь файлы из MSI (код $($process.ExitCode))." } }
    finally { $process.Dispose() }
    foreach ($name in $Names) {
        $files = @(Get-ChildItem -LiteralPath $Image -File -Recurse -Filter $name)
        if ($files.Count -ne 1) { throw "Не удалось найти единственный файл $name в MSI." }
        Copy-Item -LiteralPath $files[0].FullName -Destination $Destination
    }
}
$resources = @(
    "/resource:$payload,EngineFiles.zip"
    "/resource:$($inputs.Xray),Xray.zip"
    "/resource:$application,Commutator.exe"
    "/resource:$build\commutator_routing.dll,commutator_routing.dll"
    "/resource:$desktop,CommutatorDesktop.exe"
    "/resource:$manifest,windows-package-dependencies.psd1"
    "/resource:$PSScriptRoot\setup-windows.ps1,setup-windows.ps1"
    "/resource:$PSScriptRoot\windows-package.ps1,windows-package.ps1"
    "/resource:$project\Config\AppInfo.plist,AppInfo.plist"
    "/resource:$project\LICENSE,LICENSE"
    "/resource:$project\THIRD_PARTY_NOTICES.md,THIRD_PARTY_NOTICES.md"
    "/resource:$project\Sources\CommutatorDesktop\LICENSE-Slint.md,LICENSE-Slint.md"
)
$source = Join-Path $project 'Sources\VPNRouterWindowsInstaller\Program.cs'
$appManifest = Join-Path $project 'Sources\VPNRouterWindowsInstaller\App.manifest'
$arguments = @('/nologo', '/target:winexe', '/platform:x64', '/optimize+', '/warnaserror+', '/codepage:65001',
    '/reference:System.Windows.Forms.dll', '/reference:System.Drawing.dll', "/win32manifest:$appManifest", "/out:$output")
try {
    foreach ($directory in $openVpn, $amnezia, $tap) { $null = [IO.Directory]::CreateDirectory($directory) }
    Copy-EngineFiles $inputs.OpenVPN (Join-Path $stage 'OpenVPNImage') $openVpn @(
        'openvpn.exe', 'tapctl.exe', 'libcrypto-3-x64.dll', 'libssl-3-x64.dll', 'libpkcs11-helper-1.dll',
        'vcruntime140.dll', 'legacy.dll', 'license.txt')
    Copy-EngineFiles $inputs.AmneziaWG (Join-Path $stage 'AmneziaImage') $amnezia @('amneziawg.exe', 'awg.exe', 'wintun.dll')
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($inputs.TAP)
    try {
        foreach ($name in 'OemVista.inf', 'tap0901.cat', 'tap0901.sys') {
            [IO.Compression.ZipFileExtensions]::ExtractToFile(
                $archive.GetEntry("dist.win10/amd64/$name"), (Join-Path $tap $name))
        }
    }
    finally { $archive.Dispose() }
    $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $tap 'tap0901.cat')
    if ($signature.Status -ne 'Valid' -or
        -not $signature.SignerCertificate.Subject.StartsWith($dependencies.TAP.Publisher, [StringComparison]::Ordinal)) {
        throw 'Не удалось подтвердить подпись TAP-Windows6.'
    }
    Compress-Archive -LiteralPath @($openVpn, $amnezia, $tap) -DestinationPath $payload
    & $compiler @arguments @resources (Join-Path $build 'Version.cs') $source
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать установщик Коммутатора.' }
}
finally {
    if (Test-Path -LiteralPath $stage) {
        $directory = Get-Item -LiteralPath $stage -Force
        if ($directory.FullName -ne $stage -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Неожиданный путь каталога сборки.'
        }
        [IO.Directory]::Delete($directory.FullName, $true)
    }
}
$hash = (Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash
Set-Content -LiteralPath "$output.sha256" -Encoding ASCII -Value "$hash  Commutator-Setup-x64.exe"
Write-Output $output, "$output.sha256"
