param(
    [Parameter(Mandatory)][string]$OpenVpnMsi,
    [Parameter(Mandatory)][string]$AmneziaWgMsi,
    [Parameter(Mandatory)][string]$XrayArchive,
    [Parameter(Mandatory)][string]$TapArchive,
    [Parameter(Mandatory)][string]$InnoCompiler,
    [switch]$Test,
    [switch]$AcceptanceFixtures,
    [switch]$FakeIpPreview,
    [switch]$SingBoxPreview,
    [ValidateSet('x86_64-pc-windows-msvc', 'x86_64-pc-windows-gnu')]
    [string]$DesktopTarget = 'x86_64-pc-windows-msvc'
)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
    throw 'Запустите сборку в 64-разрядном Windows PowerShell.'
}
$project = Split-Path -Parent $PSScriptRoot
$compiler = (Resolve-Path -LiteralPath $InnoCompiler).ProviderPath
$compilerVersion = & $compiler --version
$toolVersion = $null
if ($LASTEXITCODE -ne 0 -or -not [version]::TryParse($compilerVersion, [ref]$toolVersion) -or $toolVersion -lt [version]'7.1.1') {
    throw 'Для сборки требуется ISCC.exe из Inno Setup 7.1.1 или новее.'
}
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

if (($FakeIpPreview -or $SingBoxPreview) -and $AcceptanceFixtures) { throw 'Проверочные пакеты отката собираются отдельно от FakeIP.' }
$application = & (Join-Path $PSScriptRoot 'build-windows.ps1') -Target $DesktopTarget -FakeIpPreview:$FakeIpPreview -SingBoxPreview:$SingBoxPreview
if ($SingBoxPreview) { $FakeIpPreview = $true }
$desktop = & (Join-Path $PSScriptRoot 'build-desktop-windows.ps1') -Target $DesktopTarget
# The package ships the license text of every Rust crate the core and the window link.
$licenses = Join-Path $PSScriptRoot 'third-party-licenses.ps1'
$build = Split-Path -Parent $application
$licenseFile = Join-Path $project 'THIRD_PARTY_LICENSES.txt'
if ($FakeIpPreview) {
    & pwsh -NoProfile -File $licenses -FakeIpPreview -SingBoxPreview:$SingBoxPreview | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать лицензии пробной версии.' }
    $licenseFile = Join-Path $build 'THIRD_PARTY_LICENSES.txt'
}
& $licenses -Check -Target $DesktopTarget -FakeIpPreview:$FakeIpPreview -SingBoxPreview:$SingBoxPreview
if ($SingBoxPreview) {
    $notice = Join-Path $project 'local\build-tools\sing-box-1.14.9\sing-box-1.14.9-windows-amd64\LICENSE'
    Add-Content -LiteralPath $licenseFile -Encoding UTF8 -Value @(
        ''
        'sing-box v1.14.9 (unmodified Windows amd64 release)'
        'Source: https://github.com/SagerNet/sing-box/tree/v1.14.9'
        (Get-Content -Raw -LiteralPath $notice -Encoding UTF8)
    )
}
$packageName = 'Commutator-Setup-x64.exe'
$output = Join-Path $build $packageName
if ($FakeIpPreview) { $output = Join-Path $build 'Commutator-FakeIP-Setup-x64.exe' }
if ($SingBoxPreview) { $output = Join-Path $build 'Commutator-SingBox-Native-Setup-x64.exe' }
$stage = Join-Path $build ('installer-input-' + [guid]::NewGuid().ToString('N'))
$payloadDirectory = Join-Path $stage 'payload'
$openVpn = Join-Path $stage 'OpenVPN'
$amnezia = Join-Path $stage 'AmneziaWG'
$tap = Join-Path $stage 'TapDriver'
$payload = Join-Path $payloadDirectory 'EngineFiles.zip'
$msiexec = Join-Path ([Environment]::SystemDirectory) 'msiexec.exe'
$installer = Join-Path $project 'Sources\VPNRouterWindowsInstaller\Commutator.iss'
$version = [Reflection.AssemblyName]::GetAssemblyName($application).Version.ToString(4)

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
$files = @{
    'Xray.zip' = $inputs.Xray
    'Commutator.exe' = $application
    'commutator_routing.dll' = Join-Path $build 'commutator_routing.dll'
    'CommutatorDesktop.exe' = $desktop
    'windows-package-dependencies.psd1' = $manifest
    'setup-windows.ps1' = Join-Path $PSScriptRoot 'setup-windows.ps1'
    'windows-package.ps1' = Join-Path $PSScriptRoot 'windows-package.ps1'
    'AppInfo.plist' = Join-Path $project 'Config\AppInfo.plist'
    'LICENSE' = Join-Path $project 'LICENSE'
    'THIRD_PARTY_NOTICES.md' = Join-Path $project 'THIRD_PARTY_NOTICES.md'
    'THIRD_PARTY_LICENSES.txt' = $licenseFile
    'LICENSE-Slint.md' = Join-Path $project 'Sources\CommutatorDesktop\LICENSE-Slint.md'
}
try {
    foreach ($directory in $payloadDirectory, $openVpn, $amnezia, $tap) { $null = [IO.Directory]::CreateDirectory($directory) }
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
    foreach ($name in $files.Keys) {
        Copy-Item -LiteralPath $files[$name] -Destination (Join-Path $payloadDirectory $name)
    }
    # Count the files the maintenance script installs: archives are extracted and Xray keeps only two files.
    $installedSize = [long]0
    foreach ($file in Get-ChildItem -LiteralPath $payloadDirectory -File) {
        if ($file.Extension -ne '.zip') { $installedSize += $file.Length; continue }
        $archive = [IO.Compression.ZipFile]::OpenRead($file.FullName)
        try {
            foreach ($entry in $archive.Entries) {
                if ($file.Name -ne 'Xray.zip' -or $entry.FullName -in 'xray.exe', 'wintun.dll') { $installedSize += $entry.Length }
            }
        }
        finally { $archive.Dispose() }
    }
    $branding = & (Join-Path $PSScriptRoot 'windows-branding.ps1') -OutputDirectory (Join-Path $build 'Branding')
    $compilerLog = & $compiler "/O$stage" "/DPackageVersion=$version" "/DPayloadDir=$payloadDirectory" `
        "/DInstalledSize=$installedSize" @($branding.InnoDefines) $installer | Where-Object { $_ }
    if ($LASTEXITCODE -ne 0) {
        $compilerLog | Out-Host
        throw 'Не удалось собрать установщик Коммутатора.'
    }
    $package = Join-Path $stage $packageName
    $hash = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash
    Set-Content -LiteralPath "$package.sha256" -Encoding ASCII -Value "$hash  $packageName"
    if ($Test) {
        & (Join-Path $project 'Tests\VPNRouterWindowsTests\InstallerNotificationTests.ps1') | Out-Host
        & (Join-Path $project 'Tests\VPNRouterWindowsTests\InstallerRollbackTests.ps1') | Out-Host
        & (Join-Path $project 'Tests\VPNRouterWindowsTests\InstallerRemovalTests.ps1') | Out-Host
        & (Join-Path $project 'Tests\VPNRouterWindowsTests\InstallerPackageTests.ps1') -Package $package `
            -PayloadDirectory $payloadDirectory -CompilerLog $compilerLog -Publisher $branding.Publisher | Out-Host
    }
    if ($AcceptanceFixtures) {
        & (Join-Path $project 'Tests\VPNRouterWindowsTests\New-InstallerLifecycleFixtures.ps1') -InnoCompiler $compiler `
            -Installer $installer -Baseline $package -PayloadDirectory $payloadDirectory -Version $version -Target $DesktopTarget `
            -InnoDefines $branding.InnoDefines | Out-Host
    }
    Copy-Item -LiteralPath $package -Destination $output -Force
    Set-Content -LiteralPath "$output.sha256" -Encoding ASCII -Value "$hash  $(Split-Path -Leaf $output)"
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
Write-Output $output, "$output.sha256"
