param(
    [Parameter(Mandatory)][string]$OpenVpnMsi,
    [Parameter(Mandatory)][string]$TapArchive,
    [Parameter(Mandatory)][string]$InnoCompiler,
    [switch]$Test,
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
$inputs = @{ OpenVPN = $OpenVpnMsi; TAP = $TapArchive }
foreach ($key in @($inputs.Keys)) {
    $component = $dependencies[$key]
    $file = (Resolve-Path -LiteralPath $inputs[$key]).ProviderPath
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $component.Sha256) {
        throw "SHA-256 файла $key не совпадает с закреплённой версией."
    }
    if ($key -eq 'OpenVPN') {
        $signature = Get-AuthenticodeSignature -LiteralPath $file
        if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate.Subject.StartsWith($component.Publisher, [StringComparison]::Ordinal)) {
            throw "Не удалось подтвердить подпись официального установщика $key."
        }
    }
    $inputs[$key] = $file
}

$application = & (Join-Path $PSScriptRoot 'build-windows.ps1') -Target $DesktopTarget
$desktop = & (Join-Path $PSScriptRoot 'build-desktop-windows.ps1') -Target $DesktopTarget
# The package ships the license text of every Rust crate the core and the window link.
$licenses = Join-Path $PSScriptRoot 'third-party-licenses.ps1'
$build = Split-Path -Parent $application
& pwsh -NoProfile -File $licenses -MihomoIndependent | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать лицензии Коммутатора.' }
$licenseFile = Join-Path $build 'THIRD_PARTY_LICENSES.txt'
& $licenses -Check -MihomoIndependent -Target $DesktopTarget
$notice = Join-Path $project 'local\build-tools\mihomo-1.19.35\LICENSE'
if ((Get-FileHash -LiteralPath $notice -Algorithm SHA256).Hash -ne '94B302949B12263CA978564AEAF94B8C8002ABD3E4270B15AB5ADF914B54A606') {
    throw 'Не совпала контрольная сумма лицензии Mihomo.'
}
Add-Content -LiteralPath $licenseFile -Encoding UTF8 -Value @(
    ''
    'Mihomo v1.19.35 (unmodified Windows amd64 compatible release)'
    'Source: https://github.com/MetaCubeX/mihomo/tree/v1.19.35'
    (Get-Content -Raw -LiteralPath $notice -Encoding UTF8)
)
$packageName = 'Commutator-Setup-x64.exe'
$output = Join-Path $build $packageName
$stage = Join-Path $build ('installer-input-' + [guid]::NewGuid().ToString('N'))
$payloadDirectory = Join-Path $stage 'payload'
$openVpn = Join-Path $stage 'OpenVPN'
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
    'Commutator.exe' = $application
    'commutator_routing.dll' = Join-Path $build 'commutator_routing.dll'
    'CommutatorDesktop.exe' = $desktop
    'setup-windows.ps1' = Join-Path $PSScriptRoot 'setup-windows.ps1'
    'windows-package.ps1' = Join-Path $PSScriptRoot 'windows-package.ps1'
    'AppInfo.plist' = Join-Path $project 'Config\AppInfo.plist'
    'LICENSE' = Join-Path $project 'LICENSE'
    'THIRD_PARTY_NOTICES.md' = Join-Path $project 'THIRD_PARTY_NOTICES.md'
    'THIRD_PARTY_LICENSES.txt' = $licenseFile
    'LICENSE-Slint.md' = Join-Path $project 'Sources\CommutatorDesktop\LICENSE-Slint.md'
}
try {
    $null = [IO.Directory]::CreateDirectory($payloadDirectory)
    $engines = @($openVpn, $tap)
    $files['mihomo.exe'] = Join-Path $build 'mihomo.exe'
    $manifest = Join-Path $stage 'windows-package-dependencies.psd1'
    $engineHash = (Get-FileHash -LiteralPath $files['mihomo.exe']).Hash
    [IO.File]::WriteAllText($manifest, "@{ Mihomo = `$true; MihomoSha256 = '$engineHash' }")
    $files['windows-package-dependencies.psd1'] = $manifest
    foreach ($directory in $engines) { $null = [IO.Directory]::CreateDirectory($directory) }
    Copy-EngineFiles $inputs.OpenVPN (Join-Path $stage 'OpenVPNImage') $openVpn @(
        'openvpn.exe', 'tapctl.exe', 'libcrypto-3-x64.dll', 'libssl-3-x64.dll', 'libpkcs11-helper-1.dll',
        'vcruntime140.dll', 'legacy.dll', 'license.txt')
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
    Compress-Archive -LiteralPath $engines -DestinationPath $payload
    foreach ($name in $files.Keys) {
        Copy-Item -LiteralPath $files[$name] -Destination (Join-Path $payloadDirectory $name)
    }
    # The maintenance script extracts the OpenVPN and TAP archives.
    $installedSize = [long]0
    foreach ($file in Get-ChildItem -LiteralPath $payloadDirectory -File) {
        if ($file.Extension -ne '.zip') { $installedSize += $file.Length; continue }
        $archive = [IO.Compression.ZipFile]::OpenRead($file.FullName)
        try {
            foreach ($entry in $archive.Entries) {
                $installedSize += $entry.Length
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
            -PayloadDirectory $payloadDirectory -CompilerLog $compilerLog -Publisher $branding.Publisher -Mihomo | Out-Host
    }
    Copy-Item -LiteralPath $package -Destination $output -Force
    Copy-Item -LiteralPath "$package.sha256" -Destination "$output.sha256" -Force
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
