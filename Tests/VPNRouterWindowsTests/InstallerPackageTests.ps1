param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$PayloadDirectory,
    [Parameter(Mandatory)][string[]]$CompilerLog,
    [Parameter(Mandatory)][string]$Publisher,
    [switch]$Mihomo
)

$ErrorActionPreference = 'Stop'
$packageFile = Get-Item -LiteralPath $Package
if ($packageFile.Name -cne 'Commutator-Setup-x64.exe' -or $packageFile.Length -gt 256MB) {
    throw 'The package must fit the installed updater contract.'
}
$hash = (Get-FileHash -LiteralPath $packageFile.FullName -Algorithm SHA256).Hash
if ((Get-Content -LiteralPath "$($packageFile.FullName).sha256" -Raw).Trim() -cne "$hash  $($packageFile.Name)") {
    throw 'The SHA-256 sidecar does not match the package.'
}

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$versionNode = "/plist/dict/key[.='CFBundleShortVersionString']/following-sibling::string[1]"
$appInfo = [xml][IO.File]::ReadAllText((Join-Path $root 'Config\AppInfo.plist'))
$version = [version]$appInfo.SelectSingleNode($versionNode).InnerText
$expected = [version]::new($version.Major, $version.Minor, [Math]::Max(0, $version.Build), [Math]::Max(0, $version.Revision))
$info = [Diagnostics.FileVersionInfo]::GetVersionInfo($packageFile.FullName)
$actual = [version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
if ($actual -ne $expected -or $info.OriginalFilename.TrimEnd() -cne $packageFile.Name) {
    throw 'The installation package must expose the application version and name in Windows file metadata.'
}
# The UAC prompt, Explorer and the list of apps show these details. Inno pads version strings with spaces.
if ($info.FileDescription.TrimEnd() -cne 'Установка Коммутатора' -or $info.ProductName.TrimEnd() -cne 'Коммутатор' -or
    $info.CompanyName.TrimEnd() -cne $Publisher -or -not $info.LegalCopyright.Contains($Publisher)) {
    throw 'The installation package must describe itself and its publisher in Russian.'
}

$payloadFiles = @(
    'EngineFiles.zip', 'Commutator.exe', 'commutator_routing.dll', 'CommutatorDesktop.exe',
    'windows-package-dependencies.psd1', 'setup-windows.ps1', 'windows-package.ps1', 'AppInfo.plist', 'LICENSE',
    'THIRD_PARTY_NOTICES.md', 'THIRD_PARTY_LICENSES.txt', 'LICENSE-Slint.md'
)
$dependencies = Import-PowerShellDataFile -LiteralPath (Join-Path $PayloadDirectory 'windows-package-dependencies.psd1')
if ([bool]$dependencies.Mihomo -ne [bool]$Mihomo) { throw 'Wrong engine manifest.' }
if ($Mihomo) {
    $payloadFiles += 'mihomo.exe'
    if ((Get-FileHash -LiteralPath (Join-Path $PayloadDirectory 'mihomo.exe')).Hash -cne $dependencies.MihomoSha256 -or
        $dependencies.MihomoSha256 -cne 'C9FD94DDD922BBF0151D046F3B3DB4F4BE02DA9F8BFC32CF288ACDE0CD507F27') {
        throw 'Unexpected Mihomo binary.'
    }
} else { $payloadFiles += 'Xray.zip' }
$staged = @(Get-ChildItem -LiteralPath $PayloadDirectory -File | Where-Object Length -gt 0)
if (Compare-Object -ReferenceObject $payloadFiles -DifferenceObject $staged.Name -CaseSensitive) {
    throw 'The inputs to the offline EXE do not contain the expected payload.'
}
foreach ($file in $staged) {
    $compressed = 'Compressing: ' + $file.FullName
    $extended = 'Compressing: \\?\' + $file.FullName
    if (-not ($CompilerLog | Where-Object { ($_.Trim() -replace '\s{2,}\([^)]*\)$', '') -in $compressed, $extended })) {
        throw "The Inno compiler did not embed $($file.Name) in the EXE."
    }
}
if (-not ('InstallerPackageIcons' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class InstallerPackageIcons
{
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ExtractIconExW(string file, int index, IntPtr[] large, IntPtr[] small, uint count);
    public static uint Count(string file) { return ExtractIconExW(file, -1, null, null, 0); }
}
'@
}
foreach ($name in 'Commutator.exe', 'CommutatorDesktop.exe') {
    $file = Join-Path $PayloadDirectory $name
    $details = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
    # The Start shortcut and the uninstall entry take their icon from these executables.
    if ([InstallerPackageIcons]::Count($file) -lt 1 -or $details.ProductName -cne 'Коммутатор' -or
        $details.CompanyName -cne $Publisher -or -not $details.FileDescription) {
        throw "$name must carry the Commutator icon and publisher details."
    }
}
$embedded = [xml][IO.File]::ReadAllText((Join-Path $PayloadDirectory 'AppInfo.plist'))
if ([version]$embedded.SelectSingleNode($versionNode).InnerText -ne $version) {
    throw 'The installation payload carries a different version.'
}

Add-Type -AssemblyName System.IO.Compression
$payloads = @{
    'EngineFiles.zip' = @(
        'OpenVPN/openvpn.exe', 'OpenVPN/tapctl.exe', 'OpenVPN/libcrypto-3-x64.dll', 'OpenVPN/libssl-3-x64.dll',
        'OpenVPN/libpkcs11-helper-1.dll', 'OpenVPN/vcruntime140.dll', 'OpenVPN/legacy.dll', 'OpenVPN/license.txt',
        'TapDriver/OemVista.inf', 'TapDriver/tap0901.cat', 'TapDriver/tap0901.sys'
    )
}
if (!$Mihomo) {
    $payloads['EngineFiles.zip'] += @('AmneziaWG/amneziawg.exe', 'AmneziaWG/awg.exe', 'AmneziaWG/wintun.dll')
    $payloads['Xray.zip'] = @('xray.exe', 'wintun.dll')
}
foreach ($name in $payloads.Keys) {
    $stream = [IO.File]::OpenRead((Join-Path $PayloadDirectory $name))
    try {
        $archive = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Read)
        try {
            $files = @($archive.Entries | Where-Object Length -gt 0 | ForEach-Object { $_.FullName.Replace('\', '/') })
            if ($Mihomo -and (Compare-Object $payloads[$name] $files -CaseSensitive)) {
                throw 'EngineFiles.zip must carry only OpenVPN and TAP with Mihomo.'
            }
            foreach ($file in $payloads[$name]) {
                if ($file -cnotin $files) { throw "The offline package is missing $file in $name." }
            }
        }
        finally { $archive.Dispose() }
    }
    finally { $stream.Dispose() }
}
"OK: $($packageFile.Name), application version $expected, SHA-256 $hash, publisher details, icons, embedded service, desktop, engines and drivers."
