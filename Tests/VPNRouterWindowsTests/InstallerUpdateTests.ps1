param([Parameter(Mandatory)][string]$Package)

$ErrorActionPreference = 'Stop'
$packagePath = (Resolve-Path -LiteralPath $Package).ProviderPath
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$maintenance = Join-Path $root 'scripts\windows-package.ps1'
$info = [Diagnostics.FileVersionInfo]::GetVersionInfo($packagePath)
$version = [version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
$installedVersion = [version]'0.0.0.0'
$publisher = [byte[]]@(1, 2, 3)
$sha256 = [Security.Cryptography.SHA256]::Create()
try { $pin = [BitConverter]::ToString($sha256.ComputeHash($publisher)).Replace('-', '') }
finally { $sha256.Dispose() }
$status = 'Valid'

# Substitute the installed record and OS trust results, then invoke the same verifier the window starts.
function Get-ItemProperty([string]$LiteralPath) {
    if ($LiteralPath -notlike '*\Uninstall\Commutator') { throw 'Unexpected registry access.' }
    @{
        DisplayVersion = $installedVersion.ToString(4)
        InstallLocation = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Commutator'
        UpdatePublisher = $pin
    }
}

function Get-AuthenticodeSignature([string]$LiteralPath) {
    if ($LiteralPath -ne $packagePath) { throw 'The verification should check the requested file.' }
    @{ Status = $status; SignatureType = 'Authenticode'; SignerCertificate = @{ RawData = $publisher } }
}

function Assert-Verification([version]$Release, [bool]$Allowed) {
    $modulePath = $env:PSModulePath
    try { & $maintenance -VerifyUpdate -UpdatePath $packagePath -UpdateVersion $Release }
    finally { $env:PSModulePath = $modulePath }
    if (($LASTEXITCODE -eq 0) -ne $Allowed) {
        throw "Unexpected update verification for package $version, release $Release, installed $installedVersion, signature $status."
    }
}

Assert-Verification $version $true
Assert-Verification ([version]::new($version.Major, $version.Minor, $version.Build, $version.Revision + 1)) $false
$installedVersion = $version
Assert-Verification $version $false
$installedVersion = [version]'0.0.0.0'
$status = 'HashMismatch'
Assert-Verification $version $false
$status = 'NotSigned'
Assert-Verification $version $false
$status = 'Valid'
$publisher = [byte[]]@(4, 5, 6)
Assert-Verification $version $false
'OK: update verifier accepts the matching Inno package and rejects the wrong publisher, signature or version.'
