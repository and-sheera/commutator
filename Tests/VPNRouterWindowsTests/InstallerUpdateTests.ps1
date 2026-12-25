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
$signatureType = 'Authenticode'

# Substitute the installed record and OS trust results, then invoke the same verifier the window starts.
function Get-ItemProperty([string]$LiteralPath) {
    if ($LiteralPath -ne 'HKLM:\SOFTWARE\Commutator') { throw 'Unexpected registry access.' }
    @{
        DisplayVersion = $installedVersion.ToString(4)
        InstallLocation = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Commutator'
        UpdatePublisher = $pin
    }
}

function Get-AuthenticodeSignature([string]$LiteralPath) {
    if ($LiteralPath -ne $packagePath) { throw 'The verification should check the requested file.' }
    @{ Status = $status; SignatureType = $signatureType; SignerCertificate = @{ RawData = $publisher } }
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
$signatureType = 'Catalog'
Assert-Verification $version $false
$signatureType = 'Authenticode'
$publisher = [byte[]]@(4, 5, 6)
Assert-Verification $version $false
'OK: update verifier accepts the matching Inno package and rejects the wrong publisher, signature or version.'

function Test-ProtectedCopy([string]$UpdatePath, [string]$Status, [switch]$Changed) {
    # Exercise the elevated path without elevation, process control or launching the package.
    $scriptFile = $maintenance
    $maintenance = Join-Path $root ('local\windows-routing-review\stage-' + [guid]::NewGuid().ToString('N'))
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($scriptFile, [ref]$null, [ref]$errors)
    if ($errors) { throw $errors[0] }
    foreach ($node in $ast.EndBlock.Statements) {
        if ($node -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -notin 'New-PrivatePackageDirectory') {
            . ([scriptblock]::Create($node.Extent.Text))
        }
    }
    $packageKey = 'HKLM:\SOFTWARE\Commutator'
    $appDirectory = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Commutator'
    $UpdateVersion = $version
    $UpdateSha256 = if ($Changed) { '0' * 64 } else { (Get-FileHash -LiteralPath $UpdatePath).Hash }
    $publisher = [byte[]]@(1, 2, 3)
    $protected = Join-Path $maintenance 'protected'
    $packagePath = Join-Path $protected 'Commutator-Setup-x64.exe'
    $run = @{ Launched = $false }
    function New-PrivatePackageDirectory {
        [IO.Directory]::CreateDirectory($protected).FullName
    }
    function Get-Process($Id) {}
    function Start-Process($FilePath, $WorkingDirectory, $ArgumentList, [switch]$Wait, [switch]$PassThru) {
        $run.Launched = $true
        if ($FilePath -ne $packagePath -or $WorkingDirectory -ne $protected -or
            (Get-FileHash -LiteralPath $FilePath).Hash -ne (Get-FileHash -LiteralPath $UpdatePath).Hash) {
            throw 'Unexpected installer copy.'
        }
        $process = [pscustomobject]@{ ExitCode = 0 }
        $process | Add-Member ScriptMethod Dispose {}
        $process
    }
    $null = [IO.Directory]::CreateDirectory($maintenance)
    try {
        $failure = $null
        try { $result = Invoke-VerifiedUpdate }
        catch { $failure = $_ }
        $valid = $Status -eq 'Valid' -and !$Changed
        if ($run.Launched -ne $valid -or [bool]$failure -eq $valid -or ($valid -and $result -ne 0) -or
            (Test-Path -LiteralPath $protected)) {
            throw "Unexpected protected copy handling for $Status. $failure"
        }
    }
    finally { [IO.Directory]::Delete($maintenance, $true) }
}

Test-ProtectedCopy $packagePath 'Valid'
Test-ProtectedCopy $packagePath 'Valid' -Changed
Test-ProtectedCopy $packagePath 'HashMismatch'
'OK: only the verified staged copy can reach the installer launch.'
