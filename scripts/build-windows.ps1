$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$outputDirectory = Join-Path $projectRoot 'Build\Windows'
$output = Join-Path $outputDirectory 'Commutator.exe'
$compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
    throw 'Запустите сборку через Windows PowerShell (powershell.exe).'
}

$null = New-Item -ItemType Directory -Force -Path $outputDirectory
$sources = Join-Path $projectRoot 'Sources\VPNRouterWindows'
$arguments = @(
    '/nologo'
    '/target:winexe'
    '/platform:x64'
    '/optimize+'
    '/warnaserror+'
    '/codepage:65001'
    '/reference:System.Windows.Forms.dll'
    '/reference:System.Drawing.dll'
    '/reference:System.Management.dll'
    "/out:$output"
    (Join-Path $sources 'Program.cs')
    (Join-Path $sources 'OpenVpnSession.cs')
    (Join-Path $sources 'DirectDomain.cs')
    (Join-Path $sources 'DirectDomainSession.cs')
    (Join-Path $sources 'IPv4LeakProtection.cs')
    (Join-Path $sources 'SplitDnsProxy.cs')
    (Join-Path $sources 'WindowsIPv4.cs')
)
& $compiler @arguments
if ($LASTEXITCODE -ne 0) {
    throw "Сборка Commutator завершилась с кодом $LASTEXITCODE."
}
Write-Output $output
