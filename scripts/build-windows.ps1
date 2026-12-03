param([switch]$Test, [switch]$Package)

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
    '/reference:System.ServiceProcess.dll'
    '/reference:System.Security.dll'
    '/reference:System.Web.Extensions.dll'
    "/out:$output"
    (Join-Path $sources 'AtomicFile.cs')
    (Join-Path $sources 'Program.cs')
    (Join-Path $sources 'DesktopClient.cs')
    (Join-Path $sources 'MainWindow.cs')
    (Join-Path $sources 'ProfilesWindow.cs')
    (Join-Path $sources 'SubscriptionWindow.cs')
    (Join-Path $sources 'OpenVpnSession.cs')
    (Join-Path $sources 'OpenVpnProfile.cs')
    (Join-Path $sources 'OpenVpnRuleReader.cs')
    (Join-Path $sources 'VpnProfiles.cs')
    (Join-Path $sources 'WireGuardProfile.cs')
    (Join-Path $sources 'WireGuardTunnel.cs')
    (Join-Path $sources 'XrayProfile.cs')
    (Join-Path $sources 'XraySubscription.cs')
    (Join-Path $sources 'XraySubscriptionConfig.cs')
    (Join-Path $sources 'XrayTunnel.cs')
    (Join-Path $sources 'VpnProcess.cs')
    (Join-Path $sources 'RoutingTunnel.cs')
    (Join-Path $sources 'DomainRules.cs')
    (Join-Path $sources 'IPv4Network.cs')
    (Join-Path $sources 'SplitRoutingSession.cs')
    (Join-Path $sources 'WindowsDnsPolicy.cs')
    (Join-Path $sources 'LeakProtection.cs')
    (Join-Path $sources 'SplitDnsProxy.cs')
    (Join-Path $sources 'DnsDiagnostics.cs')
    (Join-Path $sources 'DnsAddressBinding.cs')
    (Join-Path $sources 'WindowsIPv4.cs')
    (Join-Path $sources 'RoutingController.cs')
    (Join-Path $sources 'RoutingDirections.cs')
    (Join-Path $sources 'RoutingPolicy.cs')
    (Join-Path $sources 'LocalOperators.cs')
    (Join-Path $sources 'RoutingPipe.cs')
    (Join-Path $sources 'RoutingService.cs')
)
& $compiler @arguments
if ($LASTEXITCODE -ne 0) {
    throw "Сборка Commutator завершилась с кодом $LASTEXITCODE."
}
Write-Output $output

if ($Test) {
    $testOutput = Join-Path $outputDirectory 'ServiceTests.exe'
    $testSource = Join-Path $projectRoot 'Tests\VPNRouterWindowsTests\ServiceTests.cs'
    # Override the entry point, output and subsystem while keeping the application build settings.
    $testArguments = @($arguments | Where-Object { $_ -notlike '/out:*' -and $_ -ne '/target:winexe' })
    & $compiler /target:exe /main:Commutator.ServiceTests "/out:$testOutput" @testArguments $testSource
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать проверки службы Коммутатора.' }
    & $testOutput
    if ($LASTEXITCODE -ne 0) { throw 'Проверки службы Коммутатора завершились ошибкой.' }
    & (Join-Path $projectRoot 'Tests\VPNRouterWindowsTests\DnsPolicyTests.ps1') -AssemblyPath $output
}

if ($Package) {
    $archive = Join-Path $outputDirectory 'Commutator-Windows-x64.zip'
    $packageFiles = @(
        $output
        (Join-Path $PSScriptRoot 'setup-windows.ps1')
        (Join-Path $projectRoot 'LICENSE')
        (Join-Path $projectRoot 'THIRD_PARTY_NOTICES.md')
    )
    Compress-Archive -LiteralPath $packageFiles -DestinationPath $archive -Force
    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    Set-Content -LiteralPath "$archive.sha256" -Encoding ASCII -Value "$hash  Commutator-Windows-x64.zip"
    Write-Output $archive
    Write-Output "$archive.sha256"
}
