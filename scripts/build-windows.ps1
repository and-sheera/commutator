param(
    [switch]$Test,
    [switch]$TestFakeIp,
    [switch]$TestSingBox,
    [switch]$FakeIpPreview,
    [switch]$SingBoxPreview,
    [switch]$Package,
    [ValidateSet('x86_64-pc-windows-msvc', 'x86_64-pc-windows-gnu')]
    [string]$Target = 'x86_64-pc-windows-msvc',
    [string]$OutputDirectory,
    [version]$ApplicationVersion
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$features = @()
if ($TestSingBox) { $SingBoxPreview = $true }
if ($SingBoxPreview) {
    if ($FakeIpPreview) { throw 'Выберите один вариант FakeIP.' }
    $FakeIpPreview = $true
}
if ($FakeIpPreview) {
    if ($TestFakeIp -or $Package -or $Test -or $OutputDirectory) { throw 'Для пробной сборки FakeIP нужен отдельный каталог.' }
    $OutputDirectory = Join-Path $projectRoot 'Build\WindowsFakeIpPreview'
    if ($SingBoxPreview) { $OutputDirectory = Join-Path $projectRoot 'Build\WindowsSingBoxNative' }
    # The native engine owns TCP. Only the original Wintun prototype needs smoltcp.
    $features = @('--features', 'fakeip')
    if ($SingBoxPreview) { $features = @('--features', 'alias-pool') }
}
if ($TestFakeIp) {
    if ($Package -or $Test -or $OutputDirectory) { throw 'Проверка FakeIP выполняется отдельно от штатной сборки.' }
    $OutputDirectory = Join-Path $projectRoot 'Build\WindowsFakeIp'
    $features = @('--features', 'fakeip')
}
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $projectRoot 'Build\Windows' }
$output = Join-Path $outputDirectory 'Commutator.exe'
$compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
    throw 'Запустите сборку через Windows PowerShell (powershell.exe).'
}

$null = New-Item -ItemType Directory -Force -Path $outputDirectory
$routingManifest = Join-Path $projectRoot 'Sources\CommutatorRouting\Cargo.toml'
$routingBuild = Join-Path $projectRoot 'Build\RoutingCore'
if ($TestFakeIp -or $FakeIpPreview) { $routingBuild = Join-Path $projectRoot 'Build\RoutingCoreFakeIp' }
$routingLibrary = Join-Path $outputDirectory 'commutator_routing.dll'
$cargo = Get-Command cargo -CommandType Application
$linkOptions = @()
# The offline package must load the routing DLL before a VC redistributable is installed.
if ($Target -eq 'x86_64-pc-windows-msvc') { $linkOptions = @('--', '-C', 'target-feature=+crt-static') }
& $cargo.Source rustc --locked --release --manifest-path $routingManifest --lib --crate-type cdylib `
    --target $Target --target-dir $routingBuild @features @linkOptions | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать библиотеку маршрутизации Коммутатора.' }
Copy-Item -LiteralPath (Join-Path $routingBuild "$Target\release\commutator_routing.dll") -Destination $routingLibrary -Force

$sources = Join-Path $projectRoot 'Sources\VPNRouterWindows'
if (-not $ApplicationVersion) {
    $appInfo = [xml](Get-Content -Raw -LiteralPath (Join-Path $projectRoot 'Config\AppInfo.plist'))
    $ApplicationVersion = [version]$appInfo.SelectSingleNode("/plist/dict/key[.='CFBundleShortVersionString']/following-sibling::string[1]").InnerText
}
$branding = & (Join-Path $PSScriptRoot 'windows-branding.ps1') -OutputDirectory (Join-Path $outputDirectory 'Branding')
$versionSource = Join-Path $outputDirectory 'Version.cs'
# Explorer, Task Manager and the service list show these values for Commutator.exe.
Set-Content -LiteralPath $versionSource -Encoding UTF8 -Value @(
    ('[assembly: System.Reflection.AssemblyVersion("{0}")]' -f $ApplicationVersion)
    '[assembly: System.Reflection.AssemblyTitle("Служба Коммутатора")]'
    ('[assembly: System.Reflection.AssemblyProduct("{0}")]' -f $branding.Product)
    ('[assembly: System.Reflection.AssemblyCompany("{0}")]' -f $branding.Publisher)
    ('[assembly: System.Reflection.AssemblyCopyright("{0}")]' -f $branding.Copyright)
)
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
    "/resource:$projectRoot\Config\AppIcon.png,Commutator.AppIcon.png"
    "/win32icon:$($branding.Icon)"
    $versionSource
    (Join-Path $sources 'AtomicFile.cs')
    (Join-Path $sources 'Program.cs')
    (Join-Path $sources 'DesktopClient.cs')
    (Join-Path $sources 'OverviewChecks.cs')
    (Join-Path $sources 'DesktopPings.cs')
    (Join-Path $sources 'WindowsUpdater.cs')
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
    (Join-Path $sources 'XrayTunnel.cs')
    (Join-Path $sources 'VpnProcess.cs')
    (Join-Path $sources 'RoutingTunnel.cs')
    (Join-Path $sources 'DomainRules.cs')
    (Join-Path $sources 'IPv4Network.cs')
    (Join-Path $sources 'RoutingSystem.cs')
    (Join-Path $sources 'SplitRoutingSession.cs')
    (Join-Path $sources 'WindowsDnsPolicy.cs')
    (Join-Path $sources 'RoutingDns.cs')
    (Join-Path $sources 'LeakProtection.cs')
    (Join-Path $sources 'ConnectivityTrace.cs')
    (Join-Path $sources 'SplitDnsProxy.cs')
    (Join-Path $sources 'DnsDiagnostics.cs')
    (Join-Path $sources 'DnsAddressBinding.cs')
    (Join-Path $sources 'TrafficMonitor.cs')
    (Join-Path $sources 'SystemNetwork.cs')
    (Join-Path $sources 'NetworkRecovery.cs')
    (Join-Path $sources 'WindowsIPv4.cs')
    (Join-Path $sources 'RoutingController.cs')
    (Join-Path $sources 'RoutingJournal.cs')
    (Join-Path $sources 'RoutingCheckpoint.cs')
    (Join-Path $sources 'RoutingDirections.cs')
    (Join-Path $sources 'RoutingCore.cs')
    (Join-Path $sources 'RoutingPolicy.cs')
    (Join-Path $sources 'LocalOperators.cs')
    (Join-Path $sources 'RoutingPipe.cs')
    (Join-Path $sources 'RoutingService.cs')
    (Join-Path $sources 'WindowsNetworkEvents.cs')
)
if ($FakeIpPreview -or $TestFakeIp) {
    $arguments += '/define:FAKEIP'
    $arguments += Join-Path $sources 'VirtualDns.cs'
    $arguments += Join-Path $sources 'VirtualFilters.cs'
    if ($SingBoxPreview) {
        $engine = Join-Path $projectRoot 'local\build-tools\sing-box-1.14.9\sing-box-1.14.9-windows-amd64'
        $hashes = @{
            'sing-box.exe' = '3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C'
            'libcronet.dll' = '605AF9EFEB8DAEAB3926F6C3F34E0F075EDF31645E2952BE2E2A5DCA13A97FC2'
        }
        foreach ($name in $hashes.Keys) {
            $file = Join-Path $engine $name
            if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $hashes[$name]) {
                throw "Не совпала контрольная сумма $name."
            }
            $arguments += "/resource:$file,Commutator.$name"
        }
        $arguments += '/define:SINGBOX'
        $arguments += Join-Path $sources 'SingBoxAdapter.cs'
        $arguments += Join-Path $sources 'SingBoxConfig.cs'
        $arguments += Join-Path $sources 'SingBoxRecovery.cs'
        $arguments += Join-Path $sources 'SingBoxDns.cs'
        $arguments += Join-Path $sources 'SingBoxFilters.cs'
    } else {
        $arguments += Join-Path $sources 'VirtualFlow.cs'
        $arguments += Join-Path $sources 'VirtualAdapter.cs'
        $arguments += Join-Path $sources 'VirtualTcp.cs'
        $arguments += Join-Path $sources 'VirtualWintun.cs'
    }
    $arguments += Join-Path $sources 'VirtualLink.cs'
    $arguments += Join-Path $sources 'VirtualRuntime.cs'
    $arguments += Join-Path $sources 'VirtualDiagnostics.cs'
}
if (-not $TestFakeIp) {
    & $compiler @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Сборка Commutator завершилась с кодом $LASTEXITCODE."
    }
    if ($SingBoxPreview) {
        & (Join-Path $PSScriptRoot 'check-sing-box-config.ps1') -Application $output -Engine (Join-Path $engine 'sing-box.exe') | Out-Host
    }
    Write-Output $output
}

if ($Test -or $TestFakeIp -or $TestSingBox) {
    $testOutput = Join-Path $outputDirectory 'ServiceTests.exe'
    $testSource = Join-Path $projectRoot 'Tests\VPNRouterWindowsTests\ServiceTests.cs'
    # Override the entry point, output and subsystem while keeping the application build settings.
    $testArguments = @($arguments | Where-Object { $_ -notlike '/out:*' -and $_ -ne '/target:winexe' })
    if ($TestFakeIp) {
        $testArguments += '/define:FAKEIP_TEST'
        $testArguments += Join-Path $projectRoot 'Tests\VPNRouterWindowsTests\FakeIpTests.cs'
        $testArguments += Join-Path $projectRoot 'Tests\VPNRouterWindowsTests\VirtualDeviceTests.cs'
        $testArguments += Join-Path $projectRoot 'Tests\VPNRouterWindowsTests\VirtualRuntimeTests.cs'
    }
    if ($TestSingBox) {
        $testArguments += '/define:SINGBOX_TEST'
        $testArguments += Join-Path $projectRoot 'Tests\VPNRouterWindowsTests\SingBoxTests.cs'
    }
    $policyCases = Join-Path $projectRoot 'Sources\CommutatorRouting\tests\policy.json'
    & $compiler /target:exe /main:Commutator.ServiceTests "/out:$testOutput" "/resource:$policyCases,policy.json" @testArguments $testSource
    if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать проверки службы Коммутатора.' }
    if ($TestSingBox) {
        $nativeConfig = & $testOutput --sing-box-config
        if ($LASTEXITCODE -ne 0) { throw 'Не удалось построить план sing-box.' }
        $nativeConfig | & (Join-Path $engine 'sing-box.exe') check -c stdin
        if ($LASTEXITCODE -ne 0) { throw 'sing-box отклонил план ядра.' }
        & $testOutput --check-sing-box
        if ($LASTEXITCODE -ne 0) { throw 'Проверки sing-box завершились ошибкой.' }
        return
    }
    if ($TestFakeIp) {
        & $testOutput --check-fakeip
        if ($LASTEXITCODE -ne 0) { throw 'Проверки FakeIP завершились ошибкой.' }
        & (Join-Path $PSScriptRoot 'check-fakeip-windows.ps1') -SelfTest
        return
    }
    & $testOutput
    if ($LASTEXITCODE -ne 0) { throw 'Проверки службы Коммутатора завершились ошибкой.' }
    & (Join-Path $projectRoot 'Tests\VPNRouterWindowsTests\DnsPolicyTests.ps1') -AssemblyPath $output
}

if ($Package) {
    & (Join-Path $PSScriptRoot 'third-party-licenses.ps1') -Check -Target $Target
    $archive = Join-Path $outputDirectory 'Commutator-Windows-x64.zip'
    $packageFiles = @(
        $output
        $routingLibrary
        (Join-Path $PSScriptRoot 'setup-windows.ps1')
        (Join-Path $projectRoot 'LICENSE')
        (Join-Path $projectRoot 'THIRD_PARTY_NOTICES.md')
        (Join-Path $projectRoot 'THIRD_PARTY_LICENSES.txt')
    )
    Compress-Archive -LiteralPath $packageFiles -DestinationPath $archive -Force
    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    Set-Content -LiteralPath "$archive.sha256" -Encoding ASCII -Value "$hash  Commutator-Windows-x64.zip"
    Write-Output $archive
    Write-Output "$archive.sha256"
}
