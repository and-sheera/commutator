param([Parameter(Mandatory)][string]$InnoCompiler)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compiler = (Resolve-Path -LiteralPath $InnoCompiler).ProviderPath
$installer = Join-Path $root 'Sources\VPNRouterWindowsInstaller\Commutator.iss'
$caseId = 'CommutatorWizardTest' + [guid]::NewGuid().ToString('N')
$stage = Join-Path $root "local\windows-parity\installer-25\$caseId"
$payload = Join-Path $stage 'payload'
$null = [IO.Directory]::CreateDirectory($payload)
$package = Join-Path $stage 'Commutator-Setup-x64.exe'
$resultFile = Join-Path $stage 'result.txt'
$log = Join-Path $stage 'wizard.log'
$priorResult = $env:COMMUTATOR_WIZARD_TEST_RESULT
$priorEvidence = $env:COMMUTATOR_WIZARD_TEST_EVIDENCE

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class InstallerTestWindow
{
    [DllImport("user32.dll")] private static extern bool PostMessage(IntPtr window, int message, IntPtr wParam, IntPtr lParam);
    private delegate bool Visit(IntPtr window, IntPtr param);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, Visit visit, IntPtr param);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr window, StringBuilder text, int length);
    public static string VisibleText(IntPtr wizard) {
        var result = new StringBuilder();
        EnumChildWindows(wizard, delegate(IntPtr child, IntPtr param) {
            var text = new StringBuilder(2048);
            if (IsWindowVisible(child) && GetWindowText(child, text, text.Capacity) > 0)
                result.AppendLine(text.ToString().Replace("&", ""));
            return true;
        }, IntPtr.Zero);
        return result.ToString();
    }
    public static bool Close(IntPtr wizard) { return PostMessage(wizard, 0x0010, IntPtr.Zero, IntPtr.Zero); }
}
'@

try {
    Set-Content -LiteralPath (Join-Path $payload 'packet.txt') -Encoding Ascii -Value 'offline-fixture'
    Set-Content -LiteralPath (Join-Path $payload 'windows-package.ps1') -Encoding UTF8 -Value @'
param([switch]$Install, [switch]$Uninstall, [switch]$Quiet, [switch]$KeepMaintenance, [string]$PublisherSource, [version]$UpdateVersion)
$ErrorActionPreference = 'Stop'
if ($Uninstall -and $Quiet -and $KeepMaintenance) {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    [Console]::WriteLine('Проверка удаления')
    [IO.File]::WriteAllText($env:COMMUTATOR_WIZARD_TEST_EVIDENCE, 'uninstall')
    exit ([int]$env:COMMUTATOR_WIZARD_TEST_RESULT)
}
if (-not $Install -or -not (Test-Path -LiteralPath $PublisherSource -PathType Leaf) -or
    (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'packet.txt')) -ne 'offline-fixture') {
    exit 97
}
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::WriteLine('Проверка этапа установки')
[IO.File]::WriteAllText($env:COMMUTATOR_WIZARD_TEST_EVIDENCE, "$UpdateVersion")
$result = [int]$env:COMMUTATOR_WIZARD_TEST_RESULT
if ($result -eq 1) { [Console]::Error.WriteLine('Подставная ошибка установки') }
exit $result
'@
    Copy-Item -LiteralPath (Join-Path $payload 'windows-package.ps1') -Destination $stage
    $branding = & (Join-Path $root 'scripts\windows-branding.ps1') -OutputDirectory (Join-Path $stage 'Branding')
    & $compiler /Q "/O$stage" "/DWizardTest=$caseId" "/DWizardTestDirectory=$stage" /DPackageVersion=1.2.3.4 "/DPayloadDir=$payload" `
        @($branding.InnoDefines) $installer | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build the wizard fixture.' }
    $env:COMMUTATOR_WIZARD_TEST_EVIDENCE = $resultFile
    foreach ($scenario in @(@(0, 0), @(3010, 3010), @(1, 3), @(2, 3))) {
        $result, $expectedExit = $scenario
        $env:COMMUTATOR_WIZARD_TEST_RESULT = "$result"
        [IO.File]::Delete($log)
        [IO.File]::Delete($resultFile)
        $arguments = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/RESTARTEXITCODE=3010', ('/LOG="{0}"' -f $log))
        if ($result -ne 2) { $arguments += '/UPDATEVERSION=1.2.3.4' }
        $process = Start-Process -FilePath $package -PassThru -ArgumentList $arguments -WindowStyle Hidden
        try {
            if (-not $process.WaitForExit(20000) -or $process.ExitCode -ne $expectedExit) {
                if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 35 | Out-Host }
                throw "Unexpected wizard exit $($process.ExitCode) for backend result $result."
            }
        }
        finally { $process.Dispose() }
        if ($result -eq 2) {
            $command = '-File "' + (Join-Path $stage 'windows-package.ps1') + '" -Uninstall'
            if ([IO.File]::ReadAllText($resultFile) -or
                !(Select-String -LiteralPath $log -Encoding UTF8 -SimpleMatch $command -Quiet)) {
                throw 'Missing standalone cleanup command after failed first installation.'
            }
            continue
        }
        if ([IO.File]::ReadAllText($resultFile) -ne '1.2.3.4') {
            throw 'The wizard did not invoke the embedded script with the update version.'
        }
        $expectedText = if ($result -eq 1) { 'Подставная ошибка установки' } else { 'Проверка этапа установки' }
        if (-not (Select-String -LiteralPath $log -Encoding UTF8 -SimpleMatch $expectedText -Quiet)) {
            Get-Content -LiteralPath $log -Tail 35 | Out-Host
            throw 'The wizard did not report the backend progress or error.'
        }
        if ($result -in 0, 3010) {
            $uninstaller = Join-Path $stage 'Uninstall\unins000.exe'
            if (-not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) {
                throw 'Successful installation did not write the native uninstaller.'
            }
            foreach ($uninstallResult in 1, 0) {
                $env:COMMUTATOR_WIZARD_TEST_RESULT = "$uninstallResult"
                $removeLog = Join-Path $stage 'uninstall.log'
                [IO.File]::Delete($removeLog)
                $remove = Start-Process -FilePath $uninstaller -PassThru -WindowStyle Hidden -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES',
                    '/NORESTART', ('/LOG="{0}"' -f $removeLog))
                try {
                    if (-not $remove.WaitForExit(20000)) { throw 'The uninstaller launcher did not exit.' }
                    # The loader can return before the temporary uninstaller removes its own files and closes the log.
                    $deadline = [Diagnostics.Stopwatch]::StartNew()
                    while ($deadline.Elapsed.TotalSeconds -lt 5 -and
                        -not (Select-String -LiteralPath $removeLog -SimpleMatch 'Log closed.' -Quiet -ErrorAction SilentlyContinue)) {
                        Start-Sleep -Milliseconds 50
                    }
                    if (($remove.ExitCode -eq 0) -ne ($uninstallResult -eq 0) -or
                        [IO.File]::ReadAllText($resultFile) -ne 'uninstall' -or
                        (Test-Path -LiteralPath $uninstaller) -ne ($uninstallResult -ne 0)) {
                        if (Test-Path -LiteralPath $removeLog) { Get-Content -LiteralPath $removeLog -Tail 30 | Out-Host }
                        throw "Unexpected uninstaller result for stub $uninstallResult (exit $($remove.ExitCode), entry point exists: $(Test-Path -LiteralPath $uninstaller))."
                    }
                }
                finally { $remove.Dispose() }
            }
        }
    }

    [IO.File]::Delete($resultFile)
    $cancel = Start-Process -FilePath $package -PassThru -ArgumentList '/NORESTART'
    try {
        $timeout = [Diagnostics.Stopwatch]::StartNew()
        $wizard = $null
        while (-not $wizard -and -not $cancel.HasExited -and $timeout.Elapsed.TotalSeconds -lt 10) {
            $wizard = Get-Process | Where-Object MainWindowTitle -Like "*$caseId*" | Select-Object -First 1
            if (-not $wizard) { Start-Sleep -Milliseconds 50 }
        }
        if (-not $wizard) {
            throw 'The wizard did not show the welcome page.'
        }
        $text = [InstallerTestWindow]::VisibleText($wizard.MainWindowHandle)
        if (!$text.Contains('1.2.3.4') -or !$text.Contains((Join-Path $stage 'App')) -or
            !$text.Contains('Установить') -or $text.Contains('Далее')) {
            throw "Expected a single confirmation with version, destination and install action. Got: $text"
        }
        if (-not [InstallerTestWindow]::Close($wizard.MainWindowHandle)) { throw 'Cannot cancel the wizard.' }
        if (-not $cancel.WaitForExit(5000) -or $cancel.ExitCode -ne 2 -or (Test-Path -LiteralPath $resultFile)) {
            $actual = if ($cancel.HasExited) { $cancel.ExitCode } else { 'still running' }
            throw "Cancelling the welcome page should exit without invoking the transaction. Installer: $actual."
        }
    }
    finally {
        if ($wizard -and -not $wizard.HasExited) { $wizard.Kill(); $wizard.WaitForExit() }
        if (-not $cancel.HasExited) { $cancel.Kill(); $cancel.WaitForExit() }
        if ($wizard) { $wizard.Dispose() }
        $cancel.Dispose()
    }
    'OK: Inno installation, progress, reboot, error, cancel and retryable native uninstallation.'
}
finally {
    $env:COMMUTATOR_WIZARD_TEST_RESULT = $priorResult
    $env:COMMUTATOR_WIZARD_TEST_EVIDENCE = $priorEvidence
    foreach ($file in [IO.Directory]::EnumerateFiles($payload)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($payload)
    foreach ($directory in (Join-Path $stage 'Uninstall'), (Join-Path $stage 'Branding')) {
        if (Test-Path -LiteralPath $directory) {
            foreach ($file in [IO.Directory]::EnumerateFiles($directory)) { [IO.File]::Delete($file) }
            [IO.Directory]::Delete($directory)
        }
    }
    foreach ($file in [IO.Directory]::EnumerateFiles($stage)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($stage)
}
