param([Parameter(Mandatory)][string]$InnoCompiler, [string]$CaptureDirectory, [switch]$Dark)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compiler = (Resolve-Path -LiteralPath $InnoCompiler).ProviderPath
$installer = Join-Path $root 'Sources\VPNRouterWindowsInstaller\Commutator.iss'
$caseId = 'CommutatorWizardTest' + [guid]::NewGuid().ToString('N')
$stage = Join-Path $root "local\windows-parity\installer-25\$caseId"
$payload = Join-Path $stage 'payload'
$package = Join-Path $stage 'Commutator-Setup-x64.exe'
$resultFile = Join-Path $stage 'result.txt'
$log = Join-Path $stage 'wizard.log'
$priorResult = $env:COMMUTATOR_WIZARD_TEST_RESULT
$priorEvidence = $env:COMMUTATOR_WIZARD_TEST_EVIDENCE

Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class InstallerTestWindow
{
    [DllImport("user32.dll")] private static extern bool PostMessage(IntPtr window, int message, IntPtr wParam, IntPtr lParam);
    private delegate bool Visit(IntPtr window, IntPtr param);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, Visit visit, IntPtr param);
    [DllImport("user32.dll")] private static extern bool EnumWindows(Visit visit, IntPtr param);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr window, [Out] int[] bounds);
    [DllImport("dwmapi.dll")] private static extern int DwmGetWindowAttribute(IntPtr window, int id, [Out] int[] values, int bytes);
    [DllImport("user32.dll")] private static extern bool PrintWindow(IntPtr window, IntPtr dc, int flags);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    public static void Capture(IntPtr window, string path) {
        var rect = new int[4];
        if (!GetWindowRect(window, rect)) throw new Exception("Missing fixture window.");
        using (var image = new System.Drawing.Bitmap(rect[2]-rect[0], rect[3]-rect[1])) {
            using (var graphics = System.Drawing.Graphics.FromImage(image)) {
                var dc = graphics.GetHdc();
                try { if (!PrintWindow(window, dc, 2)) throw new Exception("Cannot render fixture."); }
                finally { graphics.ReleaseHdc(dc); }
            }
            // PrintWindow includes the invisible resize margins. Keep only the rendered window.
            var frame = new int[4];
            var border = new int[1];
            if (DwmGetWindowAttribute(window, 9, frame, 16) != 0) frame = rect;
            if (DwmGetWindowAttribute(window, 37, border, 4) != 0) border[0] = 0;
            var visible = new System.Drawing.Rectangle(frame[0]-rect[0]+border[0], frame[1]-rect[1],
                frame[2]-frame[0]-2*border[0], frame[3]-frame[1]-border[0]);
            using (var capture = image.Clone(visible, System.Drawing.Imaging.PixelFormat.Format24bppRgb))
                capture.Save(path, System.Drawing.Imaging.ImageFormat.Png);
        }
    }
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);
    [StructLayout(LayoutKind.Sequential)]
    private struct ThreadInfo {
        public int size, flags;
        public IntPtr active, focus, capture, menu, move, caret;
        public int left, top, right, bottom;
    }
    [DllImport("user32.dll")] private static extern bool GetGUIThreadInfo(uint thread, ref ThreadInfo info);
    public static void Enter(IntPtr wizard, string expected) {
        var info = new ThreadInfo { size = Marshal.SizeOf(typeof(ThreadInfo)) };
        int pid;
        var thread = GetWindowThreadProcessId(wizard, out pid);
        // The caption can be visible before Windows assigns the first keyboard focus.
        // Never wait out a wrong initial selection or set the focus from the test.
        var timer = System.Diagnostics.Stopwatch.StartNew();
        while (true) {
            if (thread == 0 || !GetGUIThreadInfo(thread, ref info))
                throw new Exception("Cannot read focus for " + expected);
            if (info.focus != IntPtr.Zero) break;
            if (timer.ElapsedMilliseconds >= 1000)
                throw new Exception("No initial focus for " + expected);
            System.Threading.Thread.Sleep(20);
        }
        if (info.focus != Find(wizard, expected))
            throw new Exception("Initial focus must be on " + expected);
        PostMessage(info.focus, 0x0100, new IntPtr(13), IntPtr.Zero);
        PostMessage(info.focus, 0x0101, new IntPtr(13), IntPtr.Zero);
    }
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
    public static IntPtr Find(IntPtr parent, string caption) {
        IntPtr found = IntPtr.Zero;
        Visit match = delegate(IntPtr window, IntPtr param) {
            var text = new StringBuilder(512);
            var rect = new int[4];
            if (parent == IntPtr.Zero && (!GetWindowRect(window, rect) || rect[2] <= rect[0] || rect[3] <= rect[1])) return true;
            if (IsWindowVisible(window) && GetWindowText(window, text, text.Capacity) > 0 &&
                (parent == IntPtr.Zero ? text.ToString().Contains(caption) : text.ToString().Replace("&", "") == caption)) {
                found = window;
                return false;
            }
            return true;
        };
        if (parent == IntPtr.Zero) EnumWindows(match, IntPtr.Zero);
        else EnumChildWindows(parent, match, IntPtr.Zero);
        return found;
    }
    public static int RightMargin(IntPtr wizard, string caption) {
        var bounds = new int[4];
        var button = new int[4];
        if (!GetWindowRect(wizard, bounds) || !GetWindowRect(Find(wizard, caption), button))
            throw new Exception("Missing button: " + caption);
        return bounds[2] - button[2];
    }
    public static void Click(IntPtr wizard, string caption) {
        var button = Find(wizard, caption);
        if (button == IntPtr.Zero || !PostMessage(button, 0x00F5, IntPtr.Zero, IntPtr.Zero))
            throw new Exception("Cannot click " + caption);
    }
    public static void StopFixture(string id) {
        var window = Find(IntPtr.Zero, id);
        int pid;
        if (window != IntPtr.Zero && GetWindowThreadProcessId(window, out pid) != 0)
            using (var process = System.Diagnostics.Process.GetProcessById(pid)) { process.Kill(); process.WaitForExit(); }
    }
    public static bool Close(IntPtr wizard) { return PostMessage(wizard, 0x0010, IntPtr.Zero, IntPtr.Zero); }
}
'@
if ($CaptureDirectory) {
    $null = [IO.Directory]::CreateDirectory($CaptureDirectory)
    $null = [InstallerTestWindow]::SetProcessDPIAware()
}

function Wait-RemovalLog([string]$Path) {
    # Inno's loader can return before the temporary uninstaller finishes its last page.
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (!(Select-String -LiteralPath $Path -SimpleMatch 'Log closed.' -Quiet -ErrorAction SilentlyContinue)) {
        if ($timer.Elapsed.TotalSeconds -gt 5) { throw 'The temporary uninstaller did not finish.' }
        Start-Sleep -Milliseconds 50
    }
}

function Wait-Page([string]$Caption, [string]$ReadyFile) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        Start-Sleep -Milliseconds 50
        $window = [InstallerTestWindow]::Find([IntPtr]::Zero, $caseId)
        if ($window -ne [IntPtr]::Zero) {
            $text = [InstallerTestWindow]::VisibleText($window)
            if ($text.Contains($Caption) -and (!$ReadyFile -or [IO.File]::Exists($ReadyFile))) {
                if ($CaptureDirectory) {
                    $name = $Caption -replace '\?', ''
                    if ($ReadyFile -and $Caption -eq 'Нужна перезагрузка') { $name += ' после обновления' }
                    [InstallerTestWindow]::Capture($window, (Join-Path $CaptureDirectory ($name + '.png')))
                }
                return $window
            }
        }
    } while ($timer.Elapsed.TotalSeconds -lt 12 -and
        (!$launcher.HasExited -or !(Select-String -LiteralPath $log -SimpleMatch 'Log closed.' -Quiet -ErrorAction SilentlyContinue)))
    if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 18 | Out-Host }
    if ($ReadyFile -and ![IO.File]::Exists($ReadyFile)) { throw "The final page did not become ready for '$Caption'." }
    throw "Expected '$Caption'. Last page: $text"
}

function Test-RemovalPage([string]$Source, [int]$Result, [string]$Expected) {
    $env:COMMUTATOR_WIZARD_TEST_RESULT = "$Result"
    [IO.File]::Delete($resultFile)
    $arguments = @('/SILENT', ('/LOG="{0}"' -f $log))
    if ($Source -eq 'Settings') {
        $arguments = @([IO.File]::ReadAllText("$stage\settings.txt").Trim(), ('/LOG="{0}"' -f $log))
    }
    $launcher = Start-Process -FilePath $uninstaller -PassThru -ArgumentList $arguments
    try {
        if ($Source -eq 'Settings') {
            $window = Wait-Page 'Удалить Коммутатор?'
            $text = [InstallerTestWindow]::VisibleText($window)
            foreach ($warning in 'VPN отключится', 'профили VPN', 'сохранённые пароли', 'настройки', 'правила маршрутизации') {
                if ($text -notlike "*$warning*") { throw "Missing warning: $warning" }
            }
            $margin = [InstallerTestWindow]::RightMargin($window, 'Отмена')
            if ($Expected -eq 'cancel') {
                [InstallerTestWindow]::Enter($window, 'Отмена')
                if (!$launcher.WaitForExit(5000) -or (Test-Path -LiteralPath $resultFile)) { throw 'Enter must cancel removal.' }
                return
            }
            [InstallerTestWindow]::Click($window, 'Удалить')
        }
        $window = Wait-Page 'Проверка удаления'
        if ([InstallerTestWindow]::VisibleText($window) -match 'Отмена|Закрыть|Удалить Коммутатор') { throw 'Unexpected action during removal.' }
        if ($Expected) {
            $window = Wait-Page $Expected
            $text = [InstallerTestWindow]::VisibleText($window)
            if ($Result -eq 3010) {
                if ($text -notmatch 'Сохраните открытые документы' -or $text -notmatch 'Перезагрузить') { throw $text }
                [InstallerTestWindow]::Enter($window, 'Позже')
            } else {
                if (($Result -eq 32 -and $text -notmatch '«Выйти»') -or
                    ($Result -eq 1 -and ($text -notmatch 'Служба не ответила' -or $text -match 'Проверка удаления')) -or
                    ($Result -eq 145 -and ($text -notmatch 'дополнительные файлы' -or $text -match 'Коммутатор удалён')) -or
                    ($Source -eq 'Settings' -and [InstallerTestWindow]::RightMargin($window, 'Закрыть') -ne $margin)) { throw $text }
                [InstallerTestWindow]::Click($window, 'Закрыть')
            }
        }
        if (!$launcher.WaitForExit(5000) -or ($launcher.ExitCode -eq 0) -ne ($Result -in 0,3010) -or
            [IO.File]::ReadAllText($resultFile) -ne 'uninstall') { throw "Unexpected removal result: $Source $Result" }
        Wait-RemovalLog $log
    } catch {
        [InstallerTestWindow]::StopFixture($caseId)
        $null = $launcher.WaitForExit(5000)
        throw
    } finally { $launcher.Dispose() }
}

function Test-Finish([int]$Result, [switch]$Update) {
    $ready = Join-Path $stage 'finish.ready'
    [IO.File]::Delete($ready)
    $env:COMMUTATOR_WIZARD_TEST_RESULT = "$Result"
    $arguments = @('/NORESTART', ('/LOG="{0}"' -f $log), ('/DIR="{0}\Ignored"' -f $stage))
    if ($Update) { $arguments += '/UPDATEVERSION=1.2.3.4' }
    $action = if ($Update) { 'Обновить' } else { 'Установить' }
    $launcher = Start-Process -FilePath $package -PassThru -ArgumentList $arguments
    try {
        $window = Wait-Page $action
        $text = [InstallerTestWindow]::VisibleText($window)
        if (!$text.Contains((Join-Path $stage 'App')) -or $text.Contains('Далее') -or
            !$text.Contains('Версия 1.2.3.4') -or !$text.Contains('Папка установки') -or
            ($Update -and ($text -notmatch 'Обновление Коммутатора' -or $text -notmatch 'настройки сохранятся')) -or
            (!$Update -and ($text -notmatch 'Установка Коммутатора' -or $text -notmatch 'драйвер и компоненты VPN'))) {
            throw "Unexpected confirmation page: $text"
        }
        [InstallerTestWindow]::Enter($window, $action)
        $progress = if ($Update) { 'Дождитесь завершения обновления' } else { 'Дождитесь завершения установки' }
        $null = Wait-Page $progress
        $heading = if ($Result -eq 3010) { 'Нужна перезагрузка' } elseif ($Update) { 'Коммутатор обновлён' } else { 'Коммутатор установлен' }
        $window = Wait-Page $heading -ReadyFile $ready
        if ($Result -eq 3010 -and [InstallerTestWindow]::VisibleText($window) -notmatch 'перезагрузите компьютер') {
            throw 'The /NORESTART page must request a manual restart before opening the application.'
        }
        [InstallerTestWindow]::Click($window, 'Завершить')
        if (!$launcher.WaitForExit(5000) -or $launcher.ExitCode -ne 0) { throw 'Finish failed.' }
        # The fixture has no client. Inno logs the checked postinstall target and safely skips it.
        $launch = Select-String -LiteralPath $log -SimpleMatch (Join-Path $stage 'App\CommutatorDesktop.exe') -Quiet
        if ([bool]$launch -ne (!$Update -and $Result -eq 0)) { throw "Unexpected launch for result $Result, update $Update." }
    }
    finally {
        if (!$launcher.HasExited) { [InstallerTestWindow]::StopFixture($caseId); $null = $launcher.WaitForExit(5000) }
        $launcher.Dispose()
    }
}

$null = [IO.Directory]::CreateDirectory($payload)
try {
    Set-Content -LiteralPath (Join-Path $payload 'packet.txt') -Encoding Ascii -Value 'offline-fixture'
    Set-Content -LiteralPath (Join-Path $payload 'windows-package.ps1') -Encoding UTF8 -Value @'
param([switch]$Install, [switch]$Uninstall, [switch]$Quiet, [switch]$KeepMaintenance, [string]$PublisherSource, [version]$UpdateVersion)
$ErrorActionPreference = 'Stop'
if ($Uninstall -and $Quiet -and $KeepMaintenance) {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    [Console]::WriteLine('Проверка удаления')
    [IO.File]::AppendAllText($env:COMMUTATOR_WIZARD_TEST_EVIDENCE, 'uninstall')
    Start-Sleep -Milliseconds 700
    if ($env:COMMUTATOR_WIZARD_TEST_RESULT -eq 1) { [Console]::Error.WriteLine('Служба не ответила.') }
    if ($env:COMMUTATOR_WIZARD_TEST_RESULT -eq 145) { [Console]::Error.WriteLine('В каталоге установки остались дополнительные файлы.') }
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
    $theme = @()
    if ($Dark) { $theme += '/DWizardTestDark' }
    & $compiler /Q @theme "/O$stage" "/DWizardTest=$caseId" "/DWizardTestDirectory=$stage" /DPackageVersion=1.2.3.4 "/DPayloadDir=$payload" `
        @($branding.InnoDefines) $installer | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build the wizard fixture.' }
    $env:COMMUTATOR_WIZARD_TEST_EVIDENCE = $resultFile
    $uninstaller = Join-Path $stage 'Uninstall\unins000.exe'
    Test-Finish 0
    if (Select-String -LiteralPath $log -Pattern 'Wizard (accent|illustration) unavailable:' -Quiet) {
        throw 'The wizard failed to load the system colour or its orbit background.'
    }
    $pair = @($uninstaller, [IO.Path]::ChangeExtension($uninstaller, '.dat'))
    $before = (Get-FileHash -LiteralPath $pair).Hash
    Test-Finish 3010
    Test-Finish 0 -Update
    Test-Finish 3010 -Update
    if (Compare-Object $before (Get-FileHash -LiteralPath $pair).Hash) { throw 'Update replaced the uninstaller.' }
    # Older copies have no arguments. Adding /SILENT to them would bypass confirmation entirely.
    $settings = Join-Path $stage 'settings.txt'
    $currentArgs = [IO.File]::ReadAllText($settings)
    if ($currentArgs -cne ' /SILENT /NORESTART /CONFIRM=1') { throw 'Unexpected Settings command.' }
    [IO.File]::WriteAllText($settings, '')
    Test-Finish 3010 -Update
    if ([IO.File]::ReadAllText($settings) -or (Compare-Object $before (Get-FileHash -LiteralPath $pair).Hash)) {
        throw 'Update changed the legacy interactive command or uninstaller.'
    }
    [IO.File]::WriteAllText($settings, $currentArgs)
    Test-RemovalPage Settings 0 'cancel'
    Test-RemovalPage Settings 32 'Коммутатор ещё открыт'
    if (Select-String -LiteralPath $log -SimpleMatch 'Wizard accent unavailable:' -Quiet) {
        throw 'The uninstaller failed to load the system colour.'
    }
    Test-RemovalPage General 1 'Удаление прервано'
    Test-RemovalPage Settings 145 'Остались файлы'
    Test-RemovalPage Settings 0 'Коммутатор удалён'
    Test-Finish 0
    Test-RemovalPage General 3010 'Нужна перезагрузка'
    Test-Finish 0
    Test-RemovalPage General 0 ''
    Test-Finish 0
    $locked = [IO.File]::OpenRead("$stage\Uninstall\WizardLight-430.png")
    try { Test-RemovalPage Settings 0 'Остались файлы' }
    finally { $locked.Dispose() }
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
            if (-not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) {
                throw 'Successful installation did not write the native uninstaller.'
            }
            foreach ($uninstallResult in 1, 0) {
                [IO.File]::Delete($resultFile)
                $env:COMMUTATOR_WIZARD_TEST_RESULT = "$uninstallResult"
                $removeLog = Join-Path $stage 'uninstall.log'
                [IO.File]::Delete($removeLog)
                $remove = Start-Process -FilePath $uninstaller -PassThru -WindowStyle Hidden -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES',
                    '/NORESTART', ('/LOG="{0}"' -f $removeLog))
                try {
                    if (-not $remove.WaitForExit(20000)) { throw 'The uninstaller launcher did not exit.' }
                    Wait-RemovalLog $removeLog
                    if (($remove.ExitCode -eq 0) -ne ($uninstallResult -eq 0) -or !(Test-Path -LiteralPath $resultFile) -or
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
            throw 'The wizard did not show the confirmation page.'
        }
        $text = [InstallerTestWindow]::VisibleText($wizard.MainWindowHandle)
        if (!$text.Contains((Join-Path $stage 'App')) -or !$text.Contains('1.2.3.4') -or !$text.Contains('Папка установки') -or
            !$text.Contains('Установить') -or $text.Contains('Далее')) {
            throw "Expected a single confirmation with version, destination and install action. Got: $text"
        }
        if (-not [InstallerTestWindow]::Close($wizard.MainWindowHandle)) { throw 'Cannot cancel the wizard.' }
        if (-not $cancel.WaitForExit(5000) -or $cancel.ExitCode -ne 2 -or (Test-Path -LiteralPath $resultFile)) {
            $actual = if ($cancel.HasExited) { $cancel.ExitCode } else { 'still running' }
            throw "Cancelling the confirmation page should exit without invoking the transaction. Installer: $actual."
        }
    }
    finally {
        if ($wizard -and -not $wizard.HasExited) { $wizard.Kill(); $wizard.WaitForExit() }
        if (-not $cancel.HasExited) { $cancel.Kill(); $cancel.WaitForExit() }
        if ($wizard) { $wizard.Dispose() }
        $cancel.Dispose()
    }
    'OK: Inno installation, optional launch, retained uninstaller, removal from Settings and General, cancel, progress, restart and retry.'
}
catch {
    Write-Host $_.ScriptStackTrace
    throw
}
finally {
    $env:COMMUTATOR_WIZARD_TEST_RESULT = $priorResult
    $env:COMMUTATOR_WIZARD_TEST_EVIDENCE = $priorEvidence
    foreach ($file in [IO.Directory]::EnumerateFiles($payload)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($payload)
    if (Test-Path -LiteralPath "$stage\App") { [IO.Directory]::Delete("$stage\App") }
    foreach ($directory in (Join-Path $stage 'Uninstall'), (Join-Path $stage 'Branding')) {
        if (Test-Path -LiteralPath $directory) {
            foreach ($file in [IO.Directory]::EnumerateFiles($directory)) { [IO.File]::Delete($file) }
            [IO.Directory]::Delete($directory)
        }
    }
    foreach ($file in [IO.Directory]::EnumerateFiles($stage)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($stage)
}
