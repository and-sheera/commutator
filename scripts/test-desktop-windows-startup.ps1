param(
    [Parameter(Mandatory)][string]$Executable,
    [switch]$ExpectMenuPanic
)

$ErrorActionPreference = 'Stop'
if (-not ('CommutatorStartupWindow' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CommutatorStartupWindow {
    [DllImport("user32.dll")] public static extern IntPtr GetKeyboardLayout(uint threadId);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, IntPtr processId);
    [DllImport("user32.dll")] public static extern bool SystemParametersInfo(uint action, uint parameter, ref IntPtr layout, uint flags);
}
'@
}

$russianLanguageId = 0x0419
$launcherLanguageId = [CommutatorStartupWindow]::GetKeyboardLayout(0).ToInt64() -band 0xffff
if ($launcherLanguageId -ne $russianLanguageId) {
    throw ('Включите русскую раскладку в окне PowerShell. Текущая раскладка: {0:X4}.' -f $launcherLanguageId)
}
if ($ExpectMenuPanic) {
    $getDefaultInputLanguage = 0x0059
    $defaultLayout = [IntPtr]::Zero
    if (![CommutatorStartupWindow]::SystemParametersInfo($getDefaultInputLanguage, 0, [ref]$defaultLayout, 0)) {
        throw 'Не удалось определить раскладку по умолчанию.'
    }
    $defaultLanguageId = $defaultLayout.ToInt64() -band 0xffff
    if ($defaultLanguageId -ne $russianLanguageId) {
        throw ('Для проверки старого EXE выберите русскую раскладку по умолчанию. Сейчас выбрана {0:X4}.' -f $defaultLanguageId)
    }
}

$info = [Diagnostics.ProcessStartInfo]::new((Resolve-Path -LiteralPath $Executable).ProviderPath)
$info.UseShellExecute = $false
$info.WorkingDirectory = Split-Path -Parent $info.FileName
$info.RedirectStandardError = $true
$info.EnvironmentVariables.Remove('SLINT_NO_MUDA')
$process = [Diagnostics.Process]::Start($info)
try {
    $stderrReader = $process.StandardError.ReadToEndAsync()
    if ($process.WaitForExit(5000)) {
        $stderr = $stderrReader.GetAwaiter().GetResult()
        $menuPanic = $stderr.Contains('insertion index (is 1) should be <= len (is 0)') -and
            $stderr -match 'muda-[^\\/]+[\\/]src[\\/]platform_impl[\\/]windows[\\/]mod\.rs'
        if ($ExpectMenuPanic -and $process.ExitCode -eq 101 -and $menuPanic) {
            'На раскладке 0419 воспроизведена паника системного меню (код 101).'
            return
        }
        throw "Приложение завершилось с кодом $($process.ExitCode). Паника системного меню: $menuPanic."
    }

    $process.Refresh()
    $window = $process.MainWindowHandle
    if ($ExpectMenuPanic) { throw 'Старый EXE не воспроизвёл панику системного меню.' }
    if ($window -eq [IntPtr]::Zero) { throw 'Приложение не открыло главное окно.' }

    # A new process can start with a different layout from the launcher.
    $windowThreadId = [CommutatorStartupWindow]::GetWindowThreadProcessId($window, [IntPtr]::Zero)
    if ($windowThreadId -eq 0) { throw 'Не удалось определить поток главного окна.' }
    $languageId = [CommutatorStartupWindow]::GetKeyboardLayout($windowThreadId).ToInt64() -band 0xffff
    if ($languageId -ne $russianLanguageId) {
        throw ('Главное окно открылось с раскладкой {0:X4}. Выберите русскую раскладку по умолчанию в тестовом сеансе.' -f $languageId)
    }
    'Главное окно открылось на раскладке 0419 без унаследованной SLINT_NO_MUDA.'
}
finally {
    if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
    $process.Dispose()
}
