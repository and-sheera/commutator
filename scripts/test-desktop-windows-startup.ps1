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
}
'@
}

$russianLanguageId = 0x0419
$launcherLanguageId = [CommutatorStartupWindow]::GetKeyboardLayout(0).ToInt64() -band 0xffff
if ($launcherLanguageId -ne $russianLanguageId) {
    throw ('Activate the Russian keyboard layout before launching the test. Launcher layout: {0:X4}.' -f $launcherLanguageId)
}

$info = [Diagnostics.ProcessStartInfo]::new((Resolve-Path -LiteralPath $Executable).ProviderPath)
$info.UseShellExecute = $false
$info.WorkingDirectory = Split-Path -Parent $info.FileName
$info.RedirectStandardError = $true
$info.EnvironmentVariables.Remove('SLINT_NO_MUDA')
$process = [Diagnostics.Process]::Start($info)
try {
    if ($process.WaitForExit(5000)) {
        $stderr = $process.StandardError.ReadToEnd()
        $menuPanic = $stderr.Contains('insertion index (is 1) should be <= len (is 0)')
        if ($ExpectMenuPanic -and $process.ExitCode -eq 101 -and $menuPanic) {
            'Reproduced the native menu panic (exit 101) from a launcher on layout 0419.'
            return
        }
        throw "The application exited with code $($process.ExitCode); menu panic: $menuPanic."
    }

    $process.Refresh()
    $window = $process.MainWindowHandle
    if ($ExpectMenuPanic) { throw 'The old executable did not reproduce the native menu panic.' }
    if ($window -eq [IntPtr]::Zero) { throw 'The application did not open its main window.' }

    # A new process can start with a different layout from the launcher.
    $thread = [CommutatorStartupWindow]::GetWindowThreadProcessId($window, [IntPtr]::Zero)
    if ($thread -eq 0) { throw 'Cannot identify the main window thread.' }
    $languageId = [CommutatorStartupWindow]::GetKeyboardLayout($thread).ToInt64() -band 0xffff
    if ($languageId -ne $russianLanguageId) {
        throw ('The main window used layout {0:X4}. Set Russian as the default input method for this test session.' -f $languageId)
    }
    'The main window opened on layout 0419 without an inherited SLINT_NO_MUDA.'
}
finally {
    if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
    $process.Dispose()
}
