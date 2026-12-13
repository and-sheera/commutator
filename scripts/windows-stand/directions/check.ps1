$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$output = Join-Path $root 'Build\Windows\DirectionsButtons.exe'
$compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'Run this check in Windows PowerShell (powershell.exe).' }

foreach ($file in 'run.ps1', 'guest-setup.ps1', 'capture-check.ps1', 'transitions.ps1', 'transitions-guest.ps1') {
    $tokens = $null
    $errorsFound = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $file), [ref]$tokens, [ref]$errorsFound)
    if ($errorsFound.Count) { throw ($errorsFound | Out-String) }
}

. (Join-Path $PSScriptRoot 'capture-check.ps1')
$reports = @('SYN 41001 personal earlier', 'SYN 41002 personal later', 'SYN 41003 blocked outage')
$first = '2026-12-02 05:45:00.000000 IP 10.84.0.2.41001 > 198.51.100.20.443: Flags [S], seq 1'
$second = '2026-12-02 05:45:01.000000 IP 10.84.0.2.41002 > 198.51.100.20.443: Flags [S], seq 1'
Assert-HttpsPaths $reports @{ personal = "$first`n$second"; third = '' }
try {
    Assert-HttpsPaths $reports @{ personal = $first; third = $second.Replace('10.84.0.2', '10.86.0.2') }
    throw 'The capture check accepted a later SYN on the wrong interface for the same destination.'
} catch {
    if ($_.Exception.Message -notlike 'Unexpected first HTTPS SYN for later on *') { throw }
}

& (Join-Path $PSScriptRoot 'transition-tests.ps1')

$source = Join-Path $PSScriptRoot 'DirectionsButtons.cs'
if ([IO.File]::ReadAllText($source) -match '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]') {
    throw 'The window probe source contains an unexpected control character.'
}
$null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $output)
& $compiler /nologo /target:winexe /warnaserror+ /codepage:65001 /reference:System.Windows.Forms.dll "/out:$output" $source
if ($LASTEXITCODE) { throw 'Could not compile the window check.' }
$probe = Start-Process -FilePath $output -ArgumentList '--check-host' -WindowStyle Hidden -Wait -PassThru
if ($probe.ExitCode) { throw 'The window probe could not find Windows PowerShell.' }
Write-Output $output
