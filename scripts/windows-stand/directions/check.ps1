$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$output = Join-Path $root 'Build\Windows\DirectionsButtons.exe'
$compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'Run this check in Windows PowerShell (powershell.exe).' }

foreach ($file in 'run.ps1', 'guest-setup.ps1') {
    $tokens = $null
    $errorsFound = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $file), [ref]$tokens, [ref]$errorsFound)
    if ($errorsFound.Count) { throw ($errorsFound | Out-String) }
}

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
