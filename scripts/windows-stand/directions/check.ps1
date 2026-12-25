$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$output = Join-Path $root 'Build\WindowsMihomoIndependent\DirectionsButtons.exe'
$compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'Run this check in Windows PowerShell (powershell.exe).' }

foreach ($file in 'run.ps1', 'guest-setup.ps1', 'capture-check.ps1', 'transitions.ps1', 'transitions-guest.ps1') {
    $tokens = $null
    $errorsFound = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $file), [ref]$tokens, [ref]$errorsFound)
    if ($errorsFound.Count) { throw ($errorsFound | Out-String) }
}

# Run the real -File binding in a copy that cannot reach the lab or its credentials.
$fixture = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
$runner = Join-Path $fixture 'scripts\windows-stand\directions'
$linux = Join-Path $fixture 'local\windows-stand\Linux'
try {
    $null = New-Item -ItemType Directory -Path $runner, $linux -Force
    foreach ($file in 'run.ps1','capture-check.ps1') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $runner
    }
    [IO.File]::WriteAllText("$linux\Commutator.vmx", 'ethernet0.connectionType = "nat"')
    $message = & {
        $ErrorActionPreference = 'Continue'
        & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "$runner\run.ps1" -RunId 0123456789 2>&1
    }
    if (!$LASTEXITCODE -or "$message" -notlike '*Both guests must have only the private VMware network adapter*') {
        throw "The default stand path or private network check failed: $message"
    }
} finally {
    [IO.File]::Delete("$linux\Commutator.vmx")
    [IO.File]::Delete("$runner\run.ps1")
    [IO.File]::Delete("$runner\capture-check.ps1")
    foreach ($dir in $runner, $linux, "$fixture\scripts\windows-stand", "$fixture\scripts",
        "$fixture\local\windows-stand", "$fixture\local", $fixture) {
        if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir) }
    }
}

. (Join-Path $PSScriptRoot 'capture-check.ps1')
$query = 'IP 172.23.88.3.49184 > 172.23.88.1.53: 25527+ A? gateway.direct.commutator.test. (48)'
$answer = 'IP 172.23.88.1.53 > 172.23.88.3.49184: 25527* 1/0/0 A 198.51.100.21 (64)'
$nextQuery = $query.Replace('25527','25528')
$nextAnswer = $answer.Replace('25527','25528')
$captures = @{ outer = "$query`n$nextQuery`n$nextAnswer`n$answer"; personal = ''; work = ''; third = '' }
$probe = @($captures, 'outer', 'gateway.direct.commutator.test', '172.23.88.1', '198.51.100.21')
Assert-DnsExchange @probe
foreach ($invalid in '', $answer.Replace('25527','25528'), $answer.Replace('49184','49185'),
    $answer.Replace('100.21','100.20'), $answer.Replace('88.1.53','88.2.53'), "$answer`n$nextQuery") {
    $captures.outer = "$query`n$invalid"
    try {
        Assert-DnsExchange @probe
        throw 'Accepted a missing or unrelated DNS reply.'
    } catch {
        if ($_.Exception.Message -notlike 'Missing DNS exchange*') { throw }
    }
}
$captures.outer = "$query`n$answer"
foreach ($packet in $query, $answer) {
    $captures.work = $packet
    try {
        Assert-DnsExchange @probe
        throw 'Accepted a DNS packet on another interface.'
    } catch {
        if ($_.Exception.Message -notlike 'Unexpected DNS path*') { throw }
    }
}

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
