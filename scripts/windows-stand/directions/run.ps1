param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{10}$')][string]$RunId,
    [ValidateSet('Windows-retry', 'Windows-directions-11')][string]$WindowsGuestFolder = 'Windows-directions-11'
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..\..").Path
$base = Join-Path $root 'local\windows-stand'
$vmrun = 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe'
$buttonTest = & (Join-Path $PSScriptRoot 'check.ps1')
& (Join-Path $root 'scripts\test-windows-stand-readiness.ps1') -WindowsGuestFolder $WindowsGuestFolder -CheckWindow
$linux = Join-Path $base 'Linux\Commutator.vmx'
$windowsFolder = Join-Path $base $WindowsGuestFolder
$windows = Join-Path $windowsFolder 'Commutator.vmx'
foreach ($machine in $linux, $windows) {
    $configuration = Get-Content -Raw -LiteralPath $machine
    if ($configuration -notmatch '(?m)^ethernet0\.connectionType = "pvn"\r?$' -or
        $configuration -match '(?m)^ethernet[1-9]\d*\.present = "TRUE"\r?$') {
        throw 'Both guests must have only the private VMware network adapter.'
    }
}
$serverSecret = (Get-Content -Raw -LiteralPath (Join-Path $base 'Linux\stand-password.txt')).TrimEnd([char]13, [char]10)
$clientSecret = (Get-Content -Raw -LiteralPath (Join-Path $windowsFolder 'stand-password.txt')).TrimEnd([char]13, [char]10)
$operatorPasswordFile = Join-Path $windowsFolder 'operator-password.txt'
$operatorSecret = if (Test-Path -LiteralPath $operatorPasswordFile) {
    (Get-Content -Raw -LiteralPath $operatorPasswordFile).TrimEnd([char]13, [char]10)
} else { $clientSecret }
$server = @('-T','ws','-gu','root','-gp',$serverSecret)
$client = @('-T','ws','-gu','stand','-gp',$clientSecret)
$operator = @('-T','ws','-gu','commutatorqa','-gp',$operatorSecret)
$stage = 'C:\Users\stand\Documents'
$qa = 'C:\Program Files\Commutator\Checks'
$ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$evidence = Join-Path $base "evidence\$RunId"
if (Test-Path -LiteralPath $evidence) { throw 'Use an unused run identifier.' }
$null = New-Item -ItemType Directory -Path $evidence

function Invoke-Guest([string[]]$operation) {
    & $vmrun @operation
    if ($LASTEXITCODE) { throw "Guest operation $($operation[6]) failed with exit code $LASTEXITCODE." }
}

function Copy-ToWindows([string]$source, [string]$name) {
    Invoke-Guest ($client + @('CopyFileFromHostToGuest', $windows, $source, "$stage\$name"))
}

function Invoke-WindowsSetup([string]$mode) {
    Invoke-Guest ($client + @('runProgramInGuest', $windows, $ps, '-NoProfile', '-ExecutionPolicy', 'Bypass',
        '-File', "$stage\directions-setup.ps1", '-Mode', $mode, '-RunId', $RunId))
}

Copy-ToWindows $buttonTest 'DirectionsButtons.exe'
Copy-ToWindows (Join-Path $PSScriptRoot 'guest-setup.ps1') 'directions-setup.ps1'
Copy-ToWindows (Join-Path $base 'fixtures\stand.ovpn') 'directions-fixture.ovpn'
Copy-ToWindows (Join-Path $root 'Build\Windows\Commutator.exe') 'directions-build.exe'
Invoke-Guest ($server + @('CopyFileFromHostToGuest', $linux, (Join-Path $PSScriptRoot 'server.sh'), '/root/commutator-directions.sh'))
Invoke-Guest ($server + @('CopyFileFromHostToGuest', $linux, (Join-Path $PSScriptRoot 'services.py'), '/root/commutator-directions-services.py'))

$serverRun = $false
try {
    Invoke-WindowsSetup 'Setup'
    $serverRun = $true
    Invoke-Guest ($server + @('runProgramInGuest', $linux, '/bin/bash', '/root/commutator-directions.sh', 'setup', $RunId))
    Invoke-Guest ($operator + @('runProgramInGuest', $windows, '-interactive', "$qa\DirectionsButtons.exe", $RunId, 'window'))
    Invoke-WindowsSetup 'Restart'
    Invoke-Guest ($operator + @('runProgramInGuest', $windows, '-interactive', "$qa\DirectionsButtons.exe", $RunId, 'restore'))
} finally {
    try {
        # Retrieve the window report even if cleanup of either guest later fails.
        foreach ($mode in 'window','restore') {
            $name = "directions-$RunId-$mode.txt"
            $guestReport = "$qa\evidence\$name"
            & $vmrun @client fileExistsInGuest $windows $guestReport *> $null
            if ($LASTEXITCODE) { continue }
            & $vmrun @client CopyFileFromGuestToHost $windows $guestReport (Join-Path $evidence $name)
            if ($LASTEXITCODE -eq 0) { Get-Content -Encoding UTF8 (Join-Path $evidence $name) }
            else { Write-Warning "Could not retrieve $name." }
        }
    } finally {
        try { Invoke-WindowsSetup 'Restore' }
        finally {
            if ($serverRun) {
                Invoke-Guest ($server + @('runProgramInGuest', $linux, '/bin/bash', '/root/commutator-directions.sh', 'finish', $RunId))
                foreach ($name in 'outer','personal','work','third') {
                    Invoke-Guest ($server + @('CopyFileFromGuestToHost', $linux,
                        "/opt/commutator-stand/evidence/$RunId/$name.txt", (Join-Path $evidence "$name.txt")))
                }
            }
        }
    }
}

foreach ($mode in 'window','restore') {
    $report = Join-Path $evidence "directions-$RunId-$mode.txt"
    if (!(Test-Path -LiteralPath $report) -or !(Select-String -Quiet -LiteralPath $report -Pattern '^PASS$')) {
        throw "The $mode window report is missing or incomplete."
    }
}

$expected = @{
    personal = @("initial-personal-$RunId", "vpn-fallback-$RunId", "retained-personal-$RunId")
    work = @("initial-work-$RunId", "retained-work-$RunId")
    third = @("initial-third-$RunId", "conflict-third-$RunId")
    outer = @("direct-fallback-$RunId")
}
foreach ($interface in $expected.Keys) {
    $capture = Get-Content -Raw -LiteralPath (Join-Path $evidence "$interface.txt")
    foreach ($label in $expected[$interface]) {
        if ($capture -notmatch [regex]::Escape($label)) { throw "Missing $label on $interface." }
    }
}

$addresses = @{
    personal = @('198.51.100.20', '198.51.100.21')
    work = @('198.51.100.22')
    third = @('198.51.100.23')
    outer = @('198.51.100.21')
}
foreach ($interface in $addresses.Keys) {
    $capture = Get-Content -Raw -LiteralPath (Join-Path $evidence "$interface.txt")
    foreach ($address in $addresses[$interface]) {
        $pattern = '> ' + [regex]::Escape($address) + '\.443: Flags \[S\]'
        if ($capture -notmatch $pattern) { throw "Missing HTTPS SYN to $address on $interface." }
    }
}
Write-Output 'OK: system DNS and HTTPS followed each selected interface.'
