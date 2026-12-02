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

function Wait-WindowReport([string]$line, [int]$seconds) {
    $name = "directions-$RunId-window.txt"
    $localReport = Join-Path $evidence $name
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        & $vmrun @client CopyFileFromGuestToHost $windows "$qa\evidence\$name" $localReport *> $null
        if ($LASTEXITCODE -eq 0) {
            $report = Get-Content -Encoding UTF8 -LiteralPath $localReport
            if ($report -contains $line) { return }
            if ($report -contains 'FAIL') { throw 'The window probe failed.' }
        }
        Start-Sleep -Seconds 1
    } while ($timer.Elapsed.TotalSeconds -lt $seconds)
    throw "Timed out waiting for $line."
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
    Invoke-Guest ($operator + @('runProgramInGuest', $windows, '-noWait', '-interactive', "$qa\DirectionsButtons.exe", $RunId, 'window'))
    Wait-WindowReport 'PAUSE WORK VPN' 165
    Invoke-Guest ($server + @('runProgramInGuest', $linux, '/bin/bash', '/root/commutator-directions.sh', 'pause', $RunId))
    Wait-WindowReport 'RESUME WORK VPN' 130
    Invoke-Guest ($server + @('runProgramInGuest', $linux, '/bin/bash', '/root/commutator-directions.sh', 'resume', $RunId))
    Wait-WindowReport 'PASS' 155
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
                    foreach ($extension in 'txt','pcap') {
                        Invoke-Guest ($server + @('CopyFileFromGuestToHost', $linux,
                            "/opt/commutator-stand/evidence/$RunId/$name.$extension", (Join-Path $evidence "$name.$extension")))
                    }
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
    personal = @("initial-personal-$RunId", "vpn-fallback-$RunId", "retained-personal-$RunId", "conflict-personal-$RunId",
        "expired-shared-$RunId")
    work = @("initial-work-$RunId", "retained-work-$RunId", "pushed-$RunId", "reconnected-$RunId", "overlapping-suffix-$RunId")
    outer = @("direct-fallback-$RunId", "initial-third-$RunId", "conflict-third-$RunId",
        "during-outage-$RunId", "outage-alias-$RunId", "direct-on-outage-$RunId", "before-ipv6-$RunId", "after-ipv6-$RunId")
}
$captures = @{}
foreach ($interface in 'outer','personal','work','third') {
    $captures[$interface] = Get-Content -Raw -LiteralPath (Join-Path $evidence "$interface.txt")
}
foreach ($interface in $expected.Keys) {
    foreach ($label in $expected[$interface]) {
        foreach ($candidate in $captures.Keys) {
            $seen = $captures[$candidate] -match ("(?i)\b" + [regex]::Escape($label) + "\.")
            if ($seen -ne ($candidate -eq $interface)) { throw "Unexpected DNS path for $label on $candidate." }
        }
    }
}

$windowReport = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $evidence "directions-$RunId-window.txt")
$probes = $windowReport -match '^SYN '
if ($probes.Count -lt 20) { throw 'Incomplete HTTPS probe report.' }
foreach ($probe in $probes) {
    $port, $expectedInterface, $name = ($probe -split ' ')[1..3]
    foreach ($candidate in $captures.Keys) {
        $seen = $captures[$candidate] -match ("\." + $port + " > [^ ]+\.443: Flags \[S\]")
        if ($seen -ne ($candidate -eq $expectedInterface)) { throw "Unexpected first HTTPS SYN for $name on $candidate." }
    }
}

foreach ($interface in $captures.Keys) {
    foreach ($label in "blocked-$RunId", "blocked-ipv6-$RunId", "active-ipv6-$RunId") {
        if ($captures[$interface] -match ("\b" + [regex]::Escape($label) + "\.")) { throw "Blocked DNS appeared on $interface." }
    }
}
if (!(Select-String -Quiet -LiteralPath (Join-Path $evidence 'work.txt') -Pattern '> 198\.51\.100\.25\.8443: Flags \[S\]')) {
    throw 'Missing established TCP probe on the work interface.'
}
Write-Output 'OK: capture confirms DNS, HTTPS, priorities, and IPv4/IPv6 outage protection.'
