param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{10}$')][string]$RunId,
    [ValidateSet('Windows-directions-11')][string]$WindowsGuestFolder = 'Windows-directions-11',
    [switch]$Recover,
    [switch]$Transitions,
    [string]$StandRoot,
    [string]$Vmrun = 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe'
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'capture-check.ps1')
$root = (Resolve-Path "$PSScriptRoot\..\..\..").Path
# Windows PowerShell -File can bind mandatory parameters before PSScriptRoot is set.
if (!$PSBoundParameters.ContainsKey('StandRoot')) { $StandRoot = Join-Path $root 'local\windows-stand' }
$base = (Resolve-Path -LiteralPath $StandRoot).Path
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
$server = @('-T','ws','-gu','root','-gp',$serverSecret)
$client = @('-T','ws','-gu','stand','-gp',$clientSecret)
$stage = 'C:\Users\stand\Documents'
$qa = 'C:\Program Files\Commutator\Checks'
$ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$evidence = Join-Path $base "evidence\$RunId"
$pending = Join-Path $evidence 'transitions.pending'

function Invoke-Guest([string[]]$operation) {
    & $vmrun @operation
    if ($LASTEXITCODE) { throw "Guest operation $($operation[6]) failed for $($operation[7]) with exit code $LASTEXITCODE." }
}

function Copy-ToWindows([string]$source, [string]$name) {
    Invoke-Guest ($client + @('CopyFileFromHostToGuest', $windows, $source, "$stage\$name"))
}

function Invoke-WindowsSetup([string]$mode, [string]$script = 'directions-setup.ps1') {
    Invoke-Guest ($client + @('runProgramInGuest', $windows, $ps, '-NoProfile', '-ExecutionPolicy', 'Bypass',
        '-File', "$stage\$script", '-Mode', $mode, '-RunId', $RunId))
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

function Copy-GuestEvidence($auth, [string]$machine, [string]$source, [string]$name, [switch]$AllowMissing) {
    if ($AllowMissing) {
        & $vmrun @auth fileExistsInGuest $machine $source *> $null
        if ($LASTEXITCODE) { return }
    }
    Invoke-Guest ($auth + @('CopyFileFromGuestToHost', $machine, $source, (Join-Path $evidence $name)))
}

function Save-WindowReports {
    foreach ($mode in 'window','restore') {
        $name = "directions-$RunId-$mode.txt"
        try {
            Copy-GuestEvidence $client $windows "$qa\evidence\$name" $name -AllowMissing
            $localReport = Join-Path $evidence $name
            if (Test-Path -LiteralPath $localReport) { Get-Content -Encoding UTF8 -LiteralPath $localReport }
        } catch { Write-Warning "Could not retrieve $name." }
    }
}

function Finish-Linux([string]$script, [switch]$AllowMissing) {
    try {
        Invoke-Guest ($server + @('runProgramInGuest', $linux, '/bin/bash', $script, 'finish', $RunId))
    } finally {
        foreach ($name in 'outer','personal','work','third') {
            foreach ($extension in 'txt','pcap') {
                $file = "$name.$extension"
                try {
                    Copy-GuestEvidence $server $linux "/opt/commutator-stand/evidence/$RunId/$file" $file -AllowMissing:$AllowMissing
                } catch {
                    if (!$AllowMissing) { throw }
                    Write-Warning "Could not retrieve $file."
                }
            }
        }
    }
}

$operatorPasswordFile = Join-Path $windowsFolder 'operator-password.txt'
$operatorSecret = if (Test-Path -LiteralPath $operatorPasswordFile) {
    (Get-Content -Raw -LiteralPath $operatorPasswordFile).TrimEnd([char]13, [char]10)
} else { $clientSecret }
$operator = @('-T','ws','-gu','commutatorqa','-gp',$operatorSecret)
. (Join-Path $PSScriptRoot 'transitions.ps1')

if ($Recover) {
    if (!(Test-Path -LiteralPath $evidence -PathType Container)) { throw 'No local evidence directory for this run.' }
    $failures = @()
    try {
        if (Test-Path -LiteralPath $pending) { Stop-Transitions }
        else { Save-WindowReports }
        Copy-ToWindows (Join-Path $PSScriptRoot 'guest-setup.ps1') 'directions-recover.ps1'
        Invoke-WindowsSetup 'Restore' 'directions-recover.ps1'
    } catch { $failures += "Windows recovery failed. $($_.Exception.Message)" }
    try {
        $recoveryScript = '/root/commutator-directions-recover.sh'
        Invoke-Guest ($server + @('CopyFileFromHostToGuest', $linux, (Join-Path $PSScriptRoot 'server.sh'), $recoveryScript))
        Finish-Linux $recoveryScript -AllowMissing
    } catch { $failures += "Linux recovery failed. $($_.Exception.Message)" }
    if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
    Write-Output "Recovery complete. Available evidence: $evidence"
    return
}

$buttonTest = & (Join-Path $PSScriptRoot 'check.ps1')
& (Join-Path $root 'scripts\test-windows-stand-readiness.ps1') -StandRoot $base -Vmrun $vmrun -WindowsGuestFolder $WindowsGuestFolder -CheckWindow
if (Test-Path -LiteralPath $evidence) { throw 'Use an unused run identifier.' }
$null = New-Item -ItemType Directory -Path $evidence

Copy-ToWindows $buttonTest 'DirectionsButtons.exe'
if ($Transitions) { Copy-ToWindows (Join-Path $PSScriptRoot 'transitions-guest.ps1') 'transitions-guest.ps1' }
Copy-ToWindows (Join-Path $PSScriptRoot 'guest-setup.ps1') 'directions-setup.ps1'
Copy-ToWindows (Join-Path $base 'fixtures\stand.ovpn') 'directions-fixture.ovpn'
$build = Join-Path $root 'Build\WindowsMihomoIndependent'
Copy-ToWindows (Join-Path $build 'Commutator.exe') 'directions-build.exe'
Copy-ToWindows (Join-Path $build 'commutator_routing.dll') 'commutator_routing.dll'
Copy-ToWindows (Join-Path $build 'mihomo.exe') 'mihomo.exe'
Invoke-Guest ($server + @('CopyFileFromHostToGuest', $linux, (Join-Path $PSScriptRoot 'server.sh'), '/root/commutator-directions.sh'))
Invoke-Guest ($server + @('CopyFileFromHostToGuest', $linux, (Join-Path $PSScriptRoot 'services.py'), '/root/commutator-directions-services.py'))

$serverRun = $false
try {
    Invoke-WindowsSetup 'Setup'
    $serverRun = $true
    Invoke-Guest ($server + @('runProgramInGuest', $linux, '/bin/bash', '/root/commutator-directions.sh', 'setup', $RunId))
    if ($Transitions) {
        Invoke-Transitions
    } else {
        Invoke-Guest ($operator + @('runProgramInGuest', $windows, '-noWait', '-interactive', "$qa\DirectionsButtons.exe", $RunId, 'window'))
        Wait-WindowReport 'PAUSE WORK VPN' 165
        Invoke-Guest ($server + @('runProgramInGuest', $linux, '/bin/bash', '/root/commutator-directions.sh', 'pause', $RunId))
        Wait-WindowReport 'RESUME WORK VPN' 130
        Invoke-Guest ($server + @('runProgramInGuest', $linux, '/bin/bash', '/root/commutator-directions.sh', 'resume', $RunId))
        Wait-WindowReport 'PASS' 155
        Invoke-WindowsSetup 'Restart'
        Invoke-Guest ($operator + @('runProgramInGuest', $windows, '-interactive', "$qa\DirectionsButtons.exe", $RunId, 'restore'))
    }
} finally {
    try {
        if (Test-Path -LiteralPath $pending) { Stop-Transitions }
        elseif (!$Transitions) { Save-WindowReports }
        Invoke-WindowsSetup 'Restore'
    } finally {
        if ($serverRun) {
            Finish-Linux '/root/commutator-directions.sh'
        }
    }
}

$captures = @{}
foreach ($interface in 'outer','personal','work','third') {
    $captures[$interface] = Get-Content -Raw -LiteralPath (Join-Path $evidence "$interface.txt")
}
if ($Transitions) {
    Assert-InitialDns (Get-Content -Encoding UTF8 -LiteralPath (Join-Path $evidence "transitions-$RunId-status-initial.txt"))
    foreach ($step in $transitionPorts.Keys) {
        $lines = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $evidence "transitions-$RunId-probe-$step.txt")
        Assert-TransitionPaths $RunId $step $transitionPorts[$step] $lines $captures
    }
    Write-Output 'OK: service restart, network changes, loss and recovery, restart after explicit stop.'
    return
}

foreach ($mode in 'window','restore') {
    $report = Join-Path $evidence "directions-$RunId-$mode.txt"
    if (!(Test-Path -LiteralPath $report) -or !(Select-String -Quiet -LiteralPath $report -Pattern '^PASS$')) {
        throw "The $mode window report is missing or incomplete."
    }
}

Assert-DnsExchange $captures outer "gateway-direct-$RunId.direct.commutator.test" 172.23.88.1 198.51.100.21
Assert-DnsExchange $captures work "gateway-work-$RunId.work.direct.commutator.test" 10.85.0.1 198.51.100.22
Assert-DnsExchange $captures personal "gateway-rest-$RunId.site.commutator.test" 10.84.0.1 198.51.100.20

$expected = @{
    personal = @("initial-personal-$RunId", "vpn-fallback-$RunId", "retained-personal-$RunId", "shared-first-$RunId", "conflict-personal-$RunId",
        "expired-shared-$RunId")
    work = @("initial-work-$RunId", "known-alias-$RunId", "retained-work-$RunId", "pushed-$RunId", "reconnected-$RunId", "overlapping-suffix-$RunId")
    third = @("initial-third-$RunId", "conflict-third-$RunId", "during-outage-$RunId", "outage-alias-$RunId", "restored-alias-$RunId")
    outer = @("direct-fallback-$RunId", "direct-on-outage-$RunId", "before-ipv6-$RunId", "after-ipv6-$RunId")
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
Assert-HttpsPaths $probes $captures

foreach ($interface in $captures.Keys) {
    foreach ($label in "blocked-$RunId", "blocked-ipv6-$RunId", "active-ipv6-$RunId") {
        if ($captures[$interface] -match ("\b" + [regex]::Escape($label) + "\.")) { throw "Blocked DNS appeared on $interface." }
    }
}
if (!(Select-String -Quiet -LiteralPath (Join-Path $evidence 'work.txt') -Pattern '> 198\.51\.100\.25\.8443: Flags \[S\]')) {
    throw 'Missing established TCP probe on the work interface.'
}
Write-Output 'OK: capture confirms DNS, HTTPS, priorities, and IPv4/IPv6 outage protection.'
