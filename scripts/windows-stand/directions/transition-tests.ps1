$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'capture-check.ps1')
. (Join-Path $PSScriptRoot 'transitions.ps1')

function Assert-Rejected([scriptblock]$test, [string]$reason) {
    try { & $test }
    catch {
        if ($_.Exception.Message -like "$reason*") { return }
        throw
    }
    throw "Accepted an invalid transition: $reason."
}

$id = '0123456789'
$startup = @('health=Connected', 'diagnostic-report', 'DirectionInterface 7 rest')
Assert-InitialDns $startup
Assert-Rejected { Assert-InitialDns @('health=Connected') } 'Missing connected'
foreach ($failure in 'RouteNotSelected', 'ResolverRouteNotSelected', 'NoUpstream', 'NoResolvers') {
    Assert-Rejected { Assert-InitialDns ($startup + "UTC $failure interface=7 code=1232") } 'Unexpected route'
}
foreach ($step in $transitionPorts.Keys) {
    $basePort = $transitionPorts[$step]
    $captures = @{ outer = ''; personal = ''; work = ''; third = '' }
    $sites = @(
        @{ Path = 'work'; Domain = 'work.direct'; Address = '198.51.100.22'; Resolver = '10.85.0.1' },
        @{ Path = 'third'; Domain = 'third'; Address = '198.51.100.23'; Resolver = '10.86.0.1' }
    )
    $port = $basePort + 1
    $lines = foreach ($n in 1..3) {
        foreach ($site in $sites) {
            $path = $site.Path
            $ip = $site.Address
            $name = "$step-$n-$id.$($site.Domain).commutator.test"
            $port++
            $result = 'dns=fail https=28'
            if ($n -ne 2) {
                $resolver = $site.Resolver
                $captures[$path] += "IP client.$port > $resolver.53: 123+ A? $name. (53)`n"
                $captures[$path] += "IP $resolver.53 > client.${port}: 123* 1/0/0 A $ip (69)`n"
                $captures[$path] += "IP client.$port > $ip.443: Flags [S], seq 1`n"
                $result = "dns=$ip https=0"
            }
            "2026-12-13 12:00:00.000 $step $name $result port=$port"
        }
    }
    Assert-TransitionPaths $id $step $basePort $lines $captures
    $work = $captures.work
    $retry = "IP client.1234 > 10.85.0.1.53: 122+ A? $step-1-$id.work.direct.commutator.test. (53)`n"
    $captures.work = $retry + $work
    Assert-TransitionPaths $id $step $basePort $lines $captures
    $captures.work = $retry.Replace('10.85.0.1','10.86.0.1') + $work
    Assert-Rejected { Assert-TransitionPaths $id $step $basePort $lines $captures } 'Unexpected DNS server'
    $captures.work = $retry + "IP 10.85.0.1.53 > client.1234: 122* 1/0/0 A 198.51.100.23 (69)`n" + $work
    Assert-Rejected { Assert-TransitionPaths $id $step $basePort $lines $captures } 'Missing DNS exchange'
    $captures.work = $work.Replace('1/0/0 A 198.51.100.22', '1/0/0 A 198.51.100.23')
    Assert-Rejected { Assert-TransitionPaths $id $step $basePort $lines $captures } 'Missing DNS exchange'
    $captures.work = $work
    $captures.outer = "IP client.1234 > server.53: 123 A? $step-2-$id.work.direct.commutator.test. (53)"
    Assert-Rejected { Assert-TransitionPaths $id $step $basePort $lines $captures } 'Unexpected traffic'
    $captures.outer = "IP client.$($basePort + 4) > 198.51.100.22.443: Flags [S], seq 1"
    Assert-Rejected { Assert-TransitionPaths $id $step $basePort $lines $captures } 'Unexpected traffic'
    $captures.outer = ''
    $captures.personal = $captures.third
    Assert-Rejected { Assert-TransitionPaths $id $step $basePort $lines $captures } 'Unexpected traffic'
    $captures.personal = ''
    Assert-Rejected { Assert-TransitionPaths $id $step $basePort $lines[0..3] $captures } 'Incomplete transition'
    Assert-Rejected { Assert-TransitionPaths $id $step $basePort ($lines -replace 'https=0','https=7') $captures } 'Missing successful'
    Assert-Rejected { Assert-TransitionPaths $id $step $basePort ($lines -replace 'dns=fail','dns=192.0.2.1') $captures } 'Wrong DNS'
    $captures.work = ''
    Assert-Rejected { Assert-TransitionPaths $id $step $basePort $lines $captures } 'Missing traffic'
}

# Exercise the host ordering without credentials, VMware, or real adapter changes.
function Invoke-WindowsSetup($mode) { $events.Add($mode) }
function Invoke-OperatorStep($mode, $step) { $events.Add("$mode-$step") }
function Wait-Probe($step) { $events.Add("ready-$step") }
function Wait-Transition($step) {
    $events.Add("wait-$step")
    if ($step -eq $fault) { throw "Failed at $step" }
}
function Copy-GuestEvidence { }
function Start-Sleep { }
$pending = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
$events = [Collections.Generic.List[string]]::new()
try {
    $fault = ''
    Invoke-Transitions
    if ((Test-Path -LiteralPath $pending) -or ($events -join ' ') -notlike (
        'PrepareTransitions Configure- Start- wait-initial Probe-svc ready-svc Restart wait-svc Finish-svc ' +
        'Probe-change ready-change Change wait-change Finish-change Probe-undo ready-undo Undo wait-undo Finish-undo ' +
        'Probe-loss ready-loss Disconnect wait-offline Reconnect wait-loss Finish-loss *Stop- Restart wait-off')) {
        throw "Unexpected transition order: $events."
    }
    $fault = 'offline'
    $events.Clear()
    Assert-Rejected { Invoke-Transitions } 'Failed at offline'
    if ([IO.File]::ReadAllText($pending) -ne 'loss') { throw 'Lost ownership of the interrupted transition.' }
    Stop-Transitions
    if ((Test-Path -LiteralPath $pending) -or ($events -join ' ') -notlike (
        '*Disconnect wait-offline Reconnect CheckOwner Reconnect Undo Cancel-loss Stop-')) {
        throw "Incomplete transition recovery: $events."
    }
} finally { [IO.File]::Delete($pending) }
