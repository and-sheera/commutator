# Uses the same isolated guests, run ownership and capture files as run.ps1.
$transitionPorts = [ordered]@{ svc = 32000; change = 34000; undo = 36000; loss = 38000 }

function Invoke-OperatorStep([string]$mode, [string]$step = 'initial') {
    $command = $operator + @('runProgramInGuest', $windows)
    if ($mode -eq 'Probe') { $command += '-noWait' }
    $command += @($ps, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$qa\transitions-$RunId.ps1",
        '-Mode', $mode, '-RunId', $RunId, '-Step', $step)
    if ($mode -eq 'Probe') { $command += @('-Port', [string]$transitionPorts[$step]) }
    Invoke-Guest $command
}

function Wait-Transition([string]$step) {
    $name = "transitions-$RunId-status-$step.txt"
    try { Invoke-OperatorStep Wait $step }
    finally { Copy-GuestEvidence $client $windows "$qa\evidence\$name" $name }
}

function Stop-Transitions {
    # Never restore saved directions under a live routing intent, even on a retry.
    Invoke-WindowsSetup CheckOwner
    Invoke-WindowsSetup Reconnect
    Invoke-WindowsSetup Undo
    $step = [IO.File]::ReadAllText($pending)
    if ($transitionPorts.Contains($step)) { Invoke-OperatorStep Cancel $step }
    Invoke-OperatorStep Stop
    [IO.File]::Delete($pending)
}

function Wait-Probe([string]$step) {
    $limit = [DateTime]::UtcNow.AddSeconds(35)
    do {
        & $vmrun @client fileExistsInGuest $windows "$qa\evidence\transitions-$RunId-ready-$step.txt" *> $null
        if (!$LASTEXITCODE) { return }
        Start-Sleep -Seconds 1
    } while ([DateTime]::UtcNow -lt $limit)
    throw "Probe did not start: $step."
}

function Invoke-Transitions {
    Invoke-WindowsSetup PrepareTransitions
    [IO.File]::WriteAllText($pending, 'initial')
    Invoke-OperatorStep Configure
    Invoke-OperatorStep Start
    Wait-Transition initial
    foreach ($step in $transitionPorts.Keys) {
        [IO.File]::WriteAllText($pending, $step)
        Invoke-OperatorStep Probe $step
        Wait-Probe $step
        try {
            switch ($step) {
                'svc' { Invoke-WindowsSetup Restart }
                'change' { Invoke-WindowsSetup Change }
                'undo' { Invoke-WindowsSetup Undo }
                'loss' {
                    try {
                        Invoke-WindowsSetup Disconnect
                        Wait-Transition offline
                        Start-Sleep -Seconds 30
                    } finally { Invoke-WindowsSetup Reconnect }
                }
            }
            Wait-Transition $step
            Invoke-OperatorStep Finish $step
        } finally {
            $name = "transitions-$RunId-probe-$step.txt"
            Copy-GuestEvidence $client $windows "$qa\evidence\$name" $name
        }
    }
    Invoke-OperatorStep Stop
    Invoke-WindowsSetup Restart
    Start-Sleep -Seconds 10
    Wait-Transition off
    [IO.File]::Delete($pending)
}
