param(
    [Parameter(Mandatory)][ValidateSet('Configure', 'Start', 'Stop', 'Status', 'Login', 'Probe', 'Wait', 'Finish', 'Cancel')][string]$Mode,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{10}$')][string]$RunId,
    [ValidatePattern('^[a-z-]+$')][string]$Step = 'initial',
    [int]$Port = 0,
    [string]$Value = ''
)

# Runs as the stand operator: it talks to the service over its pipe, as the window does.
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'COMMUTATOR-QA' -or $env:USERNAME -ne 'commutatorqa') { throw 'Expected the isolated stand operator.' }
$install = 'C:\Program Files\Commutator'
$checks = Join-Path $install 'Checks'
$evidence = Join-Path $checks 'evidence'
$prefix = Join-Path $evidence "transitions-$RunId"

function Send([string[]]$Request) {
    if (-not $script:command) {
        $assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $install 'Commutator.exe')))
        $script:command = $assembly.GetType('Commutator.RoutingService').GetMethod('SendAsync')
    }
    $script:command.Invoke($null, @(, $Request)).GetAwaiter().GetResult()
}

function Write-Lines([string]$Name, [string[]]$Lines) {
    [IO.File]::WriteAllLines("$prefix-$Name.txt", $Lines, [Text.UTF8Encoding]::new($false))
}

switch ($Mode) {
    'Configure' {
        # The table of issue 13: «Работа» blocks on an outage, «Третье» falls back to the direct way.
        $null = Send @('directions.apply.v2', 'rest',
            'work', 'Работа', '1', 'directions-1.ovpn', '1', 'work.direct.commutator.test',
            'third', 'Третье', '1', 'directions-2.ovpn', '0', 'third.commutator.test',
            'rest', 'Остальное', '1', 'directions-0.ovpn', '1', '')
    }
    'Start' { $null = Send @('directions.start') }
    'Stop' {
        $null = Send @('directions.stop')
        $limit = [DateTime]::UtcNow.AddSeconds(90)
        do {
            if ((Send @('directions.desktop-status'))[2] -eq 'Off') { return }
            Start-Sleep -Seconds 1
        } while ([DateTime]::UtcNow -lt $limit)
        throw 'Routing did not stop.'
    }
    'Login' { $null = Send @('routing.launch-at-login', $Value) }
    'Status' {
        $status = Send @('directions.desktop-status')
        $report = Send @('directions.diagnostic-report')
        Write-Lines 'status' (@("phase=$($status[0])", "health=$($status[2])", "message=$($status[1])") + $report)
    }
    'Wait' {
        $limit = [DateTime]::UtcNow.AddSeconds(150)
        do {
            $status = Send @('directions.desktop-status')
            $report = Send @('directions.diagnostic-report')
            Write-Lines "status-$Step" (@("phase=$($status[0])", "health=$($status[2])", "message=$($status[1])") + $report)
            $changes = @($report -match 'Изменилась сеть: перезапуск маршрутизации').Count
            $connected = $status[0] -eq 'active' -and $status[2] -eq 'Connected'
            $ready = switch ($Step) {
                'initial' { $connected }
                'svc' { $connected -and ($report -match 'Восстановление включённой маршрутизации') }
                'change' { $connected -and $changes -eq 1 }
                'undo' { $connected -and $changes -eq 2 }
                'offline' { $status[0] -eq 'cleanup' -and $status[1] -like 'Нет подключения к сети*' }
                'loss' { $connected -and ($report -match 'Пропала сеть') }
                'off' { $status[0] -eq 'off' -and $status[2] -eq 'Off' }
                default { throw 'Unknown transition.' }
            }
            if ($ready) { return }
            Start-Sleep -Seconds 1
        } while ([DateTime]::UtcNow -lt $limit)
        throw "Timed out waiting for $Step."
    }
    'Cancel' { Write-Lines "cancel-$Step" @('cancel') }
    'Finish' {
        Write-Lines "stop-$Step" @('stop')
        $limit = [DateTime]::UtcNow.AddSeconds(45)
        while (!(Test-Path -LiteralPath "$prefix-done-$Step.txt")) {
            if ([DateTime]::UtcNow -ge $limit) { throw "Probe did not finish: $Step." }
            Start-Sleep -Milliseconds 250
        }
    }
    'Probe' {
        # Pin HTTPS independently of DNS so a failed lookup cannot hide a packet leak.
        $curl = Join-Path $checks 'stand-curl.exe'
        $ca = Join-Path $checks 'ca.crt'
        $stop = "$prefix-stop-$Step.txt"
        $log = "$prefix-probe-$Step.txt"
        if ($Port -lt 1024 -or $Port -gt 63000) { throw 'Invalid probe port range.' }
        [IO.File]::WriteAllText($log, '')
        for ($n = 1; $n -le 900; $n++) {
            $last = Test-Path -LiteralPath $stop
            $started = [DateTime]::UtcNow
            foreach ($target in @(@{ Name = 'work.direct'; Offset = 0 }, @{ Name = 'third'; Offset = 1 })) {
                if (Test-Path -LiteralPath "$prefix-cancel-$Step.txt") { return }
                $host_ = "$Step-$n-$RunId.$($target.Name).commutator.test"
                $local = $Port + 2 * $n + $target.Offset
                $ip = '198.51.100.' + (22 + $target.Offset)
                $dns = try { @(Resolve-DnsName -DnsOnly -Type A -Name $host_ -QuickTimeout -ErrorAction Stop |
                    Where-Object Type -eq 'A' | Select-Object -ExpandProperty IPAddress) -join ',' } catch { 'fail' }
                if (!$dns) { $dns = 'fail' }
                $body = & $curl --noproxy '*' -4 --resolve "${host_}:443:$ip" --connect-timeout 2 --max-time 4 --local-port $local --cacert $ca -fs "https://$host_/"
                if (!$LASTEXITCODE -and $body -ne 'commutator-stand') { throw 'Unexpected HTTPS response.' }
                $line = '{0:yyyy-MM-dd HH:mm:ss.fff} {1} {2} dns={3} https={4} port={5}' -f $started, $Step, $host_, $dns, $LASTEXITCODE, $local
                [IO.File]::AppendAllText($log, $line + [Environment]::NewLine)
            }
            if ($last) { Write-Lines "done-$Step" @('done'); return }
            if ($n -eq 1) { Write-Lines "ready-$Step" @('ready') }
            $rest = 1000 - ([DateTime]::UtcNow - $started).TotalMilliseconds
            if ($rest -gt 0) { Start-Sleep -Milliseconds ([int]$rest) }
        }
        throw 'Probe ran past its deadline.'
    }
}
