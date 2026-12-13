function Assert-DnsExchange([hashtable]$captures, [string]$path, [string]$name, [string]$resolver, [string]$address) {
    $hostPattern = [regex]::Escape($name) + '\. '
    foreach ($candidate in 'outer','personal','work','third') {
        if (!$captures.ContainsKey($candidate)) { throw "Missing capture: $candidate." }
        if ($candidate -ne $path -and $captures[$candidate] -match ('\? ' + $hostPattern)) {
            throw "Unexpected DNS path for $name on $candidate."
        }
    }
    $server = [regex]::Escape($resolver) + '\.53'
    $query = '\bIP (\S+) > ' + $server + ': (\d+)\+ A\? ' + $hostPattern
    $reply = $null
    foreach ($line in ($captures[$path] -split '\r?\n')) {
        if ($line -match $query) {
            # tcpdump omits the question in responses. Match the return socket and transaction ID.
            $reply = '\bIP ' + $server + ' > ' + [regex]::Escape($Matches[1]) + ': ' + $Matches[2] +
                '\* 1/0/0 A ' + [regex]::Escape($address) + ' '
        } elseif ($reply -and $line -match $reply) {
            return
        }
    }
    throw "Missing DNS exchange for $name on $path."
}

function Assert-InitialDns([string[]]$report) {
    if ($report -notcontains 'health=Connected' -or $report -notcontains 'diagnostic-report') {
        throw 'Missing connected startup report.'
    }
    # A successful query after recovery must not hide an invalid initial policy.
    if ($report -match '\b(NoUpstream|NoResolvers|RouteNotSelected|ResolverRouteNotSelected|AddRoute|RouteConflict) interface=') {
        throw 'Unexpected route or DNS failure during startup.'
    }
}

function Assert-HttpsPaths([string[]]$probes, [hashtable]$captures) {
    $ports = @{}
    foreach ($probe in $probes) {
        if ($probe -notmatch '^SYN ([1-9][0-9]{0,4}) (\S+) (\S+)$') { throw "Invalid HTTPS probe: $probe" }
        $port, $expectedInterface, $name = $Matches[1], $Matches[2], $Matches[3]
        if ([int]$port -gt 65535 -or $ports.ContainsKey($port)) { throw "Invalid or repeated HTTPS probe port: $port" }
        if ($expectedInterface -ne 'blocked' -and !$captures.ContainsKey($expectedInterface)) {
            throw "Unknown HTTPS interface for $name."
        }
        $ports.Add($port, $true)
        foreach ($candidate in $captures.Keys) {
            $seen = $captures[$candidate] -match ("\." + $port + " > [^ ]+\.443: Flags \[S\]")
            if ($seen -ne ($candidate -eq $expectedInterface)) {
                throw "Unexpected first HTTPS SYN for $name on $candidate."
            }
        }
    }
}

function Assert-TransitionPaths([string]$runId, [string]$step, [int]$basePort, [string[]]$lines, [hashtable]$captures) {
    # A complete round on both sides of the transition rules out a silent or stuck probe.
    if ($lines.Count -lt 6 -or $lines.Count % 2) { throw "Incomplete transition: $step." }
    $targets = @(
        @{ Domain = 'work.direct'; Interface = 'work'; Address = '198.51.100.22' },
        @{ Domain = 'third'; Interface = 'third'; Address = '198.51.100.23' }
    )
    foreach ($path in 'outer','personal','work','third') {
        if (!$captures.ContainsKey($path)) { throw "Missing capture: $path." }
    }
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $target = $targets[$i % 2]
        $n = 1 + [math]::Floor($i / 2)
        $name = "$step-$n-$runId.$($target.Domain).commutator.test"
        $port = $basePort + 2 + $i
        $pattern = '^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} ' + [regex]::Escape("$step $name ") +
            'dns=(\S+) https=(0|7|28) port=' + $port + '$'
        if ($lines[$i] -notmatch $pattern) { throw "Invalid probe for $name." }
        $dns = $Matches[1]
        $https = $Matches[2] -eq '0'
        if ($dns -notin 'fail',$target.Address) { throw "Wrong DNS answer for $name." }
        if (($i -lt 2 -or $i -ge $lines.Count - 2) -and (!$https -or $dns -eq 'fail')) {
            throw "Missing successful baseline or recovery for $name."
        }
        foreach ($path in $captures.Keys) {
            $query = $captures[$path] -match ("\b" + [regex]::Escape($name) + '\.')
            $syn = $captures[$path] -match ("\.$port > [^ ]+\.443: Flags \[S\]")
            if ($path -ne $target.Interface) {
                if ($query -or $syn) { throw "Unexpected traffic for $name on $path." }
            } elseif (($dns -ne 'fail' -and !$query) -or ($https -and !$syn)) {
                throw "Missing traffic for $name on $path."
            }
        }
    }
}
