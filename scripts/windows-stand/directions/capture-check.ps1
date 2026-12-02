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
