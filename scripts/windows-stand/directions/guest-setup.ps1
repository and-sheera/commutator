param(
    [ValidateSet('Setup', 'Restart', 'Restore', 'PrepareTransitions', 'Change', 'Undo', 'Disconnect', 'Reconnect', 'CheckOwner')][string]$Mode = 'Setup',
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{10}$')][string]$RunId
)

$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'COMMUTATOR-QA') { throw 'Expected isolated Windows VM.' }
$install = 'C:\Program Files\Commutator'
$catalog = Join-Path $install 'Profiles'
$checks = Join-Path $install 'Checks'
$settings = Join-Path $catalog 'directions.v1'
$backup = Join-Path $catalog "directions.v1.qa-backup-$RunId"
$legacyBackup = Join-Path $catalog 'directions.v1.qa-backup'
$marker = Join-Path $catalog 'directions.v1.qa-active'
$ipv6 = '2001:db8:88::3'
$alias = '172.23.88.13'
$added = "$marker-$RunId.address"
$disabled = "$marker-$RunId.adapter"
$probe = Join-Path $checks "transitions-$RunId.ps1"
if ($Mode -notin 'Setup','Restore' -and [IO.File]::ReadAllText($marker) -ne $RunId) {
    throw 'Another directions run owns the Windows fixtures.'
}
function Restore-StandAdapter {
    if (Test-Path -LiteralPath $disabled) {
        $id = [guid][IO.File]::ReadAllText($disabled)
        $adapter = Get-NetAdapter | Where-Object { [guid]$_.InterfaceGuid -eq $id }
        if (!$adapter) { throw 'Stand adapter not found.' }
        $adapter | Enable-NetAdapter -Confirm:$false
        [IO.File]::Delete($disabled)
    }
}
function Remove-StandAddress {
    if (Test-Path -LiteralPath $added) {
        $index = [int][IO.File]::ReadAllText($added)
        Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object IPAddress -eq $alias |
            Remove-NetIPAddress -Confirm:$false
        [IO.File]::Delete($added)
    }
}
switch ($Mode) {
    'CheckOwner' { return }
    'PrepareTransitions' {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'transitions-guest.ps1') -Destination $probe
        return
    }
    'Change' {
        $segment = Get-NetIPAddress -IPAddress '172.23.88.3' -AddressFamily IPv4
        if ($segment.PrefixOrigin -ne 'Manual') { throw 'Expected a static stand address.' }
        if (Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq $alias) { throw 'Test address in use.' }
        [IO.File]::WriteAllText($added, [string]$segment.InterfaceIndex)
        New-NetIPAddress -InterfaceIndex $segment.InterfaceIndex -IPAddress $alias -PrefixLength 24 -PolicyStore ActiveStore | Out-Null
        return
    }
    'Undo' { Remove-StandAddress; return }
    'Disconnect' {
        $segment = Get-NetIPAddress -IPAddress '172.23.88.3' -AddressFamily IPv4
        $adapter = Get-NetAdapter -InterfaceIndex $segment.InterfaceIndex
        if ($adapter.Status -ne 'Up') { throw 'Expected connected stand adapter.' }
        [IO.File]::WriteAllText($disabled, [string]$adapter.InterfaceGuid)
        $adapter | Disable-NetAdapter -Confirm:$false
        return
    }
    'Reconnect' { Restore-StandAdapter; return }
}
if ($Mode -eq 'Restart') {
    Restart-Service CommutatorRouting
    return
}
if ($Mode -eq 'Restore') {
    if (!(Test-Path -LiteralPath $marker)) {
        [IO.File]::Delete($backup)
        return
    }
    if ([IO.File]::ReadAllText($marker) -ne $RunId) { throw 'Another directions run owns the Windows fixtures.' }
    Restore-StandAdapter
    Remove-StandAddress
    [IO.File]::Delete($probe)
    if (!(Test-Path -LiteralPath $backup) -and (Test-Path -LiteralPath $legacyBackup)) {
        Move-Item -LiteralPath $legacyBackup -Destination $backup
    }
    Stop-Service CommutatorRouting
    try {
        if (Test-Path -LiteralPath $backup) {
            # Keep the original until restore and service startup have both succeeded.
            Copy-Item -LiteralPath $backup -Destination $settings -Force
        } else {
            [IO.File]::Delete($settings)
        }
        foreach ($i in 0..2) { [IO.File]::Delete((Join-Path $catalog "directions-$i.ovpn")) }
        Get-NetIPAddress -IPAddress $ipv6 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    } finally { Start-Service CommutatorRouting }
    [IO.File]::Delete($marker)
    [IO.File]::Delete($backup)
    return
}
if (Get-Process -Name openvpn -ErrorAction SilentlyContinue) { throw 'Another OpenVPN session is running.' }
if ((Get-ChildItem -LiteralPath $catalog -Filter 'directions.v1.qa-backup*') -or (Test-Path -LiteralPath $marker) -or
    (Get-NetIPAddress -IPAddress $ipv6 -ErrorAction SilentlyContinue)) { throw 'Restore previous directions QA first.' }
foreach ($i in 0..2) {
    if (Test-Path -LiteralPath (Join-Path $catalog "directions-$i.ovpn")) { throw 'Fixture profile names are in use.' }
}
$segment = Get-NetIPAddress -IPAddress '172.23.88.3' -AddressFamily IPv4
$gateway = Get-NetRoute -InterfaceIndex $segment.InterfaceIndex -DestinationPrefix '0.0.0.0/0'
$dns = Get-DnsClientServerAddress -InterfaceIndex $segment.InterfaceIndex -AddressFamily IPv4
if (($gateway.NextHop -join ',') -ne '172.23.88.1' -or ($dns.ServerAddresses -join ',') -ne '172.23.88.1') {
    throw 'Expected 172.23.88.1 as both the gateway and the only IPv4 DNS server on the stand adapter.'
}
if (Test-Path -LiteralPath $settings) { Copy-Item -LiteralPath $settings -Destination $backup }
[IO.File]::WriteAllText($marker, $RunId)
New-NetIPAddress -InterfaceIndex $segment.InterfaceIndex -IPAddress $ipv6 -PrefixLength 64 | Out-Null
$tapctl = 'C:\Program Files\OpenVPN\bin\tapctl.exe'
if (Test-Path -LiteralPath 'C:\Program Files\AmneziaWG\amneziawg.exe') {
    foreach ($name in 'Commutator TAP', 'Commutator TAP 2', 'Commutator TAP 3') {
        if (!(Get-NetAdapter -Name $name -ErrorAction SilentlyContinue)) {
            & $tapctl create --hwid 'root\tap0901' --name $name
            if ($LASTEXITCODE) { throw "Failed to create TAP adapter $name." }
        }
    }
} elseif (!(Get-NetAdapter -Name 'Commutator 3' -ErrorAction SilentlyContinue)) {
    & $tapctl create --hwid wintun --name 'Commutator 3'
    if ($LASTEXITCODE) { throw 'Failed to create third adapter.' }
}
$fixture = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'directions-fixture.ovpn')
foreach ($i in 0..2) {
    $source = [regex]::Replace($fixture, '(?m)^remote +[^ ]+ +1194(?=\s|$)', ('remote 172.23.88.1 ' + (1194 + $i)))
    if ($source -ceq $fixture) { throw 'Expected synthetic stand endpoint.' }
    if ($i -eq 0) {
        $source = $source.Replace('remote 172.23.88.1 1194', "<connection>`nremote vpn.commutator.test 1194`n</connection>")
    }
    if ($i -eq 1) { $source += "`nroute 198.51.100.34 255.255.255.255`n" }
    [IO.File]::WriteAllText((Join-Path $catalog "directions-$i.ovpn"), $source)
}
Stop-Service CommutatorRouting
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'directions-build.exe') -Destination (Join-Path $install 'Commutator.exe') -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'commutator_routing.dll') -Destination $install -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'mihomo.exe') -Destination $catalog -Force
Start-Service CommutatorRouting
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'DirectionsButtons.exe') -Destination $checks -Force
