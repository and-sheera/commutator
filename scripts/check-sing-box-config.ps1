param(
    [Parameter(Mandatory)][string]$Application,
    [Parameter(Mandatory)][string]$Engine
)

$ErrorActionPreference = 'Stop'
# Use only the pure serializer in the built service. Never start the service,
# inspect profiles, bind listeners or depend on the build machine's network.
$assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($Application))
$adapter = $assembly.GetType('Commutator.SplitRoutingSession+VirtualAdapter', $true)
$render = $adapter.GetMethod('RenderConfiguration', [Reflection.BindingFlags]'Static,NonPublic')
$prefix = $assembly.GetType('Commutator.IPPrefix', $true)
$pools = [Array]::CreateInstance($prefix, 2)
$pools[0] = [Activator]::CreateInstance($prefix, [object[]]@([ipaddress]'198.19.0.0', [byte]16))
$pools[1] = [Activator]::CreateInstance($prefix, [object[]]@([ipaddress]'fd00:face::', [byte]112))
$ports = [System.Collections.Generic.Dictionary[uint32,int]]::new()
$ports.Add(9, 56009)
$ports.Add(65, 56065)
$exits = [System.Collections.Generic.Dictionary[uint32,string]]::new()
$exits.Add(9, 'example-direct')
$exits.Add(65, 'example-vpn')
$dnsRules = [System.Collections.Generic.List[object]]::new()
$dnsRules.Add(@{ domain_suffix = @('example.org'); action = 'route'; server = 'resolver-9' })
$routes = [System.Collections.Generic.List[object]]::new()
$routes.Add(@{ inbound = 'aliases'; source_ip_cidr = @('198.19.0.0/16'); domain_suffix = @('example.org')
    action = 'route'; outbound = 'exit-9'; udp_connect = $true })
$routes.Add(@{ inbound = 'aliases'; source_ip_cidr = @('198.19.0.0/16')
    action = 'route'; outbound = 'exit-65'; udp_connect = $true })
$routes.Add(@{ inbound = 'aliases'; source_ip_cidr = @('fd00:face::/112'); action = 'reject' })
$config = $render.Invoke($null, [object[]]@('cmip-offline', 56001, $pools, $ports, $exits, 'resolver-65', $dnsRules, $routes))
# A deprecated-feature override on a developer machine must not mask a startup failure.
$prior = $env:ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER
try {
    $env:ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER = $null
    $config | & $Engine check -c stdin
    if ($LASTEXITCODE -ne 0) { throw 'sing-box отклонил конфигурацию службы.' }
} finally {
    $env:ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER = $prior
}
