param(
    [Parameter(Mandatory)][string]$Application,
    [Parameter(Mandatory)][string]$Engine
)
$ErrorActionPreference = 'Stop'
if (Get-ChildItem Env: | Where-Object Name -Match '^(CLASH_|MIHOMO_)') {
    throw 'Переменные окружения переопределяют настройки Mihomo.'
}
# Load from the output directory so the service resolves its own packaged Rust DLL.
$assembly = [Reflection.Assembly]::LoadFile((Resolve-Path -LiteralPath $Application).Path)
$resources = $assembly.GetManifestResourceNames()
if ('Commutator.mihomo.exe' -in $resources -or 'Commutator.sing-box.exe' -in $resources) {
    throw 'Неверный комплект движка.'
}
$null = $assembly.GetType('Commutator.SplitRoutingSession+EngineMonitor', $true)
# Inspect the shipping EXE. The shared test harness also exercises legacy tunnels.
foreach ($type in 'XrayTunnel', 'ResolverMonitor', 'NativeExitBudget', 'RoutingCheckpoint+LeasePages',
         'TunnelHandoff', 'EndpointRetries', 'TunnelPool`1', 'RoutingMemory', 'DnsAddressBinding',
         'RoutingDecision', 'AddressMatch', 'DnsSelection', 'DnsUpstream+Admission', 'DnsDiagnostics+Statistics',
         'SplitRoutingSession+Binding', 'SplitRoutingSession+PendingAnswer', 'TrafficMonitor', 'TcpStatistics') {
    if ($assembly.GetType("Commutator.$type")) { throw "Лишний компонент в сборке Mihomo: $type" }
}
$flags = [Reflection.BindingFlags]'Static,Instance,Public,NonPublic'
$session = $assembly.GetType('Commutator.SplitRoutingSession', $true)
if (!$session.GetMethod('MonitorIndependent', $flags) -or $session.GetMethod('RunMinimal', $flags) -or
    $session.GetMethod('MonitorUnified', $flags)) {
    throw 'В службе должна быть только раздельная защита Mihomo.'
}
$adapter = $assembly.GetType('Commutator.SplitRoutingSession+VirtualAdapter', $true)
if ((Get-FileHash -LiteralPath $Engine).Hash -cne $adapter.GetField('EngineHash', $flags).GetRawConstantValue()) {
    throw 'У службы и файла mihomo.exe не совпала контрольная сумма движка.'
}
foreach ($method in 'OpenVpnSession.RunDirectionsAsync', 'WireGuardTunnel.StartAsync',
         'SplitRoutingSession+VirtualAdapter.Extract',
         'SplitRoutingSession+VirtualAdapter.RestoreAliases', 'SplitRoutingSession+VirtualAdapter.AcceptQueries',
         'RoutingUpdates.ActivateDns', 'SplitRoutingSession.MaintainBindings', 'SplitRoutingSession.RetryRoutes',
         'SplitRoutingSession.ConfigureInitialAsync', 'SplitRoutingSession.AcceptAnswersAsync',
         'SplitRoutingSession.ProbeTunnelAsync', 'SplitRoutingSession.TrafficRoutes',
         'WireGuardProfile.RuntimeConfig', 'XrayProfile.RuntimeConfig', 'VpnProfiles.PrepareTrusted',
         'DnsForwarder.ExchangeCoreAsync') {
    $type, $name = $method.Split('.')
    if ($assembly.GetType("Commutator.$type", $true).GetMethod($name, $flags)) {
        throw "Лишний метод в сборке Mihomo: $method"
    }
}
$core = $assembly.GetType('Commutator.RoutingCore', $true)
$call = $core.GetMethod('Call', [Reflection.BindingFlags]'Static,NonPublic')
Add-Type -AssemblyName System.Web.Extensions
$fixture = [System.Web.Script.Serialization.JavaScriptSerializer]::new().DeserializeObject(@"
{
    "physical":"test-uplink", "device":"cmip-test", "port":56001,
    "independent":true, "stable_pool":true, "generation":0, "probe":"cmip-test.commutator.test",
    "lanes":[
        {"kind":"openvpn_adapter","adapter":"Commutator TAP","domains":["work.test"],"networks":["10.55.0.0/16"],"dns":["10.55.0.53"]},
        {"kind":"blocked","domains":["blocked.test"],"networks":[],"dns":[]},
        {"kind":"direct","domains":[],"networks":[],"dns":["192.0.2.53"]}
    ]
}
"@)
$result = $call.Invoke($null, @('mihomo_plan', $fixture))
$Config = $result['config']
$plan = $Config | ConvertFrom-Json
$dns = $plan.dns
$work = @($plan.proxies | Where-Object name -eq 'lane-0')
if (!$plan.tun.enable -or !$dns.enable -or $plan.ipv6 -or !$plan.profile.'store-fake-ip' -or
    $dns.'use-system-hosts' -or $dns.fallback.Count -or $dns.'enhanced-mode' -ne 'fake-ip' -or
    $plan.rules[0] -ne 'DOMAIN-SUFFIX,slot.commutator.test,REJECT' -or
    $dns.'fake-ip-range' -ne '198.18.0.1/15' -or $dns.listen -ne '127.0.0.1:56001' -or
    $dns.'nameserver-policy'.'+.work.test'[0] -ne 'udp://10.55.0.53:53#guard-lane-0' -or
    $dns.'nameserver-policy'.'+.lane-0.cmip-test.commutator.test'[0] -ne 'udp://10.55.0.53:53#lane-0' -or
    $dns.nameserver[0] -ne 'udp://192.0.2.53:53#lane-2' -or $plan.rules[-1] -ne 'MATCH,REJECT' -or
    'DOMAIN-SUFFIX,work.test,guard-lane-0' -notin $plan.rules -or 'DOMAIN-SUFFIX,blocked.test,REJECT' -notin $plan.rules -or
    'IP-CIDR,10.55.0.0/16,guard-lane-0' -notin $plan.rules -or $work.Count -ne 1 -or
    $work[0].'interface-name' -ne 'Commutator TAP' -or ($plan.proxies | Where-Object { !$_.'interface-name' })) {
    throw 'Проверка mihomo_plan не прошла. Проверьте DNS, правила и привязку к TAP.'
}
# Test mode only, no TUN, service, controller or external resolvers.
$dir = Join-Path (Split-Path $PSScriptRoot) ('local/mihomo/check-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($dir)
try {
    $file = Join-Path $dir 'check.json'
    [IO.File]::WriteAllText($file, $Config, [Text.UTF8Encoding]::new($false))
    & $Engine -t -d $dir -f $file -config '""'
    if ($LASTEXITCODE) { throw 'Mihomo отклонил конфигурацию.' }
    $fixture['stable_pool'] = $false
    $fixture['generation'] = 7
    $fixture['block'] = 7
    $last = $call.Invoke($null, @('mihomo_plan', $fixture))
    $guarded = $last['config'] | ConvertFrom-Json
    if ('DOMAIN-SUFFIX,work.test,guard-lane-0' -notin $guarded.rules -or
        ($guarded.'proxy-groups'[0].proxies -join ',') -ne 'REJECT,lane-0') { throw 'Нет изоляции OpenVPN.' }
    if ($last['pool'] -ne '198.18.248.1/21') { throw 'Неверный последний блок FakeIP.' }
    [IO.File]::WriteAllText($file, $last['config'], [Text.UTF8Encoding]::new($false))
    & $Engine -t -d $dir -f $file -config '""'
    if ($LASTEXITCODE) { throw 'Mihomo отклонил последний блок FakeIP.' }
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
