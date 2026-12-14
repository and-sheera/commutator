param(
    [Parameter(Mandatory)][string]$Application,
    [Parameter(Mandatory)][string]$Engine
)

$ErrorActionPreference = 'Stop'
# Use only deterministic code from the built service. Never start the service,
# inspect profiles, bind listeners or depend on the build machine's network.
$assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes($Application))
if ($assembly.GetType('Commutator.SplitRoutingSession+VirtualFlow') -or
    $assembly.GetType('Commutator.LeakProtection+VirtualConnector')) {
    throw 'В сборку sing-box попал обработчик соединений прежнего прототипа.'
}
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
# Exercise only deterministic branches. No listener, process supervision or
# system resolver calls are needed for these regressions.
$budgetType = $assembly.GetType('Commutator.NativeExitBudget', $true)
$budget = [Activator]::CreateInstance($budgetType, $true)
$delay = $budgetType.GetMethod('Delay', [Reflection.BindingFlags]'Instance,NonPublic')
foreach ($sample in @(@(0,1000), @(1000,2000), @(59999,-1), @(120000,1000))) {
    $actual = $delay.Invoke($budget, [object[]]@([long]$sample[0]))
    if ($actual -ne $sample[1]) { throw 'Нарушен лимит перезапусков sing-box.' }
}
$check = $adapter.GetMethod('ValidProbe', [Reflection.BindingFlags]'Static,NonPublic')
foreach ($sample in @(
    @{ ips = @('192.0.2.17'); responses = 1; valid = $true }
    @{ ips = @('192.0.2.17'); responses = 0; valid = $false }
    @{ ips = @('192.0.2.18'); responses = 1; valid = $false }
    @{ ips = @('192.0.2.17','192.0.2.18'); responses = 1; valid = $false }
    @{ ips = @(); responses = 1; valid = $false }
)) {
    $actual = $check.Invoke($null, [object[]]@([ipaddress[]]$sample.ips, 0, $sample.responses))
    if ($actual -ne $sample.valid) { throw 'Неверная оценка системного ответа DNS.' }
}
$document = $config | ConvertFrom-Json
$probe = $document.dns.rules[0]
if ($probe.inbound -ne 'system-dns' -or $probe.action -ne 'predefined' -or
    $probe.domain.Count -ne 1 -or $probe.domain[0] -ne 'cmip-offline.commutator.test' -or
    $probe.answer[0] -ne 'cmip-offline.commutator.test. 0 IN A 192.0.2.17' -or
    $document.dns.rules[1].server -ne 'synthetic' -or $document.inbounds[1].auto_route -ne $false) {
    throw 'Проверка DNS затрагивает основной путь FakeIP.'
}
Write-Output 'Проверены лимит восстановления, ответ DNS и порядок правил FakeIP.'
# A deprecated-feature override on a developer machine must not mask a startup failure.
$prior = $env:ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER
try {
    $env:ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER = $null
    $config | & $Engine check -c stdin
    if ($LASTEXITCODE -ne 0) { throw 'sing-box отклонил конфигурацию службы.' }
} finally {
    $env:ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER = $prior
}
