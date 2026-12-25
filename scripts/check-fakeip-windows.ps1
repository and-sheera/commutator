# Проверка на отдельной Windows. Обычный запуск делает запросы DNS и открывает два TLS-соединения.
param(
    [string]$DirectName,
    [string]$PersonalName,
    [uint32]$DirectIndex,
    [uint32]$PersonalIndex,
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'

function Get-CommutatorPeer([array]$Before, [array]$After, [array]$Addresses, [uint32]$Expected) {
    $added = @($After | Where-Object { $_.Key -notin $Before.Key })
    if ($added.Count -ne 1) { throw 'Не удалось однозначно выделить новое соединение службы. Закройте другие клиенты и повторите.' }
    $indices = @($Addresses | Where-Object { $_.IPAddress -eq $added[0].LocalAddress } |
        Select-Object -ExpandProperty InterfaceIndex -Unique)
    if ($indices.Count -ne 1) { throw 'Источник TCP не соответствует единственному интерфейсу.' }
    if ($indices[0] -ne $Expected) { throw "Неверный интерфейс TCP. Ожидался $Expected, обнаружен $($indices[0])." }
    return $added[0]
}

function Get-CommutatorSockets([uint32]$Owner) {
    Get-NetTCPConnection | Where-Object {
        $_.OwningProcess -eq $Owner -and $_.State -eq 'Established' -and $_.RemotePort -eq 443
    } | ForEach-Object {
        [pscustomobject]@{
            Key = "$($_.LocalAddress)/$($_.LocalPort)/$($_.RemoteAddress)"
            LocalAddress = $_.LocalAddress
            RemoteAddress = $_.RemoteAddress
        }
    }
}

function Get-CommutatorAlias([string]$Site) {
    $answers = @(Resolve-DnsName -Name "$Site." -Server 127.0.0.1 -Type A -DnsOnly -NoHostsFile |
        Where-Object { $_.Type -eq 'A' -and $_.Section -eq 'Answer' } |
        Select-Object -ExpandProperty IPAddress -Unique)
    if ($answers.Count -ne 1) { throw 'Требуется по одному IPv4 в каждом ответе DNS.' }
    return $answers[0]
}

function Confirm-CommutatorPair($First, $Second) {
    if ($First.Key -eq $Second.Key -or $First.RemoteAddress -ne $Second.RemoteAddress) {
        throw 'Два независимых соединения службы с одним реальным IP не подтверждены.'
    }
}

if ($SelfTest) {
    $a = [pscustomobject]@{ Key='a'; LocalAddress='192.0.2.1'; RemoteAddress='203.0.113.42' }
    $b = [pscustomobject]@{ Key='b'; LocalAddress='192.0.2.2'; RemoteAddress='203.0.113.42' }
    $map = @([pscustomobject]@{ IPAddress='192.0.2.1'; InterfaceIndex=9 },
             [pscustomobject]@{ IPAddress='192.0.2.2'; InterfaceIndex=71 })
    $first = Get-CommutatorPeer @() @($a) $map 9
    $second = Get-CommutatorPeer @($a) @($a,$b) $map 71
    Confirm-CommutatorPair $first $second
    $failures = 0
    try { Get-CommutatorPeer @($a) @($a,$b) $map 9 } catch { $failures++ }
    try { Get-CommutatorPeer @() @($a,$b) $map 9 } catch { $failures++ }
    try { Get-CommutatorPeer @($a) @($a) $map 9 } catch { $failures++ }
    try { Confirm-CommutatorPair $first $first } catch { $failures++ }
    $b.RemoteAddress = '203.0.113.43'
    try { Confirm-CommutatorPair $first $second } catch { $failures++ }
    if ($failures -ne 5) { throw 'Не пройдены проверки неоднозначных данных.' }
    Write-Output 'OK. Синтетические снимки TCP проверены без сети.'
    return
}

if (!$DirectName) { $DirectName = Read-Host 'Домен направления «Напрямую» без https и пути' }
if (!$PersonalName) { $PersonalName = Read-Host 'Домен направления «Личный» без https и пути' }
if (!$DirectIndex) { $DirectIndex = [uint32](Read-Host 'Номер интерфейса трафика «Напрямую» в актуальном отчёте') }
if (!$PersonalIndex) { $PersonalIndex = [uint32](Read-Host 'Номер интерфейса трафика «Личный» в актуальном отчёте') }
if (!$DirectIndex -or !$PersonalIndex -or $DirectIndex -eq $PersonalIndex -or $DirectName -eq $PersonalName) {
    throw 'Укажите разные домены и разные интерфейсы.'
}
$names = @($DirectName, $PersonalName)
$indices = @($DirectIndex, $PersonalIndex)
foreach ($site in $names) {
    if ([Uri]::CheckHostName($site) -ne 'Dns' -or $site -notmatch '^[a-z0-9.-]+\.[a-z][a-z0-9-]*$') {
        throw 'Нужны полные доменные имена в ASCII без схемы и пути.'
    }
}
$service = Get-CimInstance Win32_Service -Filter "Name='CommutatorRouting'"
if ($service.State -ne 'Running' -or !$service.ProcessId -or
    !(Get-NetUDPEndpoint -LocalAddress 127.0.0.1 -LocalPort 53 | Where-Object OwningProcess -eq $service.ProcessId)) {
    throw 'Проверьте, что служба и DNS Коммутатора запущены.'
}
function Confirm-CommutatorAlias([string]$AliasIp) {
    if ($AliasIp -notmatch '^198\.(18|19)\.') { throw 'Условия FakeIP не выполнены. Подключение к обычному адресу отменено.' }
    $pool = "198.$($Matches[1]).0.0/16"
    if (!(Get-NetRoute -DestinationPrefix $pool | Where-Object InterfaceAlias -like 'cmip-*')) {
        throw 'Маршрут виртуальной сети Коммутатора отсутствует.'
    }
}
$aliases = @()
$opened = @()
$peers = @()
try {
    for ($i = 0; $i -lt 2; $i++) {
        # Open the first connection before the second lookup can expose a shared IP.
        $aliasIp = Get-CommutatorAlias $names[$i]
        Confirm-CommutatorAlias $aliasIp
        if ($aliasIp -in $aliases) { throw 'Оба имени получили одинаковый виртуальный адрес.' }
        $aliases += $aliasIp
        $before = @(Get-CommutatorSockets $service.ProcessId)
        $client = [Net.Sockets.TcpClient]::new()
        $opened += $client
        $pending = $client.ConnectAsync([ipaddress]$aliases[$i], 443)
        if (!$pending.Wait(10000)) { throw 'Истекло ожидание TCP.' }
        $tls = [Net.Security.SslStream]::new($client.GetStream(), $false)
        $opened += $tls
        if (!$tls.AuthenticateAsClientAsync($names[$i]).Wait(10000)) { throw 'Истекло ожидание TLS.' }
        $after = @(Get-CommutatorSockets $service.ProcessId)
        $peers += Get-CommutatorPeer $before $after @(Get-NetIPAddress -AddressFamily IPv4) $indices[$i]
    }
    Confirm-CommutatorPair $peers[0] $peers[1]
    if ((Get-CommutatorAlias $names[0]) -ne $aliases[0]) {
        throw 'При повторном запросе изменился первый адрес. Проверьте срок действия ответа и повторите тест.'
    }
    $last = @(Get-CommutatorSockets $service.ProcessId)
    if ($peers[0].Key -notin $last.Key -or $peers[1].Key -notin $last.Key) { throw 'Сокеты не удалось наблюдать одновременно.' }
    Write-Output "TCP и TLS подтверждены. Один реальный IP $($peers[0].RemoteAddress), «Напрямую» — интерфейс $DirectIndex, «Личный» — $PersonalIndex."
}
finally {
    [array]::Reverse($opened)
    foreach ($resource in $opened) { $resource.Dispose() }
}
