using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed class SplitRoutingSession
    {
        private const string DnsRule = "Commutator-Windows-DirectDomain-68df57e8";
        private const string RouteNotSelected = "Windows не выбрала маршрут нужного направления.";
        private readonly DomainRules rules;
        private readonly IPv4Route gateway;
        private readonly Dictionary<TrafficDirection, DnsUpstream> upstreams;
        private readonly Dictionary<IPAddress, TrafficDirection> addresses = new Dictionary<IPAddress, TrafficDirection>();
        private readonly Dictionary<IPAddress, TrafficDirection> resolvers = new Dictionary<IPAddress, TrafficDirection>();
        private readonly List<KeyValuePair<IPAddress, TrafficDirection>> routes = new List<KeyValuePair<IPAddress, TrafficDirection>>();
        private bool policyAttempted;
        private SplitDnsProxy proxy;
        private LeakProtection protection;

        public SplitRoutingSession(DomainRules rules, IPv4Route[] gateways, uint personalIndex, uint workIndex, bool useDirect)
        {
            this.rules = rules;
            if (gateways.Length != 1 || gateways[0].InterfaceIndex == personalIndex || gateways[0].InterfaceIndex == workIndex)
                throw new OpenVpnSessionException("Для маршрутизации нужен один шлюз обычной сети IPv4.");
            gateway = gateways[0];
            upstreams = new Dictionary<TrafficDirection, DnsUpstream>
            {
                { TrafficDirection.Personal, new DnsUpstream(personalIndex) }
            };
            if (workIndex != 0)
                upstreams.Add(TrafficDirection.Work, new DnsUpstream(workIndex));
            if (!useDirect)
                return;

            var properties = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.Supports(NetworkInterfaceComponent.IPv4))
                .Select(adapter => adapter.GetIPProperties())
                .FirstOrDefault(candidate => candidate.GetIPv4Properties().Index == gateway.InterfaceIndex);
            var direct = new DnsUpstream(gateway.InterfaceIndex);
            direct.Servers = properties == null ? null : WindowsIPv4.DnsServers(properties)
                .Where(address => !IPAddress.IsLoopback(address) && WindowsIPv4.UsesAdapter(address, gateway.InterfaceIndex))
                .Distinct().ToArray();
            if (direct.Servers.Length == 0)
                throw new OpenVpnSessionException("Для «Напрямую» нужен DNS IPv4 на интерфейсе обычной сети.");
            upstreams.Add(TrafficDirection.Direct, direct);
        }

        public bool IsRunning { get { return proxy != null && proxy.IsRunning; } }
        public bool IsActive { get; private set; }

        public static Task ClearPreviousDnsRuleAsync()
        {
            return RunDnsCommandAsync("Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq '" + DnsRule +
                "' -and $_.Namespace -contains '.' -and $_.NameServers -contains '127.0.0.1' } | " +
                "ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force; Clear-DnsClientCache }",
                "Не удалось удалить временное правило системного DNS Коммутатора.");
        }

        public async Task StartAsync(IPAddress[] personalDns, IPAddress[] workDns, int openVpnPid)
        {
            DnsUpstream direct, work;
            var networkDns = upstreams.TryGetValue(TrafficDirection.Direct, out direct) ? direct.Servers : Array.Empty<IPAddress>();
            uint workIndex = upstreams.TryGetValue(TrafficDirection.Work, out work) ? work.Index : 0;
            using (var openVpn = Process.GetProcessById(openVpnPid))
            using (var current = Process.GetCurrentProcess())
            {
                string executable = openVpn.MainModule.FileName;
                if (!string.Equals(Path.GetFileName(executable), "openvpn.exe", StringComparison.OrdinalIgnoreCase))
                    throw new OpenVpnSessionException("Не удалось подтвердить исполняемый файл OpenVPN.");
                protection = new LeakProtection(gateway.InterfaceIndex, upstreams[TrafficDirection.Personal].Index, workIndex);
                protection.Install(networkDns, executable, current.MainModule.FileName);
            }
            if (!TryRegisterResolvers(TrafficDirection.Direct, networkDns) ||
                !TryUpdateTunnelDns(TrafficDirection.Personal, personalDns) ||
                (work != null && !TryUpdateTunnelDns(TrafficDirection.Work, workDns)))
                throw new OpenVpnSessionException(RouteNotSelected);

            proxy = new SplitDnsProxy(rules, upstreams, AcceptAnswers);
            policyAttempted = true;
            await RunDnsCommandAsync(
                "if (@(Get-DnsClientNrptPolicy -Effective).Count -ne 0) { exit 2 }; " +
                "Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -DisplayName '" + DnsRule + "'; " +
                "if (-not (Get-DnsClientNrptPolicy -Effective | Where-Object { " +
                "$_.Namespace -eq '.' -and $_.NameServers -contains '127.0.0.1' })) { exit 3 }; " +
                "Clear-DnsClientCache", "Не удалось включить системный DNS Коммутатора. Проверьте политики DNS стенда.");
            if (!proxy.IsRunning)
                throw new OpenVpnSessionException("Системный DNS Коммутатора остановился при настройке.");
            IsActive = true;
        }

        public bool TryUpdateTunnelDns(TrafficDirection direction, IPAddress[] servers)
        {
            lock (routes)
            {
                var upstream = upstreams[direction];
                servers = servers ?? Array.Empty<IPAddress>();
                if (upstream.Servers.SequenceEqual(servers) &&
                    (direction != TrafficDirection.Work || WorkRoutesArePresent(upstream)))
                    return true;

                upstream.Servers = null;
                if (!TryRegisterResolvers(direction, servers))
                    return false;
                upstream.Servers = servers;
                return true;
            }
        }

        private bool WorkRoutesArePresent(DnsUpstream upstream)
        {
            if (upstream.Servers.Length == 0)
                return true;
            if (upstream.Servers.Any(server => !WindowsIPv4.UsesAdapter(server, upstream.Index, 2)))
                return false;

            // Windows can remove the managed routes even when the DNS list is unchanged between polls.
            var installed = new HashSet<uint>(WindowsIPv4.ReadRoutes()
                .Where(route => route.InterfaceIndex == upstream.Index && route.Mask == uint.MaxValue && route.NextHop == 0)
                .Select(route => route.Destination));
            return routes.Where(route => route.Value == TrafficDirection.Work && addresses.ContainsKey(route.Key))
                .All(route => installed.Contains(BitConverter.ToUInt32(route.Key.GetAddressBytes(), 0)) ||
                              WindowsIPv4.UsesAdapter(route.Key, upstream.Index, 2));
        }

        private bool TryRegisterResolvers(TrafficDirection direction, IPAddress[] servers)
        {
            if (servers.Length == 0)
                return true;
            foreach (var address in servers)
            {
                TrafficDirection existing;
                if (IPAddress.IsLoopback(address) || (addresses.TryGetValue(address, out existing) && existing != direction) ||
                    (resolvers.TryGetValue(address, out existing) && existing != direction))
                    throw new OpenVpnSessionException("DNS разных направлений должны иметь отдельные адреса IPv4.");
            }
            if (!TryEnsureRoutes(direction, servers) ||
                (direction == TrafficDirection.Work &&
                 !TryEnsureRoutes(direction, addresses.Where(pair => pair.Value == direction).Select(pair => pair.Key))))
                return false;
            if (upstreams.ContainsKey(TrafficDirection.Work))
                protection.AllowDestinations(direction, servers, dns: true);
            else
                foreach (var address in resolvers.Where(pair => pair.Value == direction).Select(pair => pair.Key).ToArray())
                    resolvers.Remove(address);
            foreach (var address in servers)
                resolvers[address] = direction;
            return true;
        }

        private void AcceptAnswers(TrafficDirection direction, IPAddress[] servers, IPAddress[] answers)
        {
            if (answers.Length == 0)
                return;

            lock (routes)
            {
                var upstream = upstreams[direction];
                if (!ReferenceEquals(upstream.Servers, servers))
                    throw new OpenVpnSessionException("DNS направления недоступен.");

                var distinct = answers.Distinct().ToArray();
                foreach (var address in distinct)
                {
                    byte first = address.GetAddressBytes()[0];
                    TrafficDirection existing;
                    bool reserved = resolvers.TryGetValue(address, out existing) && existing != direction;
                    if (first == 0 || first >= 224 || IPAddress.IsLoopback(address) || reserved ||
                        (addresses.TryGetValue(address, out existing) && existing != direction))
                        throw new OpenVpnSessionException("DNS вернул адрес, недоступный для этого направления.");
                }

                int previousCount = routes.Count;
                try
                {
                    if (!TryEnsureRoutes(direction, distinct))
                        throw new OpenVpnSessionException(RouteNotSelected);
                    protection.AllowDestinations(direction, distinct);
                    foreach (var address in distinct)
                        addresses[address] = direction;
                }
                catch
                {
                    RemoveRoutes(previousCount);
                    throw;
                }
            }
        }

        private bool TryEnsureRoutes(TrafficDirection direction, IEnumerable<IPAddress> destinations)
        {
            uint index = upstreams[direction].Index;
            uint nextHop = NextHop(direction);
            foreach (var address in destinations)
            {
                int requiredPrefix = direction == TrafficDirection.Personal ? 1 : 2;
                if (WindowsIPv4.UsesAdapter(address, index, requiredPrefix))
                    continue;

                // Only the two exceptions need host routes. Leave other host routes, including VPN transports, intact.
                uint destination = BitConverter.ToUInt32(address.GetAddressBytes(), 0);
                if (direction == TrafficDirection.Personal)
                    return false;

                var existing = WindowsIPv4.ReadRoutes().Where(route =>
                    route.Destination == destination && route.Mask == uint.MaxValue).ToArray();
                if (existing.Any(route => route.InterfaceIndex != index))
                    throw new OpenVpnSessionException("Для адреса уже выбран маршрут другого направления.");

                var routeKey = new KeyValuePair<IPAddress, TrafficDirection>(address, direction);
                bool owned = routes.Contains(routeKey);
                bool installed = existing.Any(route => route.NextHop == nextHop);
                if (installed && !owned)
                    throw new OpenVpnSessionException("Windows не добавила временный маршрут IPv4.");
                if (!installed)
                {
                    uint result = WindowsIPv4.AddHostRoute(address, index, nextHop);
                    const uint notFound = 1168;
                    const uint alreadyExists = 5010;
                    if (direction == TrafficDirection.Work && (result == notFound || result == alreadyExists))
                        return false;
                    if (result != 0)
                        throw new OpenVpnSessionException("Windows не добавила временный маршрут IPv4.");
                    if (!owned)
                        routes.Add(routeKey);
                }
                // A reconnect can expose DNS before Windows can select routes on the new tunnel.
                if (!WindowsIPv4.UsesAdapter(address, index, requiredPrefix))
                    return false;
            }
            return true;
        }

        public async Task StopAsync()
        {
            if (policyAttempted)
            {
                await ClearPreviousDnsRuleAsync();
                policyAttempted = false;
            }
            try
            {
                if (proxy != null)
                {
                    var runningProxy = proxy;
                    proxy = null;
                    await runningProxy.StopAsync();
                }
            }
            finally
            {
                if (!RemoveRoutes(0))
                    throw new OpenVpnSessionException("Не удалось удалить временные маршруты IPv4.");
            }
        }

        public void RemoveProtection()
        {
            if (protection == null)
                return;

            protection.Close();
            protection = null;
        }

        private uint NextHop(TrafficDirection direction)
        {
            return direction == TrafficDirection.Direct ? gateway.NextHop : 0;
        }

        private bool RemoveRoutes(int first)
        {
            for (int i = routes.Count - 1; i >= first; i--)
            {
                var route = routes[i];
                uint result = WindowsIPv4.RemoveHostRoute(route.Key, upstreams[route.Value].Index, NextHop(route.Value));
                const uint notFound = 1168;
                if (result == 0 || result == notFound)
                    routes.RemoveAt(i);
            }
            return routes.Count == first;
        }

        private static async Task RunDnsCommandAsync(string command, string failure)
        {
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes("$ErrorActionPreference = 'Stop'; " + command));
            var options = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile -NonInteractive -EncodedCommand " + encoded)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (var process = Process.Start(options))
            {
                await Task.WhenAll(process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
                await Task.Run(() => process.WaitForExit());
                if (process.ExitCode != 0)
                    throw new OpenVpnSessionException(failure);
            }
        }
    }
}
