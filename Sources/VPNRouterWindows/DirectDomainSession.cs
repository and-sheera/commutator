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
    internal sealed class DirectDomainSession
    {
        private readonly string domain;
        private readonly IPv4Route gateway;
        private readonly uint tunnelIndex;
        private readonly IPAddress[] networkDns;
        private const string DnsRule = "Commutator-Windows-DirectDomain-68df57e8";
        private readonly List<IPv4Route> routes = new List<IPv4Route>();
        private IPAddress[] lastVpnDns;
        private bool policyAttempted;
        private SplitDnsProxy proxy;
        private IPv4LeakProtection protection;

        public DirectDomainSession(string domain, NetworkInterface tunnel, IPv4Route[] gateways)
        {
            this.domain = domain;
            tunnelIndex = (uint)tunnel.GetIPProperties().GetIPv4Properties().Index;
            if (gateways.Length != 1 || gateways[0].InterfaceIndex == tunnelIndex)
                throw new OpenVpnSessionException("Для «Напрямую» нужен один шлюз обычной сети IPv4.");
            gateway = gateways[0];

            var properties = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.Supports(NetworkInterfaceComponent.IPv4))
                .Select(adapter => adapter.GetIPProperties())
                .FirstOrDefault(candidate => candidate.GetIPv4Properties().Index == gateway.InterfaceIndex);
            networkDns = properties == null ? new IPAddress[0] : WindowsIPv4.DnsServers(properties)
                .Where(address => !IPAddress.IsLoopback(address) && WindowsIPv4.UsesAdapter(address, gateway.InterfaceIndex))
                .Distinct().ToArray();
            if (networkDns.Length == 0)
                throw new OpenVpnSessionException("Для «Напрямую» нужен DNS IPv4 на интерфейсе обычной сети.");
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

        public async Task StartAsync(IPAddress[] vpnDns, int openVpnPid)
        {
            ValidateVpnDns(vpnDns);
            lastVpnDns = vpnDns;

            using (var openVpn = Process.GetProcessById(openVpnPid))
            using (var current = Process.GetCurrentProcess())
            {
                string executable = openVpn.MainModule.FileName;
                if (!string.Equals(Path.GetFileName(executable), "openvpn.exe", StringComparison.OrdinalIgnoreCase))
                    throw new OpenVpnSessionException("Не удалось подтвердить исполняемый файл OpenVPN.");
                protection = new IPv4LeakProtection(gateway.InterfaceIndex);
                protection.Install(tunnelIndex, networkDns, executable, current.MainModule.FileName);
            }
            InstallRoutes(networkDns);
            proxy = new SplitDnsProxy(domain, networkDns, gateway.InterfaceIndex, vpnDns, tunnelIndex,
                addresses => InstallRoutes(addresses, true));
            policyAttempted = true;
            await RunDnsCommandAsync(
                "if (@(Get-DnsClientNrptPolicy -Effective).Count -ne 0) { exit 2 }; " +
                "Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -DisplayName '" + DnsRule + "'; " +
                "if (-not (Get-DnsClientNrptPolicy -Effective | Where-Object { " +
                "$_.Namespace -eq '.' -and $_.NameServers -contains '127.0.0.1' })) { exit 3 }; " +
                "Clear-DnsClientCache", "Не удалось включить системный DNS Коммутатора. Проверьте политики DNS стенда.");
            IsActive = true;
        }

        public void UpdateTunnelDns(IPAddress[] vpnDns)
        {
            lock (routes)
            {
                var previous = lastVpnDns;
                if (vpnDns != null && !previous.SequenceEqual(vpnDns))
                {
                    ValidateVpnDns(vpnDns);
                    lastVpnDns = vpnDns;
                }
                proxy.SetVpnDns(vpnDns);
            }
        }

        private void ValidateVpnDns(IPAddress[] vpnDns)
        {
            if (vpnDns.Any(IPAddress.IsLoopback) || vpnDns.Intersect(networkDns).Any())
                throw new OpenVpnSessionException("Для «Напрямую» адреса DNS VPN и DNS обычной сети должны различаться.");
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
                    throw new OpenVpnSessionException("Не удалось удалить временные маршруты направления «Напрямую».");
            }
        }

        public void RemoveProtection()
        {
            if (protection == null)
                return;

            protection.Close();
            protection = null;
        }

        private void InstallRoutes(IPAddress[] addresses, bool allowDirect = false)
        {
            lock (routes)
            {
                int previousCount = routes.Count;
                try
                {
                    foreach (var address in addresses.Distinct())
                    {
                        byte[] bytes = address.GetAddressBytes();
                        if (bytes[0] == 0 || bytes[0] >= 224 || IPAddress.IsLoopback(address) || lastVpnDns.Contains(address))
                            throw new OpenVpnSessionException("DNS вернул адрес, для которого нельзя добавить прямой маршрут.");
                        // A route that only wins while def1 is absent cannot keep this address direct after reconnecting.
                        if (WindowsIPv4.UsesAdapter(address, gateway.InterfaceIndex, minimumPrefix: 2))
                            continue;

                        // Keep routes for the session because applications may cache DNS and reuse connections.
                        var route = new IPv4Route
                        {
                            Destination = BitConverter.ToUInt32(bytes, 0),
                            Mask = uint.MaxValue,
                            InterfaceIndex = gateway.InterfaceIndex,
                            NextHop = gateway.NextHop,
                            Type = 4, // MIB_IPROUTE_TYPE_INDIRECT
                            Protocol = 3, // MIB_IPPROTO_NETMGMT
                            Metric1 = gateway.Metric1
                        };
                        if (WindowsIPv4.AddRoute(route) != 0)
                            throw new OpenVpnSessionException("Windows не добавила маршрут направления «Напрямую».");
                        routes.Add(route);
                        if (!WindowsIPv4.UsesAdapter(address, gateway.InterfaceIndex))
                            throw new OpenVpnSessionException("Windows не выбрала маршрут направления «Напрямую».");
                    }
                    if (allowDirect)
                        protection.AllowDirect(addresses);
                }
                catch
                {
                    RemoveRoutes(previousCount);
                    throw;
                }
            }
        }

        private bool RemoveRoutes(int first)
        {
            for (int i = routes.Count - 1; i >= first; i--)
            {
                uint result = WindowsIPv4.RemoveRoute(routes[i]);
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
