using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Win32;

namespace Commutator
{
    // Compare the physical adapter, its gateways, IPv4 addresses and DNS servers.
    // Our tunnels and NRPT rules change none of these.
    internal static class SystemNetwork
    {
        internal const string ServiceKey = @"SYSTEM\CurrentControlSet\Services\CommutatorRouting";
        private static readonly IPPrefix LinkLocal = new IPPrefix(System.Net.IPAddress.Parse("169.254.0.0"), 16);

        public static RoutingCheckpoint Checkpoint()
        {
            // BootId creates the volatile parent. Never recreate it here or
            // fall back to writing the service's persistent registry key.
            Func<byte[]> read = () =>
            {
                using (var boot = Registry.LocalMachine.OpenSubKey(ServiceKey + @"\Boot"))
                {
                    if (boot == null) throw new InvalidOperationException();
                    var data = boot.GetValue("Routing");
                    // A version predating checkpoints can only supply the intent.
                    if (data == null && !boot.GetValueNames().Any(name =>
                        name.Equals("RoutingRequired", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("Routing", StringComparison.OrdinalIgnoreCase))) return null;
                    if (!(data is byte[])) throw new InvalidOperationException();
                    return (byte[])data;
                }
            };
            Action<byte[]> write = data =>
            {
                using (var boot = Registry.LocalMachine.OpenSubKey(ServiceKey + @"\Boot", true))
                {
                    if (data == null)
                    {
                        if (boot == null) return;
                        boot.DeleteValue("Routing", false);
                        boot.DeleteValue("RoutingRequired", false);
                        return;
                    }
                    if (boot == null) throw new InvalidOperationException();
                    if (boot.GetValue("RoutingRequired") == null) boot.SetValue("RoutingRequired", 1);
                    boot.SetValue("Routing", data, RegistryValueKind.Binary);
                }
            };
            return new RoutingCheckpoint(read, write);
        }

        // WLAN 4003 has no adapter ID. Never attribute a reset to Ethernet or
        // choose between multiple connected radios. Windows also enumerates
        // inactive virtual adapters with the same interface type.
        public static bool HasSingleWifiGateway()
        {
            string facts;
            bool singleWifi;
            return Identity(out facts, false, out singleWifi) != null && singleWifi;
        }

        public static string Identity(out string facts, bool requireReady = false)
        {
            bool singleWifi;
            return Identity(out facts, requireReady, out singleWifi);
        }

        internal static bool PreferredIPv4(IPAddress address, DuplicateAddressDetectionState state)
        {
            return address.AddressFamily == AddressFamily.InterNetwork &&
                state == DuplicateAddressDetectionState.Preferred && !IPAddress.IsLoopback(address);
        }

        internal static IEnumerable<IPAddress> PhysicalDns(IEnumerable<IPAddress> servers)
        {
            return servers.Where(address => !IPAddress.IsLoopback(address)).Distinct();
        }

        private static string Identity(out string facts, bool requireReady, out bool singleWifi)
        {
            singleWifi = false;
            try
            {
                var gateways = WindowsIPv4.ReadRoutes().Where(route => route.Destination == 0 && route.Mask == 0 && route.NextHop != 0)
                    .ToArray();
                facts = "шлюзов IPv4=" + gateways.Length + " " + string.Join(" ", gateways.Take(8).Select(route =>
                    "if=" + route.InterfaceIndex + " ip=" + new System.Net.IPAddress((long)route.NextHop) + " metric=" + route.Metric1));
                if (gateways.Length != 1)
                    return null;
                var gateway = gateways[0];
                var adapters = NetworkInterface.GetAllNetworkInterfaces();
                var adapter = adapters.FirstOrDefault(candidate =>
                    candidate.Supports(NetworkInterfaceComponent.IPv4) &&
                    candidate.GetIPProperties().GetIPv4Properties().Index == gateway.InterfaceIndex);
                if (adapter == null)
                {
                    facts += " · адаптер не найден";
                    return null;
                }
                singleWifi = adapter.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 &&
                    adapter.OperationalStatus == OperationalStatus.Up &&
                    adapters.Count(item => item.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 &&
                        item.OperationalStatus == OperationalStatus.Up) == 1;
                var properties = adapter.GetIPProperties();
                var resolvers = WindowsIPv4.DnsServers(properties);
                // Match the inputs used for local WFP permits and physical DNS.
                var ipv4 = properties.UnicastAddresses.Where(a => PreferredIPv4(a.Address, a.DuplicateAddressDetectionState));
                resolvers = PhysicalDns(resolvers);
                var addresses = ipv4.Select(a => a.Address + "/" + a.PrefixLength.ToString(CultureInfo.InvariantCulture)).ToArray();
                var dns = resolvers.Select(address => address.ToString()).ToArray();
                facts += " · " + adapter.NetworkInterfaceType + " " + adapter.OperationalStatus +
                    " · адреса " + string.Join(" ", addresses.Take(8).Select(a => "ip=" + a)) +
                    " · DNS " + string.Join(" ", dns.Take(8).Select(a => "ip=" + a));
                string path = gateway.NextHop.ToString(CultureInfo.InvariantCulture);
                if (requireReady)
                {
                    if (adapter.OperationalStatus != OperationalStatus.Up ||
                        !properties.UnicastAddresses.Any(a => PreferredIPv4(a.Address, a.DuplicateAddressDetectionState) &&
                            !LinkLocal.Contains(a.Address)))
                    {
                        facts += " · нет готового адреса IPv4";
                        return null;
                    }
                    var route = WindowsIPv4.BestRouteOnInterface(new System.Net.IPAddress((long)gateway.NextHop),
                        gateway.InterfaceIndex);
                    if (!route.UsesAdapter(gateway.InterfaceIndex))
                    {
                        facts += " · путь к шлюзу не подтверждён · код=" + route.Code;
                        return null;
                    }
                }
                // A replacement adapter can inherit the index, gateway and
                // DNS servers. Never carry a session across that replacement.
                return string.Join(" ", new[] { adapter.Id, gateway.InterfaceIndex.ToString(CultureInfo.InvariantCulture), path }
                    .Concat(addresses.OrderBy(item => item, StringComparer.Ordinal))
                    .Concat(dns.OrderBy(item => item, StringComparer.Ordinal)));
            }
            catch (System.ComponentModel.Win32Exception error)
            {
                facts = "не удалось прочитать параметры сети · " + RoutingJournal.Error(error);
                return null;
            }
        }

        // This boot, as StoredState.currentBoot on the Mac. A volatile key lives until Windows
        // restarts, unlike a time worked out from the clock, which moves with time sync. It sits
        // under the service's own key, so removing the service removes it too.
        public static string BootId()
        {
            using (var service = Registry.LocalMachine.OpenSubKey(ServiceKey, true))
            {
                if (service == null)
                    return "";
                using (var boot = service.CreateSubKey("Boot", RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryOptions.Volatile))
                {
                    string id = boot.GetValue("Id") as string;
                    if (id == null)
                    {
                        id = Guid.NewGuid().ToString("N");
                        boot.SetValue("Id", id, RegistryValueKind.String);
                    }
                    return id;
                }
            }
        }

        // Tests and the stand's window run without the right to the service key.
        public static string SafeBootId()
        {
            try { return BootId(); }
            catch (System.Security.SecurityException) { return ""; }
            catch (UnauthorizedAccessException) { return ""; }
        }
    }
}
