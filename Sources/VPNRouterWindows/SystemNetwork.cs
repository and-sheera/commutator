using System;
using System.Globalization;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Win32;

namespace Commutator
{
    // What the service compares across network changes and boots, as NetworkSnapshot.routingIdentity
    // on the Mac: the one IPv4 gateway, the IPv6 one, its interface's addresses and its DNS servers. Our tunnels
    // and NRPT rules change none of these.
    internal static class SystemNetwork
    {
        private const string ServiceKey = @"SYSTEM\CurrentControlSet\Services\CommutatorRouting";

        public static RoutingCheckpoint Checkpoint()
        {
            // BootId creates the volatile parent. Never recreate it here or
            // fall back to writing the service's persistent registry key.
            return new RoutingCheckpoint(() =>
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
            }, data =>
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
            });
        }

        public static string Identity()
        {
            try
            {
                var gateways = WindowsIPv4.ReadRoutes().Where(route => route.Destination == 0 && route.Mask == 0 && route.NextHop != 0)
                    .ToArray();
                if (gateways.Length != 1)
                    return null;
                var gateway = gateways[0];
                var adapter = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(candidate =>
                    candidate.Supports(NetworkInterfaceComponent.IPv4) &&
                    candidate.GetIPProperties().GetIPv4Properties().Index == gateway.InterfaceIndex);
                if (adapter == null)
                    return null;
                var properties = adapter.GetIPProperties();
                var addresses = properties.UnicastAddresses.Where(item => item.Address.AddressFamily == AddressFamily.InterNetwork)
                    .Select(item => item.Address + "/" + item.PrefixLength.ToString(CultureInfo.InvariantCulture));
                var dns = WindowsIPv4.DnsServers(properties).Select(address => address.ToString());
                // Direct IPv6 leaves through this gateway, so a new one is a new network too.
                var gateway6 = WindowsIPv4.Gateway6(gateway.InterfaceIndex);
                // Retry the network snapshot when a failed lookup recovers, even on an IPv4-only network.
                string path6 = gateway6.Error.HasValue ? "?" : gateway6.Missing ? "-" : gateway6.NextHop.ToString();
                return string.Join(" ", new[] { gateway.InterfaceIndex.ToString(CultureInfo.InvariantCulture),
                    gateway.NextHop.ToString(CultureInfo.InvariantCulture), path6 }
                    .Concat(addresses.OrderBy(item => item, StringComparer.Ordinal))
                    .Concat(dns.OrderBy(item => item, StringComparer.Ordinal)));
            }
            catch (NetworkInformationException) { return null; }
            catch (System.ComponentModel.Win32Exception) { return null; }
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
