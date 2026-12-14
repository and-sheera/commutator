#if SINGBOX
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace Commutator
{
    internal sealed partial class LeakProtection
    {
        private readonly Dictionary<Tuple<IPAddress,uint>, List<ulong>> engineHosts =
            new Dictionary<Tuple<IPAddress,uint>, List<ulong>>();
        private string enginePath;

        // Only the two LocalSystem executables can use the internal DNS pipes.
        // Do not grant the engine a general physical-interface exemption.
        internal Action ProtectNativeEngine(string path, int front, int[] back)
        {
            var ids = new List<ulong>();
            IntPtr service = IntPtr.Zero, engineApp = IntPtr.Zero;
            try
            {
                Check(FwpmGetAppIdFromFileName0(proxyPath, out service));
                Check(FwpmGetAppIdFromFileName0(path, out engineApp));
                Update(() =>
                {
                    foreach (var layer in new[] { Connect, Connect6 })
                        ids.Add(Add(layer, 13, Block, Pointer(AppId, ByteBlob, engineApp)));
                    foreach (int port in back.Concat(new[] { front }))
                    {
                        ids.Add(Add(Connect, 14, Block, Address(IPAddress.Loopback),
                            Scalar(Protocol, UInt8, (uint)ProtocolType.Tcp), Scalar(RemotePort, UInt16, (uint)port)));
                        ids.Add(Add(Connect, 15, Permit, Address(IPAddress.Loopback),
                            Scalar(Protocol, UInt8, (uint)ProtocolType.Tcp), Scalar(RemotePort, UInt16, (uint)port),
                            Pointer(AppId, ByteBlob, port == front ? service : engineApp), SystemUser()));
                    }
                });
                enginePath = path;
            }
            finally
            {
                if (service != IntPtr.Zero) FwpmFreeMemory0(ref service);
                if (engineApp != IntPtr.Zero) FwpmFreeMemory0(ref engineApp);
            }
            return () =>
            {
                Update(() =>
                {
                    foreach (var grant in engineHosts.Values) Delete(grant);
                    Delete(ids);
                });
                engineHosts.Clear();
                enginePath = null;
            };
        }

        // Real destinations remain blocked for ordinary applications. Authorize
        // only the currently running image on the independently verified path.
        internal bool GrantEngineHost(IPAddress remote, uint index)
        {
            if (enginePath == null || !closedHosts.Contains(remote) || !IsCurrentAdapter(index)) return false;
            IPAddress source;
            if (!WindowsIPv4.BestRouteOnInterface(remote, index, out source).UsesAdapter(index) ||
                source == null || !SplitRoutingSession.IsUnicast(source) || source.Equals(remote)) return false;
            var key = Tuple.Create(remote, index);
            if (engineHosts.ContainsKey(key)) return true;
            bool ipv6 = remote.AddressFamily == AddressFamily.InterNetworkV6;
            var luid = Luid(index);
            var ids = new List<ulong>();
            IntPtr app = IntPtr.Zero;
            try
            {
                Check(FwpmGetAppIdFromFileName0(enginePath, out app));
                Update(() =>
                {
                    foreach (var protocol in new[] { ProtocolType.Tcp, ProtocolType.Udp })
                        ids.Add(Add(ipv6 ? Connect6 : Connect, 14, Permit, Address(remote),
                            Number(LocalInterface, luid), Scalar(Protocol, UInt8, (uint)protocol),
                            Scalar(RemotePort, UInt16, DnsPort, NotEqual),
                            Pointer(AppId, ByteBlob, app), SystemUser()));
                    var local = Address(source);
                    local.Key = LocalAddress;
                    ids.Add(Add(Packet(ipv6), 14, Permit, Address(remote), local,
                        Number(LocalInterface, luid), Scalar(InterfaceIndex, UInt32, index)));
                });
                engineHosts.Add(key, ids);
                return true;
            }
            finally { if (app != IntPtr.Zero) FwpmFreeMemory0(ref app); }
        }

        internal void RevokeEngineHosts(Func<IPAddress, uint, bool> remove)
        {
            var keys = engineHosts.Keys.Where(key => remove(key.Item1, key.Item2)).ToArray();
            if (keys.Length == 0) return;
            Update(() => { foreach (var key in keys) Delete(engineHosts[key]); });
            foreach (var key in keys) engineHosts.Remove(key);
        }
    }
}
#endif
