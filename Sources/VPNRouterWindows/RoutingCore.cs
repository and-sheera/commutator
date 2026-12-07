using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Commutator
{
    internal sealed class RoutingCore : SafeHandleZeroOrMinusOneIsInvalid
    {
        private const string Library = "commutator_routing.dll";
        private const DllImportSearchPath Search = DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32;

        private RoutingCore() : base(true) { }

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(Search)]
        private static extern RoutingCore commutator_policy_new(int directionCount, int fallback);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(Search)]
        private static extern void commutator_policy_free(IntPtr policy);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(Search)]
        private static extern void commutator_policy_add_domain(RoutingCore policy, int rank, byte[] domain, uint length);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(Search)]
        private static extern void commutator_policy_add_network(RoutingCore policy, int rank, uint family, ulong high,
            ulong low, uint prefix);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(Search)]
        private static extern int commutator_policy_match_domain(RoutingCore policy, byte[] name, uint length);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(Search)]
        private static extern int commutator_policy_match_address(RoutingCore policy, uint family, ulong high, ulong low,
            int nameRank);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(Search)]
        private static extern int commutator_policy_select(RoutingCore policy, int matched);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(Search)]
        private static extern Traffic commutator_policy_traffic(Path path, uint blockWhenDown);

        private enum Path : uint { Direct = 0, TunnelUp = 1, TunnelDown = 2 }
        internal enum Traffic : uint { Blocked = 0, Direct = 1, Tunnel = 2 }

        internal static RoutingCore Create(int count, int fallback)
        {
            return commutator_policy_new(count, fallback);
        }

        protected override bool ReleaseHandle()
        {
            commutator_policy_free(handle);
            return true;
        }

        internal void AddDomain(int rank, string suffix)
        {
            byte[] domain = Encoding.UTF8.GetBytes(suffix);
            commutator_policy_add_domain(this, rank, domain, (uint)domain.Length);
        }

        internal void AddNetwork(int rank, IPv4Network network)
        {
            commutator_policy_add_network(this, rank, 4, 0, network.Value, network.Prefix);
        }

        internal int MatchDomain(string name)
        {
            byte[] domain = Encoding.UTF8.GetBytes(name);
            return commutator_policy_match_domain(this, domain, (uint)domain.Length);
        }

        internal int MatchAddress(uint address, int nameRank)
        {
            return commutator_policy_match_address(this, 4, 0, address, nameRank);
        }

        internal int Select(int matched)
        {
            return commutator_policy_select(this, matched);
        }

        internal static Traffic Evaluate(bool direct, bool connected, bool blockWhenDown)
        {
            Path path = direct ? Path.Direct : connected ? Path.TunnelUp : Path.TunnelDown;
            return commutator_policy_traffic(path, blockWhenDown ? 1u : 0u);
        }
    }
}
