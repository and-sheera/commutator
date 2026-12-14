using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Commutator
{
    internal sealed partial class RoutingCore : SafeHandleZeroOrMinusOneIsInvalid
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
        private static extern IntPtr commutator_call(byte[] operation, byte[] input);

        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(Search)]
        private static extern void commutator_string_free(IntPtr value);

        // Settings, rules, route transfer, network layout and versions live in the shared core, so
        // Windows and macOS read and check them the same way.
        internal static object Call(string operation, object input)
        {
            var json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
            IntPtr reply = commutator_call(Terminated(operation), Terminated(input == null ? "" : json.Serialize(input)));
            return ReadResult(reply, json);
        }

        private static object ReadResult(IntPtr reply, JavaScriptSerializer json)
        {
            if (reply == IntPtr.Zero)
                throw new InvalidDataException();
            string text;
            try
            {
                int length = 0;
                while (Marshal.ReadByte(reply, length) != 0)
                    length++;
                var bytes = new byte[length];
                Marshal.Copy(reply, bytes, 0, length);
                text = Encoding.UTF8.GetString(bytes);
            }
            finally { commutator_string_free(reply); }
            var result = json.DeserializeObject(text) as Dictionary<string, object>;
            object value;
            if (result == null)
                throw new InvalidDataException();
            if (result.TryGetValue("error", out value))
                throw new OpenVpnSessionException(value as string ?? "Ядро Коммутатора не смогло выполнить действие.");
            if (!result.TryGetValue("ok", out value))
                throw new InvalidDataException();
            return value;
        }

#if FAKEIP
        [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(Search)]
        private static extern uint commutator_virtual_udp([In, Out] byte[] frame, uint length, uint seal);

        internal static int VirtualUdpHeader(byte[] frame, bool seal)
        {
            return (int)commutator_virtual_udp(frame, (uint)frame.Length, seal ? 1u : 0u);
        }

        internal sealed class VirtualTable : SafeHandleZeroOrMinusOneIsInvalid
        {
            private VirtualTable() : base(true) { }

            [DllImport(Library, CallingConvention = CallingConvention.Cdecl, EntryPoint = "commutator_virtual_table")]
            [DefaultDllImportSearchPaths(Search)]
            private static extern VirtualTable Restore(IntPtr empty, byte[] input, uint length, out IntPtr reply);

            [DllImport(Library, CallingConvention = CallingConvention.Cdecl, EntryPoint = "commutator_virtual_table")]
            [DefaultDllImportSearchPaths(Search)]
            private static extern VirtualTable Prepare(VirtualTable previous, byte[] input, uint length, out IntPtr reply);

            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            [DefaultDllImportSearchPaths(Search)]
            private static extern IntPtr commutator_virtual_packet(VirtualTable table, byte[] packet, uint length, ulong now);

            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            [DefaultDllImportSearchPaths(Search)]
            private static extern void commutator_virtual_free(IntPtr table);

            protected override bool ReleaseHandle()
            {
                commutator_virtual_free(handle);
                return true;
            }

            internal static VirtualTable Candidate(VirtualTable previous, object input, out Dictionary<string, object> result)
            {
                var json = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
                var bytes = Encoding.UTF8.GetBytes(json.Serialize(input));
                IntPtr reply;
                var next = previous == null ? Restore(IntPtr.Zero, bytes, (uint)bytes.Length, out reply)
                    : Prepare(previous, bytes, (uint)bytes.Length, out reply);
                result = null;
                if (next.IsInvalid) { next.Dispose(); return null; }
                try
                {
                    result = (Dictionary<string, object>)ReadResult(reply, json);
                    return next;
                }
                catch { next.Dispose(); throw; }
            }

            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            [DefaultDllImportSearchPaths(Search)]
            private static extern IntPtr commutator_virtual_alias(VirtualTable table, byte[] input, uint length, ulong now);

            internal Dictionary<string, object> LookupAlias(System.Net.IPAddress address, ulong now)
            {
                var bytes = address.GetAddressBytes();
                var reply = commutator_virtual_alias(this, bytes, (uint)bytes.Length, now);
                return reply == IntPtr.Zero ? null :
                    (Dictionary<string, object>)ReadResult(reply, new JavaScriptSerializer());
            }

            internal Dictionary<string, object> Lookup(byte[] packet, ulong now)
            {
                var reply = commutator_virtual_packet(this, packet, (uint)packet.Length, now);
                return reply == IntPtr.Zero ? null :
                    (Dictionary<string, object>)ReadResult(reply, new JavaScriptSerializer());
            }
        }
#endif

        internal sealed class SiteRule
        {
            public readonly string Host;
            public readonly bool IsAddress, Exists;

            private SiteRule(object reply)
            {
                var rule = (Dictionary<string, object>)reply;
                Host = (string)rule["host"];
                IsAddress = (string)rule["kind"] == "ip";
                Exists = rule["existing"] != null;
            }

            public static SiteRule ForCheck(string text)
            {
                return new SiteRule(Call("check_site", new { text }));
            }

            public static SiteRule ForDirection(string host, string text)
            {
                return new SiteRule(Call("site_rule", new { host, text }));
            }
        }

        internal static bool IsNewer(string candidate, string installed)
        {
            return (bool)Call("version_newer", new { candidate = candidate, installed = installed });
        }

        private static byte[] Terminated(string value)
        {
            var bytes = Encoding.UTF8.GetBytes(value);
            Array.Resize(ref bytes, bytes.Length + 1);
            return bytes;
        }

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

        internal void AddNetwork(int rank, IPPrefix network)
        {
            ulong high, low;
            uint family = Split(network.Address, out high, out low);
            commutator_policy_add_network(this, rank, family, high, low, network.Prefix);
        }

        internal int MatchAddress(uint address, int nameRank)
        {
            return commutator_policy_match_address(this, 4, 0, address, nameRank);
        }

        internal int MatchAddress(System.Net.IPAddress address, int nameRank)
        {
            ulong high, low;
            uint family = Split(address, out high, out low);
            return commutator_policy_match_address(this, family, high, low, nameRank);
        }

        // The FFI takes an address as its family and 128 bits, IPv4 in the low 32.
        private static uint Split(System.Net.IPAddress address, out ulong high, out ulong low)
        {
            var bytes = address.GetAddressBytes();
            high = low = 0;
            for (int i = 0; i < bytes.Length; i++)
            {
                if (bytes.Length == 16 && i < 8)
                    high = (high << 8) | bytes[i];
                else
                    low = (low << 8) | bytes[i];
            }
            return bytes.Length == 16 ? 6u : 4u;
        }

        internal int Select(int matched)
        {
            return commutator_policy_select(this, matched);
        }
    }
}
