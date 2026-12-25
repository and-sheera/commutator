using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace Commutator
{
    internal static class UnifiedTun
    {
        // More specific than the bound /1s, less specific than infrastructure.
        internal static readonly string[] Capture = {
            "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"
        };

        // Verify the four actual route rows, not just one public destination
        // which may legitimately have a tunnel or DNS exception.
        internal static bool Captures(IEnumerable<IPv4Route> rows, uint index)
        {
            if (index == 0) return false;
            var found = new HashSet<uint>();
            foreach (var route in rows)
            {
                if (route.Mask != 0xc0) continue;
                if (route.InterfaceIndex != index) return false;
                found.Add(route.Destination);
            }
            return found.SetEquals(new uint[] { 0, 64, 128, 192 });
        }

        internal static bool ResolverPath(RouteSelection route, uint index, bool gateway)
        {
            return index != 0 && route.UsesAdapter(index, gateway ? 2 : 32);
        }

    }

}
