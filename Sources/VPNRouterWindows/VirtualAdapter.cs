#if FAKEIP
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace Commutator
{
    internal interface IVirtualDevice : IDisposable
    {
        byte[] Read();
        bool Write(byte[] frame);
    }

    internal sealed partial class SplitRoutingSession
    {
        private VirtualAdapter virtualAdapter;

        // One reader drives both directions. The device is nonblocking and
        // belongs to this policy generation, including when a connect is pending.
        internal sealed partial class VirtualAdapter
        {
            private readonly SplitRoutingSession owner;
            private readonly IVirtualDevice device;
            private readonly IVirtualConnector connector;
            private readonly HashSet<IPAddress> sources;
            private readonly Dictionary<Tuple<IPEndPoint, IPEndPoint>, VirtualFlow> flows =
                new Dictionary<Tuple<IPEndPoint, IPEndPoint>, VirtualFlow>();
            private readonly byte[] payload = new byte[65535];
            private const int MaxFlows = 1024;

            internal VirtualAdapter(SplitRoutingSession owner, IVirtualDevice device,
                IVirtualConnector connector, params IPAddress[] sources)
            {
                this.owner = owner;
                this.device = device;
                this.connector = connector;
                this.sources = new HashSet<IPAddress>(sources);
                lock (owner.gate)
                {
                    if (owner.virtualPolicy == null || owner.virtualPolicy != owner.policy || owner.virtualAdapter != null ||
                        connector == null || device == null || sources.Length == 0 ||
                        sources.Any(ip => !owner.VirtualSource(ip)))
                        throw new InvalidOperationException();
                    owner.virtualAdapter = this;
                }
            }

            private static IPEndPoint Endpoint(byte[] frame, int address, int width, int port)
            {
                var ip = new byte[width];
                Buffer.BlockCopy(frame, address, ip, 0, width);
                return new IPEndPoint(new IPAddress(ip), (frame[port] << 8) | frame[port + 1]);
            }

            internal static byte[] Frame(IPEndPoint from, IPEndPoint to, byte[] bytes, int count)
            {
                int width = from.AddressFamily == AddressFamily.InterNetwork ? 4 : 16;
                int header = width == 4 ? 20 : 40;
                if (to.AddressFamily != from.AddressFamily || count < 0 || count > bytes.Length ||
                    count > 65535 - header - 8) return null;
                var frame = new byte[header + 8 + count];
                frame[0] = (byte)(width == 4 ? 0x40 : 0x60);
                from.Address.GetAddressBytes().CopyTo(frame, header - 2 * width);
                to.Address.GetAddressBytes().CopyTo(frame, header - width);
                frame[header] = (byte)(from.Port >> 8);
                frame[header + 1] = (byte)from.Port;
                frame[header + 2] = (byte)(to.Port >> 8);
                frame[header + 3] = (byte)to.Port;
                Buffer.BlockCopy(bytes, 0, frame, header + 8, count);
                return RoutingCore.VirtualUdpHeader(frame, true) == 1 ? frame : null;
            }

            private void Outbound(byte[] frame)
            {
                int offset = RoutingCore.VirtualUdpHeader(frame, false);
                if (offset == 0) return;
                int header = offset - 8, width = header == 20 ? 4 : 16;
                var client = Endpoint(frame, header - 2 * width, width, header);
                if (!sources.Contains(client.Address)) return;
                var destination = Endpoint(frame, header - width, width, header + 2);
                var key = Tuple.Create(client, destination);
                VirtualFlow flow;
                lock (owner.gate)
                {
                    if (owner.virtualAdapter != this) return;
                    if (flows.TryGetValue(key, out flow))
                    {
                        if (flow.Send(frame, offset, frame.Length - offset) == VirtualFlow.Closed)
                            flows.Remove(key);
                        return;
                    }
                    if (flows.Count >= MaxFlows) { owner.diagnostics.VirtualLimit(false); return; }
                }
                flow = VirtualFlow.Open(owner, frame, connector, this);
                if (flow == null) return;
                lock (owner.gate)
                {
                    if (owner.virtualAdapter == this && flow.Send(frame, offset, frame.Length - offset) >= 0)
                        flows.Add(key, flow);
                    else flow.Dispose();
                }
            }

            // Only the device reader accesses this flag. A full input burst or
            // socket activity merits another fair pass before the idle delay.
            internal bool MoreWork { get; private set; }

            internal bool Poll()
            {
                MoreWork = false;
                try
                {
                    // Bound the input burst so a busy sender cannot starve replies.
                    for (int i = 0; i < 32; i++)
                    {
                        byte[] packet;
                        lock (owner.gate)
                        {
                            if (owner.virtualAdapter != this) return false;
                            packet = device.Read();
                        }
                        if (packet == null) break;
                        if (i == 31) MoreWork = true;
                        if (packet.Length >= 40 && packet[0] == 0x45 && packet[9] == 6) TcpInput(packet, 20);
                        else if (packet.Length >= 60 && packet[0] >> 4 == 6 && packet[6] == 6) TcpInput(packet, 40);
                        else Outbound(packet);
                    }
                    lock (owner.gate)
                    {
                        if (owner.virtualAdapter != this) return false;
                        PollStreams();
                        foreach (var pair in flows.ToArray())
                        {
                            IPEndPoint from, to;
                            int n = pair.Value.Receive(payload, out from, out to);
                            if (n == VirtualFlow.Closed) flows.Remove(pair.Key);
                            if (n < 0) continue;
                            var frame = Frame(from, to, payload, n);
                            // A full ring drops this datagram. Never queue a reply
                            // for delivery after a policy or adapter change.
                            MoreWork = true;
                            if (frame != null && !device.Write(frame)) owner.diagnostics.VirtualRingDrop();
                        }
                        return true;
                    }
                }
                catch
                {
                    lock (owner.gate)
                        if (owner.virtualAdapter == this)
                        {
                            owner.virtualFault = true;
                            owner.DetachVirtualAdapter();
                            owner.diagnostics.VirtualState("failed");
                        }
                    throw;
                }
            }

            internal void Stop()
            {
                foreach (var stream in streams.Values) stream.Tcp.Dispose();
                streams.Clear();
                flows.Clear();
                device.Dispose();
            }
        }
    }
}
#endif
