#if FAKEIP
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using Op = Commutator.RoutingCore.VirtualTcp.Operation;
using Microsoft.Win32.SafeHandles;

namespace Commutator
{
    internal sealed partial class RoutingCore
    {
        internal sealed class VirtualTcp : SafeHandleZeroOrMinusOneIsInvalid
        {
            private VirtualTcp() : base(true) { }

            [DllImport(Library, CallingConvention = CallingConvention.Cdecl, EntryPoint = "commutator_tcp_accept")]
            [DefaultDllImportSearchPaths(Search)]
            private static extern VirtualTcp Accept(byte[] frame, uint length, ulong seed);

            internal static VirtualTcp Open(byte[] frame)
            {
                return Accept(frame, (uint)frame.Length, BitConverter.ToUInt64(Guid.NewGuid().ToByteArray(), 0));
            }

            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            [DefaultDllImportSearchPaths(Search)]
            private static extern int commutator_tcp_io(VirtualTcp stream, Operation op, [In, Out] byte[] bytes, uint length);

            [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
            [DefaultDllImportSearchPaths(Search)]
            private static extern void commutator_tcp_free(IntPtr stream);

            protected override bool ReleaseHandle()
            {
                commutator_tcp_free(handle);
                return true;
            }

            internal enum Operation : uint { Poll, Frame, Peek, Consume, Window, Send, Close, ClientFinished }

            internal int Run(Operation op, byte[] buffer = null, int size = -1)
            {
                int length = buffer == null ? 0 : buffer.Length;
                if (size > length) throw new ArgumentOutOfRangeException();
                return commutator_tcp_io(this, op, buffer, (uint)(size < 0 ? length : size));
            }
        }
    }

    internal sealed partial class SplitRoutingSession
    {
        internal sealed partial class VirtualAdapter
        {
            private sealed class Connection
            {
                internal RoutingCore.VirtualTcp Tcp;
                internal VirtualFlow Flow;
                internal bool ClientFinished, ServerFinished, Failed;
            }

            private readonly Dictionary<Tuple<IPEndPoint, IPEndPoint>, Connection> streams =
                new Dictionary<Tuple<IPEndPoint, IPEndPoint>, Connection>();
            private int connecting;

            private void TcpInput(byte[] packet, int header)
            {
                if (packet.Length < header + 20) return;
                int width = header == 20 ? 4 : 16;
                var client = Endpoint(packet, header - 2 * width, width, header);
                if (!sources.Contains(client.Address)) return;
                var key = Tuple.Create(client, Endpoint(packet, header - width, width, header + 2));
                lock (owner.gate)
                {
                    if (owner.virtualAdapter != this) return;
                    Connection connection;
                    if (streams.TryGetValue(key, out connection))
                    {
                        if (connection.Flow != null && connection.Tcp.Run(Op.Poll, packet) != 1)
                            connection.Failed = true;
                        return;
                    }
                    if (streams.Count >= 256 || connecting >= 16)
                    {
                        if ((packet[header + 13] & 2) != 0) owner.diagnostics.VirtualLimit(true);
                        return;
                    }
                    if (owner.VirtualDestination(packet) == null) return;
                    var tcp = RoutingCore.VirtualTcp.Open(packet);
                    if (tcp.IsInvalid) { tcp.Dispose(); return; }
                    connection = new Connection { Tcp = tcp };
                    streams.Add(key, connection);
                    // No SYN-ACK until the actual connection is authorized and open.
                    // A slow connect must not hold up the device reader or DNS.
                    connecting++;
                    if (!ThreadPool.QueueUserWorkItem(_ => OpenStream(connection, packet)))
                    {
                        connecting--;
                        connection.Failed = true;
                    }
                }
            }

            private void OpenStream(Connection connection, byte[] packet)
            {
                VirtualFlow flow = null;
                try { flow = VirtualFlow.Open(owner, packet, connector, this); }
                catch (Exception) { /* Refuse the stream. Revocation failures also invalidate the policy. */ }
                lock (owner.gate)
                {
                    connecting--;
                    // DetachVirtualAdapter closes even pending sockets under this same lock.
                    if (owner.virtualAdapter != this) return;
                    connection.Flow = flow;
                    connection.Failed = flow == null;
                }
            }

            private void PollStreams()
            {
                foreach (var pair in streams.ToArray())
                {
                    var connection = pair.Value;
                    if (!connection.Failed && (connection.Flow == null || Forward(connection))) continue;
                    streams.Remove(pair.Key);
                    connection.Tcp.Dispose();
                    if (connection.Flow != null) connection.Flow.Dispose();
                }
            }

            private bool Forward(Connection connection)
            {
                var tcp = connection.Tcp;
                var flow = connection.Flow;
                if (!flow.Confirmed || tcp.Run(Op.Poll) != 1) return false;
                int pending = tcp.Run(Op.Peek, payload);
                if (pending < 0) return false;
                if (pending > 0)
                {
                    int sent = flow.Send(payload, 0, pending);
                    if (sent > 0) MoreWork = true;
                    if (sent == VirtualFlow.Closed || (sent > 0 && tcp.Run(Op.Consume, payload, sent) != sent))
                        return false;
                }
                int finished = tcp.Run(Op.ClientFinished);
                if (finished < 0) return false;
                if (!connection.ClientFinished && finished == 1)
                {
                    if (!flow.FinishSending()) return false;
                    connection.ClientFinished = true;
                }
                int window = tcp.Run(Op.Window);
                if (window < 0) return false;
                if (window > 0 && !connection.ServerFinished)
                {
                    IPEndPoint from, to;
                    int count = flow.Receive(payload, out from, out to, window);
                    if (count == VirtualFlow.Closed) return false;
                    if (count == 0)
                    {
                        if (tcp.Run(Op.Close) != 0) return false;
                        connection.ServerFinished = true;
                    }
                    if (count > 0 && tcp.Run(Op.Send, payload, count) != count) return false;
                }
                if (tcp.Run(Op.Poll) != 1) return false;
                for (int i = 0; i < 16; i++)
                {
                    int size = tcp.Run(Op.Frame, payload);
                    if (size <= 0) return size == 0;
                    var frame = new byte[size];
                    Buffer.BlockCopy(payload, 0, frame, 0, size);
                    // If the ring is full the stack will retransmit unacknowledged bytes.
                    if (!device.Write(frame)) break;
                    MoreWork = true;
                }
                return true;
            }
        }
    }
}
#endif
