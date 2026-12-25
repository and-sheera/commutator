using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace Commutator
{
    internal sealed partial class LeakProtection
    {
        private string enginePath;

        // Only the two LocalSystem executables can use the internal DNS pipes.
        // Do not grant the engine a general physical-interface exemption.
        internal Action ProtectNativeEngine(string path, int front, int[] back, int monitor = 0)
        {
            var ids = new List<ulong>();
            IntPtr service = IntPtr.Zero, engineApp = IntPtr.Zero;
            try
            {
                Check(FwpmGetAppIdFromFileName0(proxyPath, out service));
                Check(FwpmGetAppIdFromFileName0(path, out engineApp));
                Update(() =>
                {
                    // IPv4 CIDR grants outrank this deny, but not host blocks,
                    // the DNS guard or loopback isolation.
                    ids.Add(Add(Connect, 1, Block, Pointer(AppId, ByteBlob, engineApp)));
                    ids.Add(Add(Connect, 13, Block, Address(new IPPrefix(IPAddress.Loopback, 8)),
                        Pointer(AppId, ByteBlob, engineApp)));
                    ids.Add(Add(Connect6, 13, Block, Pointer(AppId, ByteBlob, engineApp)));
                    // The built-in DNS listener binds UDP too. Only the service
                    // may allocate addresses, via the guarded TCP path below.
                    ids.Add(Add(Connect, 14, Block, Address(IPAddress.Loopback),
                        Scalar(Protocol, UInt8, (uint)ProtocolType.Udp), Scalar(RemotePort, UInt16, (uint)front)));
                    foreach (int port in back.Concat(monitor == 0 ? new[] { front } : new[] { front, monitor }))
                    {
                        ids.Add(Add(Connect, 14, Block, Address(IPAddress.Loopback),
                            Scalar(Protocol, UInt8, (uint)ProtocolType.Tcp), Scalar(RemotePort, UInt16, (uint)port)));
                        ids.Add(Add(Connect, 15, Permit, Address(IPAddress.Loopback),
                            Scalar(Protocol, UInt8, (uint)ProtocolType.Tcp), Scalar(RemotePort, UInt16, (uint)port),
                            Pointer(AppId, ByteBlob, port == front || port == monitor ? service : engineApp), SystemUser()));
                    }
                });
                enginePath = path;
            }
            finally
            {
                if (service != IntPtr.Zero) FwpmFreeMemory0(ref service);
                if (engineApp != IntPtr.Zero) FwpmFreeMemory0(ref engineApp);
            }
            return () => Update(() => Delete(ids));
        }
    }
}
