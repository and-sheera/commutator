#if FAKEIP_TEST
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace Commutator
{
    // One session owns the adapter. Reads and writes are serialized with
    // shutdown by the routing session. No system adapter is opened by the tests.
    internal sealed class VirtualWintun : IVirtualDevice
    {
        internal interface IRing : IDisposable
        {
            IntPtr Receive(out uint length);
            void Release(IntPtr packet);
            IntPtr Allocate(uint length);
            void Send(IntPtr packet);
        }

        private IRing ring;
        internal VirtualWintun(IRing ring) { this.ring = ring; }

        internal static VirtualWintun Create(string catalog, out ulong luid)
        {
            var native = new NativeRing(catalog, out luid);
            return new VirtualWintun(native);
        }

        public byte[] Read()
        {
            if (ring == null) throw new ObjectDisposedException("Wintun");
            uint length;
            var ptr = ring.Receive(out length);
            if (ptr == IntPtr.Zero) return null;
            try
            {
                if (length == 0 || length > 65535) throw new InvalidDataException();
                var packet = new byte[length];
                Marshal.Copy(ptr, packet, 0, packet.Length);
                return packet;
            }
            finally { ring.Release(ptr); }
        }

        public bool Write(byte[] frame)
        {
            if (ring == null) throw new ObjectDisposedException("Wintun");
            if (frame.Length == 0 || frame.Length > 65535) throw new InvalidDataException();
            var ptr = ring.Allocate((uint)frame.Length);
            if (ptr == IntPtr.Zero) return false;
            Marshal.Copy(frame, 0, ptr, frame.Length);
            ring.Send(ptr);
            return true;
        }

        public void Dispose()
        {
            if (ring == null) return;
            ring.Dispose();
            ring = null;
        }

        // Load only the copy beside the installed Xray engine. Resolve every
        // export before creating anything; never adopt an adapter by name.
        private sealed class NativeRing : IRing
        {
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            private static extern IntPtr LoadLibraryEx(string path, IntPtr file, uint flags);
            [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
            private static extern IntPtr GetProcAddress(IntPtr image, string name);
            [DllImport("kernel32.dll")]
            private static extern bool FreeLibrary(IntPtr image);

            [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)]
            private delegate IntPtr CreateAdapter(string name, string kind, IntPtr guid);
            private delegate void GetLuid(IntPtr adapter, out ulong luid);
            private delegate void CloseHandle(IntPtr handle);
            [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
            private delegate IntPtr WithSize(IntPtr handle, uint size);
            [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)]
            private delegate IntPtr ReceivePacket(IntPtr session, out uint size);
            private delegate void WithPacket(IntPtr session, IntPtr packet);

            private IntPtr image, adapter, session;
            private readonly CloseHandle end, close;
            private readonly ReceivePacket receive;
            private readonly WithPacket release, send;
            private readonly WithSize allocate;

            private T Export<T>(string name) where T : class
            {
                var function = GetProcAddress(image, name);
                if (function == IntPtr.Zero) throw new EntryPointNotFoundException(name);
                return (T)(object)Marshal.GetDelegateForFunctionPointer(function, typeof(T));
            }

            internal NativeRing(string catalog, out ulong luid)
            {
                string executable = XrayTunnel.InstalledExecutable(catalog);
                if (executable == null || !Path.IsPathRooted(executable)) throw new FileNotFoundException();
                var dll = Path.Combine(Path.GetDirectoryName(executable), "wintun.dll");
                const uint DllLoadDir = 0x100, System32 = 0x800;
                image = LoadLibraryEx(dll, IntPtr.Zero, DllLoadDir | System32);
                if (image == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                try
                {
                    var create = Export<CreateAdapter>("WintunCreateAdapter");
                    var identify = Export<GetLuid>("WintunGetAdapterLUID");
                    var start = Export<WithSize>("WintunStartSession");
                    end = Export<CloseHandle>("WintunEndSession");
                    close = Export<CloseHandle>("WintunCloseAdapter");
                    receive = Export<ReceivePacket>("WintunReceivePacket");
                    release = Export<WithPacket>("WintunReleaseReceivePacket");
                    allocate = Export<WithSize>("WintunAllocateSendPacket");
                    send = Export<WithPacket>("WintunSendPacket");
                    adapter = create("cmip-" + Guid.NewGuid().ToString("N").Substring(0, 12), "Commutator", IntPtr.Zero);
                    if (adapter == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                    identify(adapter, out luid);
                    if (luid == 0) throw new InvalidDataException();
                    session = start(adapter, 4 * 1024 * 1024);
                    if (session == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                }
                catch { Dispose(); throw; }
            }

            public IntPtr Receive(out uint length)
            {
                var ptr = receive(session, out length);
                if (ptr == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error != 259) throw new Win32Exception(error); // ERROR_NO_MORE_ITEMS
                }
                return ptr;
            }

            public IntPtr Allocate(uint length)
            {
                var ptr = allocate(session, length);
                if (ptr == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error != 111) throw new Win32Exception(error); // ERROR_BUFFER_OVERFLOW
                }
                return ptr;
            }

            public void Release(IntPtr packet) { release(session, packet); }
            public void Send(IntPtr packet) { send(session, packet); }

            public void Dispose()
            {
                if (session != IntPtr.Zero) { end(session); session = IntPtr.Zero; }
                if (adapter != IntPtr.Zero) { close(adapter); adapter = IntPtr.Zero; }
                if (image != IntPtr.Zero) { FreeLibrary(image); image = IntPtr.Zero; }
            }
        }
    }
}
#endif
