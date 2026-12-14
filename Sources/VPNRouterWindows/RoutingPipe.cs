using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace Commutator
{
    internal static class RoutingPipe
    {
        public const string Name = "Commutator.Windows.Routing.v1";
        private const string AccessDenied = "access.denied";
        private const int PipeClosing = unchecked((int)0x800700E8); // HRESULT_FROM_WIN32(ERROR_NO_DATA)
        internal const int MaxFrame = OpenVpnProfile.MaxBytes + 32768;
        internal const PipeAccessRights ClientRights = PipeAccessRights.Read | PipeAccessRights.WriteData |
            PipeAccessRights.Synchronize;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        public static NamedPipeServerStream Create(string name, SecurityIdentifier operators, SecurityIdentifier[] members)
        {
            var security = new PipeSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            // Write is intentionally limited to WriteData. FILE_APPEND_DATA also grants pipe-instance creation.
            security.AddAccessRule(new PipeAccessRule(operators, ClientRights, AccessControlType.Allow));
            // Members added during setup already have their account SID in their existing logon token.
            foreach (var member in members)
                security.AddAccessRule(new PipeAccessRule(member, ClientRights, AccessControlType.Allow));
            return new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous, 4096, 4096, security);
        }

        public static async Task ListenAsync(NamedPipeServerStream pipe, Func<SecurityIdentifier[]> readMembers,
            RoutingController controller, CancellationToken stop)
        {
            using (pipe)
            {
                while (!stop.IsCancellationRequested)
                {
                    try { await pipe.WaitForConnectionAsync(stop); }
                    catch (OperationCanceledException) { return; }
                    catch (IOException error)
                    {
                        // A client closed between Create and the first accept. The managed
                        // stream never connected, so reset the same secured instance natively.
                        if (error.HResult != PipeClosing || !DisconnectNamedPipe(pipe.SafePipeHandle))
                            throw;
                        continue;
                    }
                    using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
                    {
                        deadline.CancelAfter(3000);
                        try { await ServeAsync(pipe, readMembers, controller, deadline.Token); }
                        catch (OperationCanceledException) { }
                        catch (IOException) { }
                        catch (InvalidDataException) { }
                        catch (UnauthorizedAccessException) { }
                        catch (SecurityException) { }
                    }
                    pipe.Disconnect();
                }
            }
        }

        private static async Task ServeAsync(NamedPipeServerStream pipe, Func<SecurityIdentifier[]> readMembers,
            RoutingController controller, CancellationToken deadline)
        {
            string[] request = await ReadAsync(pipe, deadline);
            if (request == null)
                return;
            // Read current membership as the service. An old logon token or pipe ACL can outlive a revocation.
            var members = readMembers();
            SecurityIdentifier caller = null;
            pipe.RunAsClient(() =>
            {
                using (var client = WindowsIdentity.GetCurrent(true))
                {
                    var user = client == null ? null : client.User;
                    if (user == null)
                        return;
                    var principal = new WindowsPrincipal(client);
                    if (Array.Exists(members, member => member.Equals(user) || principal.IsInRole(member)))
                        caller = user;
                }
            });
            deadline.ThrowIfCancellationRequested();

            string[] reply;
            try { reply = caller != null ? controller.Dispatch(request, caller) : new[] { AccessDenied }; }
            catch (OpenVpnSessionException error) { reply = new[] { "error", error.Message }; }
            catch (Exception error) { reply = new[] { "error", OpenVpnSession.FailureMessage(error) }; }
            await WriteAsync(pipe, reply, deadline);
            // Wait for the client to close its end before Disconnect can discard unread reply bytes.
            await ReadSomeAsync(pipe, new byte[1], 0, deadline);
        }

        public static Task<string[]> SendAsync(string name, Func<SafePipeHandle, bool> verifyServer, params string[] request)
        {
            return Task.Run(async () =>
            {
                using (var pipe = new NamedPipeClientStream(".", name, ClientRights, PipeOptions.Asynchronous,
                    TokenImpersonationLevel.Identification, HandleInheritability.None))
                {
                    pipe.Connect(1500);
                    if (!verifyServer(pipe.SafePipeHandle))
                        throw new OpenVpnSessionException("Не удалось подтвердить, что канал принадлежит службе Коммутатора.");
                    using (var deadline = new CancellationTokenSource(4000))
                    {
                        await WriteAsync(pipe, request, deadline.Token);
                        var reply = await ReadAsync(pipe, deadline.Token);
                        if (reply == null)
                            throw new EndOfStreamException();
                        if (reply.Length == 1 && reply[0] == AccessDenied)
                            throw new UnauthorizedAccessException();
                        if (reply.Length == 2 && reply[0] == "error")
                            throw new OpenVpnSessionException(reply[1]);
                        return reply;
                    }
                }
            });
        }

        private static async Task<string[]> ReadAsync(PipeStream pipe, CancellationToken stop)
        {
            var header = new byte[sizeof(int)];
            if (!await ReadAllAsync(pipe, header, stop))
                return null;
            int length = BitConverter.ToInt32(header, 0);
            if (length <= 0 || length > MaxFrame)
                throw new InvalidDataException();
            var payload = new byte[length];
            if (!await ReadAllAsync(pipe, payload, stop))
                throw new EndOfStreamException();
            try { return Utf8.GetString(payload).Split('\0'); }
            catch (DecoderFallbackException) { throw new InvalidDataException(); }
        }

        private static async Task WriteAsync(PipeStream pipe, string[] fields, CancellationToken stop)
        {
            byte[] payload = Utf8.GetBytes(string.Join("\0", fields));
            if (payload.Length == 0 || payload.Length > MaxFrame)
                throw new InvalidDataException();
            var frame = new byte[sizeof(int) + payload.Length];
            Buffer.BlockCopy(BitConverter.GetBytes(payload.Length), 0, frame, 0, sizeof(int));
            Buffer.BlockCopy(payload, 0, frame, sizeof(int), payload.Length);
            var pending = pipe.WriteAsync(frame, 0, frame.Length);
            using (stop.Register(() => CancelIoEx(pipe.SafePipeHandle, IntPtr.Zero)))
                await pending;
        }

        private static async Task<bool> ReadAllAsync(PipeStream pipe, byte[] buffer, CancellationToken stop)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int count = await ReadSomeAsync(pipe, buffer, offset, stop);
                if (count == 0)
                    return false;
                offset += count;
            }
            return true;
        }

        private static async Task<int> ReadSomeAsync(PipeStream pipe, byte[] buffer, int offset, CancellationToken stop)
        {
            var pending = pipe.ReadAsync(buffer, offset, buffer.Length - offset);
            using (stop.Register(() => CancelIoEx(pipe.SafePipeHandle, IntPtr.Zero)))
                return await pending;
        }

        [DllImport("kernel32.dll")]
        private static extern bool DisconnectNamedPipe(SafePipeHandle handle);

        [DllImport("kernel32.dll")]
        private static extern bool CancelIoEx(SafePipeHandle handle, IntPtr overlapped);
    }
}
