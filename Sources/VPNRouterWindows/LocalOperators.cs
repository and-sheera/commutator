using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;

namespace Commutator
{
    internal static class LocalOperators
    {
        public const string GroupName = "Commutator Operators";
        private const int MoreData = 234;

        public static SecurityIdentifier[] ReadMembers()
        {
            var members = new List<SecurityIdentifier>();
            UIntPtr resume = UIntPtr.Zero;
            int result;
            do
            {
                IntPtr buffer;
                int count, total;
                result = NetLocalGroupGetMembers(null, GroupName, 0, out buffer, -1, out count, out total, ref resume);
                try
                {
                    if (result != 0 && result != MoreData)
                        throw new SecurityException("Could not read the operator group.", new Win32Exception(result));
                    for (int i = 0; i < count; i++)
                        members.Add(new SecurityIdentifier(Marshal.ReadIntPtr(buffer, i * IntPtr.Size)));
                }
                finally
                {
                    if (buffer != IntPtr.Zero)
                        NetApiBufferFree(buffer);
                }
            }
            while (result == MoreData);
            return members.ToArray();
        }

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int NetLocalGroupGetMembers(string server, string group, int level, out IntPtr buffer,
            int preferredLength, out int entriesRead, out int totalEntries, ref UIntPtr resumeHandle);

        [DllImport("netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);
    }
}
