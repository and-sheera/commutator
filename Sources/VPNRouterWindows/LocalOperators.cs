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

        public static bool? IsMember(SecurityIdentifier user)
        {
            try { return IsMember(user, ReadMembers(), IsIndirectMember); }
            catch (IdentityNotMappedException) { return false; }
            catch (SecurityException) { return null; }
            catch (SystemException error)
            {
                // SID translation reports an unreachable domain as SystemException.
                if (error.GetType() != typeof(SystemException)) throw;
                return null;
            }
        }

        internal static bool? IsMember(SecurityIdentifier user, SecurityIdentifier[] members,
            Func<SecurityIdentifier, bool?> indirect)
        {
            if (Array.IndexOf(members, user) >= 0) return true;
            return members.Length == 0 ? false : indirect(user);
        }

        // A service restart has no client token for WindowsPrincipal.IsInRole.
        // A temporary lookup failure must neither authorize VPN nor release its guard.
        private static bool? IsIndirectMember(SecurityIdentifier user)
        {
            const int includeIndirect = 1, userNotFound = 2221;
            var account = (NTAccount)user.Translate(typeof(NTAccount));
            IntPtr buffer;
            int count, total;
            int result = NetUserGetLocalGroups(null, account.Value, 0, includeIndirect, out buffer, -1, out count, out total);
            try
            {
                if (result == userNotFound) return false;
                if (result != 0) return null;
                for (int i = 0; i < count; i++)
                {
                    string group = Marshal.PtrToStringUni(Marshal.ReadIntPtr(buffer, i * IntPtr.Size));
                    if (String.Equals(group, GroupName, StringComparison.OrdinalIgnoreCase))
                        return user.Equals(account.Translate(typeof(SecurityIdentifier)));
                }
                return false;
            }
            finally
            {
                if (buffer != IntPtr.Zero) NetApiBufferFree(buffer);
            }
        }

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
        private static extern int NetUserGetLocalGroups(string server, string account, int level, int flags,
            out IntPtr buffer, int preferredLength, out int entriesRead, out int totalEntries);

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int NetLocalGroupGetMembers(string server, string group, int level, out IntPtr buffer,
            int preferredLength, out int entriesRead, out int totalEntries, ref UIntPtr resumeHandle);

        [DllImport("netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);
    }
}
