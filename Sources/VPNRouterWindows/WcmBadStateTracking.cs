using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Commutator
{
    // Windows Connection Manager can reset Wi-Fi while the guard blocks the connectivity check.
    // The workaround follows the guard, including restart, sleep and temporary tunnel failures.
    internal static class WcmBadStateTracking
    {
        internal enum Field { Ownership, Tracking }
        internal enum Value { Missing, Expected, Other }

        internal interface ITransaction
        {
            Value Read(Field field);
            void Put(Field field);
            void Remove(Field field);
            void Commit();
        }

        internal static void SetGuard(GuardMode mode, Action<GuardMode> protect, Action<bool> update,
            Action<string> warning)
        {
            // A failed WFP operation must propagate. An optional WCM change cannot undo a
            // successful WFP transaction or make the controller think it failed.
            protect(mode);
            string message = null;
            try { update(mode != GuardMode.Off); }
            catch (Exception error)
            {
                message = (mode == GuardMode.Off ? "Не удалось восстановить" : "Не удалось применить") +
                    " параметр Windows EnableBadStateTracking · " + RoutingJournal.Error(error);
            }
            warning(message);
        }

        internal static void Update(bool active)
        {
            // An installation that never changed WCM can be removed even if KTM is unavailable.
            // If a marker exists, read it again inside the transaction before changing anything.
            if (!active && !RegistryTransaction.HasMarker()) return;
            using (var transaction = new RegistryTransaction())
                Update(transaction, active);
        }

        internal static void Update(ITransaction transaction, bool active)
        {
            var marker = transaction.Read(Field.Ownership);
            if (marker == Value.Other) throw new InvalidDataException();
            if (marker == Value.Missing)
            {
                // Never adopt an existing zero, even when it has exactly our type and value.
                if (!active || transaction.Read(Field.Tracking) != Value.Missing) return;
                transaction.Put(Field.Ownership);
                transaction.Put(Field.Tracking);
            }
            else
            {
                // An administrator may have removed, changed or retyped the value.
                if (transaction.Read(Field.Tracking) == Value.Expected)
                {
                    if (active) return;
                    transaction.Remove(Field.Tracking);
                }
                transaction.Remove(Field.Ownership);
            }
            transaction.Commit();
        }

        // The marker is persistent under our protected service key, outside the volatile Boot key.
        // Commit both hives together. A conflicting writer or an interrupted operation must not
        // leave an unowned zero or a stale marker that could later claim someone else's zero.
        private sealed class RegistryTransaction : ITransaction, IDisposable
        {
            private readonly SafeFileHandle transaction;
            private const int NotFound = 2, MoreData = 234;

            [DllImport("ktmw32.dll", SetLastError = true)]
            private static extern SafeFileHandle CreateTransaction(IntPtr attributes, IntPtr uow,
                uint options, uint isolation, uint flags, uint timeout, IntPtr description);
            [DllImport("ktmw32.dll", SetLastError = true)]
            private static extern bool CommitTransaction(SafeFileHandle transaction);
            [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
            private static extern int RegOpenKeyEx(IntPtr root, string path, uint options, uint access,
                out SafeRegistryHandle key);
            [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
            private static extern int RegOpenKeyTransacted(IntPtr root, string path, uint options, uint access,
                out SafeRegistryHandle key, SafeFileHandle transaction, IntPtr reserved);
            [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
            private static extern int RegQueryValueEx(SafeRegistryHandle key, string name, IntPtr reserved,
                out uint type, out int data, ref uint size);
            [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
            private static extern int RegSetValueEx(SafeRegistryHandle key, string name, uint reserved,
                uint type, ref int data, uint size);
            [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
            private static extern int RegDeleteValue(SafeRegistryHandle key, string name);

            internal RegistryTransaction()
            {
                transaction = CreateTransaction(IntPtr.Zero, IntPtr.Zero, 0, 0, 0, 5000, IntPtr.Zero);
                if (transaction.IsInvalid) throw new Win32Exception();
            }

            private static SafeRegistryHandle Open(Field field, SafeFileHandle transaction, bool write)
            {
                const uint query = 1, set = 2, view64 = 0x100;
                var machine = new IntPtr(unchecked((int)0x80000002));
                string path = field == Field.Ownership ? SystemNetwork.ServiceKey : @"SOFTWARE\Microsoft\WcmSvc";
                SafeRegistryHandle key;
                int result = transaction == null ? RegOpenKeyEx(machine, path, 0, view64 | query, out key) :
                    RegOpenKeyTransacted(machine, path, 0, view64 | query | (write ? set : 0),
                        out key, transaction, IntPtr.Zero);
                if (result == NotFound && !write) return null;
                if (result != 0) throw new Win32Exception(result);
                return key;
            }

            private static string Name(Field field)
            {
                return field == Field.Ownership ? "OwnsWcmBadStateTracking" : "EnableBadStateTracking";
            }

            internal static bool HasMarker()
            {
                using (var key = Open(Field.Ownership, null, false))
                    return Read(key, Field.Ownership) != Value.Missing;
            }

            private static Value Read(SafeRegistryHandle key, Field field)
            {
                if (key == null) return Value.Missing;
                // RegistryKey.GetValue can return the default on errors, and does not
                // distinguish malformed DWORD sizes. Only a missing value permits creation.
                uint type, size = sizeof(int);
                int data;
                int result = RegQueryValueEx(key, Name(field), IntPtr.Zero, out type, out data, ref size);
                if (result == NotFound) return Value.Missing;
                if (result == MoreData) return Value.Other;
                if (result != 0) throw new Win32Exception(result);
                return type == (uint)RegistryValueKind.DWord && size == sizeof(int) &&
                    data == (field == Field.Ownership ? 1 : 0) ? Value.Expected : Value.Other;
            }

            public Value Read(Field field)
            {
                using (var key = Open(field, transaction, false)) return Read(key, field);
            }

            public void Put(Field field)
            {
                using (var key = Open(field, transaction, true))
                {
                    if (Read(key, field) != Value.Missing) throw new IOException();
                    int data = field == Field.Ownership ? 1 : 0;
                    int result = RegSetValueEx(key, Name(field), 0, (uint)RegistryValueKind.DWord, ref data, sizeof(int));
                    if (result != 0) throw new Win32Exception(result);
                }
            }

            public void Remove(Field field)
            {
                using (var key = Open(field, transaction, true))
                {
                    if (Read(key, field) != Value.Expected) throw new IOException();
                    // RegistryKey.DeleteValue on .NET Framework silently ignores some failures.
                    int result = RegDeleteValue(key, Name(field));
                    if (result != 0) throw new Win32Exception(result);
                }
            }

            public void Commit()
            {
                if (!CommitTransaction(transaction)) throw new Win32Exception();
            }

            public void Dispose() { transaction.Dispose(); }
        }
    }
}
