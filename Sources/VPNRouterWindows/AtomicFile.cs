using System;
using System.Diagnostics;
using System.IO;
using System.Threading;

namespace Commutator
{
    internal static class AtomicFile
    {
        // An antivirus filter driver scans a file shortly after it is written or renamed, and ReplaceFile
        // fails with 1175 (sometimes 32) while the scan holds it; no user-mode process shows as the holder.
        // On the development machine (Kaspersky Endpoint Security) 3-6% of back-to-back replacements in
        // %TEMP% failed and recovered within 50 ms when idle, but more than 100 ms during the test run.
        // One second leaves a wide margin and still fits the 3-second pipe deadline when a request saves
        // a profile and the directions.
        private static readonly TimeSpan Patience = TimeSpan.FromSeconds(1);

        public static void Commit(string temporary, string destination, bool replacing)
        {
            Commit(temporary, destination, replacing, Patience);
        }

        public static void Commit(string temporary, string destination, bool replacing, TimeSpan patience)
        {
            const int sharingViolation = 32, lockViolation = 33, unableToRemoveReplaced = 1175;
            var elapsed = Stopwatch.StartNew();
            for (int delay = 10; ; delay = Math.Min(delay * 2, 200))
            {
                try
                {
                    if (replacing)
                        File.Replace(temporary, destination, null);
                    else
                        File.Move(temporary, destination);
                    return;
                }
                catch (IOException error)
                {
                    int code = error.HResult & 0xFFFF;
                    // These failures leave both paths intact, so the atomic operation can be retried.
                    if (code != sharingViolation && code != lockViolation && code != unableToRemoveReplaced)
                        throw;
                    long left = (long)patience.TotalMilliseconds - elapsed.ElapsedMilliseconds;
                    if (left <= 0)
                        throw;
                    Thread.Sleep((int)Math.Min(delay, left));
                }
            }
        }
    }
}
