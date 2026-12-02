using System.IO;
using System.Threading;

namespace Commutator
{
    internal static class AtomicFile
    {
        public static void Commit(string temporary, string destination, bool replacing)
        {
            const int sharingViolation = 32, lockViolation = 33, unableToRemoveReplaced = 1175;
            for (int attempt = 0; ; attempt++)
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
                    if (attempt == 2 || (code != sharingViolation && code != lockViolation && code != unableToRemoveReplaced))
                        throw;
                    Thread.Sleep(50);
                }
            }
        }
    }
}
