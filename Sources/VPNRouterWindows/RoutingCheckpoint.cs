using System;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Commutator
{
    // The service key can be read by other accounts. Protect the entire value
    // as LocalSystem, scoped to this boot and the operator who enabled routing.
    internal sealed class RoutingCheckpoint
    {
        private readonly Func<byte[]> read;
        private readonly Action<byte[]> write;

        public RoutingCheckpoint(Func<byte[]> read, Action<byte[]> write)
        {
            this.read = read;
            this.write = write;
        }

        public RoutingMemory Open(string boot, string owner, bool resume)
        {
            var scope = Encoding.UTF8.GetBytes("Commutator.Routing.v1/" + boot + "/" + owner);
            var memory = new RoutingMemory(current => Save(current, scope));
            try
            {
                var data = resume ? read() : null;
#if FAKEIP
                if (resume && data == null) throw new InvalidDataException();
#endif
                if (data != null)
                {
                    using (var stream = new MemoryStream(ProtectedData.Unprotect(data, scope, DataProtectionScope.CurrentUser)))
                    using (var reader = new BinaryReader(stream))
                    {
#if FAKEIP
#if SINGBOX
                        if (reader.ReadInt32() != -2) throw new InvalidDataException();
#else
                        if (reader.ReadInt32() != -1) throw new InvalidDataException();
#endif
                        memory.Virtual4 = reader.ReadString();
                        memory.Virtual6 = reader.ReadString();
#endif
                        int profiles = reader.ReadInt32();
                        if (profiles < 0) throw new InvalidDataException();
                        for (int i = 0; i < profiles; i++)
                            memory.Rules.Add(reader.ReadString(), DirectionRules.Parse(reader.ReadString()));
                        while (stream.Position < stream.Length)
                            memory.Sites.Add(IPAddress.Parse(reader.ReadString()), DnsAddressBinding.Read(reader));
                    }
                }
                if (data == null) memory.Save();
                return memory;
            }
            catch (Exception)
            {
                // Never pass a decoder exception containing a site to the log.
                throw new OpenVpnSessionException("Не удалось восстановить правила и адреса сайтов. Выключите VPN и включите его снова.");
            }
        }

        private void Save(RoutingMemory memory, byte[] scope)
        {
            try
            {
                using (var stream = new MemoryStream())
                using (var writer = new BinaryWriter(stream))
                {
#if FAKEIP
                    // A production reader must reject the experimental snapshot as a whole.
#if SINGBOX
                    writer.Write(-2);
#else
                    writer.Write(-1);
#endif
                    writer.Write(memory.Virtual4);
                    writer.Write(memory.Virtual6);
#endif
                    writer.Write(memory.Rules.Count);
                    foreach (var pair in memory.Rules)
                    {
                        writer.Write(pair.Key);
                        writer.Write(pair.Value.ToString());
                    }
                    foreach (var pair in memory.Sites)
                    {
                        writer.Write(pair.Key.ToString());
                        pair.Value.Write(writer);
                    }
                    write(ProtectedData.Protect(stream.ToArray(), scope, DataProtectionScope.CurrentUser));
                }
            }
            catch (Exception)
            {
                throw new OpenVpnSessionException("Не удалось сохранить правила и адреса сайтов в памяти Windows.");
            }
        }

        public void Clear()
        {
            try { write(null); }
            catch (Exception) { throw new OpenVpnSessionException("Не удалось очистить адреса сайтов в памяти Windows."); }
        }
    }
}
