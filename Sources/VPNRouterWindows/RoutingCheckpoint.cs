using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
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
#if SINGBOX
            var pageScope = Encoding.UTF8.GetBytes("Commutator.Routing.v3/" + boot + "/" + owner);
            var memory = new RoutingMemory(current => Save(current, pageScope));
#else
            var memory = new RoutingMemory(current => Save(current, scope));
#endif
            try
            {
                var data = resume ? read() : null;
#if FAKEIP
                if (resume && data == null) throw new InvalidDataException();
#endif
                if (data != null)
                {
#if SINGBOX
                    bool paged = data.Length >= 4 && BitConverter.ToInt32(data, 0) == -3;
                    using (var stream = paged ? ReadPages(data, pageScope, memory) :
                        new MemoryStream(ProtectedData.Unprotect(data, scope, DataProtectionScope.CurrentUser)))
#else
                    using (var stream = new MemoryStream(ProtectedData.Unprotect(data, scope, DataProtectionScope.CurrentUser)))
#endif
                    using (var reader = new BinaryReader(stream))
                    {
#if FAKEIP
#if SINGBOX
                        if (!paged)
                        {
                            if (reader.ReadInt32() != -2) throw new InvalidDataException();
                            memory.Leases[0].Clear().Append(reader.ReadString());
                            memory.Leases[1].Clear().Append(reader.ReadString());
                        }
#else
                        if (reader.ReadInt32() != -1) throw new InvalidDataException();
                        memory.Virtual4 = reader.ReadString();
                        memory.Virtual6 = reader.ReadString();
#endif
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
#if FAKEIP && !SINGBOX
                    writer.Write(-1);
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
#if SINGBOX
                    write(WritePages(stream.ToArray(), scope, memory));
#else
                    write(ProtectedData.Protect(stream.ToArray(), scope, DataProtectionScope.CurrentUser));
#endif
                }
            }
            catch (Exception)
            {
                throw new OpenVpnSessionException("Не удалось сохранить правила и адреса сайтов в памяти Windows.");
            }
        }

#if SINGBOX
        // One atomic registry value. Authenticate the exact order and contents
        // of both encrypted logs in the DPAPI-protected routing snapshot.
        private static byte[] WritePages(byte[] routes, byte[] scope, RoutingMemory memory)
        {
            using (var pages = new MemoryStream())
            using (var writer = new BinaryWriter(pages))
            using (var hash = SHA256.Create())
            {
                for (int family = 0; family < 2; family++)
                    memory.Pages[family].Write(writer, memory.Leases[family], scope);
                var digest = hash.ComputeHash(pages.GetBuffer(), 0, (int)pages.Length);
                var header = ProtectedData.Protect(digest.Concat(routes).ToArray(), scope, DataProtectionScope.CurrentUser);
                using (var output = new MemoryStream())
                using (var record = new BinaryWriter(output))
                {
                    record.Write(-3);
                    record.Write(header.Length);
                    record.Write(header);
                    pages.WriteTo(output);
                    return output.ToArray();
                }
            }
        }

        private static byte[] ReadBlock(BinaryReader reader)
        {
            int length = reader.ReadInt32();
            if (length <= 0 || length > reader.BaseStream.Length - reader.BaseStream.Position)
                throw new InvalidDataException();
            return reader.ReadBytes(length);
        }

        private static MemoryStream ReadPages(byte[] data, byte[] scope, RoutingMemory memory)
        {
            using (var stream = new MemoryStream(data))
            using (var reader = new BinaryReader(stream))
            using (var hash = SHA256.Create())
            {
                reader.ReadInt32();
                var header = ProtectedData.Unprotect(ReadBlock(reader), scope, DataProtectionScope.CurrentUser);
                int offset = (int)stream.Position;
                var digest = hash.ComputeHash(data, offset, data.Length - offset);
                if (!digest.SequenceEqual(header.Take(digest.Length))) throw new InvalidDataException();
                for (int family = 0; family < 2; family++)
                {
                    int count = reader.ReadInt32();
                    if (count < 1) throw new InvalidDataException();
                    var log = memory.Leases[family].Clear();
                    for (int i = 0; i < count; i++)
                    {
                        var bytes = ProtectedData.Unprotect(ReadBlock(reader), scope, DataProtectionScope.CurrentUser);
                        log.Append(Encoding.UTF8.GetString(bytes));
                    }
                }
                if (stream.Position != stream.Length) throw new InvalidDataException();
                return new MemoryStream(header, digest.Length, header.Length - digest.Length, false);
            }
        }

        internal sealed class LeasePages
        {
            // Leases only append during this boot. A policy edit or real DNS
            // refresh need not encrypt the unchanged prefix again.
            private const int Size = 8192;
            private readonly List<byte[]> blocks = new List<byte[]>();
            private int length;
            internal void Write(BinaryWriter writer, StringBuilder log, byte[] scope)
            {
                if (length > log.Length) throw new InvalidDataException();
                if (length != log.Length)
                {
                    int first = length / Size;
                    if (blocks.Count > first) blocks.RemoveRange(first, blocks.Count - first);
                    for (int start = first * Size; start < log.Length; start += Size)
                    {
                        var bytes = Encoding.UTF8.GetBytes(log.ToString(start, Math.Min(Size, log.Length - start)));
                        blocks.Add(ProtectedData.Protect(bytes, scope, DataProtectionScope.CurrentUser));
                    }
                    length = log.Length;
                }
                writer.Write(blocks.Count);
                foreach (var block in blocks)
                {
                    writer.Write(block.Length);
                    writer.Write(block);
                }
            }
        }
#endif

        public void Clear()
        {
            try { write(null); }
            catch (Exception) { throw new OpenVpnSessionException("Не удалось очистить адреса сайтов в памяти Windows."); }
        }
    }
}
