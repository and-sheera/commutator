using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace Commutator
{
    internal static class DomainRules
    {
        public static string Normalize(string input)
        {
            string name = input.Trim();
            if (name.Length == 0)
                return name;
            if (name.StartsWith("*.", StringComparison.Ordinal))
                name = name.Substring(2);
            name = name.Trim('.');
            if (name.Length == 0 || name.Length > 253)
                throw new OpenVpnSessionException("Введите домен, например example.org.");
            try
            {
                name = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(name);
                if (name.EndsWith(".", StringComparison.Ordinal))
                    name = name.Substring(0, name.Length - 1);
                IPAddress address;
                if (Uri.CheckHostName(name) == UriHostNameType.Dns && !name.All(ch => ch == '.' || ch >= '0' && ch <= '9') &&
                    !IPAddress.TryParse(name, out address))
                    return name.ToLowerInvariant();
            }
            catch (ArgumentException) { }
            throw new OpenVpnSessionException("Введите домен, IPv4-адрес или сеть в формате CIDR, по одному правилу на строку.");
        }

    }

    internal sealed class DnsQuestion
    {
        private const int HeaderSize = 12;
        private const int IPv4Record = 1;
        private const int AliasRecord = 5;
        private const int InternetClass = 1;
        private readonly int end;
        private readonly int type;
        public string Name { get; private set; }

        private DnsQuestion(string name, int type, int end)
        {
            Name = name;
            this.type = type;
            this.end = end;
        }

        public static DnsQuestion Read(byte[] message)
        {
            if (ReadUInt16(message, 4) != 1 || (ReadUInt16(message, 2) & 0x7800) != 0)
                throw new InvalidDataException();
            int offset = HeaderSize;
            string name = ReadName(message, ref offset);
            int type = ReadUInt16(message, offset);
            if (ReadUInt16(message, offset + 2) != InternetClass)
                throw new InvalidDataException();
            return new DnsQuestion(name, type, offset + 4);
        }

        public void ValidateResponse(byte[] query, byte[] answer)
        {
            if ((ReadUInt16(answer, 2) & 0x8000) == 0 || ReadUInt16(query, 0) != ReadUInt16(answer, 0))
                throw new InvalidDataException();
            var question = Read(answer);
            if (type != question.type || !string.Equals(Name, question.Name, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException();
        }

        public IPAddress[] IPv4Answers(byte[] answer)
        {
            // A truncated answer isn't usable until the client receives the complete TCP answer.
            if ((ReadUInt16(answer, 2) & 0x020F) != 0)
                return new IPAddress[0];

            var aliases = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var addresses = new List<KeyValuePair<string, IPAddress>>();
            int offset = Read(answer).end;
            int count = ReadUInt16(answer, 6);
            for (int i = 0; i < count; i++)
            {
                string owner = ReadName(answer, ref offset);
                int kind = ReadUInt16(answer, offset);
                int recordClass = ReadUInt16(answer, offset + 2);
                int length = ReadUInt16(answer, offset + 8);
                offset += 10;
                int next = offset + length;
                if (next > answer.Length)
                    throw new InvalidDataException();

                if (recordClass == InternetClass && kind == AliasRecord)
                {
                    aliases[owner] = ReadName(answer, ref offset);
                    if (offset != next)
                        throw new InvalidDataException();
                }
                else if (recordClass == InternetClass && kind == IPv4Record)
                {
                    if (length != 4)
                        throw new InvalidDataException();
                    var address = new byte[4];
                    Buffer.BlockCopy(answer, offset, address, 0, length);
                    addresses.Add(new KeyValuePair<string, IPAddress>(owner, new IPAddress(address)));
                }
                offset = next;
            }

            var owners = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string target = Name;
            while (owners.Add(target))
            {
                if (!aliases.TryGetValue(target, out target))
                    return addresses.FindAll(record => owners.Contains(record.Key)).ConvertAll(record => record.Value).ToArray();
            }
            throw new InvalidDataException();
        }

        public void CapAnswerTtl(byte[] answer, byte limit)
        {
            int offset = Read(answer).end;
            int count = ReadUInt16(answer, 6);
            for (int i = 0; i < count; i++)
            {
                ReadName(answer, ref offset);
                int length = ReadUInt16(answer, offset + 8);
                int ttl = offset + 4;
                if (ReadUInt16(answer, offset) != 41 &&
                    (answer[ttl] != 0 || answer[ttl + 1] != 0 || ReadUInt16(answer, ttl + 2) > limit))
                {
                    Array.Clear(answer, ttl, 3);
                    answer[ttl + 3] = limit;
                }
                offset += 10 + length;
                if (offset > answer.Length)
                    throw new InvalidDataException();
            }
        }

        public byte[] Failure(byte[] query)
        {
            var answer = new byte[end];
            Buffer.BlockCopy(query, 0, answer, 0, end);
            answer[2] = (byte)(0x80 | (query[2] & 1));
            answer[3] = 0x82;
            Array.Clear(answer, 6, 6);
            return answer;
        }

        public static int ReadUInt16(byte[] message, int offset)
        {
            if (offset + 2 > message.Length)
                throw new InvalidDataException();
            return (message[offset] << 8) | message[offset + 1];
        }

        private static string ReadName(byte[] message, ref int offset)
        {
            int cursor = offset;
            int consumed = -1;
            int wireLength = 1;
            var name = new StringBuilder();
            while (cursor < message.Length)
            {
                int length = message[cursor++];
                if (length == 0)
                {
                    offset = consumed < 0 ? cursor : consumed;
                    return name.ToString();
                }
                if ((length & 0xC0) == 0xC0)
                {
                    if (cursor == message.Length)
                        break;
                    int pointer = ((length & 0x3F) << 8) | message[cursor++];
                    // Compression only points backwards. The hop bound also covers a pointer within an earlier label.
                    if (pointer < HeaderSize || pointer >= cursor - 2 || ++wireLength > 255)
                        break;
                    if (consumed < 0)
                        consumed = cursor;
                    cursor = pointer;
                    continue;
                }
                wireLength += length + 1;
                if (length > 63 || cursor + length > message.Length || wireLength > 255)
                    break;
                if (name.Length > 0)
                    name.Append('.');
                for (int i = 0; i < length; i++)
                {
                    byte value = message[cursor++];
                    // Escape label-internal dots so they cannot masquerade as DNS suffix boundaries.
                    if (value == (byte)'.' || value == (byte)'\\' || value < 33 || value > 126)
                        name.Append('\\').Append(value.ToString("D3", CultureInfo.InvariantCulture));
                    else
                        name.Append((char)value);
                }
            }
            throw new InvalidDataException();
        }
    }
}
