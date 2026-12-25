using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;

namespace Commutator
{
    internal static class DomainRules
    {
        public static string Normalize(string input)
        {
            string name = input.Trim();
            if (name.Length == 0)
                return name;
            // The core spells site names the way both platforms match them.
            var normalized = RoutingCore.Call("normalize_domain", new { text = name }) as string;
            if (normalized == null)
                throw new OpenVpnSessionException("Введите домен, например example.org.");
            return normalized;
        }

    }

    // The shared core reads and writes DNS messages for both services: escaped labels, pointers
    // that only point back, replies checked against their query, TTLs capped in every section.
    internal sealed class DnsQuestion
    {
        private readonly int type;
        public int QueryType { get { return type; } }
        public string Name { get; private set; }

        private DnsQuestion(string name, int type)
        {
            Name = name;
            this.type = type;
        }

        public static DnsQuestion Read(byte[] message)
        {
            var read = (Dictionary<string, object>)Core("dns_question", new { message = Convert.ToBase64String(message) });
            return new DnsQuestion((string)read["name"], (int)read["type"]);
        }

        // The core returns the reachable addresses while checking the ID and question.
        public IPAddress[] ValidateResponse(byte[] query, byte[] answer)
        {
            var read = (Dictionary<string, object>)Core("dns_reply",
                new { message = Convert.ToBase64String(answer), query = Convert.ToBase64String(query) });
            if ((int)read["type"] != type || (string)read["name"] != Name)
                throw new InvalidDataException();
            return Addresses(read);
        }


        private static IPAddress[] Addresses(Dictionary<string, object> read)
        {
            var records = (object[])read["addresses"];
            return records.Length == 0 ? Array.Empty<IPAddress>() :
                Array.ConvertAll(records, record => IPAddress.Parse((string)((Dictionary<string, object>)record)["address"]));
        }

        internal static byte[] DirectAnswer(byte[] query, byte[] reply = null)
        {
            return Convert.FromBase64String((string)Core("dns_direct", new {
                message = Convert.ToBase64String(reply ?? query),
                query = reply == null ? null : Convert.ToBase64String(query)
            }));
        }

        // A negative reply or a different family cannot replace a positive answer.
        internal bool IsAddressSet(IPAddress[] addresses)
        {
            return (type == 1 || type == 28) && addresses.Length != 0 &&
                addresses.All(ip => !IPAddress.IsLoopback(ip) &&
                    (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) == (type == 1));
        }

        public void CapAnswerTtl(byte[] answer, byte limit)
        {
            var capped = Convert.FromBase64String((string)Core("dns_cap_ttl",
                new { message = Convert.ToBase64String(answer), limit = (int)limit }));
            Buffer.BlockCopy(capped, 0, answer, 0, answer.Length);
        }

        internal byte[] NoData(byte[] query)
        {
            // Keep the transaction and question only. No hints, signatures or
            // additional records from the original response can reach the client.
            var response = Failure(query);
            response[3] = 0x80;
            return response;
        }

        public byte[] Failure(byte[] query)
        {
            return Convert.FromBase64String((string)Core("dns_failure", new { message = Convert.ToBase64String(query) }));
        }

        public static byte[] AddressQuery(string name)
        {
            int id = BitConverter.ToUInt16(Guid.NewGuid().ToByteArray(), 0);
            return Convert.FromBase64String((string)RoutingCore.Call("dns_query", new { name = name, id = id }));
        }

        public static int ReadUInt16(byte[] message, int offset)
        {
            if (offset + 2 > message.Length)
                throw new InvalidDataException();
            return (message[offset] << 8) | message[offset + 1];
        }

        // A message the core refuses is a bad packet to the proxy, not an error for the operator.
        private static object Core(string operation, object input)
        {
            try { return RoutingCore.Call(operation, input); }
            catch (OpenVpnSessionException) { throw new InvalidDataException(); }
        }
    }
}
