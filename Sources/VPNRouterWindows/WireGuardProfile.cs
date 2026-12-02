using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace Commutator
{
    internal sealed class WireGuardProfile
    {
        private const string LinkPrefix = "vpn://";
        private const int MaxInflatedBytes = 1024 * 1024;
        private static readonly HashSet<string> AmneziaKeys = new HashSet<string>(
            ("jc jmin jmax s1 s2 s3 s4 h1 h2 h3 h4 i1 i2 i3 i4 i5 headerprotectionkey contentpaddingaddition " +
             "rekeyaftertime rekeytimeout rejectaftertime keepalivetimeout maxhandshakeattempts randomtrailers disablecookies").Split(' '));
        private readonly Dictionary<string, string> device, peer;
        public readonly IPAddress[] Addresses, Dns;
        public readonly string Host, Endpoint, Protocol, Source;

        private WireGuardProfile(string source, Dictionary<string, string> device, Dictionary<string, string> peer,
            IPAddress[] addresses, IPAddress[] dns, string host, string endpoint)
        {
            Source = source;
            this.device = device;
            this.peer = peer;
            Addresses = addresses;
            Dns = dns;
            Host = host;
            Endpoint = endpoint;
            Protocol = device.Keys.Any(AmneziaKeys.Contains) ? "AmneziaWG" : "WireGuard";
        }

        public static bool Recognizes(string source)
        {
            if (source.TrimStart().StartsWith(LinkPrefix, StringComparison.OrdinalIgnoreCase))
                return true;
            using (var reader = new StringReader(source))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    line = WithoutComment(line);
                    if (line.Length != 0)
                        return line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase);
                }
            }
            return false;
        }

        public static WireGuardProfile Parse(string source)
        {
            if (OpenVpnProfile.Utf8.GetByteCount(source) > OpenVpnProfile.MaxBytes)
                throw Invalid("Профиль VPN слишком большой.");
            source = source.Trim();
            if (source.StartsWith(LinkPrefix, StringComparison.OrdinalIgnoreCase))
                source = DecodeLink(source);

            var device = new Dictionary<string, string>();
            var peer = new Dictionary<string, string>();
            var addresses = new List<IPAddress>();
            var dns = new List<IPAddress>();
            var allowedIps = new List<string>();
            string host = null, endpoint = null;
            int section = 0;
            using (var reader = new StringReader(source))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.Any(ch => char.IsControl(ch) && ch != '\t'))
                        throw Invalid();
                    line = WithoutComment(line);
                    if (line.Length == 0)
                        continue;
                    if (section == 0 && line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase))
                    {
                        section = 1;
                        continue;
                    }
                    if (section == 1 && line.Equals("[Peer]", StringComparison.OrdinalIgnoreCase))
                    {
                        section = 2;
                        continue;
                    }
                    int separator = line.IndexOf('=');
                    if (section == 0 || separator < 1)
                        throw Invalid("В профиле нужен один раздел [Interface] и один [Peer].");
                    string key = line.Substring(0, separator).Trim().ToLowerInvariant();
                    string value = line.Substring(separator + 1).Trim();
                    if (section == 1)
                    {
                        switch (key)
                        {
                            case "address":
                                foreach (string item in List(value))
                                {
                                    int prefix;
                                    var address = ParseNetwork(item, out prefix);
                                    if (address.AddressFamily == AddressFamily.InterNetwork)
                                    {
                                        uint number = IPv4Network.Number(address);
                                        if (number >> 24 == 0 || number >> 24 >= 224 || IPAddress.IsLoopback(address))
                                            throw Invalid("Укажите IPv4-адрес VPN в Address.");
                                        addresses.Add(address);
                                    }
                                }
                                break;
                            case "dns":
                                if (value.Length != 0)
                                    dns.AddRange(List(value).Select(ParseAddress));
                                break;
                            case "mtu": device[key] = Number(value, 1280, 9000); break;
                            case "privatekey": device[key] = Key(value); break;
                            case "listenport": device[key] = Number(value, 0, ushort.MaxValue); break;
                            case "table":
                            case "saveconfig":
                            case "fwmark": break;
                            default:
                                if (!AmneziaKeys.Contains(key))
                                    throw Invalid("Профиль VPN содержит неподдерживаемый параметр [Interface].");
                                if (value.Length != 0)
                                    device[key] = key == "headerprotectionkey" ? Key(value) : value;
                                break;
                        }
                    }
                    else
                    {
                        switch (key)
                        {
                            case "publickey": peer[key] = Key(value); break;
                            case "presharedkey":
                                if (value.Length != 0)
                                    peer[key] = Key(value);
                                break;
                            case "endpoint":
                                endpoint = ParseEndpoint(value, out host);
                                break;
                            case "persistentkeepalive":
                                peer[key] = value.Equals("off", StringComparison.OrdinalIgnoreCase)
                                    ? "0" : Number(value, 0, ushort.MaxValue);
                                break;
                            case "allowedips":
                                foreach (string item in List(value))
                                {
                                    int prefix;
                                    var address = ParseNetwork(item, out prefix);
                                    if (address.AddressFamily == AddressFamily.InterNetwork)
                                        allowedIps.Add(new IPv4Network(IPv4Network.Number(address), (byte)prefix).Address + "/" + prefix);
                                }
                                break;
                            default: throw Invalid("Профиль VPN содержит неподдерживаемый параметр [Peer].");
                        }
                    }
                }
            }
            if (addresses.Count == 0 || !device.ContainsKey("privatekey") || !peer.ContainsKey("publickey") ||
                endpoint == null || !allowedIps.Contains("0.0.0.0/0"))
                throw Invalid("Профилю VPN нужны IPv4 Address, PrivateKey и один Peer с PublicKey, Endpoint и AllowedIPs = 0.0.0.0/0.");
            peer["allowedips"] = string.Join(", ", allowedIps.Distinct());
            return new WireGuardProfile(source, device, peer, addresses.Distinct().ToArray(), dns.Distinct().ToArray(), host, endpoint);
        }

        public string RuntimeConfig(IPAddress endpoint)
        {
            // Host addresses avoid connected subnet routes that would outrank the direction policy.
            var result = new StringBuilder("[Interface]\nTable = off\nAddress = ");
            result.Append(string.Join(", ", Addresses.Select(address => address + "/32"))).Append('\n');
            foreach (var setting in device)
                result.Append(setting.Key).Append(" = ").Append(setting.Value).Append('\n');
            result.Append("[Peer]\n");
            foreach (var setting in peer)
                if (setting.Key != "persistentkeepalive")
                    result.Append(setting.Key).Append(" = ").Append(setting.Value).Append('\n');
            string keepalive;
            // Without traffic, the first handshake and retries still have to happen while routing is blocked.
            if (!peer.TryGetValue("persistentkeepalive", out keepalive) || keepalive == "0")
                keepalive = "25";
            result.Append("PersistentKeepalive = ").Append(keepalive).Append('\n');
            result.Append("Endpoint = ").Append(endpoint).Append(Endpoint.Substring(Endpoint.LastIndexOf(':'))).Append('\n');
            return result.ToString();
        }

        private static string WithoutComment(string line)
        {
            int comment = line.IndexOf('#');
            line = (comment < 0 ? line : line.Substring(0, comment)).Trim();
            return line.StartsWith(";", StringComparison.Ordinal) ? "" : line;
        }

        private static IEnumerable<string> List(string value)
        {
            return value.Split(',').Select(item => item.Trim());
        }

        private static IPAddress ParseAddress(string value)
        {
            uint number;
            if (IPv4Network.TryAddress(value, out number))
                return new IPv4Network(number, 32).Address;
            IPAddress address;
            if (value.IndexOf('%') < 0 && IPAddress.TryParse(value, out address) &&
                address.AddressFamily == AddressFamily.InterNetworkV6 && !address.IsIPv4MappedToIPv6)
                return address;
            throw Invalid("Некорректный IP-адрес в профиле VPN.");
        }

        private static IPAddress ParseNetwork(string value, out int prefix)
        {
            var parts = value.Split('/');
            var address = ParseAddress(parts[0]);
            int max = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            prefix = max;
            if (parts.Length > 2 || (parts.Length == 2 &&
                (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > max)))
                throw Invalid("Некорректная маска сети в профиле VPN.");
            return address;
        }

        private static string ParseEndpoint(string value, out string host)
        {
            int colon = value.LastIndexOf(':');
            if (colon <= 0)
                throw Invalid("Укажите сервер и порт в Endpoint.");
            string port = Number(value.Substring(colon + 1), 1, ushort.MaxValue);
            host = value.Substring(0, colon);
            if (host.StartsWith("[", StringComparison.Ordinal) && host.EndsWith("]", StringComparison.Ordinal))
            {
                host = ParseAddress(host.Substring(1, host.Length - 2)).ToString();
                return "[" + host + "]:" + port;
            }
            uint number;
            host = IPv4Network.TryAddress(host, out number) ? new IPv4Network(number, 32).Address.ToString() : DomainRules.Normalize(host);
            return host + ":" + port;
        }

        private static string Number(string value, int minimum, int maximum)
        {
            int number;
            if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out number) || number < minimum || number > maximum)
                throw Invalid("Некорректный числовой параметр в профиле VPN.");
            return number.ToString(CultureInfo.InvariantCulture);
        }

        private static string Key(string value)
        {
            try
            {
                if (value.Length == 44 && Convert.FromBase64String(value).Length == 32)
                    return value;
            }
            catch (FormatException) { }
            throw Invalid("Некорректный ключ в профиле VPN.");
        }

        private static string DecodeLink(string link)
        {
            try
            {
                string encoded = link.Substring(LinkPrefix.Length).Replace('-', '+').Replace('_', '/');
                byte[] compressed = Convert.FromBase64String(encoded.PadRight((encoded.Length + 3) & ~3, '='));
                // Qt qCompress writes the original size, a zlib header, raw deflate and Adler-32.
                if (compressed.Length < 11 || (compressed[4] & 15) != 8 || compressed[4] >> 4 > 7 ||
                    (compressed[5] & 32) != 0 || ((compressed[4] << 8) | compressed[5]) % 31 != 0)
                    throw new InvalidDataException();
                int size = IPAddress.NetworkToHostOrder(BitConverter.ToInt32(compressed, 0));
                if (size < 1 || size > MaxInflatedBytes)
                    throw new InvalidDataException();
                byte[] decoded;
                using (var input = new MemoryStream(compressed, 6, compressed.Length - 10))
                using (var stream = new DeflateStream(input, CompressionMode.Decompress))
                using (var reader = new BinaryReader(stream))
                {
                    decoded = reader.ReadBytes(size);
                    if (decoded.Length != size || stream.ReadByte() != -1)
                        throw new InvalidDataException();
                }
                uint a = 1, b = 0;
                foreach (byte value in decoded)
                {
                    a = (a + value) % 65521;
                    b = (b + a) % 65521;
                }
                if (unchecked((uint)IPAddress.NetworkToHostOrder(BitConverter.ToInt32(compressed, compressed.Length - 4))) != ((b << 16) | a))
                    throw new InvalidDataException();
                var json = new JavaScriptSerializer { MaxJsonLength = MaxInflatedBytes, RecursionLimit = 32 };
                var root = json.DeserializeObject(OpenVpnProfile.Utf8.GetString(decoded)) as Dictionary<string, object>;
                var containers = Field(root, "containers") as object[];
                foreach (var item in containers ?? Array.Empty<object>())
                {
                    var container = item as Dictionary<string, object>;
                    var protocol = (Field(container, "awg") ?? Field(container, "wireguard")) as Dictionary<string, object>;
                    var last = Field(protocol, "last_config") as string;
                    if (string.IsNullOrEmpty(last))
                        continue;
                    var configData = json.DeserializeObject(last) as Dictionary<string, object>;
                    var config = Field(configData, "config") as string;
                    if (string.IsNullOrEmpty(config))
                        continue;
                    config = SubstituteDns(config, root, "$PRIMARY_DNS", "dns1", "1.1.1.1");
                    config = SubstituteDns(config, root, "$SECONDARY_DNS", "dns2", "1.0.0.1");
                    var mtu = Field(configData, "mtu") as string;
                    var header = Regex.Match(config, @"(?im)^[ \t]*\[interface\][ \t]*(?:#[^\r\n]*)?(?=\r?$)");
                    if (!string.IsNullOrEmpty(mtu) && header.Success && !Regex.IsMatch(config, @"(?im)^[ \t]*mtu[ \t]*="))
                        config = config.Insert(header.Index + header.Length, "\nMTU = " + Number(mtu, 1280, 9000));
                    if (OpenVpnProfile.Utf8.GetByteCount(config) > OpenVpnProfile.MaxBytes)
                        throw Invalid("Профиль VPN слишком большой.");
                    return config;
                }
            }
            catch (IOException) { throw Invalid("Не удалось распаковать ссылку vpn://."); }
            catch (FormatException) { throw Invalid("Не удалось прочитать ссылку vpn://."); }
            catch (ArgumentException) { throw Invalid("Не удалось прочитать ссылку vpn://."); }
            catch (InvalidOperationException) { throw Invalid("Не удалось прочитать ссылку vpn://."); }
            throw Invalid("В ссылке vpn:// нет готового профиля AmneziaWG или WireGuard.");
        }

        private static object Field(Dictionary<string, object> fields, string name)
        {
            object value;
            return fields != null && fields.TryGetValue(name, out value) ? value : null;
        }

        private static string SubstituteDns(string config, Dictionary<string, object> root, string placeholder, string field, string fallback)
        {
            if (!config.Contains(placeholder))
                return config;
            string value = Field(root, field) as string;
            return config.Replace(placeholder, ParseAddress(string.IsNullOrEmpty(value) ? fallback : value).ToString());
        }

        private static OpenVpnSessionException Invalid(string message = "Некорректный профиль AmneziaWG или WireGuard.")
        {
            return new OpenVpnSessionException(message);
        }
    }
}
