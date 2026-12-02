using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Web.Script.Serialization;

namespace Commutator
{
    internal sealed partial class XrayProfile
    {
        private static readonly Dictionary<string, string> Protocols = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            { "vless", "VLESS" }, { "vmess", "VMess" }, { "trojan", "Trojan" }, { "ss", "Shadowsocks" },
            { "hysteria2", "Hysteria2" }, { "hy2", "Hysteria2" }
        };
        private static readonly HashSet<string> ShadowsocksMethods = new HashSet<string>(StringComparer.Ordinal)
        {
            "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
            "xchacha20-poly1305", "xchacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"
        };
        private readonly Dictionary<string, object> outbound;
        private readonly Dictionary<string, object> fragment;
        public readonly string Name, Protocol, Host, Endpoint, DownloadHost;
        public string Fingerprint
        {
            get
            {
                using (var hash = System.Security.Cryptography.SHA256.Create())
                    return Convert.ToBase64String(hash.ComputeHash(OpenVpnProfile.Utf8.GetBytes(Serializer().Serialize(new[] { outbound, fragment }))));
            }
        }

        private XrayProfile(string scheme, string name, string host, int port, object settings, Dictionary<string, object> stream,
            Dictionary<string, object> fragment = null)
        {
            Host = host;
            Endpoint = (host.Contains(":") ? "[" + host + "]" : host) + ":" + port.ToString(CultureInfo.InvariantCulture);
            name = string.Concat(name.Where(character => !char.IsControl(character))).Trim();
            Name = name.Length == 0 ? Endpoint : name.Substring(0, Math.Min(80, name.Length));
            Protocol = Protocols[scheme];
            string kind = scheme == "ss" ? "shadowsocks" : Protocol == "Hysteria2" ? "hysteria" : scheme;
            outbound = new Dictionary<string, object> { { "tag", "proxy" }, { "protocol", kind }, { "settings", settings },
                { "streamSettings", stream } };
            this.fragment = fragment;
            var download = DownloadSettings(stream);
            DownloadHost = download == null ? null : (string)download["address"];
        }

        public static bool Recognizes(string source)
        {
            return Protocols.ContainsKey(Scheme(source.Trim()));
        }

        public static XrayProfile Parse(string source)
        {
            string text = source.Trim();
            if (OpenVpnProfile.Utf8.GetByteCount(text) > OpenVpnProfile.MaxBytes || text.Any(char.IsControl))
                throw Invalid("Вставьте одну прямую ссылку Xray.");
            string scheme = Scheme(text);
            if (!Protocols.ContainsKey(scheme))
                throw Invalid("Нужна прямая ссылка VLESS, Hysteria2, Trojan, Shadowsocks или VMess.");
            if (scheme == "vmess")
                return ParseVmess(text.Substring(8));
            if (scheme == "ss")
                return ParseShadowsocks(text);

            var link = new Link(text);
            string host = ValidHost(link.Host);
            if (Protocols[scheme] == "Hysteria2")
                return ParseHysteria(scheme, link, host);
            int port = ValidPort(link.Port);
            var settings = new Dictionary<string, object> { { "address", host }, { "port", port } };
            if (scheme == "vless")
            {
                settings["id"] = ValidId(link.User);
                settings["encryption"] = Value(link.Query, "encryption") ?? "none";
                Add(settings, "flow", link.Query, "flow");
            }
            else
            {
                if (link.User.Length == 0)
                    throw Invalid("В ссылке Trojan нет пароля.");
                settings["password"] = link.User;
            }
            return new XrayProfile(scheme, link.Name, host, port, settings,
                Stream(link.Query, host, scheme == "trojan" ? "tls" : "none"));
        }

        public string RuntimeConfig(IPAddress endpoint, string adapter, string physicalAdapter, IPAddress address,
            int probePort, string probeUser, string probePassword, IPAddress downloadEndpoint = null)
        {
            var serializer = Serializer();
            var proxy = Object(serializer.Serialize(outbound));
            var settings = (Dictionary<string, object>)proxy["settings"];
            var stream = (Dictionary<string, object>)proxy["streamSettings"];
            // The service resolves and pins the dial address before enabling system DNS. TLS still uses the link's name.
            settings["address"] = endpoint.ToString();
            var socketOptions = new { @interface = physicalAdapter };
            var outbounds = new List<Dictionary<string, object>> { proxy };
            if (fragment == null)
                stream["sockopt"] = socketOptions;
            else
            {
                stream["sockopt"] = new { @interface = physicalAdapter, dialerProxy = "fragment" };
                outbounds.Add(new Dictionary<string, object>
                {
                    { "tag", "fragment" }, { "protocol", "freedom" }, { "settings", new { fragment = fragment } },
                    { "streamSettings", new { sockopt = socketOptions } }
                });
            }
            var download = DownloadSettings(stream);
            if (download != null)
            {
                download["address"] = downloadEndpoint.ToString();
                download["sockopt"] = socketOptions;
            }
            return serializer.Serialize(new
            {
                log = new { loglevel = "none", access = "none", error = "none" },
                inbounds = new object[]
                {
                    new { protocol = "tun", settings = new { name = adapter, mtu = 1500, gateway = new[] { address + "/30" } } },
                    new { protocol = "socks", listen = "127.0.0.1", port = probePort,
                        settings = new { auth = "password", accounts = new[] { new { user = probeUser, pass = probePassword } }, udp = false } }
                },
                outbounds = outbounds
            });
        }

        private static XrayProfile ParseVmess(string body)
        {
            var fields = Object(DecodeBase64(body));
            Func<string, string> field = key =>
            {
                object value;
                return fields.TryGetValue(key, out value) && (value is string || value is int || value is long)
                    ? Convert.ToString(value, CultureInfo.InvariantCulture) : null;
            };
            string host = ValidHost(field("add") ?? "");
            int port = ValidPort(field("port") ?? "");
            string network = field("net") ?? "tcp";
            var query = new Dictionary<string, string> { { "type", network }, { "security", field("tls") == "tls" ? "tls" : "none" } };
            foreach (string key in new[] { "host", "path", "sni", "alpn", "fp" })
                query[key] = field(key);
            if (network == "grpc")
            {
                query["serviceName"] = field("path");
                query["mode"] = field("type");
            }
            else
                query["headerType"] = field("type");
            var settings = new { address = host, port = port, id = ValidId(field("id")), security = field("scy") ?? "auto" };
            return new XrayProfile("vmess", field("ps") ?? "", host, port, settings, Stream(query, host, "none"));
        }

        private static XrayProfile ParseShadowsocks(string text)
        {
            string body = text.Substring(5), suffix = "";
            int end = body.IndexOfAny(new[] { '?', '#' });
            if (end >= 0)
            {
                suffix = body.Substring(end);
                body = body.Substring(0, end);
            }
            if (body.IndexOf('@') < 0)
                body = DecodeBase64(body) ?? "";
            var link = new Link("ss://" + body + suffix);
            if (link.Query.ContainsKey("plugin"))
                throw Invalid("Плагины Shadowsocks не поддерживаются.");
            string credential = link.User.Contains(":") ? link.User : DecodeBase64(link.User) ?? "";
            int colon = credential.IndexOf(':');
            if (colon < 1)
                throw Invalid("Некорректная ссылка Shadowsocks.");
            string method = credential.Substring(0, colon).ToLowerInvariant(), password = credential.Substring(colon + 1);
            if (!ShadowsocksMethods.Contains(method) || password.Length == 0)
                throw Invalid("Для Shadowsocks нужен поддерживаемый шифр и пароль.");
            string host = ValidHost(link.Host);
            int port = ValidPort(link.Port);
            return new XrayProfile("ss", link.Name, host, port, new { address = host, port = port, method = method, password = password },
                new Dictionary<string, object>());
        }

        private static XrayProfile ParseHysteria(string scheme, Link link, string host)
        {
            int port = PortList(link.Port);
            if (link.User.Length == 0)
                throw Invalid("В ссылке Hysteria2 нет пароля.");
            var masks = new List<object>();
            string obfs = Value(link.Query, "obfs");
            if (obfs != null)
            {
                if (obfs != "salamander")
                    throw Invalid("Эта обфускация Hysteria2 не поддерживается.");
                string password = Value(link.Query, "obfs-password");
                if (password == null)
                    throw Invalid("Для salamander нужен obfs-password.");
                masks.Add(new { type = "salamander", settings = new { password = password } });
            }
            string hops = Value(link.Query, "mport") ?? (link.Port.IndexOfAny(new[] { ',', '-' }) >= 0 ? link.Port : null);
            if (hops != null)
            {
                PortList(hops);
                int interval;
                if (!int.TryParse(Value(link.Query, "mportHopInt"), NumberStyles.None, CultureInfo.InvariantCulture, out interval) || interval == 0)
                    interval = 30;
                masks.Add(new { type = "udphop", settings = new { mode = "intervalRemote", remotePorts = hops, interval = interval } });
            }
            var stream = new Dictionary<string, object>
            {
                { "network", "hysteria" }, { "security", "tls" }, { "tlsSettings", Tls(link.Query, host) },
                { "hysteriaSettings", new { version = 2, auth = link.User } }
            };
            if (masks.Count != 0)
                stream["finalmask"] = new { udp = masks };
            return new XrayProfile(scheme, link.Name, host, port, new { version = 2, address = host, port = port }, stream);
        }

        private static Dictionary<string, object> Stream(Dictionary<string, string> query, string host, string defaultSecurity)
        {
            string network = (Value(query, "type") ?? "tcp").ToLowerInvariant();
            string security = (Value(query, "security") ?? defaultSecurity).ToLowerInvariant();
            var stream = new Dictionary<string, object>();
            switch (network)
            {
                case "tcp":
                case "raw":
                    if ((Value(query, "headerType") ?? "none") != "none")
                        throw Invalid("Маскировка TCP под HTTP не поддерживается.");
                    network = "raw";
                    break;
                case "grpc":
                    var grpc = new Dictionary<string, object> { { "serviceName", Value(query, "serviceName") ?? "" } };
                    if (Value(query, "mode") == "multi")
                        grpc["multiMode"] = true;
                    string authority = Value(query, "authority");
                    if (authority == null && security == "none" && Uri.CheckHostName(host) == UriHostNameType.Dns)
                        authority = host;
                    if (authority != null)
                        grpc["authority"] = authority;
                    stream["grpcSettings"] = grpc;
                    break;
                case "ws":
                case "httpupgrade":
                case "xhttp":
                case "splithttp":
                    if (network == "splithttp")
                        network = "xhttp";
                    var transport = new Dictionary<string, object> { { "path", Value(query, "path") ?? "/" } };
                    // Pinning the dial IP must not replace the original Host header.
                    string virtualHost = security == "tls" ? TlsName(query, host) : security == "reality" ? Value(query, "sni") ?? host : host;
                    transport["host"] = Value(query, "host") ?? virtualHost;
                    if (network == "xhttp")
                    {
                        Add(transport, "mode", query, "mode");
                        string extra = Value(query, "extra");
                        if (extra != null)
                        {
                            var fields = Object(extra);
                            var tuning = XhttpExtra(fields);
                            if (fields.ContainsKey("downloadSettings"))
                            {
                                if (Value(query, "mode") == "stream-one")
                                    throw Invalid("В режиме stream-one XHTTP использует один сервер.");
                                tuning["downloadSettings"] = XhttpDownload(Fields(fields, "downloadSettings"));
                            }
                            transport["extra"] = tuning;
                        }
                    }
                    stream[network + "Settings"] = transport;
                    break;
                default: throw Invalid("Транспорт Xray не поддерживается.");
            }
            stream["network"] = network;
            switch (security)
            {
                case "none": break;
                case "tls":
                    stream["security"] = security;
                    stream["tlsSettings"] = Tls(query, host);
                    break;
                case "reality":
                    string key = Value(query, "pbk") ?? Value(query, "password");
                    if (key == null || (network != "raw" && network != "xhttp" && network != "grpc"))
                        throw Invalid("Для REALITY нужны pbk и транспорт tcp, xhttp или grpc.");
                    var reality = new Dictionary<string, object>
                    {
                        { "serverName", Value(query, "sni") ?? host }, { "fingerprint", Value(query, "fp") ?? "chrome" },
                        { "publicKey", key }, { "shortId", Value(query, "sid") ?? "" }, { "spiderX", Value(query, "spx") ?? "" }
                    };
                    Add(reality, "mldsa65Verify", query, "pqv");
                    stream["security"] = security;
                    stream["realitySettings"] = reality;
                    break;
                default: throw Invalid("Защита Xray не поддерживается.");
            }
            return stream;
        }

        private static Dictionary<string, object> XhttpExtra(Dictionary<string, object> extra)
        {
            // The link may tune HTTP framing, but may not inject a second dialer or socket/TLS settings into SYSTEM.
            var clean = new Dictionary<string, object>();
            foreach (string key in new[] { "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader",
                "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionIDPlacement", "sessionIDKey", "sessionIDTable",
                "sessionIDLength", "seqPlacement", "seqKey",
                "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize", "noGRPCHeader", "noSSEHeader",
                "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes" })
            {
                object value;
                if (extra.TryGetValue(key, out value) && (value is string || value is int || value is bool))
                    clean[key] = value;
            }
            foreach (string key in new[] { "headers", "xmux" })
            {
                var map = Fields(extra, key);
                if (map != null)
                    clean[key] = map.Where(pair => pair.Value is string || (key == "xmux" && pair.Value is int))
                        .ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
            }
            return clean;
        }

        private static Dictionary<string, object> XhttpDownload(Dictionary<string, object> fields)
        {
            if (fields == null || !new[] { "xhttp", "splithttp" }.Contains(Text(fields, "network") ?? "xhttp"))
                throw Invalid("Для загрузки XHTTP укажите адрес, порт и настройки XHTTP.");
            string host = ValidHost(Text(fields, "address") ?? "");
            int port = ValidPort(Text(fields, "port") ?? "");
            string security = Text(fields, "security") ?? "none";
            var transport = Fields(fields, "xhttpSettings") ?? Fields(fields, "splithttpSettings") ?? new Dictionary<string, object>();
            var tuning = XhttpExtra(Fields(transport, "extra") ?? transport);
            var connection = new Dictionary<string, object>
            {
                { "address", host }, { "port", port }, { "network", "xhttp" }, { "security", security }, { "xhttpSettings", tuning }
            };
            string serverName = host;
            if (security == "tls")
            {
                var source = Fields(fields, "tlsSettings") ?? new Dictionary<string, object>();
                var tls = CopyText(source, "fingerprint", "verifyPeerCertByName", "pinnedPeerCertSha256");
                tls["serverName"] = serverName = Text(source, "serverName") ?? host;
                object alpn;
                if (source.TryGetValue("alpn", out alpn) && alpn is object[] && ((object[])alpn).All(value => value is string))
                    tls["alpn"] = alpn;
                AddEch(tls, Text(source, "echConfigList"));
                RequireCertificateVerification(tls, Text(source, "allowInsecure"));
                connection["tlsSettings"] = tls;
            }
            else if (security == "reality")
            {
                var source = Fields(fields, "realitySettings");
                if (source == null || (Text(source, "password") ?? Text(source, "publicKey")) == null)
                    throw Invalid("Для REALITY укажите открытый ключ сервера загрузки XHTTP.");
                var reality = CopyText(source, "fingerprint", "password", "publicKey", "shortId", "spiderX", "mldsa65Verify");
                reality["serverName"] = serverName = Text(source, "serverName") ?? host;
                connection["realitySettings"] = reality;
            }
            else if (security != "none")
                throw Invalid("Защита сервера загрузки XHTTP не поддерживается.");
            tuning["host"] = Text(transport, "host") ?? serverName;
            tuning["path"] = Text(transport, "path") ?? "/";
            tuning["mode"] = Text(transport, "mode") ?? "auto";
            return connection;
        }

        private static Dictionary<string, object> DownloadSettings(Dictionary<string, object> stream)
        {
            return Fields(Fields(Fields(stream, "xhttpSettings"), "extra"), "downloadSettings");
        }

        private static object Tls(Dictionary<string, string> query, string host)
        {
            var tls = new Dictionary<string, object> { { "serverName", TlsName(query, host) } };
            Add(tls, "fingerprint", query, "fp");
            Add(tls, "verifyPeerCertByName", query, "vcn");
            AddEch(tls, Value(query, "ech"));
            string pin = Value(query, "pcs") ?? Value(query, "pinSHA256");
            if (pin != null)
                tls["pinnedPeerCertSha256"] = pin;
            string alpn = Value(query, "alpn");
            if (alpn != null)
                tls["alpn"] = alpn.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
            RequireCertificateVerification(tls, Value(query, "allowInsecure") ?? Value(query, "insecure"));
            return tls;
        }

        private static string TlsName(Dictionary<string, string> query, string host)
        {
            return Value(query, "sni") ?? Value(query, "peer") ?? host;
        }

        private static void AddEch(Dictionary<string, object> tls, string ech)
        {
            if (ech == null)
                return;
            // A URI would let the engine resolve ECH outside the service's DNS and reserved routes.
            try
            {
                byte[] data = Convert.FromBase64String(ech);
                if (data.Length != 0)
                {
                    tls["echConfigList"] = Convert.ToBase64String(data);
                    return;
                }
            }
            catch (FormatException) { }
            throw Invalid("Для ECH нужна конфигурация Base64 в самой ссылке.");
        }

        private static void RequireCertificateVerification(Dictionary<string, object> tls, string insecure)
        {
            if ((insecure == "1" || string.Equals(insecure, "true", StringComparison.OrdinalIgnoreCase)) &&
                !tls.ContainsKey("pinnedPeerCertSha256") && !tls.ContainsKey("verifyPeerCertByName"))
                throw Invalid("Сервер просит отключить проверку сертификата. Нужна ссылка с pinSHA256.");
        }

        private static Dictionary<string, object> CopyText(Dictionary<string, object> source, params string[] names)
        {
            return names.Select(name => new { Name = name, Value = Text(source, name) }).Where(field => field.Value != null)
                .ToDictionary(field => field.Name, field => (object)field.Value, StringComparer.Ordinal);
        }

        private static Dictionary<string, object> Fields(Dictionary<string, object> source, string key)
        {
            object value;
            return source != null && source.TryGetValue(key, out value) ? value as Dictionary<string, object> : null;
        }

        private static string Text(Dictionary<string, object> source, string key)
        {
            object value;
            if (!source.TryGetValue(key, out value) || !(value is string || value is int || value is long || value is bool))
                return null;
            string text = Convert.ToString(value, CultureInfo.InvariantCulture);
            return text.Length == 0 ? null : text;
        }

        private static string ValidHost(string host)
        {
            IPAddress address;
            if (IPAddress.TryParse(host, out address) && !host.Contains("%"))
                return address.ToString();
            if (host.Length != 0 && !host.Contains("*"))
            {
                try { return DomainRules.Normalize(host); }
                catch (OpenVpnSessionException) { }
            }
            throw Invalid("Некорректный адрес сервера Xray.");
        }

        private static string ValidId(string text)
        {
            Guid id;
            if (!Guid.TryParseExact(text, "D", out id))
                throw Invalid("Некорректный UUID в ссылке Xray.");
            return text;
        }

        private static int ValidPort(string text)
        {
            int port;
            if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out port) || port < 1 || port > 65535)
                throw Invalid("Некорректный порт сервера Xray.");
            return port;
        }

        private static int PortList(string text)
        {
            int first = 0;
            foreach (string entry in text.Split(','))
            {
                string[] bounds = entry.Split('-');
                int start = ValidPort(bounds[0]);
                if (bounds.Length > 2 || (bounds.Length == 2 && ValidPort(bounds[1]) < start))
                    throw Invalid("Некорректный список портов Hysteria2.");
                if (first == 0)
                    first = start;
            }
            return first;
        }

        private static void Add(Dictionary<string, object> destination, string name, Dictionary<string, string> source, string key)
        {
            string value = Value(source, key);
            if (value != null)
                destination[name] = value;
        }

        private static string Value(Dictionary<string, string> values, string key)
        {
            string value;
            return values.TryGetValue(key, out value) && !string.IsNullOrEmpty(value) ? value : null;
        }

        private static Dictionary<string, object> Object(string json)
        {
            if (json != null)
            {
                try
                {
                    var value = Serializer().DeserializeObject(json) as Dictionary<string, object>;
                    if (value != null)
                        return value;
                }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
            }
            throw Invalid("Некорректный JSON в ссылке Xray.");
        }

        private static JavaScriptSerializer Serializer() { return new JavaScriptSerializer { RecursionLimit = 20 }; }

        internal static string DecodeBase64(string text)
        {
            string value = text.TrimEnd('=').Replace('-', '+').Replace('_', '/');
            try { return OpenVpnProfile.Utf8.GetString(Convert.FromBase64String(value.PadRight((value.Length + 3) / 4 * 4, '='))); }
            catch (FormatException) { return null; }
            catch (System.Text.DecoderFallbackException) { return null; }
        }

        private static string Scheme(string text)
        {
            int end = text.IndexOf("://", StringComparison.Ordinal);
            return end < 0 ? "" : text.Substring(0, end).ToLowerInvariant();
        }

        private static OpenVpnSessionException Invalid(string message) { return new OpenVpnSessionException(message); }

        private sealed class Link
        {
            public readonly string User, Host, Port, Name;
            public readonly Dictionary<string, string> Query = new Dictionary<string, string>(StringComparer.Ordinal);

            public Link(string text)
            {
                string rest = text.Substring(text.IndexOf("://", StringComparison.Ordinal) + 3);
                int hash = rest.IndexOf('#');
                Name = hash < 0 ? "" : Uri.UnescapeDataString(rest.Substring(hash + 1));
                if (hash >= 0)
                    rest = rest.Substring(0, hash);
                int mark = rest.IndexOf('?');
                if (mark >= 0)
                {
                    foreach (string pair in rest.Substring(mark + 1).Split('&'))
                    {
                        string[] parts = pair.Split(new[] { '=' }, 2);
                        if (parts[0].Length != 0 && !Query.ContainsKey(parts[0]))
                            Query.Add(parts[0], parts.Length == 2 ? Uri.UnescapeDataString(parts[1]) : "");
                    }
                    rest = rest.Substring(0, mark);
                }
                int at = rest.LastIndexOf('@');
                if (at < 0)
                    throw Invalid("В ссылке Xray нет учётных данных.");
                User = Uri.UnescapeDataString(rest.Substring(0, at));
                string server = rest.Substring(at + 1).Split('/')[0];
                int colon = server.LastIndexOf(':');
                if (colon < 1)
                    throw Invalid("В ссылке Xray нет порта сервера.");
                Host = server.Substring(0, colon);
                if (Host.StartsWith("[", StringComparison.Ordinal) && Host.EndsWith("]", StringComparison.Ordinal))
                    Host = Host.Substring(1, Host.Length - 2);
                Port = server.Substring(colon + 1);
            }
        }
    }
}
