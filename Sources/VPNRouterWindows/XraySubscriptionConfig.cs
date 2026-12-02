using System;
using System.Collections.Generic;
using System.Linq;

namespace Commutator
{
    internal sealed partial class XrayProfile
    {
        private static readonly Dictionary<string, string> SubscriptionProtocols = new Dictionary<string, string>
        {
            { "vless", "vless" }, { "vmess", "vmess" }, { "trojan", "trojan" },
            { "shadowsocks", "ss" }, { "hysteria", "hysteria2" }
        };

        public static XrayProfile ParseSubscriptionConfig(string source)
        {
            var config = Object(source);
            var outbounds = Objects(config, "outbounds");
            var proxies = outbounds.Where(outbound => SubscriptionProtocols.ContainsKey(Text(outbound, "protocol") ?? "")).ToArray();
            var proxy = proxies.FirstOrDefault(outbound => Text(outbound, "tag") == "proxy") ?? proxies.FirstOrDefault();
            if (proxy == null)
                throw Invalid("В конфиге подписки нет поддерживаемого сервера Xray.");

            var settings = Fields(proxy, "settings") ?? new Dictionary<string, object>();
            string scheme = SubscriptionProtocols[Text(proxy, "protocol")];
            var target = SingleTarget(settings, scheme == "vmess" || scheme == "vless" ? "vnext" : "servers");
            var user = SingleTarget(target, "users");
            string host = ValidHost(Text(target, "address") ?? "");
            int port = ValidPort(Text(target, "port") ?? "");
            string label = Text(config, "remarks") ?? "";
            var input = Fields(proxy, "streamSettings") ?? new Dictionary<string, object>();
            var options = Fields(input, "sockopt") ?? new Dictionary<string, object>();
            if (proxy.ContainsKey("proxySettings") || input.ContainsKey("finalmask"))
                throw Invalid("Цепочки и маски транспорта в JSON-подписках Xray не поддерживаются.");
            var fragment = SubscriptionFragment(outbounds, Text(options, "dialerProxy"));

            if (scheme == "hysteria2")
            {
                var hysteria = Fields(input, "hysteriaSettings") ?? new Dictionary<string, object>();
                string auth = Text(hysteria, "auth");
                if (fragment != null || Text(hysteria, "version") != "2" || Text(input, "network") != "hysteria" ||
                    Text(input, "security") != "tls" || auth == null)
                    throw Invalid("В подписке нужен сервер Hysteria2 с TLS.");
                var stream = new Dictionary<string, object>
                {
                    { "network", "hysteria" }, { "security", "tls" }, { "tlsSettings", Tls(SubscriptionTls(input), host) },
                    { "hysteriaSettings", new { version = 2, auth = auth } }
                };
                return new XrayProfile(scheme, label, host, port, new { version = 2, address = host, port = port }, stream);
            }

            var client = new Dictionary<string, object> { { "address", host }, { "port", port } };
            if (scheme == "vless" || scheme == "vmess")
            {
                client["id"] = ValidId(Text(user, "id") ?? "");
                if (scheme == "vless")
                {
                    client["encryption"] = Text(user, "encryption") ?? "none";
                    string flow = Text(user, "flow");
                    if (flow != null)
                        client["flow"] = flow;
                }
                else
                {
                    if ((Text(user, "alterId") ?? "0") != "0")
                        throw Invalid("Серверы VMess с alterId не поддерживаются.");
                    client["security"] = Text(user, "security") ?? "auto";
                }
            }
            else
            {
                string password = Text(target, "password");
                if (password == null)
                    throw Invalid("В конфиге подписки Xray нет пароля.");
                client["password"] = password;
                if (scheme == "ss")
                {
                    string method = (Text(target, "method") ?? "").ToLowerInvariant();
                    if (!ShadowsocksMethods.Contains(method))
                        throw Invalid("Для Shadowsocks нужен поддерживаемый шифр.");
                    client["method"] = method;
                }
            }

            return new XrayProfile(scheme, label, host, port, client, Stream(SubscriptionStream(input), host, "none"), fragment);
        }

        private static Dictionary<string, object> SubscriptionFragment(Dictionary<string, object>[] outbounds, string tag)
        {
            if (tag == null)
                return null;
            var hops = outbounds.Where(outbound => Text(outbound, "tag") == tag).ToArray();
            if (hops.Length != 1 || Text(hops[0], "protocol") != "freedom")
                throw Invalid("Цепочки прокси из JSON-подписок Xray не поддерживаются.");
            var hop = hops[0];
            var settings = Fields(hop, "settings") ?? new Dictionary<string, object>();
            var input = Fields(settings, "fragment");
            var stream = Fields(hop, "streamSettings");
            var options = Fields(stream, "sockopt");
            // Only packet fragmentation can be kept without adding another endpoint or a provider-controlled dialer.
            if (input == null || settings.ContainsKey("redirect") || settings.ContainsKey("noises") ||
                hop.ContainsKey("proxySettings") || (options != null && options.ContainsKey("dialerProxy")) ||
                (stream != null && stream.Keys.Any(key => key != "sockopt")))
                throw Invalid("Выход freedom из JSON-подписки Xray должен только фрагментировать пакеты.");
            return CopyText(input, "packets", "length", "interval", "maxSplit");
        }

        private static Dictionary<string, string> SubscriptionStream(Dictionary<string, object> input)
        {
            string network = Text(input, "network") ?? "tcp", security = Text(input, "security") ?? "none";
            var query = security == "tls" ? SubscriptionTls(input) : new Dictionary<string, string>();
            query["type"] = network;
            query["security"] = security;
            if (security == "reality")
            {
                var reality = Fields(input, "realitySettings") ?? new Dictionary<string, object>();
                query["sni"] = Text(reality, "serverName");
                query["fp"] = Text(reality, "fingerprint");
                query["pbk"] = Text(reality, "publicKey") ?? Text(reality, "password");
                query["sid"] = Text(reality, "shortId");
                query["spx"] = Text(reality, "spiderX");
                query["pqv"] = Text(reality, "mldsa65Verify");
            }
            var transport = Fields(input, network + "Settings") ?? new Dictionary<string, object>();
            switch (network)
            {
                case "tcp":
                case "raw":
                    transport = Fields(input, "rawSettings") ?? Fields(input, "tcpSettings") ?? transport;
                    query["headerType"] = Text(Fields(transport, "header") ?? transport, "type");
                    break;
                case "grpc":
                    query["serviceName"] = Text(transport, "serviceName");
                    query["authority"] = Text(transport, "authority");
                    query["mode"] = Text(transport, "multiMode") == "True" ? "multi" : null;
                    break;
                case "ws":
                case "httpupgrade":
                case "xhttp":
                case "splithttp":
                    query["path"] = Text(transport, "path");
                    var headers = Fields(transport, "headers") ?? new Dictionary<string, object>();
                    query["host"] = Text(transport, "host") ?? Text(headers, "Host") ?? Text(headers, "host");
                    query["mode"] = Text(transport, "mode");
                    var extra = Fields(transport, "extra");
                    if (extra != null && (network == "xhttp" || network == "splithttp"))
                        query["extra"] = Serializer().Serialize(extra);
                    break;
            }
            return query;
        }

        private static Dictionary<string, string> SubscriptionTls(Dictionary<string, object> input)
        {
            var tls = Fields(input, "tlsSettings") ?? new Dictionary<string, object>();
            object alpn;
            var protocols = tls.TryGetValue("alpn", out alpn) ? alpn as object[] : null;
            return new Dictionary<string, string>
            {
                { "sni", Text(tls, "serverName") }, { "fp", Text(tls, "fingerprint") },
                { "vcn", Text(tls, "verifyPeerCertByName") }, { "pcs", Text(tls, "pinnedPeerCertSha256") },
                { "ech", Text(tls, "echConfigList") }, { "allowInsecure", Text(tls, "allowInsecure") },
                { "alpn", protocols == null ? null : string.Join(",", protocols.OfType<string>()) }
            };
        }

        private static Dictionary<string, object>[] Objects(Dictionary<string, object> source, string key)
        {
            object value;
            var array = source.TryGetValue(key, out value) ? value as object[] : null;
            return array == null ? Array.Empty<Dictionary<string, object>>() : array.OfType<Dictionary<string, object>>().ToArray();
        }

        private static Dictionary<string, object> SingleTarget(Dictionary<string, object> source, string key)
        {
            if (!source.ContainsKey(key))
                return source;
            var entries = Objects(source, key);
            if (entries.Length != 1)
                throw Invalid("Одна запись JSON-подписки должна описывать один сервер Xray.");
            return entries[0];
        }
    }
}
