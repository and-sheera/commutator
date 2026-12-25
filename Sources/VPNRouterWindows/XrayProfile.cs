using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Web.Script.Serialization;

namespace Commutator
{
    // The shared core reads Xray links and subscription configs for both services against one
    // list of what a server may set; this side pins the dial addresses and runs the engine.
    internal sealed class XrayProfile
    {
        private static readonly HashSet<string> Schemes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "vless", "vmess", "trojan", "ss", "hysteria2", "hy2"
        };
        private readonly string outbounds;
        public readonly string Name, Protocol, Host, Endpoint, DownloadHost, Source;
        public string Fingerprint
        {
            get
            {
                using (var hash = System.Security.Cryptography.SHA256.Create())
                    return Convert.ToBase64String(hash.ComputeHash(OpenVpnProfile.Utf8.GetBytes(outbounds)));
            }
        }

        internal XrayProfile(Dictionary<string, object> server)
        {
            Name = (string)server["name"];
            Protocol = (string)server["title"];
            Host = (string)server["host"];
            int port = Convert.ToInt32(server["port"], CultureInfo.InvariantCulture);
            Endpoint = (Host.Contains(":") ? "[" + Host + "]" : Host) + ":" + port.ToString(CultureInfo.InvariantCulture);
            outbounds = (string)server["outbounds"];
            DownloadHost = server["download_host"] as string;
            Source = (string)server["source"];
        }

        public static bool Recognizes(string source)
        {
            string text = source.Trim();
            int end = text.IndexOf("://", StringComparison.Ordinal);
            return end > 0 && Schemes.Contains(text.Substring(0, end));
        }

        public static XrayProfile Parse(string source)
        {
            return new XrayProfile((Dictionary<string, object>)RoutingCore.Call("parse_xray_link", new { text = source }));
        }

        // One config of a JSON subscription, kept as the provider sent it and read again on use.
        public static XrayProfile ParseSubscriptionConfig(string source)
        {
            var parsed = (Dictionary<string, object>)RoutingCore.Call("parse_xray", new { text = source });
            return new XrayProfile((Dictionary<string, object>)((object[])parsed["servers"])[0]);
        }

#if MIHOMO_TEST
        public string RuntimeConfig(IPAddress endpoint, string adapter, string physicalAdapter, IPAddress address,
            int probePort, string probeUser, string probePassword, IPAddress downloadEndpoint = null)
        {
            var serializer = new JavaScriptSerializer { RecursionLimit = 24 };
            var chain = (object[])serializer.DeserializeObject(outbounds);
            var proxy = (Dictionary<string, object>)chain[0];
            var settings = (Dictionary<string, object>)proxy["settings"];
            var stream = (Dictionary<string, object>)proxy["streamSettings"];
            // The service resolves and pins the dial address before enabling system DNS. TLS still uses the link's name.
            settings["address"] = endpoint.ToString();
            var socketOptions = new { @interface = physicalAdapter };
            var list = new List<object> { proxy };
            if (chain.Length == 1)
                stream["sockopt"] = socketOptions;
            else
            {
                // The fragmenting hop leaves on the physical adapter too, never through a tunnel.
                stream["sockopt"] = new { @interface = physicalAdapter, dialerProxy = "fragment" };
                var hop = (Dictionary<string, object>)chain[1];
                hop["streamSettings"] = new { sockopt = socketOptions };
                list.Add(hop);
            }
            var download = Fields(Fields(Fields(stream, "xhttpSettings"), "extra"), "downloadSettings");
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
                outbounds = list
            });
        }

        private static Dictionary<string, object> Fields(Dictionary<string, object> source, string key)
        {
            object value;
            return source != null && source.TryGetValue(key, out value) ? value as Dictionary<string, object> : null;
        }
#endif
    }
}
