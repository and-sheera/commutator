using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace Commutator
{
    internal sealed class XraySubscription
    {
        // What an empty User-Agent sends to the provider.
        public const string DefaultUserAgent = "Commutator/Windows";
        public string Address { get; set; }
        public string UserAgent { get; set; }
        public long NextAttempt { get; set; }
        public string Error { get; set; }
        public XraySubscriptionSnapshot Snapshot { get; set; }

        public XraySubscription()
        {
            Snapshot = new XraySubscriptionSnapshot();
        }

        public static Uri HttpsAddress(string address)
        {
            Uri uri;
            if (address.Length > 4096 || address.Any(char.IsControl) ||
                !Uri.TryCreate(address, UriKind.Absolute, out uri) || uri.Scheme != Uri.UriSchemeHttps ||
                uri.Host.Length == 0 || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0)
                throw new OpenVpnSessionException("Укажите HTTPS-адрес подписки Xray.");
            return uri;
        }

        public static string ValidateUserAgent(string value)
        {
            value = value.Trim(' ');
            if (value.Length > 256 || value.Any(c => c < 32 || c > 126))
                throw new OpenVpnSessionException("User-Agent должен занимать одну строку ASCII длиной до 256 символов.");
            return value;
        }

        public static XraySubscriptionSnapshot Download(string address, string userAgent)
        {
            Uri uri = HttpsAddress(address);
            var elapsed = Stopwatch.StartNew();
            try
            {
                for (int redirects = 0; redirects <= 5; redirects++)
                {
                    int remaining = 15000 - (int)elapsed.ElapsedMilliseconds;
                    if (remaining <= 0)
                        break;
                    var request = (HttpWebRequest)WebRequest.Create(uri);
                    // A provider must never receive the service account's credentials or a proxy's credentials.
                    request.Proxy = null;
                    request.Credentials = null;
                    request.AllowAutoRedirect = false;
                    request.UserAgent = userAgent.Length == 0 ? DefaultUserAgent : userAgent;
                    request.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.BypassCache);
                    request.Timeout = request.ReadWriteTimeout = remaining;
                    request.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
                    using (var deadline = new Timer(_ => request.Abort(), null, remaining, Timeout.Infinite))
                    using (var response = (HttpWebResponse)request.GetResponse())
                    {
                        int code = (int)response.StatusCode;
                        if (code >= 200 && code < 300)
                            return ReadResponse(response);
                        if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
                        {
                            Uri target;
                            string location = response.Headers["Location"];
                            if (string.IsNullOrEmpty(location) || !Uri.TryCreate(uri, location, out target))
                                throw new OpenVpnSessionException("Некорректное перенаправление подписки Xray.");
                            uri = HttpsAddress(target.AbsoluteUri);
                            continue;
                        }
                        throw HttpError(response.StatusCode);
                    }
                }
                throw new OpenVpnSessionException("Загрузка подписки Xray прервана из-за перенаправлений или истечения времени ожидания.");
            }
            catch (WebException failure)
            {
                using (var response = failure.Response as HttpWebResponse)
                    if (response != null)
                        throw HttpError(response.StatusCode);
                throw new OpenVpnSessionException("Не удалось загрузить подписку Xray по HTTPS.");
            }
            catch (IOException) { throw new OpenVpnSessionException("Соединение прервалось при загрузке подписки Xray."); }
            catch (DecoderFallbackException) { throw new OpenVpnSessionException("Список серверов подписки должен быть в UTF-8."); }
        }

        private static XraySubscriptionSnapshot ReadResponse(HttpWebResponse response)
        {
            using (var stream = response.GetResponseStream())
            using (var body = new MemoryStream())
            {
                byte[] buffer = new byte[8192];
                int count;
                while ((count = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    if (body.Length + count > XraySubscriptionSnapshot.MaxBytes)
                        throw new OpenVpnSessionException("Список серверов подписки слишком большой.");
                    body.Write(buffer, 0, count);
                }
                return XraySubscriptionSnapshot.Parse(OpenVpnProfile.Utf8.GetString(body.GetBuffer(), 0, (int)body.Length),
                    response.Headers);
            }
        }

        private static OpenVpnSessionException HttpError(HttpStatusCode code)
        {
            return new OpenVpnSessionException("Сервер подписки Xray ответил HTTP " + (int)code + ".");
        }
    }

    internal sealed class XraySubscriptionSnapshot
    {
        public const int MaxBytes = 512 * 1024;
        private static readonly CultureInfo Invariant = CultureInfo.InvariantCulture;
        public string Title { get; set; }
        public string Announcement { get; set; }
        public string SupportPage { get; set; }
        public string ProviderPage { get; set; }
        public string Used { get; set; }
        public string Total { get; set; }
        public string Expires { get; set; }
        public double Hours { get; set; }
        public XraySubscriptionServer[] Servers { get; set; }

        public XraySubscriptionSnapshot()
        {
            Title = Announcement = SupportPage = ProviderPage = Used = Total = Expires = "";
            Hours = 12;
            Servers = Array.Empty<XraySubscriptionServer>();
        }

        public static JavaScriptSerializer Serializer()
        {
            // The cache can also contain one unavailable server per saved direction.
            return new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024, RecursionLimit = 24 };
        }

        public static XraySubscriptionSnapshot Parse(string body, WebHeaderCollection headers)
        {
            // The shared core reads the list and the provider's headers, as the Mac does.
            var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string name in headers.AllKeys)
                names[name.ToLowerInvariant()] = headers[name];
            var parsed = (Dictionary<string, object>)RoutingCore.Call("xray_subscription", new { body = body, headers = names });
            var result = new XraySubscriptionSnapshot
            {
                Servers = ((object[])parsed["servers"]).Cast<Dictionary<string, object>>().Select(server =>
                {
                    var profile = new XrayProfile(server);
                    return new XraySubscriptionServer
                    {
                        Source = profile.Source, Json = profile.Source.StartsWith("{", StringComparison.Ordinal),
                        Name = profile.Name, Endpoint = profile.Endpoint, Protocol = profile.Protocol,
                        Fingerprint = profile.Fingerprint
                    };
                }).ToArray(),
                Title = Text(parsed, "title"),
                Announcement = Text(parsed, "announce"),
                SupportPage = Text(parsed, "support_url"),
                ProviderPage = Text(parsed, "web_page_url"),
                Used = Number(parsed, "used"),
                Total = Number(parsed, "total"),
                Expires = Number(parsed, "expires")
            };
            object hours;
            if (parsed.TryGetValue("hours", out hours) && hours != null)
                result.Hours = Convert.ToDouble(hours, Invariant);
            return result;
        }

        public void PreserveSelections(XraySubscriptionSnapshot previous, Func<string, bool> assigned)
        {
            // The core decides which refreshed server a route's pick is, as on the Mac.
            Func<XraySubscriptionServer, object> known = server =>
                new { name = server.Name, fingerprint = server.Fingerprint, identity = server.Identity };
            var picked = previous.Servers.Select((server, index) => new { server, index })
                .Where(item => assigned(item.server.Key)).Select(item => item.index).ToArray();
            var matched = (Dictionary<string, object>)RoutingCore.Call("match_xray_servers", new
            {
                previous = previous.Servers.Select(known).ToArray(),
                current = Servers.Select(known).ToArray(),
                assigned = picked
            });
            var matches = (object[])matched["matches"];
            for (int index = 0; index < Servers.Length; index++)
                Servers[index].Key = matches[index] == null ? Guid.NewGuid().ToString("N") : previous.Servers[(int)matches[index]].Key;

            // Retain a selected server's last config if it disappears. Never silently replace its tunnel.
            var retained = ((object[])matched["retained"]).Select(index => previous.Servers[(int)index]).ToArray();
            foreach (var server in retained)
                server.Unavailable = true;
            Servers = Servers.Concat(retained).ToArray();
        }

        private static string Text(Dictionary<string, object> source, string key)
        {
            object value;
            return source.TryGetValue(key, out value) ? value as string ?? "" : "";
        }

        private static string Number(Dictionary<string, object> source, string key)
        {
            object value;
            return source.TryGetValue(key, out value) && value != null ? Convert.ToString(value, Invariant) : "";
        }
    }

    internal sealed class XraySubscriptionServer
    {
        public string Key { get; set; }
        public string Source { get; set; }
        public bool Json { get; set; }
        public string Name { get; set; }
        public string Endpoint { get; set; }
        public string Protocol { get; set; }
        public string Fingerprint { get; set; }
        public bool Unavailable { get; set; }
        internal string Identity { get { return Protocol + "\n" + Endpoint + "\n" + Name; } }

        public XrayProfile ReadProfile()
        {
            return Json ? XrayProfile.ParseSubscriptionConfig(Source) : XrayProfile.Parse(Source);
        }
    }
}
