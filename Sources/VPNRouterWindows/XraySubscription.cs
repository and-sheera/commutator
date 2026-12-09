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
        private const int MaxServerBytes = 8192;
        private const int MaxServers = 128;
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
            if (OpenVpnProfile.Utf8.GetByteCount(body) > MaxBytes)
                throw new OpenVpnSessionException("Список серверов подписки слишком большой.");
            body = body.Trim().TrimStart('\ufeff').Trim();
            if (body.IndexOf("://", StringComparison.Ordinal) < 0 && !IsJson(body))
                body = (XrayProfile.DecodeBase64(string.Concat(body.Where(c => !char.IsWhiteSpace(c)))) ?? "").Trim().TrimStart('\ufeff').Trim();

            var servers = new List<XraySubscriptionServer>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            bool json = IsJson(body);
            foreach (string source in json ? Configs(body) : body.Split('\n'))
            {
                string entry = source.Trim();
                if (entry.Length == 0 || OpenVpnProfile.Utf8.GetByteCount(entry) > MaxServerBytes)
                    continue;
                try
                {
                    var profile = json ? XrayProfile.ParseSubscriptionConfig(entry) : XrayProfile.Parse(entry);
                    string fingerprint = profile.Fingerprint;
                    if (!seen.Add(profile.Name + "\n" + fingerprint))
                        continue;
                    servers.Add(new XraySubscriptionServer
                    {
                        Source = entry, Json = json, Name = profile.Name, Endpoint = profile.Endpoint,
                        Protocol = profile.Protocol, Fingerprint = fingerprint
                    });
                }
                catch (OpenVpnSessionException) { /* Mixed subscriptions can contain unsupported entries. */ }
                if (servers.Count > MaxServers)
                    throw new OpenVpnSessionException("В подписке больше 128 поддерживаемых серверов.");
            }
            if (servers.Count == 0)
                throw new OpenVpnSessionException("В подписке Xray нет поддерживаемых серверов.");

            var result = new XraySubscriptionSnapshot
            {
                Servers = servers.ToArray(),
                Title = HeaderText(headers["profile-title"], 80),
                Announcement = HeaderText(headers["announce"], 500),
                SupportPage = WebPage(headers["support-url"]),
                ProviderPage = WebPage(headers["profile-web-page-url"])
            };
            double hours;
            if (double.TryParse(headers["profile-update-interval"], NumberStyles.Float, Invariant, out hours) &&
                hours > 0 && !double.IsInfinity(hours))
                result.Hours = Math.Max(1, Math.Min(hours, 24 * 365));
            var traffic = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            foreach (string part in (headers["subscription-userinfo"] ?? "").Split(';'))
            {
                var pair = part.Split('=');
                long value;
                if (pair.Length == 2 && long.TryParse(pair[1], NumberStyles.Integer, Invariant, out value) && value >= 0)
                    traffic[pair[0].Trim()] = value;
            }
            long upload, download, total, expires;
            bool hasUpload = traffic.TryGetValue("upload", out upload);
            bool hasDownload = traffic.TryGetValue("download", out download);
            if (hasUpload || hasDownload)
                result.Used = ((decimal)upload + download).ToString(Invariant);
            if (traffic.TryGetValue("total", out total))
                result.Total = total.ToString(Invariant);
            if (traffic.TryGetValue("expire", out expires) && expires > 0 && expires <= 253402300799)
                result.Expires = expires.ToString(Invariant);
            return result;
        }

        public void PreserveSelections(XraySubscriptionSnapshot previous, Func<string, bool> assigned)
        {
            var unmatched = previous.Servers.ToList();
            // Match the exact outbound and label first to tell apart several credentials at the same endpoint.
            foreach (var server in Servers)
            {
                var match = unmatched.FirstOrDefault(old => old.Fingerprint == server.Fingerprint && old.Name == server.Name);
                if (match != null)
                {
                    server.Key = match.Key;
                    unmatched.Remove(match);
                }
            }
            MatchUnique(unmatched, server => server.Fingerprint);
            // A provider can rotate credentials while retaining a uniquely named server at the same endpoint.
            MatchUnique(unmatched, server => server.Identity);
            foreach (var server in Servers.Where(server => server.Key == null))
                server.Key = Guid.NewGuid().ToString("N");

            // Retain a selected server's last config if it disappears. Never silently replace its tunnel.
            var retained = unmatched.Where(server => assigned(server.Key)).ToArray();
            foreach (var server in retained)
                server.Unavailable = true;
            Servers = Servers.Concat(retained).ToArray();
        }

        private void MatchUnique(List<XraySubscriptionServer> unmatched, Func<XraySubscriptionServer, string> key)
        {
            var newGroups = Servers.Where(server => server.Key == null).ToLookup(key, StringComparer.Ordinal);
            var oldGroups = unmatched.ToLookup(key, StringComparer.Ordinal);
            foreach (var group in newGroups)
            {
                var old = oldGroups[group.Key].ToArray();
                if (old.Length == 1 && group.Count() == 1)
                {
                    group.First().Key = old[0].Key;
                    unmatched.Remove(old[0]);
                }
            }
        }

        private static bool IsJson(string body) { return body.StartsWith("[") || body.StartsWith("{"); }

        private static IEnumerable<string> Configs(string body)
        {
            var serializer = Serializer();
            object root;
            try { root = serializer.DeserializeObject(body); }
            catch (ArgumentException) { throw new OpenVpnSessionException("Некорректный JSON подписки Xray."); }
            catch (InvalidOperationException) { throw new OpenVpnSessionException("Некорректный JSON подписки Xray."); }
            var configs = root as object[] ?? new[] { root };
            return configs.OfType<Dictionary<string, object>>().Select(config => serializer.Serialize(config));
        }

        private static string HeaderText(string value, int limit)
        {
            value = value ?? "";
            if (value.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
                value = XrayProfile.DecodeBase64(value.Substring(7)) ?? "";
            return string.Concat(value.Where(c => !char.IsControl(c)).Take(limit)).Trim();
        }

        private static string WebPage(string value)
        {
            Uri uri;
            if (value == null || value.Length > 512 || value.Any(char.IsControl) ||
                !Uri.TryCreate(value, UriKind.Absolute, out uri) || uri.UserInfo.Length != 0 ||
                (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
                return "";
            return value;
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
