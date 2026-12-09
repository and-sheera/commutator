using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Cache;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Commutator
{
    // Owned by the desktop client. HTTPS probes run in the interactive user's session.
    internal sealed class OverviewChecks
    {
        private readonly Func<Uri, string> fetch;
        private string requestedState;
        private Task<Report> pending;
        private bool refresh;

        public OverviewChecks(Func<Uri, string> fetch = null)
        {
            this.fetch = fetch ?? Fetch;
        }

        public Report Observe(string routingState, bool force)
        {
            refresh |= requestedState != routingState || force;
            requestedState = routingState;
            if (pending == null || refresh && pending.IsCompleted)
            {
                refresh = false;
                pending = RunAsync();
            }
            return !refresh && pending.Status == TaskStatus.RanToCompletion
                ? pending.Result
                : new Report(new Result("Проверка…"), new Result("Проверка…"), "");
        }

        public void Invalidate() { refresh = true; }

        private async Task<Report> RunAsync()
        {
            var foreign = Task.Run(() => Check(new Uri("https://cloudflare.com/cdn-cgi/trace"), true));
            var domestic = Task.Run(() => Check(new Uri("https://yandex.ru/internet/api/v0/ip"), false));
            await Task.WhenAll(foreign, domestic).ConfigureAwait(false);
            return new Report(foreign.Result, domestic.Result, DateTime.Now.ToString("HH:mm"));
        }

        private Result Check(Uri uri, bool trace)
        {
            var elapsed = Stopwatch.StartNew();
            string body = Read(uri);
            if (body == null)
                return new Result("Нет ответа");
            string duration = elapsed.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture) + " мс";
            string country = trace ? TraceField(body, "loc=") : "";
            IPAddress ip;
            if (!IPAddress.TryParse(trace ? TraceField(body, "ip=") : body.Trim().Trim('"'), out ip))
                return new Result("Адрес не получен") { duration = duration };

            var geo = ReadLocation(ip);
            string location = String.Join(", ", new[] { country.Length == 0 ? geo.country : country, geo.city }
                .Where(value => !String.IsNullOrWhiteSpace(value)));
            return new Result("Проверено") { address = ip.ToString(), duration = duration, location = location, provider = geo.org ?? "" };
        }

        private Location ReadLocation(IPAddress ip)
        {
            string body = Read(new Uri("https://ipinfo.io/" + Uri.EscapeDataString(ip.ToString()) + "/json"));
            if (body != null)
            {
                try { return new JavaScriptSerializer().Deserialize<Location>(body) ?? new Location(); }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
            }
            return new Location();
        }

        private string Read(Uri uri)
        {
            try { return fetch(uri); }
            catch (WebException error)
            {
                if (error.Response != null)
                    error.Response.Dispose();
                return null;
            }
            catch (IOException) { return null; }
        }

        private static string TraceField(string body, string key)
        {
            string line = body.Split('\n').FirstOrDefault(candidate => candidate.StartsWith(key, StringComparison.Ordinal));
            return line == null ? "" : line.Substring(key.Length).Trim();
        }

        private static string Fetch(Uri uri)
        {
            var request = (HttpWebRequest)WebRequest.Create(uri);
            request.Proxy = null;
            request.AllowAutoRedirect = false;
            request.KeepAlive = false;
            request.UserAgent = "curl/8";
            request.CachePolicy = new RequestCachePolicy(RequestCacheLevel.NoCacheNoStore);
            int timeout = uri.Host == "ipinfo.io" ? 5000 : 8000;
            request.Timeout = timeout;
            request.ReadWriteTimeout = timeout;
            using (var deadline = new Timer(_ => request.Abort(), null, timeout, Timeout.Infinite))
            using (var response = (HttpWebResponse)request.GetResponse())
            using (var reader = new StreamReader(response.GetResponseStream()))
            {
                // The endpoints return short text. Cap the read even when no content length is supplied.
                var buffer = new char[16385];
                int count = reader.ReadBlock(buffer, 0, buffer.Length);
                return response.StatusCode == HttpStatusCode.OK && count < buffer.Length
                    ? new string(buffer, 0, count) : null;
            }
        }

        private sealed class Location
        {
            public string country { get; set; }
            public string city { get; set; }
            public string org { get; set; }
        }

        public sealed class Result
        {
            public Result(string status)
            {
                this.status = status;
                address = location = provider = duration = "";
            }
            public string status { get; private set; }
            public string address { get; set; }
            public string location { get; set; }
            public string provider { get; set; }
            public string duration { get; set; }
        }

        public sealed class Report
        {
            public Report(Result foreign, Result domestic, string time)
            {
                Foreign = foreign;
                Domestic = domestic;
                Time = time;
            }
            public Result Foreign { get; private set; }
            public Result Domestic { get; private set; }
            public string Time { get; private set; }
        }
    }
}
