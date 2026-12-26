using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Commutator
{
    // Owned by the desktop client. HTTPS probes run in the interactive user's session.
    internal sealed class OverviewChecks
    {
        private readonly Func<Uri, Response> fetch;
        private readonly Func<string, IPAddress, IPAddress, string> describeRoute;
        private string requestedState;
        private Task<Report> pending;
        private CancellationTokenSource active;
#if MIHOMO_TEST
        internal Task<Report> PendingCheck { get { return pending; } }
#endif

        public OverviewChecks(Func<Uri, Response> fetch, Func<string, IPAddress, IPAddress, string> describeRoute)
        {
            this.fetch = fetch;
            this.describeRoute = describeRoute;
        }

        private string observedPath;
        public Report Observe(string routingState, bool force, bool automatic = false, bool permitted = true, string path = null)
        {
            // Polling and opening the window are never triggers by themselves.
            bool changed = observedPath != (path ?? routingState);
            observedPath = automatic && permitted ? (path ?? routingState) : null;
            if (requestedState != routingState || !permitted) Invalidate();
            if (permitted && (force || (automatic && changed)) && (pending == null || pending.IsCompleted))
            {
                Invalidate();
                requestedState = routingState;
                active = new CancellationTokenSource();
                pending = RunAsync(active.Token);
            }
            if (pending == null || pending.IsFaulted || pending.IsCanceled)
                return new Report(new Result(""), new Result(""), "");
            if (pending.Status == TaskStatus.RanToCompletion)
                return pending.Result;
            return new Report(new Result("Проверка…"), new Result("Проверка…"), "");
        }

        public void Invalidate()
        {
            requestedState = null;
            pending = null;
            if (active == null) return;
            active.Cancel();
            active.Dispose();
            active = null;
        }

        private async Task<Report> RunAsync(CancellationToken stop = default(CancellationToken))
        {
            var foreign = Task.Run(() => Check(new Uri("https://cloudflare.com/cdn-cgi/trace"), true, stop), stop);
            var domestic = Task.Run(() =>
            {
                var primary = Check(new Uri("https://whatismyip.ru/api/ip"), false, stop);
                if (primary.address.Length != 0) return primary;
                var backup = Check(new Uri("https://curlmyip.ru/ip"), false, stop);
                backup.fallback = true;
                return backup;
            }, stop);
            await Task.WhenAll(foreign, domestic).ConfigureAwait(false);
            return new Report(foreign.Result, domestic.Result, DateTime.Now.ToString("HH:mm"));
        }

        private Result Check(Uri uri, bool trace, CancellationToken stop)
        {
            var elapsed = Stopwatch.StartNew();
            var response = Read(uri, stop);
            if (response == null)
                return new Result("Нет ответа");
            string duration = elapsed.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture) + " мс";
            string body = response.Body;
            string country = trace ? TraceField(body, "loc=") : "";
            IPAddress ip;
            string address = trace ? TraceField(body, "ip=") : body.Trim();
            // .NET also accepts integers and shortened IPv4 addresses such as "404".
            if (!IPAddress.TryParse(address, out ip) ||
                (ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() != address))
                return new Result("Адрес не получен") { duration = duration };

            bool loopback = IPAddress.IsLoopback(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip);
            var geo = loopback ? new Location() : ReadLocation(ip, stop);
            stop.ThrowIfCancellationRequested();
            string location = String.Join(", ", new[] { country.Length == 0 ? geo.country : country, geo.city }
                .Where(value => !String.IsNullOrWhiteSpace(value)));
            string route = "";
            IPAddress remote, local;
            if (IPAddress.TryParse(response.Remote, out remote) && IPAddress.TryParse(response.Local, out local))
            {
                try { route = describeRoute(uri.Host, remote, local); }
                catch (IOException) { }
                catch (TimeoutException) { }
                catch (UnauthorizedAccessException) { }
                catch (OperationCanceledException) { }
                catch (OpenVpnSessionException) { }
                catch (SocketException) { }
                catch (Win32Exception) { }
            }
            if (loopback)
                return new Result("Локальный адрес") { duration = duration, route = route };
            return new Result("Проверено") { address = ip.ToString(), duration = duration, location = location,
                provider = geo.org ?? "", route = route };
        }

        private Location ReadLocation(IPAddress ip, CancellationToken stop)
        {
            var response = Read(new Uri("https://ipinfo.io/" + Uri.EscapeDataString(ip.ToString()) + "/json"), stop);
            if (response != null)
            {
                try { return new JavaScriptSerializer().Deserialize<Location>(response.Body) ?? new Location(); }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
            }
            return new Location();
        }

        private Response Read(Uri uri, CancellationToken stop)
        {
            stop.ThrowIfCancellationRequested();
            try { return fetch == null ? Fetch(uri, stop) : fetch(uri); }
            catch (Win32Exception) { return null; }
            catch (IOException) { return null; }
        }

        private static string TraceField(string body, string key)
        {
            string line = body.Split('\n').FirstOrDefault(candidate => candidate.StartsWith(key, StringComparison.Ordinal));
            return line == null ? "" : line.Substring(key.Length).Trim();
        }

        private static Response Fetch(Uri uri, CancellationToken stop)
        {
            // Split the eight-second domestic check between its two endpoints.
            string timeout = uri.Host == "ipinfo.io" ? "5" : uri.Host == "cloudflare.com" ? "8" : "4";
            // Windows curl supplies the actual endpoints and uses the system TLS stack.
            // Ignore user curl settings so they cannot change the probe's output or routing.
            var options = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "curl.exe"),
                Arguments = "--disable --silent --fail --tlsv1.2 --noproxy \"*\" --proto \"=https\" " +
                    "--max-time " + timeout + " --max-filesize 16384 --user-agent curl/8 " +
                    "--write-out \"\\n%{http_code}\\t%{local_ip}\\t%{remote_ip}\" --url \"" + uri.AbsoluteUri + "\"",
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                StandardOutputEncoding = Encoding.UTF8
            };
            stop.ThrowIfCancellationRequested();
            using (var process = Process.Start(options))
            using (stop.Register(() =>
            {
                try { if (!process.HasExited) process.Kill(); }
                catch (InvalidOperationException) { }
                catch (Win32Exception) { }
            }))
            {
                // Cap even an unbounded response from older versions of curl.
                var buffer = new char[16513];
                int count = process.StandardOutput.ReadBlock(buffer, 0, buffer.Length);
                if (count == buffer.Length || !process.WaitForExit(1000))
                {
                    if (!process.HasExited)
                    {
                        try { process.Kill(); }
                        catch (InvalidOperationException) { }
                    }
                    return null;
                }
                if (process.ExitCode != 0)
                    return null;
                string text = new string(buffer, 0, count);
                int separator = text.LastIndexOf('\n');
                if (separator < 0)
                    return null;
                string[] metadata = text.Substring(separator + 1).Split('\t');
                return metadata.Length == 3 && metadata[0] == "200"
                    ? new Response(text.Substring(0, separator), metadata[1], metadata[2]) : null;
            }
        }

        internal sealed class Response
        {
            public Response(string body, string local = "", string remote = "")
            {
                Body = body;
                Local = local;
                Remote = remote;
            }
            public readonly string Body, Local, Remote;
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
                address = location = provider = duration = route = "";
            }
            public string status { get; private set; }
            public bool fallback { get; set; }
            public string address { get; set; }
            public string location { get; set; }
            public string provider { get; set; }
            public string duration { get; set; }
            public string route { get; set; }
        }

        public sealed class Report
        {
            public Report(Result foreign, Result domestic, string time)
            {
                Foreign = foreign;
                stamp = time.Length == 0 ? (DateTime?)null : DateTime.Now;
                Domestic = domestic;
            }
            public Result Foreign { get; private set; }
            public Result Domestic { get; private set; }
            private readonly DateTime? stamp;
            public string Time
            {
                get
                {
                    if (!stamp.HasValue) return "";
                    var date = stamp.Value;
                    return date.ToString(date.Date == DateTime.Today ? "HH:mm" :
                        date.Date == DateTime.Today.AddDays(-1) ? "'вчера в' HH:mm" : "dd.MM.yyyy HH:mm");
                }
            }
        }
    }
}
