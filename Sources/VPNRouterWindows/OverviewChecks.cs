using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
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
        private bool refresh;

        public OverviewChecks(Func<Uri, Response> fetch, Func<string, IPAddress, IPAddress, string> describeRoute)
        {
            this.fetch = fetch ?? Fetch;
            this.describeRoute = describeRoute;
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
            var response = Read(uri);
            if (response == null)
                return new Result("Нет ответа");
            string duration = elapsed.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture) + " мс";
            string body = response.Body;
            string country = trace ? TraceField(body, "loc=") : "";
            IPAddress ip;
            if (!IPAddress.TryParse(trace ? TraceField(body, "ip=") : body.Trim().Trim('"'), out ip))
                return new Result("Адрес не получен") { duration = duration };

            var geo = ReadLocation(ip);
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
            return new Result("Проверено") { address = ip.ToString(), duration = duration, location = location,
                provider = geo.org ?? "", route = route };
        }

        private Location ReadLocation(IPAddress ip)
        {
            var response = Read(new Uri("https://ipinfo.io/" + Uri.EscapeDataString(ip.ToString()) + "/json"));
            if (response != null)
            {
                try { return new JavaScriptSerializer().Deserialize<Location>(response.Body) ?? new Location(); }
                catch (ArgumentException) { }
                catch (InvalidOperationException) { }
            }
            return new Location();
        }

        private Response Read(Uri uri)
        {
            try { return fetch(uri); }
            catch (Win32Exception) { return null; }
            catch (IOException) { return null; }
        }

        private static string TraceField(string body, string key)
        {
            string line = body.Split('\n').FirstOrDefault(candidate => candidate.StartsWith(key, StringComparison.Ordinal));
            return line == null ? "" : line.Substring(key.Length).Trim();
        }

        private static Response Fetch(Uri uri)
        {
            string timeout = uri.Host == "ipinfo.io" ? "5" : "8";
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
            using (var process = Process.Start(options))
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
                Domestic = domestic;
                Time = time;
            }
            public Result Foreign { get; private set; }
            public Result Domestic { get; private set; }
            public string Time { get; private set; }
        }
    }
}
