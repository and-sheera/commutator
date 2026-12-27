using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Commutator
{
    internal sealed partial class SplitRoutingSession
    {
        internal sealed partial class VirtualAdapter
        {
            private const string ProbeAddress = "192.0.2.17";
            private static string ProbeHost(string adapter) { return adapter + ".commutator.test"; }
#if MIHOMO_TEST
            internal Func<byte[], Task<byte[]>> TestExchange;
#endif

            internal static IPAddress TunAddress(IPPrefix pool)
            {
                var bytes = pool.Address.GetAddressBytes();
                if (bytes.Length != 4 || pool.Prefix < 15 || pool.Prefix > 21) throw new InvalidDataException();
                bytes[3] = 1;
                return new IPAddress(bytes);
            }

            // A real DNS exchange also checks that the listener has started.
            private bool DnsReady(CancellationToken stop)
            {
                var query = DnsQuestion.AddressQuery(ProbeHost(name));
                byte[] answer;
                try
                {
                    var pending = Exchange(query, stop);
                    // Bound the startup thread even if a socket continuation stalls.
                    if (Task.WaitAny(new Task[] { pending }, SplitDnsProxy.TimeoutMilliseconds, stop) < 0)
                        throw new TimeoutException();
                    answer = pending.GetAwaiter().GetResult();
                }
                catch (SocketException error)
                {
                    if (error.SocketErrorCode == SocketError.ConnectionRefused) return false;
                    throw;
                }
                stop.ThrowIfCancellationRequested();
                if (!ReadAlias(DnsQuestion.Read(query), query, answer).Equals(IPAddress.Parse(ProbeAddress)))
                    throw new InvalidDataException();
                if (checkpoint != null)
                {
                    // A clean exit and digest do not prove that the engine actually
                    // loaded the allocation cursor. Never admit a rewound pool.
                    var probe = DnsQuestion.AddressQuery(Guid.NewGuid().ToString("N") + ".commutator.test");
                    var reply = Exchange(probe, stop).GetAwaiter().GetResult();
                    var alias = ReadAlias(DnsQuestion.Read(probe), probe, reply);
                    if (!activePool.Contains(alias) || PoolOffset(alias) != highest + 4)
                        throw new InvalidDataException();
                    highest++;
                    checkpoint = null;
                }
                return true;
            }

            private async Task<byte[]> Exchange(byte[] query, CancellationToken stop, Action<int> progress = null)
            {
                stop.ThrowIfCancellationRequested();
#if MIHOMO_TEST
                if (TestExchange != null) return await TestExchange(query).ConfigureAwait(false);
#endif
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop, lifetime.Token))
                using (var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true })
                using (deadline.Token.Register(client.Close))
                {
                    deadline.CancelAfter(SplitDnsProxy.TimeoutMilliseconds);
                    try
                    {
                        await client.ConnectAsync(IPAddress.Loopback, dnsPort).ConfigureAwait(false);
                        if (progress != null) progress(1);
                        var stream = client.GetStream();
                        await SplitDnsProxy.WriteFrameAsync(stream, query, deadline.Token).ConfigureAwait(false);
                        if (progress != null) progress(2);
                        var answer = await SplitDnsProxy.ReadFrameAsync(stream, deadline.Token).ConfigureAwait(false);
                        deadline.Token.ThrowIfCancellationRequested();
                        return answer;
                    }
                    catch
                    {
                        stop.ThrowIfCancellationRequested();
                        lifetime.Token.ThrowIfCancellationRequested();
                        if (deadline.IsCancellationRequested) throw new TimeoutException();
                        throw;
                    }
                }
            }

            private static byte[] LeaseQuery(string host, bool v6, byte[] client = null)
            {
                var query = DnsQuestion.AddressQuery(host);
                if (v6) query[query.Length - 3] = 28;
                if (client != null) Buffer.BlockCopy(client, 0, query, 0, 2);
                return query;
            }

            private static IPAddress ReadAlias(DnsQuestion question, byte[] query, byte[] reply)
            {
                var addresses = question.ValidateResponse(query, reply);
                if (addresses.Length != 1 || !question.IsAddressSet(addresses) || (reply[3] & 15) != 0)
                    throw new InvalidDataException();
                return addresses[0];
            }
        }
    }
}
