using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;

namespace Commutator
{
    internal abstract class RoutingTunnel : IDisposable
    {
        public readonly Dictionary<IPAddress, Action> Endpoints = new Dictionary<IPAddress, Action>();
        public readonly List<string> RuntimeDirectories = new List<string>();
        public DnsUpstream Upstream { get; protected set; }
        public uint Index { get { return Upstream == null ? 0 : Upstream.Index; } }
        public bool WasRequested { get; protected set; }
        public virtual string DisconnectedMessage { get { return "Нет подключения"; } }
        public abstract bool HasExited { get; }
        public virtual bool StartupFailed { get { return HasExited; } }
        public abstract Task<string> ExitMessageAsync();
        public abstract bool Refresh(Action<IPAddress> reserve);
        public abstract bool IsRestored();
        public virtual void SignalStop() { }
        public abstract Task WaitForExitAsync();
        public abstract void Dispose();
    }
}
