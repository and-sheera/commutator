using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;

namespace Commutator
{
    // Modern Standby can leave ServiceBase without a Suspend/Resume pair.
    // Subscribe only to new records: a historical sleep must never stop today's VPN.
    internal sealed class WindowsNetworkEvents : IDisposable
    {
        internal const string Power = "Microsoft-Windows-Kernel-Power";
        internal const string Wifi = "Microsoft-Windows-WLAN-AutoConfig";
        private const string Ncsi = "Microsoft-Windows-NCSI";
        private readonly RoutingController controller;
        private readonly Action checkNetwork;
        private readonly Func<bool> singleWifiGateway;
        private readonly List<EventLogWatcher> watchers = new List<EventLogWatcher>();
        private int disposed;

        internal WindowsNetworkEvents(RoutingController controller, Action checkNetwork, Func<bool> singleWifiGateway = null)
        {
            this.controller = controller;
            this.checkNetwork = checkNetwork;
            this.singleWifiGateway = singleWifiGateway ?? SystemNetwork.HasSingleWifiGateway;
        }

        public void Start()
        {
            Watch("System", Power, "EventID=506 or EventID=507 or EventID=172");
            Watch("System", Wifi, "EventID=4003");
            Watch(Wifi + "/Operational", Wifi, "EventID=8000 or EventID=8001 or EventID=8002 or EventID=8003");
            Watch(Ncsi + "/Operational", Ncsi, "EventID=4042");
        }

        private void Watch(string log, string provider, string filter)
        {
            EventLogWatcher watcher = null;
            try
            {
                var query = new EventLogQuery(log, PathType.LogName,
                    "*[System[Provider[@Name='" + provider + "'] and (" + filter + ")]]");
                watcher = new EventLogWatcher(query, null, false);
                watcher.EventRecordWritten += (source, args) =>
                {
                    using (var record = args.EventRecord)
                    {
                        if (Volatile.Read(ref disposed) != 0) return;
                        try
                        {
                            if (args.EventException != null)
                            {
                                controller.EventSourceError(provider, args.EventException);
                                if (provider == Power) controller.EndModernStandby();
                                return;
                            }
                            if (record != null && record.ProviderName == Ncsi && provider == Ncsi && record.Id == 4042)
                            {
                                if (!controller.DiagnosticsRequested()) return;
                                RecordCapability(record);
                            }
                            else if (record != null && record.ProviderName == provider)
                            {
                                Guid? adapter = null;
                                Guid id;
                                if (provider == Wifi && (record.Id == 8003 || record.Id == 8001) &&
                                    Guid.TryParse(Convert.ToString(Field(record, "InterfaceGuid"), CultureInfo.InvariantCulture), out id))
                                    adapter = id;
                                Receive(provider, record.Id, record.TimeCreated,
                                    NumericField(record, provider == Power ? "Reason" : record.Id == 4003 ? "ChangeReason" : "ReasonCode"),
                                    record.Id == 4003 ? NumericField(record, "Event") : null, adapter);
                            }
                        }
                        catch (Exception error) { controller.EventSourceError(provider, error); }
                    }
                };
                watcher.Enabled = true;
                watchers.Add(watcher);
            }
            catch (Exception error)
            {
                // Some Windows editions have no WLAN service or disable its operational log.
                if (watcher != null) watcher.Dispose();
                controller.EventSourceError(provider, error);
            }
        }

        [DllImport("iphlpapi.dll")]
        private static extern uint ConvertInterfaceLuidToIndex(ref ulong luid, out uint index);

        private void RecordCapability(EventRecord record)
        {
            // Capability includes passive observations. Never use it to start or stop routing.
            var fields = record.Properties;
            if (fields.Count < 6 || !(fields[1].Value is ulong) || !(fields[2].Value is uint) ||
                !(fields[3].Value is uint) || !(fields[4].Value is uint) || !record.TimeCreated.HasValue) return;
            var luid = (ulong)fields[1].Value;
            uint index;
            var adapter = ConvertInterfaceLuidToIndex(ref luid, out index) == 0 ? index.ToString() : "?";
            controller.SystemEvent("NCSI · состояние сети · интерфейс=" + adapter +
                " family=" + fields[2].Value + " capability=" + fields[3].Value +
                " reason=" + fields[4].Value +
                " времяWindowsUTC=" + record.TimeCreated.Value.ToUniversalTime()
                    .ToString("yyyy-MM-dd'T'HH:mm:ss.fff", CultureInfo.InvariantCulture), false, null);
        }

        private static object Field(EventRecord record, string key)
        {
            // Read only the requested field. Rendered WLAN messages include SSID, MAC and profile names.
            var item = record as EventLogRecord;
            if (item == null) return null;
            try
            {
                using (var selector = new EventLogPropertySelector(new[] { "Event/EventData/Data[@Name='" + key + "']" }))
                {
                    var fields = item.GetPropertyValues(selector);
                    if (fields.Count == 1) return fields[0];
                }
            }
            catch (EventLogException) { }
            return null;
        }

        private static uint? NumericField(EventRecord record, string key)
        {
            uint code;
            return uint.TryParse(Convert.ToString(Field(record, key), CultureInfo.InvariantCulture), out code)
                ? code : (uint?)null;
        }

        internal void Receive(string provider, int id, DateTime? time, uint? reason, uint? recovery = null,
            Guid? adapter = null)
        {
            if (Volatile.Read(ref disposed) != 0) return;
            string text;
            if (provider == Power)
            {
                if (id == 506) text = "Modern Standby · вход";
                else if (id == 507) text = "Modern Standby · выход";
                else if (id == 172) text = "Питание · состояние сети в режиме ожидания";
                else return;
            }
            else if (provider == Wifi)
            {
                switch (id)
                {
                    case 4003: text = "Wi-Fi · Windows восстанавливает подключение"; break;
                    case 8000: text = "Wi-Fi · подключение"; break;
                    case 8001: text = "Wi-Fi · подключено"; break;
                    case 8002: text = "Wi-Fi · ошибка подключения"; break;
                    case 8003: text = "Wi-Fi · отключено"; break;
                    default: return;
                }
            }
            else return;
            DateTime? reset = id == 4003 && recovery == 4 && time.HasValue && singleWifiGateway()
                ? time.Value.ToUniversalTime() : (DateTime?)null;
            DateTime? link = (id == 8003 || id == 8001) && time.HasValue ? time.Value.ToUniversalTime() : (DateTime?)null;
            controller.SystemEvent(text + " · событие=" + id + (reason.HasValue ? " причина=" + reason : "") +
                (recovery.HasValue ? " восстановление=" + recovery : "") +
                (time.HasValue ? " времяWindowsUTC=" + time.Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff",
                    CultureInfo.InvariantCulture) : ""), provider == Wifi && (id == 4003 || id == 8002 || id == 8003), reset,
                adapter, link);
            // Event-log delivery may lag behind the power broadcasts. A screen
            // transition must neither stop a live session nor undo a real Suspend.
            if (provider == Power && id == 507) controller.EndModernStandby();
            if (provider == Wifi || id == 507) checkNetwork();
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            foreach (var watcher in watchers) watcher.Dispose();
        }
    }
}
