using System;
using System.IO;
using Field = Commutator.WcmBadStateTracking.Field;
using Value = Commutator.WcmBadStateTracking.Value;

namespace Commutator
{
    internal static class WcmBadStateTrackingTests
    {
        // Never open a registry key or a WFP session in these tests.
        private sealed class Store
        {
            public Value Ownership, Tracking;
            public string FailAt, Warning;
            public string Trace = "";

            public void Step(string operation)
            {
                Trace += operation + " ";
                if (operation == FailAt) throw new IOException("private fixture data");
            }

            public void Guard(GuardMode mode)
            {
                Trace = "";
                WcmBadStateTracking.SetGuard(mode, guard => Step(guard.ToString()),
                    active => WcmBadStateTracking.Update(new Transaction(this), active), message => Warning = message);
            }

            public void Check(Value ownership, Value tracking)
            {
                if (Ownership != ownership || Tracking != tracking)
                    throw new Exception("Unexpected WCM ownership or setting after " + Trace);
            }
        }

        private sealed class Transaction : WcmBadStateTracking.ITransaction
        {
            private readonly Store store;
            private Value ownership, tracking;

            public Transaction(Store store)
            {
                this.store = store;
                ownership = store.Ownership;
                tracking = store.Tracking;
            }

            public Value Read(Field field)
            {
                store.Step("read" + field);
                return field == Field.Ownership ? ownership : tracking;
            }

            private void Write(Field field, Value value)
            {
                store.Step((value == Value.Missing ? "remove" : "put") + field);
                if (field == Field.Ownership) ownership = value;
                else tracking = value;
            }

            public void Put(Field field) { Write(field, Value.Expected); }
            public void Remove(Field field) { Write(field, Value.Missing); }

            public void Commit()
            {
                store.Step("commit");
                store.Ownership = ownership;
                store.Tracking = tracking;
            }
        }

        internal static void Run()
        {
            var store = new Store();
            store.Guard(GuardMode.UntilReboot);
            store.Check(Value.Expected, Value.Expected);
            if (store.Trace != "UntilReboot readOwnership readTracking putOwnership putTracking commit ")
                throw new Exception("Unexpected WCM activation order " + store.Trace);
            store.Guard(GuardMode.RestoreAtBoot);
            store.Check(Value.Expected, Value.Expected);
            if (store.Trace.Contains("commit")) throw new Exception("Replaced WCM at service restart");
            store.Guard(GuardMode.Off);
            store.Check(Value.Missing, Value.Missing);
            if (store.Trace != "Off readOwnership readTracking removeTracking removeOwnership commit ")
                throw new Exception("Unexpected WCM restoration order " + store.Trace);
            store.Guard(GuardMode.Off);
            if (store.Trace != "Off readOwnership ") throw new Exception("Unowned WCM touched during recovery");

            foreach (var existing in new[] { Value.Expected, Value.Other })
            {
                store = new Store { Tracking = existing };
                store.Guard(GuardMode.RestoreAtBoot);
                store.Check(Value.Missing, existing);
                store.Guard(GuardMode.Off);
                store.Check(Value.Missing, existing);
            }
            foreach (var changed in new[] { Value.Missing, Value.Other })
            {
                foreach (var mode in new[] { GuardMode.Off, GuardMode.RestoreAtBoot })
                {
                    store = new Store { Ownership = Value.Expected, Tracking = changed };
                    store.Guard(mode);
                    store.Check(Value.Missing, changed);
                    store.Tracking = Value.Expected; // A subsequent zero belongs to the administrator.
                    store.Guard(GuardMode.Off);
                    store.Check(Value.Missing, Value.Expected);
                }
            }
            store = new Store { Ownership = Value.Other, Tracking = Value.Expected };
            store.Guard(GuardMode.Off);
            store.Check(Value.Other, Value.Expected);
            if (store.Warning == null) throw new Exception("Invalid WCM marker was silently accepted");

            foreach (var mode in new[] { GuardMode.UntilReboot, GuardMode.Off })
            {
                store = new Store { FailAt = mode.ToString() };
                try
                {
                    store.Guard(mode);
                    throw new Exception("WFP error swallowed by WCM");
                }
                catch (IOException) { }
                if (store.Trace != mode + " ") throw new Exception("WCM ran after failed WFP update");

                bool enabling = mode != GuardMode.Off;
                string write = enabling ? "put" : "remove";
                foreach (var failure in new[] { "readOwnership", "readTracking", write + "Ownership",
                    write + "Tracking", "commit" })
                {
                    var original = enabling ? Value.Missing : Value.Expected;
                    store = new Store { Ownership = original, Tracking = original, FailAt = failure };
                    store.Guard(mode);
                    store.Check(original, original);
                    if (store.Warning == null || store.Warning.Contains("private fixture data"))
                        throw new Exception("Missing or unsafe WCM warning for " + failure);
                    store.FailAt = null;
                    store.Guard(mode);
                    var expected = enabling ? Value.Expected : Value.Missing;
                    store.Check(expected, expected);
                    if (store.Warning != null) throw new Exception("Stale WCM warning after retry");
                }
            }
            Console.WriteLine("OK: WCM follows confirmed WFP, preserves foreign values and retries atomic recovery.");
        }
    }
}
