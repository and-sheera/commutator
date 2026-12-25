using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Commutator
{
    internal sealed class VpnProcess : IDisposable
    {
        private const uint CreateSuspended = 4, CreateNewProcessGroup = 0x200, UseShowWindow = 1,
            KillOnJobClose = 0x2000, WaitTimeout = 0x102, CtrlBreak = 1;
        private const int ExtendedLimitInformation = 9;
        private readonly SafeFileHandle job, process;
        private readonly uint group;
        internal int ProcessId { get { return (int)group; } }

        private VpnProcess(SafeFileHandle job, SafeFileHandle process, uint group)
        {
            this.job = job;
            this.process = process;
            this.group = group;
        }

        public static VpnProcess Start(string executable, string arguments, string workingDirectory)
        {
            // A service has no console. Its session-zero console gives each process group a private stop signal.
            if (GetConsoleProcessList(new uint[1], 1) == 0 && !AllocConsole())
                throw new Win32Exception();
            var job = CreateJobObject(IntPtr.Zero, null);
            try
            {
                if (job.IsInvalid)
                    throw new Win32Exception();
                var limits = new JobLimits { Flags = KillOnJobClose };
                if (!SetInformationJobObject(job, ExtendedLimitInformation, ref limits, Marshal.SizeOf(typeof(JobLimits))))
                    throw new Win32Exception();
                var startup = new Startup { Size = Marshal.SizeOf(typeof(Startup)), Flags = UseShowWindow };
                // Assign the suspended process first, so even a service crash cannot leave a running engine outside the job.
                ProcessInfo info;
                string command = "\"" + executable + "\" " + arguments;
                if (!CreateProcess(executable, new StringBuilder(command), IntPtr.Zero, IntPtr.Zero, false,
                    CreateSuspended | CreateNewProcessGroup, IntPtr.Zero, workingDirectory, ref startup, out info))
                    throw new Win32Exception();
                using (var thread = new SafeFileHandle(info.Thread, true))
                {
                    var process = new SafeFileHandle(info.Process, true);
                    try
                    {
                        if (!AssignProcessToJobObject(job, process) || ResumeThread(thread) == uint.MaxValue)
                            throw new Win32Exception();
                        return new VpnProcess(job, process, info.ProcessId);
                    }
                    catch
                    {
                        TerminateProcess(process, 1);
                        process.Dispose();
                        throw;
                    }
                }
            }
            catch
            {
                job.Dispose();
                throw;
            }
        }

        public bool WaitForExit(uint milliseconds)
        {
            uint result = WaitForSingleObject(process, milliseconds);
            if (result == WaitTimeout)
                return false;
            if (result != 0)
                throw new Win32Exception();
            return true;
        }

        public uint ExitCode
        {
            get
            {
                uint code;
                if (!GetExitCodeProcess(process, out code))
                    throw new Win32Exception();
                return code;
            }
        }

        public void SignalStop()
        {
            if (!WaitForExit(0))
                GenerateConsoleCtrlEvent(CtrlBreak, group);
        }

        public void Terminate()
        {
            if (!TerminateJobObject(job, 1))
                throw new Win32Exception();
        }

        public void Dispose()
        {
            job.Dispose();
            process.Dispose();
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Startup
        {
            public int Size;
            public IntPtr Reserved, Desktop, Title;
            public uint X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
            public ushort ShowWindow, Reserved2;
            public IntPtr Bytes, Input, Output, Error;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInfo
        {
            public IntPtr Process, Thread;
            public uint ProcessId, ThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JobLimits
        {
            public long ProcessTime, JobTime;
            public uint Flags;
            public UIntPtr MinWorkingSet, MaxWorkingSet;
            public uint ActiveProcesses;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
            public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AllocConsole();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetConsoleProcessList([Out] uint[] processes, uint count);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(SafeFileHandle job, int type, ref JobLimits limits, int size);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CreateProcess(string application, StringBuilder command, IntPtr processAttributes,
            IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory, ref Startup startup, out ProcessInfo info);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeFileHandle process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(SafeFileHandle thread);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(SafeFileHandle process, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(SafeFileHandle process, out uint exitCode);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GenerateConsoleCtrlEvent(uint signal, uint group);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(SafeFileHandle process, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateJobObject(SafeFileHandle job, uint code);
    }
}
