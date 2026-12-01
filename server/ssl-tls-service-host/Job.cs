using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Text;
using Microsoft.Win32.SafeHandles;
namespace Kermaria.ServerTls;
internal static class Job
{
    [StructLayout(LayoutKind.Sequential)] private struct BasicLimits { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }
    [StructLayout(LayoutKind.Sequential)] private struct IoCounters { public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; }
    [StructLayout(LayoutKind.Sequential)] private struct ExtendedLimits { public BasicLimits BasicLimitInformation; public IoCounters IoInfo; public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafeFileHandle CreateJobObject(IntPtr attributes, string? name);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetInformationJobObject(SafeFileHandle job, int infoClass, ref ExtendedLimits info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
    internal static SafeFileHandle Create()
    {
        var job = CreateJobObject(IntPtr.Zero, null);
        if (job.IsInvalid) throw new System.ComponentModel.Win32Exception();
        var limits = new ExtendedLimits { BasicLimitInformation = new BasicLimits { LimitFlags = 0x2000 } };
        if (!SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf<ExtendedLimits>())) { job.Dispose(); throw new System.ComponentModel.Win32Exception(); }
        return job;
    }
    internal static void Assign(SafeFileHandle job, Process process) { if (!AssignProcessToJobObject(job, process.Handle)) throw new System.ComponentModel.Win32Exception(); }

    // The job attribute assigns the child at creation, before its first instruction.
    internal static Process Start(SafeFileHandle job, string executable, string directory, string variable, string value)
    {
        if (!Path.IsPathFullyQualified(executable) || executable.Contains('"') || !Path.IsPathFullyQualified(directory) ||
            variable.Contains('=') || variable.Contains('\0') || value.Contains('\0'))
            throw new ArgumentException("Invalid owned Windows process settings.");
        var environment = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
            if (entry.Key is string key && entry.Value is string text) environment[key] = text;
        environment[variable] = value;
        string block = string.Join('\0', environment.Select(entry => entry.Key + "=" + entry.Value)) + "\0\0";
        nuint size = 0;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
        if (size == 0) throw new System.ComponentModel.Win32Exception();
        IntPtr attributes = Marshal.AllocHGlobal(checked((int)size));
        IntPtr handleList = Marshal.AllocHGlobal(IntPtr.Size);
        IntPtr variables = Marshal.StringToHGlobalUni(block);
        bool initialized = false, pinned = false;
        try
        {
            if (!InitializeProcThreadAttributeList(attributes, 1, 0, ref size))
                throw new System.ComponentModel.Win32Exception();
            initialized = true;
            job.DangerousAddRef(ref pinned);
            Marshal.WriteIntPtr(handleList, job.DangerousGetHandle());
            const uint jobList = 0x0002000D;
            if (!UpdateProcThreadAttribute(attributes, 0, jobList, handleList, (nuint)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
                throw new System.ComponentModel.Win32Exception();
            var startup = new StartupEx { Info = new Startup { Size = (uint)Marshal.SizeOf<StartupEx>() }, Attributes = attributes };
            const uint extendedStartup = 0x80000, noWindow = 0x08000000, unicodeEnvironment = 0x400;
            if (!CreateProcessW(executable, new StringBuilder('"' + executable + '"'), IntPtr.Zero, IntPtr.Zero,
                    false, extendedStartup | noWindow | unicodeEnvironment, variables, directory, ref startup, out var created))
                throw new System.ComponentModel.Win32Exception();
            try
            {
                var process = Process.GetProcessById(checked((int)created.Id));
                try { _ = process.Handle; return process; }
                catch { process.Dispose(); throw; }
            }
            finally { CloseHandle(created.Thread); CloseHandle(created.Process); }
        }
        finally
        {
            if (initialized) DeleteProcThreadAttributeList(attributes);
            if (pinned) job.DangerousRelease();
            Marshal.FreeHGlobal(attributes);
            Marshal.FreeHGlobal(handleList);
            Marshal.FreeHGlobal(variables);
        }
    }

    [StructLayout(LayoutKind.Sequential)] private struct Startup
    {
        public uint Size;
        public IntPtr Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XCount, YCount, Fill, Flags;
        public ushort Show, ReservedSize;
        public IntPtr Reserved2, Stdin, Stdout, Stderr;
    }
    [StructLayout(LayoutKind.Sequential)] private struct StartupEx { public Startup Info; public IntPtr Attributes; }
    [StructLayout(LayoutKind.Sequential)] private struct CreatedProcess { public IntPtr Process, Thread; public uint Id, ThreadId; }
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref nuint size);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, nuint attribute, IntPtr value, nuint size, IntPtr previous, IntPtr returnedSize);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessW(string application, StringBuilder command, IntPtr processSecurity, IntPtr threadSecurity,
        [MarshalAs(UnmanagedType.Bool)] bool inherit, uint flags, IntPtr environment, string currentDirectory, ref StartupEx startup, out CreatedProcess process);
    [DllImport("kernel32.dll", ExactSpelling = true)] private static extern bool CloseHandle(IntPtr handle);
}
