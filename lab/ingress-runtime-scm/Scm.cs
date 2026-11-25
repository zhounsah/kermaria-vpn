using System.ComponentModel;
using System.Runtime.InteropServices;

internal sealed class Scm : IDisposable
{
    private readonly string Name;
    private readonly IntPtr manager;
    private IntPtr service;
    public Scm(string name = "KermariaVpnTcpIngress") { Name = name; manager = OpenSCManager(null, null, 0x0003); Check(manager); }
    public bool Exists()
    {
        IntPtr found = OpenService(manager, Name, 0x0001);
        if (found != IntPtr.Zero) { CloseServiceHandle(found); return true; }
        int error = Marshal.GetLastWin32Error();
        if (error == 1060) return false;
        if (error == 1072) return true; // Marked for deletion is not yet absent.
        throw new Win32Exception(error);
    }
    public void Create(string command)
    {
        service = CreateService(manager, Name, Name, 0x0001 | 0x0004 | 0x0010 | 0x0020 | 0x00010000,
            0x10, 3, 1, command, null, IntPtr.Zero, null, null, null);
        Check(service);
    }
    public void AssertCommand(string expected)
    {
        _ = QueryServiceConfig(service, IntPtr.Zero, 0, out uint needed);
        if (Marshal.GetLastWin32Error() != 122 || needed == 0 || needed > 65536) throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr memory = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!QueryServiceConfig(service, memory, needed, out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var info = Marshal.PtrToStructure<Config>(memory);
            if (info.Type != 0x10 || !string.Equals(Marshal.PtrToStringUni(info.BinaryPath), expected, StringComparison.Ordinal))
                throw new InvalidOperationException("Service registration changed; cleanup refused");
        }
        finally { Marshal.FreeHGlobal(memory); }
    }
    public void Start() { if (!StartService(service, 0, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    private Status StatusNow()
    {
        if (!QueryServiceStatusEx(service, 0, out Status status, (uint)Marshal.SizeOf<Status>(), out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
        return status;
    }
    public int RunningPid()
    {
        var status = StatusNow();
        if (status.Type != 0x10 || status.State != 4 || status.Pid == 0 || status.Pid > int.MaxValue)
            throw new InvalidOperationException("SCM service not running");
        return (int)status.Pid;
    }
    public async Task<int> WaitRunning(CancellationToken stop)
    {
        while (true)
        {
            stop.ThrowIfCancellationRequested();
            var status = StatusNow();
            if (status.State == 4) return RunningPid();
            if (status.State == 1) throw new InvalidOperationException($"SCM service stopped: {status.ExitCode}");
            await Task.Delay(200, stop);
        }
    }
    public async Task StopAndWait(CancellationToken stop)
    {
        var status = StatusNow();
        if (status.State != 1 && status.State != 3 && !ControlService(service, 1, out _))
        {
            int error = Marshal.GetLastWin32Error();
            if (error != 1062) throw new Win32Exception(error);
        }
        while (StatusNow().State != 1) { stop.ThrowIfCancellationRequested(); await Task.Delay(200, stop); }
    }
    public void Delete() { if (!DeleteService(service)) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    public void DisposeService() { if (service != IntPtr.Zero) { CloseServiceHandle(service); service = IntPtr.Zero; } }
    public async Task WaitAbsent(CancellationToken stop)
    {
        while (Exists()) { stop.ThrowIfCancellationRequested(); await Task.Delay(200, stop); }
    }
    public void Dispose() { DisposeService(); CloseServiceHandle(manager); }
    private static void Check(IntPtr handle) { if (handle == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error()); }

    [StructLayout(LayoutKind.Sequential)] private struct Status { public uint Type, State, Accepted, ExitCode, ServiceExitCode, Checkpoint, WaitHint, Pid, Flags; }
    [StructLayout(LayoutKind.Sequential)] private struct Config { public uint Type, Start, Error; public IntPtr BinaryPath, LoadGroup; public uint Tag; public IntPtr Dependencies, Account, Display; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateService(IntPtr manager, string name, string display, uint access, uint type, uint start, uint error, string path, string? group, IntPtr tag, string? dependencies, string? account, string? password);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryServiceConfig(IntPtr service, IntPtr config, uint size, out uint needed);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatusEx(IntPtr service, int level, out Status status, uint size, out uint needed);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool StartService(IntPtr service, uint count, IntPtr args);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool ControlService(IntPtr service, uint control, out Status status);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool DeleteService(IntPtr service);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr handle);
}
