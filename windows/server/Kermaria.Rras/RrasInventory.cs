using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.Rras;

public enum ServiceObservation { Running, Stopped, Transitional, Absent, Unavailable }
public sealed record RrasInventory(ServiceObservation Service, int? ErrorCode);
public interface IRrasInventory { RrasInventory Read(); }

/// <summary>Local SCM status only. It does not establish RRAS configuration or sessions.</summary>
public sealed class WindowsRrasInventory : IRrasInventory
{
    public RrasInventory Read()
    {
        if (!OperatingSystem.IsWindows()) return new(ServiceObservation.Unavailable, null);
        using var scm = Native.OpenSCManager(null, null, 1); // SC_MANAGER_CONNECT
        if (scm.IsInvalid) return new(ServiceObservation.Unavailable, Marshal.GetLastWin32Error());
        using var service = Native.OpenService(scm, "RemoteAccess", 4); // SERVICE_QUERY_STATUS
        if (service.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            return new(error == 1060 ? ServiceObservation.Absent : ServiceObservation.Unavailable, error);
        }
        if (!Native.QueryServiceStatusEx(service, 0, out var status, Marshal.SizeOf<Native.ServiceStatus>(), out _))
            return new(ServiceObservation.Unavailable, Marshal.GetLastWin32Error());
        return new(status.State switch { 1 => ServiceObservation.Stopped, 4 => ServiceObservation.Running, _ => ServiceObservation.Transitional }, null);
    }

    private static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        internal struct ServiceStatus
        {
            public uint Type, State, Controls, ExitCode, ServiceExitCode, Checkpoint, WaitHint, ProcessId, Flags;
        }
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern ServiceHandle OpenSCManager(string? machine, string? database, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern ServiceHandle OpenService(ServiceHandle manager, string name, uint access);
        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool QueryServiceStatusEx(ServiceHandle service, int level, out ServiceStatus status, int size, out int needed);
        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseServiceHandle(IntPtr handle);
        internal sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            private ServiceHandle() : base(true) { }
            protected override bool ReleaseHandle() => CloseServiceHandle(handle);
        }
    }
}
