using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
namespace Kermaria.Update;
internal static class ActiveMaintenancePipeIdentity
{
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    internal static void RequireLocalSystem(NamedPipeClientStream pipe)
    {
        if (!OperatingSystem.IsWindows() || !GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid)) throw new IOException("Identité du service indisponible");
        IntPtr process = OpenProcess(0x1000, false, pid); if (process == IntPtr.Zero) throw new Win32Exception();
        try { if (!OpenProcessToken(process, 8, out IntPtr token)) throw new Win32Exception();
            try { using var id = new WindowsIdentity(token); if (id.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) != true) throw new UnauthorizedAccessException("Service non fiable"); }
            finally { CloseHandle(token); } }
        finally { CloseHandle(process); }
    }
}
