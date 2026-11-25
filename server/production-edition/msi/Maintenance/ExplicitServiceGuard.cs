using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

// Prove ownership from SCM before the installer can control a service.
internal static class ExplicitServiceGuard
{
    private static readonly string[] Names = ["KermariaVpnTcpIngress", "KermariaVpnIngressObservation"];
    internal const string Engine = "KermariaVpnServerEngine";
    private const string Management = "KermariaVpnServerManagement";
    internal sealed record OwnedService(string Name, string CommandSha256, uint State);

    internal static void Check(string root, bool uninstall)
    {
        foreach (var service in ReadOwned(root, Names))
            Enforce(service.Name, uninstall, service.State);
    }

    internal static void Enforce(string name, bool uninstall, uint state)
    {
        if (uninstall)
            throw new InvalidOperationException($"Remove the explicitly registered service {name} before uninstalling this installation.");
        if (state != 1)
            throw new InvalidOperationException($"Stop {name} before continuing the installation.");
    }

    internal static string ParseExecutable(string command)
    {
        if (string.IsNullOrWhiteSpace(command) || command != command.TrimStart())
            throw new InvalidDataException("Ambiguous service command line.");
        string executable;
        if (command[0] == '"')
        {
            int end = command.IndexOf('"', 1);
            if (end < 2 || (end + 1 < command.Length && !char.IsWhiteSpace(command[end + 1])))
                throw new InvalidDataException("Ambiguous service command line.");
            executable = command[1..end];
        }
        else
        {
            int end = command.IndexOfAny([' ', '\t']);
            executable = end < 0 ? command : command[..end];
        }
        if (executable.Contains('%') || executable.Contains('"') || executable.Contains('~') ||
            !Path.IsPathFullyQualified(executable) || executable.StartsWith(@"\\", StringComparison.Ordinal) ||
            !executable.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Ambiguous service executable path.");
        return Path.GetFullPath(executable);
    }

    internal static bool SamePath(string left, string right) =>
        string.Equals(Path.GetFullPath(left), Path.GetFullPath(right), StringComparison.OrdinalIgnoreCase);

    internal static IReadOnlyList<OwnedService> ForUpgrade(string root) =>
        ReadOwned(root, Names.Concat([Engine, Management]));

    private static IReadOnlyList<OwnedService> ReadOwned(string root, IEnumerable<string> names)
    {
        IntPtr manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var owned = new List<OwnedService>();
            foreach (string name in names)
            {
                IntPtr service = OpenService(manager, name, 1 | 4);
                if (service == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 1060) continue;
                    throw new Win32Exception(error);
                }
                try
                {
                    string expected = name == Management
                        ? Path.Combine(root, "api", "Kermaria.ControlApi.exe")
                        : Path.Combine(root, "host", "Kermaria.ServerProduction.Host.exe");
                    string command = ReadCommand(service);
                    string executable = ParseExecutable(command);
                    if (!SamePath(executable, expected) && !(File.Exists(expected) && SameFile(executable, expected)))
                    {
                        if (name is Engine or Management)
                            throw new InvalidOperationException($"Windows service {name} belongs to another installation.");
                        continue;
                    }

                    if (!QueryServiceStatus(service, out var status)) throw new Win32Exception(Marshal.GetLastWin32Error());
                    owned.Add(new OwnedService(name, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(command))), status.CurrentState));
                }
                finally { CloseServiceHandle(service); }
            }
            return owned;
        }
        finally { CloseServiceHandle(manager); }
    }

    private static bool SameFile(string left, string right)
    {
        using SafeFileHandle first = File.OpenHandle(left, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using SafeFileHandle second = File.OpenHandle(right, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (!GetFileInformationByHandle(first, out var a) || !GetFileInformationByHandle(second, out var b))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return a.VolumeSerialNumber == b.VolumeSerialNumber && a.FileIndexHigh == b.FileIndexHigh && a.FileIndexLow == b.FileIndexLow;
    }

    private static string ReadCommand(IntPtr service)
    {
        QueryServiceConfig(service, IntPtr.Zero, 0, out uint size);
        int error = Marshal.GetLastWin32Error();
        if (error != 122 || size < Marshal.SizeOf<ServiceConfig>() || size > 65536)
            throw new InvalidDataException("Cannot read service configuration.");
        IntPtr buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (!QueryServiceConfig(service, buffer, size, out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var config = Marshal.PtrToStructure<ServiceConfig>(buffer);
            if (config.Type != 0x10) throw new InvalidDataException("Ambiguous service type.");
            return Marshal.PtrToStringUni(config.Binary) ?? throw new InvalidDataException("Missing service executable.");
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    [StructLayout(LayoutKind.Sequential)] private struct ServiceConfig { public uint Type, Start, Error; public IntPtr Binary, Group; public uint Tag; public IntPtr Dependencies, Account, DisplayName; }
    [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus { public uint Type, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint; }
    [StructLayout(LayoutKind.Sequential)] private struct FileInfoNative { public uint Attributes; public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write; public uint VolumeSerialNumber, SizeHigh, SizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryServiceConfig(IntPtr service, IntPtr config, uint size, out uint needed);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus status);
    [DllImport("advapi32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInfoNative info);
}
