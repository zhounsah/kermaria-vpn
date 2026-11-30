using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

// The MSI owns management service removal. This helper only controls the other
// explicitly identified server services after checking their SCM configuration.
internal static class OwnedServerUninstallServices
{
    internal sealed record ServiceEntry(string Name, string Ownership, uint State, string? CommandSha256);
    internal sealed record ServiceResult(string Name, string Outcome, int? ErrorCode = null, string? Reason = null);
    internal sealed record Snapshot(string Root, IReadOnlyList<ServiceEntry> Services);

    private const string Management = "KermariaVpnServerManagement";
    private const string Charon = "charon-svc";
    private static readonly string[] Names =
    [
        "KermariaVpnTcpIngress", "KermariaVpnIngressObservation", "KermariaVpnNativeGateway",
        "KermariaVpnServerEngine", Charon
    ];
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    internal static Snapshot Preflight(string root, bool includeManagement = false)
    {
        root = ValidateRoot(root);
        using var manager = OpenManager();
        var entries = new List<ServiceEntry>();
        foreach (string name in includeManagement ? Names.Append(Management) : Names)
            entries.Add(Inspect(manager.DangerousGetHandle(), root, name));
        return new Snapshot(root, entries);
    }

    internal static IReadOnlyList<ServiceResult> StopOnly(string root, Snapshot snapshot) => Run(root, snapshot, Lifecycle.Stop);
    internal static IReadOnlyList<ServiceResult> StopAndDelete(string root, Snapshot snapshot) => Run(root, snapshot, Lifecycle.Delete);
    internal static IReadOnlyList<ServiceResult> RestoreRunning(string root, Snapshot snapshot) => Run(root, snapshot, Lifecycle.Restore);

    private enum Lifecycle { Stop, Delete, Restore }

    // Deletion is confirmed only by SCM error 1060. Restore uses the original
    // snapshot and therefore includes only services that were running then.
    private static IReadOnlyList<ServiceResult> Run(string root, Snapshot snapshot, Lifecycle operation)
    {
        root = ValidateRoot(root);
        if (!ExplicitServiceGuard.SamePath(root, snapshot.Root))
            throw new InvalidOperationException("Service snapshot belongs to another installation.");
        var entries = snapshot.Services.ToDictionary(x => x.Name, StringComparer.Ordinal);
        if (entries.Keys.Any(name => !Names.Contains(name, StringComparer.Ordinal) && name != Management) ||
            Names.Any(name => !entries.ContainsKey(name)))
            throw new InvalidDataException("Invalid service snapshot.");
        using var manager = OpenManager();
        var results = new List<ServiceResult>();
        foreach (string name in operation == Lifecycle.Restore ? Names.Reverse() : Names)
        {
            try
            {
                ServiceEntry expected = entries[name];
                if (operation == Lifecycle.Restore && (expected.Ownership != "Owned" || expected.State != 4))
                    continue;
                ServiceEntry current = Inspect(manager.DangerousGetHandle(), root, name,
                    operation == Lifecycle.Delete ? expected : null);
                if (current.Ownership == "Absent")
                {
                    if (operation == Lifecycle.Restore)
                        throw new InvalidOperationException($"Service {name} disappeared before restoration.");
                    results.Add(new(name, "Absent"));
                    continue;
                }
                if (name == Charon && expected.Ownership == "Foreign" && current.Ownership == "Foreign")
                {
                    results.Add(new(name, "ForeignPreserved"));
                    continue;
                }
                if (expected.Ownership != "Owned" || current.Ownership != "Owned" ||
                    expected.CommandSha256 != current.CommandSha256)
                    throw new InvalidOperationException($"Service {name} changed after preflight.");

                uint access = 0x0001u | 0x0004u | (operation == Lifecycle.Restore ? 0x0010u : 0x0020u) |
                    (operation == Lifecycle.Delete ? 0x10000u : 0u);
                using (var service = OpenServiceChecked(manager.DangerousGetHandle(), name, access))
                {
                    if (service.IsInvalid)
                    {
                        if (operation == Lifecycle.Restore)
                            throw new InvalidOperationException($"Service {name} disappeared before restoration.");
                        results.Add(new(name, "Absent"));
                        continue;
                    }
                    bool allowMissingImage = operation == Lifecycle.Delete;
                    RequireUnchanged(service.DangerousGetHandle(), root, expected, allowMissingImage);
                    if (operation == Lifecycle.Restore)
                    {
                        Start(service.DangerousGetHandle(), root, expected);
                        results.Add(new(name, "Running"));
                        continue;
                    }
                    Stop(service.DangerousGetHandle(), root, expected, allowMissingImage);
                    if (operation == Lifecycle.Stop)
                    {
                        results.Add(new(name, "Stopped"));
                        continue;
                    }
                    RequireUnchanged(service.DangerousGetHandle(), root, expected, true);
                    if (!DeleteService(service.DangerousGetHandle()))
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error != 1072) throw new Win32Exception(error);
                    }
                }
                WaitForAbsent(manager.DangerousGetHandle(), name);
                results.Add(new(name, "Deleted"));
            }
            catch (Exception error) when (error is Win32Exception or InvalidOperationException or InvalidDataException or TimeoutException)
            {
                results.Add(new(name, "Failed", error is Win32Exception win32 ? win32.NativeErrorCode : null, error.Message));
                break;
            }
        }
        return results;
    }

    private static string ValidateRoot(string root)
    {
        if (!Path.IsPathFullyQualified(root) || root.StartsWith(@"\\", StringComparison.Ordinal))
            throw new InvalidDataException("A local installation directory is required.");
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
    }

    private static ServiceEntry Inspect(IntPtr manager, string root, string name, ServiceEntry? verified = null)
    {
        using var service = OpenServiceChecked(manager, name, 0x0001 | 0x0004);
        if (service.IsInvalid) return new(name, "Absent", 0, null);
        string command;
        bool owned;
        try
        {
            command = ReadCommand(service.DangerousGetHandle());
            owned = IsOwnedCommand(root, name, command);
            if (owned) CheckImagePath(ExplicitServiceGuard.ParseExecutable(command),
                CanUseMissingImage(root, name, command, verified));
        }
        catch (InvalidDataException) when (name == Charon)
        {
            return new(name, "Foreign", 0, null);
        }
        if (!owned)
        {
            if (name == Charon) return new(name, "Foreign", 0, null);
            throw new InvalidOperationException($"Service {name} belongs to another installation.");
        }
        if (!QueryServiceStatus(service.DangerousGetHandle(), out var status))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return new(name, "Owned", status.CurrentState, Hash(command));
    }

    internal static bool IsOwnedCommand(string root, string name, string command)
    {
        string executable = ExplicitServiceGuard.ParseExecutable(command);
        string[] args = SplitCommand(command);
        if (args.Length == 0 || !ExplicitServiceGuard.SamePath(args[0], executable)) return false;
        if (name == Charon)
        {
            string dataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "KermariaVPN", "Server", "ipsec-local");
            return args.Length == 1 && Path.GetFileName(executable).Equals("charon-svc.exe", StringComparison.OrdinalIgnoreCase) &&
                (IsUnder(executable, root) || IsUnder(executable, dataRoot));
        }
        string relative = name switch
        {
            "KermariaVpnServerEngine" or "KermariaVpnTcpIngress" or "KermariaVpnIngressObservation" => @"host\Kermaria.ServerProduction.Host.exe",
            "KermariaVpnNativeGateway" => @"native-gateway\Kermaria.NativeGateway.Host.exe",
            Management => @"api\Kermaria.ControlApi.exe",
            _ => throw new InvalidDataException("Unknown server service.")
        };
        if (!ExplicitServiceGuard.SamePath(executable, Path.Combine(root, relative))) return false;
        if (name == Management)
        {
            string dataRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "KermariaVPN", "Server");
            return args.Length == 5 && args[1] == "--windows-service" && args[2] == "true" &&
                args[3] == "--data-dir" && IsLocalPath(args[4]) && ExplicitServiceGuard.SamePath(args[4], dataRoot);
        }
        string mode = name switch
        {
            "KermariaVpnServerEngine" => "--service",
            "KermariaVpnTcpIngress" => "--ingress-service",
            "KermariaVpnIngressObservation" => "--observation-service",
            "KermariaVpnNativeGateway" => "--config",
            Management => "--service-production-edition",
            _ => ""
        };
        int configIndex = name == "KermariaVpnNativeGateway" ? 2 : 3;
        if (args.Length < configIndex + 1 || args[1] != mode ||
            (configIndex == 3 && args[2] != "--config") || !IsLocalPath(args[configIndex])) return false;
        if (args.Length == configIndex + 1) return true;
        return name is "KermariaVpnTcpIngress" or "KermariaVpnIngressObservation" &&
            args.Length == configIndex + 3 && args[configIndex + 1] == "--config-sha256" &&
            args[configIndex + 2].Length == 64 && args[configIndex + 2].All(char.IsAsciiHexDigit);
    }

    private static bool IsLocalPath(string value) => Path.IsPathFullyQualified(value) &&
        !value.StartsWith(@"\\", StringComparison.Ordinal) && !value.Contains('%') &&
        !value.Contains('~') && !value.Any(char.IsControl);
    private static bool IsUnder(string file, string root) => Path.GetFullPath(file).StartsWith(
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar,
        StringComparison.OrdinalIgnoreCase);
    private static bool CanUseMissingImage(string root, string name, string command, ServiceEntry? verified) =>
        name != Charon && verified is { Ownership: "Owned", CommandSha256: not null } &&
        verified.Name == name && Hash(command) == verified.CommandSha256 &&
        IsOwnedCommand(root, name, command);

    private static void CheckImagePath(string path, bool allowMissing = false)
    {
        try
        {
            string? current = Path.GetFullPath(path);
            while (current is not null)
            {
                FileAttributes attributes;
                try { attributes = File.GetAttributes(current); }
                catch (FileNotFoundException) when (allowMissing) { current = Path.GetDirectoryName(current); continue; }
                catch (DirectoryNotFoundException) when (allowMissing) { current = Path.GetDirectoryName(current); continue; }
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("Service executable path contains a reparse point.");
                current = Path.GetDirectoryName(current);
            }
        }
        catch (IOException error)
        {
            throw new InvalidDataException("Service executable path cannot be verified.", error);
        }
    }
    private static string Hash(string command) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(command)));

    private static string[] SplitCommand(string command)
    {
        IntPtr argv = CommandLineToArgvW(command, out int count);
        if (argv == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var args = new string[count];
            for (int i = 0; i < count; i++)
                args[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, i * IntPtr.Size)) ?? throw new InvalidDataException("Invalid service command.");
            return args;
        }
        finally { LocalFree(argv); }
    }

    private static void RequireUnchanged(IntPtr service, string root, ServiceEntry expected, bool allowMissingImage = false)
    {
        string command = ReadCommand(service);
        if (!IsOwnedCommand(root, expected.Name, command) || Hash(command) != expected.CommandSha256)
            throw new InvalidOperationException($"Service {expected.Name} changed after preflight.");
        CheckImagePath(ExplicitServiceGuard.ParseExecutable(command), allowMissingImage && CanUseMissingImage(root, expected.Name, command, expected));
    }

    private static void Stop(IntPtr service, string root, ServiceEntry expected, bool allowMissingImage)
    {
        var timer = Stopwatch.StartNew();
        bool requested = false;
        while (true)
        {
            RequireUnchanged(service, root, expected, allowMissingImage);
            if (!QueryServiceStatus(service, out var state)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (state.CurrentState == 1) return;
            if (timer.Elapsed >= Timeout) throw new TimeoutException($"Service {expected.Name} did not stop.");
            if (!requested && state.CurrentState != 3)
            {
                if (!ControlService(service, 1, out _))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error != 1062) throw new Win32Exception(error);
                }
                requested = true;
            }
            Thread.Sleep(200);
        }
    }

    private static void Start(IntPtr service, string root, ServiceEntry expected)
    {
        var timer = Stopwatch.StartNew();
        bool requested = false;
        while (true)
        {
            RequireUnchanged(service, root, expected);
            if (!QueryServiceStatus(service, out var state)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (state.CurrentState == 4) return;
            if (timer.Elapsed >= Timeout) throw new TimeoutException($"Service {expected.Name} did not start.");
            if (!requested && state.CurrentState == 1)
            {
                if (!StartService(service, 0, IntPtr.Zero))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error != 1056) throw new Win32Exception(error);
                }
                requested = true;
            }
            Thread.Sleep(200);
        }
    }

    private static void WaitForAbsent(IntPtr manager, string name)
    {
        var timer = Stopwatch.StartNew();
        while (true)
        {
            using var service = OpenService(manager, name, 0x0004);
            if (service.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == 1060) return;
                if (error != 1072) throw new Win32Exception(error);
            }
            if (timer.Elapsed >= Timeout) throw new TimeoutException($"Service {name} deletion is not confirmed.");
            Thread.Sleep(200);
        }
    }

    private static string ReadCommand(IntPtr service)
    {
        QueryServiceConfig(service, IntPtr.Zero, 0, out uint size);
        if (Marshal.GetLastWin32Error() != 122 || size < Marshal.SizeOf<ServiceConfig>() || size > 65536)
            throw new InvalidDataException("Cannot read service configuration.");
        IntPtr buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (!QueryServiceConfig(service, buffer, size, out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var config = Marshal.PtrToStructure<ServiceConfig>(buffer);
            if (config.Type != 0x10) throw new InvalidDataException("Service is not an own-process service.");
            return Marshal.PtrToStringUni(config.Binary) ?? throw new InvalidDataException("Missing service command.");
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static ServiceHandle OpenManager()
    {
        var handle = OpenSCManager(null, null, 1);
        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        return handle;
    }
    private static ServiceHandle OpenServiceChecked(IntPtr manager, string name, uint access)
    {
        var handle = OpenService(manager, name, access);
        if (!handle.IsInvalid) return handle;
        int error = Marshal.GetLastWin32Error();
        if (error != 1060) throw new Win32Exception(error);
        return handle;
    }

    private sealed class ServiceHandle : Microsoft.Win32.SafeHandles.SafeHandleZeroOrMinusOneIsInvalid
    {
        private ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }
    [StructLayout(LayoutKind.Sequential)] private struct ServiceConfig { public uint Type, Start, Error; public IntPtr Binary, Group; public uint Tag; public IntPtr Dependencies, Account, DisplayName; }
    [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus { public uint Type, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern ServiceHandle OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern ServiceHandle OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryServiceConfig(IntPtr service, IntPtr config, uint size, out uint needed);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus status);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool ControlService(IntPtr service, uint control, out ServiceStatus status);
    [DllImport("advapi32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool DeleteService(IntPtr service);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool StartService(IntPtr service, int count, IntPtr arguments);
    [DllImport("advapi32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CommandLineToArgvW(string command, out int count);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
}
