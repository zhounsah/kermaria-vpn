using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Kermaria.Update;

internal static class LabMaintenance
{
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus status);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceConfig(IntPtr service, IntPtr buffer, uint size, out uint needed);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool StartService(IntPtr service, uint argc, IntPtr argv);
    [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus { public uint Type, State, Accepted, Exit, ServiceExit, Checkpoint, Wait; }
    [StructLayout(LayoutKind.Sequential)] private struct ServiceConfig { public uint Type, StartType, ErrorControl; public IntPtr Binary, Group; public uint Tag; public IntPtr Dependencies, Account, Display; }
    internal static void RequireStoppedAndDisabled()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        var manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) throw new InvalidDataException("SCM indisponible");
        try
        {
            var service = OpenService(manager, "KermariaVpnLabAgent", 1 | 4);
            if (service == IntPtr.Zero) throw new InvalidDataException("Service VPN absent ou inaccessible");
            try
            {
                if (!QueryServiceStatus(service, out var status) || status.State != 1) throw new InvalidDataException("Service VPN actif ou incertain");
                _ = QueryServiceConfig(service, IntPtr.Zero, 0, out uint length);
                if (length is 0 or > 65536) throw new InvalidDataException("Configuration SCM indisponible");
                var buffer = Marshal.AllocHGlobal((int)length);
                try
                {
                    if (!QueryServiceConfig(service, buffer, length, out _) || Marshal.PtrToStructure<ServiceConfig>(buffer).StartType != 4)
                        throw new InvalidDataException("Service VPN non désactivé pour maintenance");
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
        if (System.Diagnostics.Process.GetProcessesByName("Kermaria.Agent").Length != 0)
            throw new InvalidDataException("Processus agent encore présent");
    }

    internal static void WaitForUpdaterStop()
    {
        var manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) throw new InvalidDataException("SCM indisponible");
        try
        {
            var service = OpenService(manager, "KermariaVpnUpdate", 4);
            if (service == IntPtr.Zero) throw new InvalidDataException("Service update absent");
            try
            {
                var deadline = DateTime.UtcNow.AddSeconds(60);
                do
                {
                    if (!QueryServiceStatus(service, out var status)) throw new InvalidDataException("État update inaccessible");
                    if (status.State == 1) return;
                    System.Threading.Thread.Sleep(250);
                } while (DateTime.UtcNow < deadline);
                throw new InvalidDataException("Arrêt du service update non confirmé");
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }
    internal static void StartUpdater()
    {
        var manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) throw new InvalidDataException("SCM indisponible");
        try
        {
            var service = OpenService(manager, "KermariaVpnUpdate", 0x10 | 4);
            if (service == IntPtr.Zero) throw new InvalidDataException("Service update absent après installation");
            try
            {
                if (!QueryServiceStatus(service, out var status)) throw new InvalidDataException("État update inaccessible");
                if (status.State == 1 && !StartService(service, 0, IntPtr.Zero) && Marshal.GetLastWin32Error() != 1056)
                    throw new InvalidDataException("Démarrage update refusé");
                WaitForUpdaterRunning(() => QueryServiceStatus(service, out var current) ? current.State : 0,
                    () => System.Threading.Thread.Sleep(250), 120);
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(manager); }
    }

    internal static void WaitForUpdaterRunning(Func<uint> readState, Action wait, int attempts)
    {
        for (int i = 0; i < attempts; i++)
        {
            uint state = readState();
            if (state == 4) return; // SCM RUNNING only, not functional health.
            if (state is not (1 or 2)) throw new InvalidDataException("État SCM update ambigu");
            wait();
        }
        throw new InvalidDataException("Démarrage SCM update non confirmé");
    }

    internal static void RequireDisconnectedMiniport()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var classes = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}")
            ?? throw new InvalidDataException("Classe réseau indisponible");
        var candidates = new List<Guid>();
        foreach (var name in classes.GetSubKeyNames())
        {
            using var item = classes.OpenSubKey(name);
            if (item?.GetValue("PnpInstanceID") is not string pnp || pnp.Contains("..", StringComparison.Ordinal)) continue;
            using var device = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + pnp);
            if (device?.GetValue("HardwareID") is not string[] ids || !ids.Contains(@"ROOT\KERMARIAVPNLAB", StringComparer.OrdinalIgnoreCase)) continue;
            if (item.GetValue("NetCfgInstanceId") is not string text || !Guid.TryParse(text, out var guid)) throw new InvalidDataException("Identité miniport absente");
            candidates.Add(guid);
        }
        if (candidates.Count != 1) throw new InvalidDataException("Miniport absent ou ambigu");
        var matches = NetworkInterface.GetAllNetworkInterfaces().Where(n => Guid.TryParse(n.Id, out var id) && id == candidates[0]).ToArray();
        if (matches.Length != 1 || matches[0].OperationalStatus != OperationalStatus.Down)
            throw new InvalidDataException("Lien miniport actif ou incertain");
    }
}
