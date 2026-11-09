using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Kermaria.Update;

internal sealed record HealthObservation(bool MsiIdentity, bool UpdaterRunning, bool UpdaterConfiguration,
    bool AgentStopped, bool AgentConfiguration, bool NoAgentProcess, bool MiniportPresent, bool MiniportStarted,
    bool MiniportVersion, bool MiniportDisconnected);

internal static class UpdateHealth
{
    internal static bool Sufficient(HealthObservation value) => value.MsiIdentity && value.UpdaterRunning && value.UpdaterConfiguration &&
        value.AgentStopped && value.AgentConfiguration && value.NoAgentProcess && value.MiniportPresent && value.MiniportStarted &&
        value.MiniportVersion && value.MiniportDisconnected;

    // This is a local installation health gate, not a VPN connection or data-plane test.
    internal static bool Observe(bool msiIdentity)
    {
        if (!OperatingSystem.IsWindows() || !msiIdentity) return false;
        try
        {
            var updater = Service("KermariaVpnUpdate", "updater", "Kermaria.Update.Service.exe", "--service");
            var agent = Service("KermariaVpnLabAgent", "agent", "Kermaria.Agent.exe", "--service-lab-pilot");
            var miniport = Miniport();
            var processes = System.Diagnostics.Process.GetProcessesByName("Kermaria.Agent");
            bool noAgentProcess = processes.Length == 0;
            foreach (var process in processes) process.Dispose();
            return Sufficient(new(msiIdentity, updater.State == 4, updater.Configuration && updater.StartType == 2,
                agent.State == 1, agent.Configuration && agent.StartType is 3 or 4,
                noAgentProcess,
                miniport.Present, miniport.Started, miniport.Version, miniport.Disconnected));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or
            System.Security.SecurityException or System.ComponentModel.Win32Exception or InvalidOperationException or ArgumentException)
        { return false; }
    }

    internal static bool ObserveActiveAgent()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try { var p = UpdateProductProfile.ActiveForVersion(WindowsInstallerInventory.Installed(UpdateProductProfile.Active).Version); var service = Service(p.AgentService, "service", "Kermaria.Agent.exe", p == UpdateProductProfile.Active ? "--service-tunnel" : "--service-l3-active", p.InstallDirectory); return service.State == 4 && service.StartType == 2 && service.Configuration; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.SecurityException or System.ComponentModel.Win32Exception or InvalidOperationException or ArgumentException) { return false; }
    }
    // Active product health establishes installation state only, not tunnel or traffic health.
    internal static bool ObserveActive(bool msiIdentity, string productCode)
    {
        if (!OperatingSystem.IsWindows() || !msiIdentity) return false;
        try
        {
            var profile = UpdateProductProfile.ActiveForVersion(WindowsInstallerInventory.Installed(UpdateProductProfile.Active).Version);
            bool modern = profile == UpdateProductProfile.Active;
            var updater = Service(profile.UpdaterService, "updater", "Kermaria.Update.Service.exe", modern ? "--service-updater" : "--service-l3-active", profile.InstallDirectory);
            var agent = Service(profile.AgentService, "service", "Kermaria.Agent.exe", modern ? "--service-tunnel" : "--service-l3-active", profile.InstallDirectory);
            string ui = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), profile.InstallDirectory, "Kermaria.L3Active.Client.exe");
            bool hosts = !modern || new[] { ("KermariaVpnService", "supervisor"), ("KermariaVpnPolicy", "policy"), ("KermariaVpnTrayManager", "tray") }.All(item => {
                var host = Service(item.Item1, "host", "Kermaria.ServiceHost.exe", "--role " + item.Item2, profile.InstallDirectory);
                return host.State == 4 && host.StartType == 2 && host.Configuration;
            });
            return hosts && updater.State == 4 && (updater.StartType == 2 || (modern && updater.StartType == 3)) && updater.Configuration && agent.State == 4 && agent.StartType == 2 && agent.Configuration && File.Exists(ui) && WindowsInstallerInventory.OwnsServiceExecutables(productCode, profile);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.SecurityException or System.ComponentModel.Win32Exception or InvalidOperationException or ArgumentException) { return false; }
    }

    [StructLayout(LayoutKind.Sequential)] private struct ServiceStatus { public uint Type, State, Accepted, Exit, ServiceExit, Checkpoint, Wait; }
    [StructLayout(LayoutKind.Sequential)] private struct ServiceConfig { public uint Type, StartType, ErrorControl; public IntPtr Binary, Group; public uint Tag; public IntPtr Dependencies, Account, Display; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus status);
    [DllImport("advapi32.dll", EntryPoint = "QueryServiceConfigW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)] private static extern bool QueryServiceConfig(IntPtr service, IntPtr buffer, uint size, out uint needed);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CommandLineToArgvW(string command, out int argc);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] private static extern uint CM_Locate_DevNodeW(out uint node, string id, uint flags);
    [DllImport("cfgmgr32.dll")] private static extern uint CM_Get_DevNode_Status(out uint status, out uint problem, uint node, uint flags);

    private static (uint State, uint StartType, bool Configuration) Service(string name, string folder, string executable, string argument, string installDirectory = "Kermaria VPN LAB_ONLY")
    {
        var scm = OpenSCManager(null, null, 1);
        if (scm == IntPtr.Zero) throw new InvalidDataException("SCM inaccessible");
        try
        {
            var service = OpenService(scm, name, 1 | 4);
            if (service == IntPtr.Zero) throw new InvalidDataException("Service absent ou inaccessible");
            try
            {
                if (!QueryServiceStatus(service, out var status)) throw new InvalidDataException("État de service inconnu");
                _ = QueryServiceConfig(service, IntPtr.Zero, 0, out uint bytes);
                if (bytes is 0 or > 65536) throw new InvalidDataException("Configuration de service inconnue");
                IntPtr buffer = Marshal.AllocHGlobal((int)bytes);
                try
                {
                    if (!QueryServiceConfig(service, buffer, bytes, out _)) throw new InvalidDataException("Configuration de service inconnue");
                    var config = Marshal.PtrToStructure<ServiceConfig>(buffer);
                    string command = Marshal.PtrToStringUni(config.Binary) ?? throw new InvalidDataException("Binaire de service absent");
                    string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), installDirectory, folder, executable);
                    var args = ParseCommand(command);
                    string account = Marshal.PtrToStringUni(config.Account) ?? "";
                    bool valid = ServiceConfigurationValid(status.Type, config.Type, args, path, argument, File.Exists(path)) &&
                        (installDirectory == "Kermaria VPN LAB_ONLY" || string.Equals(account, "LocalSystem", StringComparison.OrdinalIgnoreCase) || string.Equals(account, @".\LocalSystem", StringComparison.OrdinalIgnoreCase));
                    return (status.State, config.StartType, valid);
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            finally { CloseServiceHandle(service); }
        }
        finally { CloseServiceHandle(scm); }
    }
    internal static bool ServiceConfigurationValid(uint statusType, uint configType, string[] args, string path, string argument, bool exists) =>
        statusType == 0x10 && configType == 0x10 && exists &&
        string.Equals(args.FirstOrDefault(), path, StringComparison.OrdinalIgnoreCase) && args.Skip(1).SequenceEqual(argument.Split(' '));

    internal static bool PnpStarted(uint locateResult, uint statusResult, uint status, uint problem) =>
        locateResult == 0 && statusResult == 0 && (status & 8) != 0 && (status & 0x400) == 0 && problem == 0;
    private static string[] ParseCommand(string command)
    {
        IntPtr args = CommandLineToArgvW(command, out int count);
        if (args == IntPtr.Zero || count is < 1 or > 8) { if (args != IntPtr.Zero) LocalFree(args); throw new InvalidDataException("Commande SCM ambiguë"); }
        try { return Enumerable.Range(0, count).Select(i => Marshal.PtrToStringUni(Marshal.ReadIntPtr(args, i * IntPtr.Size)) ?? "").ToArray(); }
        finally { LocalFree(args); }
    }
    [SupportedOSPlatform("windows")]
    private static (bool Present, bool Started, bool Version, bool Disconnected) Miniport()
    {
        using var classes = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}")
            ?? throw new InvalidDataException("Classe réseau indisponible");
        var devices = new List<(string Pnp, Guid Id, string? Version)>();
        foreach (string name in classes.GetSubKeyNames())
        {
            using var item = classes.OpenSubKey(name);
            if (item is null) continue;
            string? pnp = MiniportInstanceId.Read(item);
            if (pnp is null) continue;
            using var device = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\" + pnp);
            if (device?.GetValue("HardwareID") is not string[] ids || !ids.Contains(@"ROOT\KERMARIAVPNLAB", StringComparer.OrdinalIgnoreCase)) continue;
            if (item.GetValue("NetCfgInstanceId") is not string text || !Guid.TryParse(text, out var id)) throw new InvalidDataException("Miniport sans identité");
            devices.Add((pnp, id, item.GetValue("DriverVersion") as string));
        }
        if (devices.Count != 1) return default;
        var candidate = devices[0];
        uint locate = CM_Locate_DevNodeW(out uint node, candidate.Pnp, 0);
        uint status = 0, problem = 0;
        uint result = locate == 0 ? CM_Get_DevNode_Status(out status, out problem, node, 0) : uint.MaxValue;
        bool started = PnpStarted(locate, result, status, problem);
        var matches = NetworkInterface.GetAllNetworkInterfaces().Where(n => Guid.TryParse(n.Id, out var id) && id == candidate.Id).ToArray();
        return (true, started, candidate.Version == "0.0.1.4", matches.Length == 1 && matches[0].OperationalStatus == OperationalStatus.Down);
    }
}
