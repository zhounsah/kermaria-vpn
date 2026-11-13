using System.Management;
using Microsoft.Win32;
using System.Runtime.InteropServices;

if (args.SequenceEqual(new[] { "--configure-sid" })) return ServiceSid.Configure();

// Lecture seule, exécutée avant toute modification MSI. Tout résultat ambigu refuse.
try
{
    using var serviceSearch = new ManagementObjectSearcher("SELECT Name, State, PathName FROM Win32_Service WHERE Name = 'KermariaVpnLabAgent' OR Name = 'KermariaVpnUpdate'");
    var services = serviceSearch.Get().Cast<ManagementObject>().ToArray();
    if (services.Length > 2 || services.GroupBy(s => (string?)s["Name"], StringComparer.OrdinalIgnoreCase).Any(g => g.Count() != 1)) return 16;
    using var marker = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Kermaria\VpnLabMsi");
    foreach (var service in services)
    {
        var name = (string?)service["Name"];
        var updater = string.Equals(name, "KermariaVpnUpdate", StringComparison.OrdinalIgnoreCase);
        if (!updater && !string.Equals(name, "KermariaVpnLabAgent", StringComparison.OrdinalIgnoreCase)) return 16;
        var expected = "\"" + Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Kermaria VPN LAB_ONLY", updater ? "updater" : "agent",
            updater ? "Kermaria.Update.Service.exe" : "Kermaria.Agent.exe") + (updater ? "\" --service" : "\" --service-lab-pilot");
        if (!string.Equals((string?)service["State"], "Stopped", StringComparison.OrdinalIgnoreCase) ||
            !string.Equals((string?)service["PathName"], expected, StringComparison.OrdinalIgnoreCase) ||
            marker?.GetValue("Shortcut") is not int value || value != 1) return updater ? 19 : 17;
    }
    if (args.SequenceEqual(new[] { "--remove" })) return 0;
    if (args.Length != 0) return 18;
    if (Environment.MachineName.Equals("RDC-07", StringComparison.OrdinalIgnoreCase) ||
        Environment.MachineName.Equals("KERMARIA-SRV-01", StringComparison.OrdinalIgnoreCase) ||
        Environment.MachineName.Equals("SRV-01", StringComparison.OrdinalIgnoreCase) ||
        !Environment.MachineName.StartsWith("KVP-", StringComparison.OrdinalIgnoreCase)) return 10;
    using var systems = new ManagementObjectSearcher("SELECT HypervisorPresent FROM Win32_ComputerSystem");
    if (systems.Get().Cast<ManagementObject>().Single()["HypervisorPresent"] is not true) return 11;
    using var search = new ManagementObjectSearcher("SELECT DeviceID, DeviceName, DriverVersion, DeviceClass FROM Win32_PnPSignedDriver WHERE DeviceClass = 'NET'");
    var drivers = search.Get().Cast<ManagementObject>()
        .Where(x => ((string?)x["DeviceName"])?.StartsWith("Kermaria VPN", StringComparison.OrdinalIgnoreCase) == true)
        .ToArray();
    if (drivers.Length != 1 || (string?)drivers[0]["DriverVersion"] != "0.0.1.4") return 12;
    var id = (string?)drivers[0]["DeviceID"];
    if (string.IsNullOrWhiteSpace(id)) return 13;
    using var devices = new ManagementObjectSearcher("SELECT PNPDeviceID, ConfigManagerErrorCode FROM Win32_PnPEntity WHERE PNPClass = 'Net'");
    var matched = devices.Get().Cast<ManagementObject>().Where(x => string.Equals((string?)x["PNPDeviceID"], id, StringComparison.OrdinalIgnoreCase)).ToArray();
    if (matched.Length != 1 || Convert.ToUInt32(matched[0]["ConfigManagerErrorCode"]) != 0) return 14;
    return 0;
}
catch { return 20; }

static class ServiceSid
{
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr OpenSCManager(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool ChangeServiceConfig2(IntPtr service, uint level, ref uint info);
    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool CloseServiceHandle(IntPtr handle);
    internal static int Configure()
    {
        var manager = OpenSCManager(null, null, 1);
        if (manager == IntPtr.Zero) return 21;
        try
        {
            foreach (var name in new[] { "KermariaVpnLabAgent", "KermariaVpnUpdate" })
            {
                var service = OpenService(manager, name, 2);
                if (service == IntPtr.Zero) return name == "KermariaVpnUpdate" ? 24 : 22;
                try { uint unrestricted = 1; if (!ChangeServiceConfig2(service, 5, ref unrestricted)) return name == "KermariaVpnUpdate" ? 25 : 23; }
                finally { CloseServiceHandle(service); }
            }
            return 0;
        }
        finally { CloseServiceHandle(manager); }
    }
}
