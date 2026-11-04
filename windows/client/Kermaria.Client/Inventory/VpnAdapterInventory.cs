using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Kermaria.Client.Inventory;

public sealed record VpnAdapter(string Name, Guid InterfaceId, string InterfaceState,
    string? IpAddresses = null, string? MacAddress = null, string? PnpInstanceId = null, string? DriverVersion = null);
public sealed record AdapterInventoryResult(IReadOnlyList<VpnAdapter> Adapters, bool IsAvailable, string Message, bool IsPartial = false);

public static class VpnAdapterInventory
{
    private const string NetworkClass = @"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
    private const string EnumRoot = @"SYSTEM\CurrentControlSet\Enum\";
    private const string HardwareId = @"ROOT\KERMARIAVPNLAB";
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] private static extern uint CM_Locate_DevNodeW(out uint node, string id, uint flags);
    public static bool IsKermariaHardwareId(IEnumerable<string>? ids) => ids?.Contains(HardwareId, StringComparer.OrdinalIgnoreCase) == true;
    public static AdapterInventoryResult Read()
    {
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(NetworkClass) ?? throw new IOException();
            var interfaces = NetworkInterface.GetAllNetworkInterfaces();
            var adapters = new List<VpnAdapter>();
            bool incomplete = false;
            foreach (string name in root.GetSubKeyNames())
            {
              try
              {
                using var key = root.OpenSubKey(name);
                if (key is null) { incomplete = true; continue; }
                if (key?.GetValue("NetCfgInstanceId") is not string id || !Guid.TryParse(id, out var guid) ||
                    key.GetValue("PnpInstanceID") is not string pnp || pnp.Length > 256 ||
                    !pnp.StartsWith(@"ROOT\", StringComparison.OrdinalIgnoreCase) || pnp.Contains("..", StringComparison.Ordinal)) continue;
                using var ndi = key.OpenSubKey("Ndi");
                if (!string.Equals(ndi?.GetValue("Service") as string, "KermariaVpnLab", StringComparison.OrdinalIgnoreCase)) continue;
                using var device = Registry.LocalMachine.OpenSubKey(EnumRoot + pnp);
                if (device is null) { incomplete = true; continue; }
                if (device.GetValue("HardwareID") is not string[] ids) { incomplete = true; continue; }
                if (!IsKermariaHardwareId(ids)) continue;
                uint locate = CM_Locate_DevNodeW(out _, pnp, 0);
                if (locate != 0) { if (locate != 0x0D) incomplete = true; continue; } // CR_NO_SUCH_DEVNODE means not present.
                var matches = interfaces.Where(n => Guid.TryParse(n.Id, out var actual) && actual == guid).ToArray();
                if (matches.Length != 1 || adapters.Any(a => a.InterfaceId == guid)) throw new InvalidDataException();
                var nic = matches[0];
                string? ipAddresses = null, macAddress = null, driverVersion = null;
                try
                {
                    var addresses = nic.GetIPProperties().UnicastAddresses.Select(a => a.Address.ToString()).Distinct().ToArray();
                    if (addresses.Length > 0) ipAddresses = string.Join(", ", addresses);
                }
                catch (Exception e) when (e is NetworkInformationException or System.Net.Sockets.SocketException or System.Security.SecurityException) { }
                try
                {
                    byte[] mac = nic.GetPhysicalAddress().GetAddressBytes();
                    if (mac.Length == 6 && mac.Any(b => b != 0)) macAddress = string.Join(":", mac.Select(b => b.ToString("X2")));
                }
                catch (Exception e) when (e is NetworkInformationException or System.Security.SecurityException) { }
                try
                {
                    if (key.GetValue("DriverVersion") is string version && Version.TryParse(version, out _)) driverVersion = version;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
                adapters.Add(new(nic.Name, guid, nic.OperationalStatus.ToString(), ipAddresses, macAddress, pnp, driverVersion));
              }
              catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { incomplete = true; }
            }
            if (incomplete) return new(adapters, false, "Inventaire partiel : certaines entrées ne sont pas lisibles.", true);
            return new(adapters, true, adapters.Count == 0 ? "Aucun adaptateur Kermaria détecté." : $"{adapters.Count} adaptateur(s) Kermaria détecté(s). L’état de la carte ne prouve pas une connexion VPN.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException or NetworkInformationException or InvalidDataException or PlatformNotSupportedException)
        { return new(Array.Empty<VpnAdapter>(), false, "Inventaire indisponible : lecture Windows impossible ou résultat ambigu."); }
    }
}
