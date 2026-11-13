using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Kermaria.Agent;

internal sealed record PilotMiniport(string PnpId, Guid InterfaceGuid, int InterfaceIndex, ulong Luid, string InstanceHex, string MacHex, string? PublishedInf = null);
internal sealed record MiniportAssignment(string ProfileId, ulong Luid, string InstanceHex, string MacHex, string? PublishedInf = null);

internal static class PilotMiniports
{
    private const string NetworkClass = @"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
    private const string EnumRoot = @"SYSTEM\CurrentControlSet\Enum\";
    [DllImport("iphlpapi.dll")] private static extern uint ConvertInterfaceGuidToLuid(ref Guid guid, out ulong luid);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] private static extern uint CM_Locate_DevNodeW(out uint node, string id, uint flags);
    [DllImport("cfgmgr32.dll")] private static extern uint CM_Get_DevNode_Status(out uint status, out uint problem, uint node, uint flags);

    internal static PilotMiniport[] Discover()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var networkClass = Registry.LocalMachine.OpenSubKey(NetworkClass) ?? throw new IOException("Classe réseau absente");
        var interfaces = NetworkInterface.GetAllNetworkInterfaces();
        var found = new List<PilotMiniport>();
        foreach (string keyName in networkClass.GetSubKeyNames())
        {
            using var key = networkClass.OpenSubKey(keyName);
            if (key?.GetValue("NetCfgInstanceId") is not string guidText || !Guid.TryParse(guidText, out var guid) ||
                key.GetValue("PnpInstanceID") is not string pnp || pnp.Length > 256 || pnp.Contains("..", StringComparison.Ordinal)) continue;
            using var device = Registry.LocalMachine.OpenSubKey(EnumRoot + pnp);
            if (device?.GetValue("HardwareID") is not string[] hardware ||
                !hardware.Contains(@"ROOT\KERMARIAVPNLAB", StringComparer.OrdinalIgnoreCase)) continue;
            if (CM_Locate_DevNodeW(out uint node, pnp, 0) != 0 || CM_Get_DevNode_Status(out uint status, out uint problem, node, 0) != 0 ||
                (status & 8) == 0 || (status & 0x400) != 0 || problem != 0) continue;
            using var parameters = device.OpenSubKey("Device Parameters");
            if (parameters?.GetValue("KermariaInstanceIdV1") is not byte[] instance || instance.Length != 16 || instance.All(x => x == 0))
                throw new InvalidDataException("Identité miniport absente");
            var matches = interfaces.Where(x => Guid.TryParse(x.Id, out var id) && id == guid).ToArray();
            if (matches.Length != 1) throw new InvalidDataException("Interface miniport ambiguë ou absente");
            var nic = matches[0];
            byte[] mac = nic.GetPhysicalAddress().GetAddressBytes();
            var properties = nic.GetIPProperties().GetIPv4Properties();
            if (mac.Length != 6 || properties is null || properties.Index <= 0 || ConvertInterfaceGuidToLuid(ref guid, out ulong luid) != 0 || luid == 0)
                throw new InvalidDataException("Propriétés miniport invalides");
            found.Add(new(pnp, guid, properties.Index, luid, Convert.ToHexString(instance), Convert.ToHexString(mac), key.GetValue("InfPath") as string));
        }
        ValidateInventory(found);
        return found.ToArray();
    }

    internal static void ValidateInventory(IReadOnlyList<PilotMiniport> inventory)
    {
        if (inventory.Any(x => x.Luid == 0 || x.InterfaceGuid == Guid.Empty || x.InterfaceIndex <= 0 ||
            x.InstanceHex.Length != 32 || x.MacHex.Length != 12) ||
            inventory.Select(x => x.PnpId).Distinct(StringComparer.OrdinalIgnoreCase).Count() != inventory.Count ||
            inventory.Select(x => x.InterfaceGuid).Distinct().Count() != inventory.Count ||
            inventory.Select(x => x.InterfaceIndex).Distinct().Count() != inventory.Count ||
            inventory.Select(x => x.Luid).Distinct().Count() != inventory.Count ||
            inventory.Select(x => x.InstanceHex).Distinct(StringComparer.OrdinalIgnoreCase).Count() != inventory.Count ||
            inventory.Select(x => x.MacHex).Distinct(StringComparer.OrdinalIgnoreCase).Count() != inventory.Count)
            throw new InvalidDataException("Miniports dupliqués ou invalides");
    }

    internal static PilotMiniport Assign(MiniportAssignment assignment, IReadOnlyList<PilotMiniport> inventory)
    {
        ValidateInventory(inventory);
        var matches = inventory.Where(x => x.Luid == assignment.Luid &&
            string.Equals(x.InstanceHex, assignment.InstanceHex, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(x.MacHex, assignment.MacHex, StringComparison.OrdinalIgnoreCase)).ToArray();
        return matches.Length == 1 ? matches[0] : throw new InvalidDataException("Affectation miniport absente ou incohérente");
    }

    internal static void ValidateAssignments(IReadOnlyList<MiniportAssignment> assignments)
    {
        if (assignments.Select(x => x.Luid).Distinct().Count() != assignments.Count ||
            assignments.Select(x => x.InstanceHex).Distinct(StringComparer.OrdinalIgnoreCase).Count() != assignments.Count ||
            assignments.Select(x => x.MacHex).Distinct(StringComparer.OrdinalIgnoreCase).Count() != assignments.Count)
            throw new InvalidDataException("Miniport ou MAC affecté à plusieurs profils");
    }
}
