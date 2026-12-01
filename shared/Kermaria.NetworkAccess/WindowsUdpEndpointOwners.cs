using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Kermaria.NetworkAccess;

public sealed record WindowsUdpEndpointOwner(IPAddress Address, ushort Port, uint ProcessId);

[SupportedOSPlatform("windows")]
public static class WindowsUdpEndpointOwners
{
    public static List<WindowsUdpEndpointOwner> Read()
    {
        var result = new List<WindowsUdpEndpointOwner>();
        foreach (uint family in new uint[] { 2, 23 })
        {
            int width = family == 2 ? 12 : 28;
            byte[] table = ReadTable(family);
            if (table.Length < 4) throw new InvalidDataException("Invalid Windows UDP table.");
            uint rows = BinaryPrimitives.ReadUInt32LittleEndian(table);
            if (rows > (table.Length - 4) / width) throw new InvalidDataException("Invalid Windows UDP table length.");
            for (int i = 0; i < rows; i++)
            {
                var row = table.AsSpan(4 + i * width, width);
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(row.Slice(width - 8, 2));
                uint owner = BinaryPrimitives.ReadUInt32LittleEndian(row[^4..]);
                var address = new IPAddress(row[..(family == 2 ? 4 : 16)]);
                result.Add(new(address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address, port, owner));
            }
        }
        return result;
    }

    private static byte[] ReadTable(uint family)
    {
        const uint insufficientBuffer = 122;
        uint size = 0;
        uint status = GetExtendedUdpTable(null, ref size, false, family, 1, 0);
        for (int attempt = 0; attempt < 3 && status == insufficientBuffer; attempt++)
        {
            if (size is < 4 or > 1048576) throw new InvalidDataException("Windows UDP table exceeds its bound.");
            var table = new byte[size];
            status = GetExtendedUdpTable(table, ref size, false, family, 1, 0);
            if (status == 0) return table;
        }
        throw new Win32Exception((int)status, "Unable to inspect Windows UDP listeners.");
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetExtendedUdpTable([Out] byte[]? table, ref uint size,
        [MarshalAs(UnmanagedType.Bool)] bool sort, uint family, int tableClass, uint reserved);
}
