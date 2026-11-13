using Windows.Win32;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.NetworkManagement.Ndis;
using Windows.Win32.Networking.WinSock;

namespace Kermaria.Sstp;

internal unsafe interface IRouteTableApi
{
    uint Get(out MIB_IPFORWARD_TABLE2* table);
    void Free(MIB_IPFORWARD_TABLE2* table);
    uint ResolveIndex(ulong luid, out uint index);
}

internal sealed unsafe class WindowsRouteTableApi : IRouteTableApi
{
    public uint Get(out MIB_IPFORWARD_TABLE2* table) => (uint)PInvoke.GetIpForwardTable2(ADDRESS_FAMILY.AF_INET, out table);
    public void Free(MIB_IPFORWARD_TABLE2* table) => PInvoke.FreeMibTable(table);
    public uint ResolveIndex(ulong luid, out uint index) =>
        (uint)PInvoke.ConvertInterfaceLuidToIndex(new NET_LUID_LH { Value = luid }, out index);
}

internal readonly record struct RouteRow(ulong InterfaceLuid, uint InterfaceIndex, uint Network, byte Length,
    uint NextHop, uint Metric, uint ValidLifetime, bool Loopback)
{
    public override string ToString() => "RouteRow [masquée]";
}
internal sealed record RouteTableRead(RouteRow[]? Rows, RouteObservationReason Reason, uint? Error = null);

internal static class NativeRouteTableReader
{
    internal const uint MaximumEntries = 4096;

    internal static unsafe RouteTableRead Read(IRouteTableApi api, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        MIB_IPFORWARD_TABLE2* table = null;
        try
        {
            uint error = api.Get(out table);
            cancellationToken.ThrowIfCancellationRequested();
            if (error != 0) return new(null, RouteObservationReason.NativeUnavailable, error);
            if (table is null) return new(null, RouteObservationReason.MalformedTable);
            // Bound BEFORE creating a span, allocating managed rows or visiting the first native row.
            uint count = table->NumEntries;
            if (count > MaximumEntries) return new(null, RouteObservationReason.TableTooLarge);
            var nativeRows = table->Table.AsSpan(checked((int)count)); // Generated offset/stride, including padding.
            var rows = new RouteRow[nativeRows.Length];
            for (int i = 0; i < rows.Length; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var row = nativeRows[i];
                if (row.InterfaceLuid.Value == 0 || row.InterfaceIndex == 0 ||
                    row.DestinationPrefix.Prefix.si_family != ADDRESS_FAMILY.AF_INET ||
                    row.NextHop.si_family != ADDRESS_FAMILY.AF_INET ||
                    row.DestinationPrefix.Prefix.Ipv4.sin_port != 0 || row.NextHop.Ipv4.sin_port != 0)
                    return new(null, RouteObservationReason.MalformedTable);
                uint network = Address(row.DestinationPrefix.Prefix.Ipv4.sin_addr);
                byte length = row.DestinationPrefix.PrefixLength;
                if (!PrivateIpv4Prefix.IsCanonical(network, length)) return new(null, RouteObservationReason.MalformedTable);
                rows[i] = new(row.InterfaceLuid.Value, row.InterfaceIndex, network, length, Address(row.NextHop.Ipv4.sin_addr),
                    row.Metric, row.ValidLifetime, row.Loopback != 0);
            }
            return new(rows, RouteObservationReason.None);
        }
        finally
        {
            if (table is not null) api.Free(table);
        }
    }

    private static uint Address(IN_ADDR address)
    {
        // The union's byte fields follow network order on both endian layouts; no host-order uint reinterpretation.
        var b = address.S_un.S_un_b;
        return ((uint)b.s_b1 << 24) | ((uint)b.s_b2 << 16) | ((uint)b.s_b3 << 8) | b.s_b4;
    }
}
