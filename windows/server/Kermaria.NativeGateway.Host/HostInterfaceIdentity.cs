using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;

namespace Kermaria.NativeGateway.Host;

internal static class HostInterfaceIdentity
{
    private const uint WindowsVirtualInterface = 53;
    private const uint WindowsPppInterface = 23;

    internal static void Ensure(ulong luid, Guid guid)
    {
        if (luid == 0 || guid == Guid.Empty || ConvertInterfaceLuidToGuid(in luid, out var actual) != 0 || actual != guid) throw new UnauthorizedAccessException("Interface native remplacée/disparue.");
    }
    internal static ulong ReadLuid(Guid guid)
    {
        uint error = ConvertInterfaceGuidToLuid(in guid, out ulong luid);
        if (error != 0) throw new Win32Exception((int)error);
        Ensure(luid, guid);
        return luid;
    }

    internal static void VerifyWintun(Guid guid) => EnsureType(ReadLuid(guid), guid, WindowsVirtualInterface);

    internal static unsafe void EnsurePeerRoute(IPAddress peer, uint? expectedInterface = null)
    {
        byte[] address = peer.GetAddressBytes();
        if (address.Length != 4) throw new ArgumentException("Route de pair IPv4 requise.", nameof(peer));
        var rows = ReadPeerHostRoutes(address);
        PeerRouteOwner? owner = null;
        if (expectedInterface is { } expectedIndex)
        {
            MIB_IF_ROW2 identity = default;
            identity.InterfaceIndex = expectedIndex;
            uint identityError = (uint)PInvoke.GetIfEntry2(&identity);
            if (identityError != 0) throw new Win32Exception((int)identityError);
            owner = new(expectedIndex, identity.InterfaceLuid.Value);
        }
        ValidatePeerHostRoutes(rows, owner);
        MIB_IPFORWARDROW route = default;
        uint result = PInvoke.GetBestRoute(BitConverter.ToUInt32(address), 0, &route);
        if (expectedInterface is null)
        {
            // Windows can also report an unreachable destination before the lease exists.
            if (result == 0 && route.dwForwardMask == uint.MaxValue)
                throw new UnauthorizedAccessException("La route hôte du pair VPN existe déjà.");
            if (result is not (0 or 1168 or 1231)) throw new Win32Exception((int)result);
        }
        else if (result != 0 || route.dwForwardIfIndex != expectedInterface ||
            route.dwForwardMask != uint.MaxValue || route.dwForwardNextHop != 0)
        {
            throw new UnauthorizedAccessException("La route hôte du pair VPN ne désigne plus l'interface détenue.");
        }
    }

    // A best-route lookup alone can hide a second /32 route on another
    // interface. Enumerate all host routes before reservation and during
    // ownership verification; never remove a route found by this reader.
    internal readonly record struct PeerRouteOwner(uint Index, ulong Luid);
    internal readonly record struct PeerHostRoute(uint Index, ulong Luid, uint NextHop);

    internal static void ValidatePeerHostRoutes(IReadOnlyList<PeerHostRoute> rows, PeerRouteOwner? owner)
    {
        if (owner is null)
        {
            if (rows.Count != 0) throw new UnauthorizedAccessException("La route hôte du pair VPN existe déjà.");
            return;
        }
        if (owner.Value.Index == 0 || owner.Value.Luid == 0 || rows.Count != 1 ||
            rows[0].Index != owner.Value.Index || rows[0].Luid != owner.Value.Luid || rows[0].NextHop != 0)
            throw new UnauthorizedAccessException("Route du pair VPN absente, ambiguë ou étrangère à l'interface détenue.");
    }

    private static unsafe IReadOnlyList<PeerHostRoute> ReadPeerHostRoutes(byte[] peer)
    {
        MIB_IPFORWARD_TABLE2* table = null;
        uint error = (uint)PInvoke.GetIpForwardTable2(ADDRESS_FAMILY.AF_INET, &table);
        try
        {
            if (error != 0) throw new Win32Exception((int)error);
            if (table == null || table->NumEntries > 4096) throw new InvalidDataException("Table IPv4 indisponible ou excessive.");
            return ExtractPeerHostRoutes(table->Table.AsSpan(checked((int)table->NumEntries)), peer);
        }
        finally { if (table != null) PInvoke.FreeMibTable(table); }
    }

    internal static IReadOnlyList<PeerHostRoute> ExtractPeerHostRoutes(ReadOnlySpan<MIB_IPFORWARD_ROW2> rows, ReadOnlySpan<byte> peer)
    {
        if (peer.Length != 4) throw new ArgumentException("Adresse IPv4 requise.", nameof(peer));
        var found = new List<PeerHostRoute>();
        foreach (ref readonly var row in rows)
        {
            if (row.DestinationPrefix.Prefix.si_family != ADDRESS_FAMILY.AF_INET || row.DestinationPrefix.PrefixLength > 32)
                throw new InvalidDataException("Table IPv4 de routes mal formée.");
            if (row.DestinationPrefix.PrefixLength != 32) continue;
            var target = row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b;
            if (target.s_b1 != peer[0] || target.s_b2 != peer[1] || target.s_b3 != peer[2] || target.s_b4 != peer[3])
                continue;
            if (row.InterfaceIndex == 0 || row.InterfaceLuid.Value == 0 || row.NextHop.si_family != ADDRESS_FAMILY.AF_INET ||
                row.DestinationPrefix.Prefix.Ipv4.sin_port != 0 || row.NextHop.Ipv4.sin_port != 0)
                throw new InvalidDataException("Route hôte IPv4 mal formée.");
            var next = row.NextHop.Ipv4.sin_addr.S_un.S_un_b;
            uint nextHop = ((uint)next.s_b1 << 24) | ((uint)next.s_b2 << 16) | ((uint)next.s_b3 << 8) | next.s_b4;
            found.Add(new(row.InterfaceIndex, row.InterfaceLuid.Value, nextHop));
        }
        return found;
    }

    private static unsafe void EnsureType(ulong luid, Guid guid, uint expected)
    {
        Ensure(luid, guid);
        MIB_IF_ROW2 identity = default;
        identity.InterfaceLuid.Value = luid;
        uint error = (uint)PInvoke.GetIfEntry2(&identity);
        if (error != 0) throw new Win32Exception((int)error);
        if (identity.InterfaceGuid != guid || identity.Type != expected)
            throw new UnauthorizedAccessException("Type d'interface native inattendu.");
    }

    internal static bool EnableOwnedForwarding(NativeHostCryptoBinding proof)
    {
        if (!proof.CreatedAfterStage) throw new UnauthorizedAccessException("Forwarding refusé hors interface native détenue.");
        uint expected = proof.Protocol == "wireguard" || proof.UsesWintun ? WindowsVirtualInterface : WindowsPppInterface;
        EnsureType(proof.InterfaceLuid, proof.InterfaceGuid, expected);
        return SetForwarding(proof, true);
    }

    internal static void RestoreWintunForwarding(NativeHostCryptoBinding proof)
    {
        if (!proof.UsesWintun) throw new UnauthorizedAccessException("Interface Wintun requise.");
        EnsureType(proof.InterfaceLuid, proof.InterfaceGuid, WindowsVirtualInterface);
        SetForwarding(proof, false);
    }

    private static unsafe bool SetForwarding(NativeHostCryptoBinding proof, bool enabled)
    {
        MIB_IPINTERFACE_ROW row = default; PInvoke.InitializeIpInterfaceEntry(&row);
        row.Family = ADDRESS_FAMILY.AF_INET; row.InterfaceLuid.Value = proof.InterfaceLuid;
        uint error = (uint)PInvoke.GetIpInterfaceEntry(&row);
        if (error != 0) throw new Win32Exception((int)error);
        if (row.ForwardingEnabled == enabled) return false;
        row.ForwardingEnabled = enabled;
        Ensure(proof.InterfaceLuid, proof.InterfaceGuid);
        error = (uint)PInvoke.SetIpInterfaceEntry(&row);
        if (error != 0) throw new Win32Exception((int)error);
        return true;
    }
    internal static unsafe void VerifyOwnedForwarding(NativeHostCryptoBinding proof)
    {
        Ensure(proof.InterfaceLuid, proof.InterfaceGuid);
        MIB_IPINTERFACE_ROW row = default; PInvoke.InitializeIpInterfaceEntry(&row); row.Family = ADDRESS_FAMILY.AF_INET; row.InterfaceLuid.Value = proof.InterfaceLuid;
        uint error = (uint)PInvoke.GetIpInterfaceEntry(&row);
        if(error != 0 || !row.ForwardingEnabled) throw new UnauthorizedAccessException("Forwarding de l'interface native perdu.");
    }
    internal static Guid ReadGuid(ulong luid) { uint error=ConvertInterfaceLuidToGuid(in luid,out var guid); if(error!=0||guid==Guid.Empty)throw new UnauthorizedAccessException("GUID natif indisponible.");return guid; }
    [DllImport("iphlpapi.dll", ExactSpelling=true)] private static extern uint ConvertInterfaceLuidToGuid(in ulong luid,out Guid guid);
    [DllImport("iphlpapi.dll", ExactSpelling=true)] private static extern uint ConvertInterfaceGuidToLuid(in Guid guid,out ulong luid);
}

