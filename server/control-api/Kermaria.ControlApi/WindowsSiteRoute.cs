using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Windows.Win32;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;

// The route is installed behind the transit deny. Windows exposes no route
// generation token: an unconfirmed create is quarantined rather than adopted.
[SupportedOSPlatform("windows")]
internal static class WindowsSiteRoute
{
    internal sealed record Intent(ulong Luid, uint Index, string Selector, string NextHop, uint Metric, Guid Generation);
    internal sealed record Receipt(uint Protocol, uint Origin, byte SitePrefix, uint ValidLifetime, uint PreferredLifetime,
        byte Loopback, byte AutoconfigureAddress, byte Publish, byte Immortal);

    private const uint NotFound = 1168, NetMgmt = 3;

    [SupportedOSPlatform("windows6.0.6000")]
    internal static unsafe bool IsIPv4ForwardingEnabled(int interfaceIndex)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(interfaceIndex);
        MIB_IPINTERFACE_ROW row = default;
        PInvoke.InitializeIpInterfaceEntry(&row);
        row.Family = ADDRESS_FAMILY.AF_INET;
        row.InterfaceIndex = (uint)interfaceIndex;
        Check((uint)PInvoke.GetIpInterfaceEntry(&row), "Read site interface IPv4 forwarding");
        return row.ForwardingEnabled;
    }

    internal static Intent Plan(string selector, IPAddress peer, string interfaceName, IPAddress local, Guid generation)
    {
        if (generation == Guid.Empty || peer.AddressFamily != AddressFamily.InterNetwork || peer.Equals(local))
            throw new InvalidDataException("A distinct IPv4 peer and route generation are required.");
        var adapter = NetworkInterface.GetAllNetworkInterfaces().Single(item => item.Name == interfaceName &&
            item.GetIPProperties().UnicastAddresses.Any(address => address.Address.Equals(local)));
        uint index = checked((uint)adapter.GetIPProperties().GetIPv4Properties().Index);
        Check(ConvertInterfaceIndexToLuid(index, out ulong luid), "Site route interface LUID");
        var source = SocketAddress.V4(local);
        var destination = SocketAddress.V4(peer);
        Check(GetBestRoute2(IntPtr.Zero, index, in source, in destination, 0, out var best, out var actualSource),
            "Read selected site WAN route");
        if (best.Luid != luid || best.Index != index || !actualSource.Equals(source) || best.NextHop.Family != 2)
            throw new IOException("The site WAN route is not bound to the approved address and interface.");
        var nextHop = SelectNextHop(selector, peer, best.NextHop.Ipv4Address());
        uint metric = 10000u + BinaryPrimitives.ReadUInt16LittleEndian(generation.ToByteArray()) % 16000u;
        var intent = new Intent(luid, index, selector, nextHop.ToString(), metric, generation);
        _ = Row(intent);
        return intent;
    }

    internal static IPAddress SelectNextHop(string selector, IPAddress peer, IPAddress gateway)
    {
        var network = IPNetwork.Parse(selector);
        var nextHop = gateway.Equals(IPAddress.Any) ? peer : gateway;
        if (network.Contains(peer) || network.Contains(nextHop))
            throw new InvalidDataException("The protected destination overlaps the WAN peer or next hop.");
        return nextHop;
    }

    internal static void RequireAbsent(Intent intent)
    {
        var current = Row(intent);
        uint status = GetIpForwardEntry2(ref current);
        if (status == 0) throw new IOException("Site route exists without a verified generation receipt.");
        if (status != NotFound) Check(status, "Check site route vacancy");
    }

    internal static Receipt Add(Intent intent)
    {
        RequireAbsent(intent);
        var row = Row(intent);
        Check(CreateIpForwardEntry2(ref row), "Create owned site route");
        Check(GetIpForwardEntry2(ref row), "Read back created site route");
        if (!IdentityMatches(intent, row) || row.Protocol != NetMgmt)
            throw new IOException("Created site route identity could not be verified.");
        return Fingerprint(row);
    }

    internal static void Require(IntentionWithReceipt owned)
    {
        var row = Row(owned.Intention);
        Check(GetIpForwardEntry2(ref row), "Read owned site route");
        if (!IdentityMatches(owned.Intention, row) || Fingerprint(row) != owned.Proof)
            throw new IOException("Site route changed.");
    }

    internal static void Remove(IntentionWithReceipt owned)
    {
        var row = Row(owned.Intention);
        uint status = GetIpForwardEntry2(ref row);
        if (status == NotFound) return;
        Check(status, "Read before removing owned site route");
        if (!IdentityMatches(owned.Intention, row) || Fingerprint(row) != owned.Proof)
            throw new IOException("Site route ownership changed; removal refused.");
        Check(DeleteIpForwardEntry2(ref row), "Remove owned site route");
        RequireAbsent(owned.Intention);
    }

    internal sealed record IntentionWithReceipt(Intent Intention, Receipt Proof);

    private static bool IdentityMatches(Intent intent, RouteRow row)
    {
        var expected = Row(intent);
        return row.Luid == expected.Luid && row.Index == expected.Index && row.Destination.Length == expected.Destination.Length &&
            row.Destination.Address.Equals(expected.Destination.Address) && row.NextHop.Equals(expected.NextHop) && row.Metric == expected.Metric;
    }

    private static Receipt Fingerprint(RouteRow row) => new(row.Protocol, row.Origin, row.SitePrefixLength, row.ValidLifetime,
        row.PreferredLifetime, row.Loopback, row.AutoconfigureAddress, row.Publish, row.Immortal);

    private static RouteRow Row(Intent intent)
    {
        if (intent.Luid == 0 || intent.Index == 0 || intent.Generation == Guid.Empty || intent.Metric is < 10000 or >= 26000 ||
            !IPNetwork.TryParse(intent.Selector, out var prefix) || prefix.BaseAddress.AddressFamily != AddressFamily.InterNetwork ||
            prefix.PrefixLength == 0 || !IPAddress.TryParse(intent.NextHop, out var nextHop) || nextHop.AddressFamily != AddressFamily.InterNetwork)
            throw new InvalidDataException("Invalid site route receipt.");
        var row = new RouteRow();
        InitializeIpForwardEntry(ref row);
        row.Luid = intent.Luid;
        row.Index = intent.Index;
        row.Destination = new IpPrefix { Address = SocketAddress.V4(prefix.BaseAddress), Length = checked((byte)prefix.PrefixLength) };
        row.NextHop = SocketAddress.V4(nextHop);
        row.Metric = intent.Metric;
        row.Protocol = NetMgmt;
        return row;
    }

    private static void Check(uint status, string message)
    {
        if (status != 0) throw new Win32Exception(unchecked((int)status), $"{message} (0x{status:X8}).");
    }

    [StructLayout(LayoutKind.Explicit, Size = 28, Pack = 8)]
    private struct SocketAddress
    {
        [FieldOffset(0)] internal ushort Family;
        [FieldOffset(4)] internal uint Address;
        internal static SocketAddress V4(IPAddress ip) => new() { Family = 2, Address = BinaryPrimitives.ReadUInt32LittleEndian(ip.GetAddressBytes()) };
        internal readonly IPAddress Ipv4Address() => new(Address);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    private struct IpPrefix { internal SocketAddress Address; internal byte Length; }

    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    private struct RouteRow
    {
        internal ulong Luid;
        internal uint Index;
        internal IpPrefix Destination;
        internal SocketAddress NextHop;
        internal byte SitePrefixLength;
        internal uint ValidLifetime, PreferredLifetime, Metric, Protocol;
        internal byte Loopback, AutoconfigureAddress, Publish, Immortal;
        internal uint Age, Origin;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint ConvertInterfaceIndexToLuid(uint interfaceIndex, out ulong luid);
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetBestRoute2(IntPtr interfaceLuid, uint interfaceIndex, in SocketAddress source,
        in SocketAddress destination, uint addressSortOptions, out RouteRow bestRoute, out SocketAddress bestSourceAddress);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern void InitializeIpForwardEntry(ref RouteRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint GetIpForwardEntry2(ref RouteRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint CreateIpForwardEntry2(ref RouteRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint DeleteIpForwardEntry2(ref RouteRow row);
}
