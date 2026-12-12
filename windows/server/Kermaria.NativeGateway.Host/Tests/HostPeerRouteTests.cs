using Kermaria.NativeGateway.Host;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;

internal static class HostPeerRouteTests
{
    internal static int Run()
    {
        int checks = 0;
        void Check(bool ok, string description) { if (!ok) throw new Exception(description); checks++; }
        void Refuse(Action action, string description)
        {
            try { action(); } catch (Exception e) when (e is UnauthorizedAccessException or InvalidDataException) { checks++; return; }
            throw new Exception(description);
        }
        var peer = new byte[] { 10, 8, 0, 2 };
        MIB_IPFORWARD_ROW2 Row(byte last, byte prefix, uint index, ulong luid, byte nextHop = 0)
        {
            var row = new MIB_IPFORWARD_ROW2();
            row.InterfaceIndex = index; row.InterfaceLuid.Value = luid;
            row.DestinationPrefix.PrefixLength = prefix;
            row.DestinationPrefix.Prefix.si_family = ADDRESS_FAMILY.AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b.s_b1 = 10;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b.s_b2 = 8;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b.s_b3 = 0;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b.s_b4 = last;
            row.NextHop.si_family = ADDRESS_FAMILY.AF_INET;
            row.NextHop.Ipv4.sin_addr.S_un.S_un_b.s_b4 = nextHop;
            return row;
        }
        var owned = Row(2, 32, 3, 5);
        var foreign = Row(2, 32, 4, 6);
        var otherPeer = Row(3, 32, 4, 6);
        var broader = Row(0, 24, 4, 6);
        var owner = new HostInterfaceIdentity.PeerRouteOwner(3, 5);
        var empty = HostInterfaceIdentity.ExtractPeerHostRoutes([otherPeer, broader], peer);
        HostInterfaceIdentity.ValidatePeerHostRoutes(empty, null);
        Check(empty.Count == 0, "unrelated routes do not reserve this peer");
        var single = HostInterfaceIdentity.ExtractPeerHostRoutes([owned, otherPeer], peer);
        HostInterfaceIdentity.ValidatePeerHostRoutes(single, owner);
        Check(single.Count == 1 && single[0] == new HostInterfaceIdentity.PeerHostRoute(3, 5, 0), "owned host route exact");
        Refuse(() => HostInterfaceIdentity.ValidatePeerHostRoutes(single, null), "existing host route cannot be adopted");
        Refuse(() => HostInterfaceIdentity.ValidatePeerHostRoutes(empty, owner), "missing owned route rejected");
        Refuse(() => HostInterfaceIdentity.ValidatePeerHostRoutes(single, new(3, 6)), "reused interface index rejected");
        var duplicate = HostInterfaceIdentity.ExtractPeerHostRoutes([owned, foreign], peer);
        Refuse(() => HostInterfaceIdentity.ValidatePeerHostRoutes(duplicate, owner), "second same-peer route rejected regardless of best route");
        var routed = HostInterfaceIdentity.ExtractPeerHostRoutes([Row(2, 32, 3, 5, 1)], peer);
        Refuse(() => HostInterfaceIdentity.ValidatePeerHostRoutes(routed, owner), "gateway route is not an owned on-link route");
        var malformed = owned; malformed.NextHop.si_family = ADDRESS_FAMILY.AF_UNSPEC;
        Refuse(() => HostInterfaceIdentity.ExtractPeerHostRoutes([malformed], peer), "malformed matching route rejected");
        var wrongFamily = owned; wrongFamily.DestinationPrefix.Prefix.si_family = ADDRESS_FAMILY.AF_UNSPEC;
        Refuse(() => HostInterfaceIdentity.ExtractPeerHostRoutes([wrongFamily], peer), "unexpected address family rejected");
        var wrongPrefix = owned; wrongPrefix.DestinationPrefix.PrefixLength = 33;
        Refuse(() => HostInterfaceIdentity.ExtractPeerHostRoutes([wrongPrefix], peer), "invalid IPv4 prefix rejected");
        var peerB = new byte[] { 10, 8, 0, 3 };
        var ownerB = new HostInterfaceIdentity.PeerRouteOwner(4, 6);
        var both = new[] { owned, otherPeer };
        HostInterfaceIdentity.ValidatePeerHostRoutes(HostInterfaceIdentity.ExtractPeerHostRoutes(both, peer), owner);
        HostInterfaceIdentity.ValidatePeerHostRoutes(HostInterfaceIdentity.ExtractPeerHostRoutes(both, peerB), ownerB);
        var afterA = new[] { otherPeer };
        HostInterfaceIdentity.ValidatePeerHostRoutes(HostInterfaceIdentity.ExtractPeerHostRoutes(afterA, peer), null);
        HostInterfaceIdentity.ValidatePeerHostRoutes(HostInterfaceIdentity.ExtractPeerHostRoutes(afterA, peerB), ownerB);
        Check(true, "distinct peer routes remain independently verifiable after a synthetic removal");
        return checks;
    }
}
