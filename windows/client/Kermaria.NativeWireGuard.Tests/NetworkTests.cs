using System.Net;
using System.Runtime.InteropServices;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.WireGuard;
using N = Kermaria.NativeVpn.WireGuard.WindowsWireGuardNetwork;

static class NetworkTests
{
    static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
    static void Reject(Action action) { try { action(); } catch (ArgumentException) { return; } throw new Exception("Configuration invalide acceptée"); }
    public static void Run()
    {
        Check(Marshal.SizeOf<N.SocketAddress>() == 28, "SOCKADDR_INET size");
        Check(Marshal.SizeOf<N.AddressRow>() == 80, "MIB_UNICASTIPADDRESS_ROW size");
        Check(Marshal.OffsetOf<N.AddressRow>("Luid").ToInt32() == 32, "address LUID offset");
        Check(Marshal.OffsetOf<N.AddressRow>("CreationTime").ToInt32() == 72, "address timestamp offset");
        Check(Marshal.SizeOf<N.IpPrefix>() == 32, "IP_ADDRESS_PREFIX size");
        Check(Marshal.SizeOf<N.RouteRow>() == 104, "MIB_IPFORWARD_ROW2 size");
        Check(Marshal.OffsetOf<N.RouteRow>("NextHop").ToInt32() == 44, "route next hop offset");
        Check(Marshal.OffsetOf<N.RouteRow>("Metric").ToInt32() == 84, "route metric offset");
        Check(Marshal.SizeOf<N.InterfaceRow>() == 1352, "MIB_IF_ROW2 size");
        Check(Marshal.OffsetOf<N.InterfaceRow>("Type").ToInt32() == 1128, "interface type offset");
        Check(Marshal.OffsetOf<N.InterfaceRow>("Flags").ToInt32() == 1152, "interface flags offset");
        var local = IPAddress.Parse("10.2.0.7");
        WireGuardAllowedIp[] routes = [new(IPAddress.Parse("10.1.0.0"), 16), new(IPAddress.Parse("192.168.1.0"), 24)];
        var dnsConfig = new WireGuardManagedConfiguration
        {
            LibraryPath = "unused", LibrarySha256 = new byte[32], PrivateKey = new byte[32], PeerPublicKey = new byte[32],
            Endpoint = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 51820), LocalAddress = local,
            LocalPrefixLength = 32, AllowedIps = routes, DnsServers = [IPAddress.Parse("10.1.0.1")]
        };
        try { _ = WindowsWireGuardManagedEngine.StartWithManagedNetworkAsync(dnsConfig, new Permit(), CancellationToken.None); throw new Exception("DNS accepted"); }
        catch (NotSupportedException) { }
        Reject(() => N.Validate(local, 24, routes));
        Reject(() => N.Validate(local, 32, [new(IPAddress.Any, 0)]));
        Reject(() => N.Validate(local, 32, [routes[0], routes[0]]));
        Reject(() => N.Validate(local, 32, [new(local, 32)]));
        var fake = new Fake();
        using (N.ConfigureCore(7, local, 32, routes, new Permit(), fake)) { }
        Check(string.Join(',', fake.Events) == "address+,route+,route+,route-,route-,address-", "rollback order");
        fake = new Fake { FailAtRoute = 2 };
        try { N.ConfigureCore(7, local, 32, routes, new Permit(), fake); throw new Exception("route failure accepted"); }
        catch (InvalidOperationException) { }
        Check(string.Join(',', fake.Events) == "address+,route+,route-,address-", "partial rollback");
        fake = new Fake();
        var lease = N.ConfigureCore(7, local, 32, routes, new Permit(), fake);
        fake.ChangedIdentity = true;
        try { lease.Dispose(); throw new Exception("identity change accepted"); }
        catch (InvalidOperationException) { }
        Check(!fake.Events.Contains("address-") && !fake.Events.Contains("route-"), "changed interface deleted");
        fake = new Fake();
        lease = N.ConfigureCore(7, local, 32, routes, new Permit(), fake);
        fake.ChangedRoute = true;
        try { lease.Dispose(); throw new Exception("changed route accepted"); }
        catch (AggregateException) { }
        Check(!fake.Events.Contains("route-") && !fake.Events.Contains("address-"), "modified route rollback");
        try { lease.Dispose(); throw new Exception("rollback retry falsely confirmed"); }
        catch (AggregateException) { }
        fake.ChangedRoute = false;
        lease.Dispose();
        lease.Dispose();
        Check(fake.Events.Count(x => x == "route-") == 2 && fake.Events.Count(x => x == "address-") == 1,
            "rollback retry did not retain the owned resources");

        fake = new Fake { FailDeleteMetric = 2 };
        lease = N.ConfigureCore(7, local, 32, routes, new Permit(), fake);
        try { lease.Dispose(); throw new Exception("partially removed routes falsely confirmed"); }
        catch (AggregateException) { }
        Check(fake.DeletedMetrics.SequenceEqual(new uint[] { 1 }) && !fake.Events.Contains("address-"), "partial route cleanup");
        fake.FailDeleteMetric = 0;
        lease.Dispose();
        Check(fake.DeletedMetrics.SequenceEqual(new uint[] { 1, 2 }) && fake.Events[^1] == "address-",
            "retry must resume only the outstanding route and address");

        fake = new Fake();
        var observed = N.ConfigureCore(7, local, 32, routes, new Permit(), fake);
        observed.Verify();
        fake.MissingAddress = true;
        try { observed.Verify(); throw new Exception("missing address accepted"); }
        catch (InvalidOperationException) { }
        fake.MissingAddress = false;
        fake.ChangedRoute = true;
        try { observed.Verify(); throw new Exception("changed route accepted by observation"); }
        catch (InvalidOperationException) { }
        fake.ChangedRoute = false;
        fake.ChangedIdentity = true;
        try { observed.Verify(); throw new Exception("changed interface accepted by observation"); }
        catch (InvalidOperationException) { }
        fake.ChangedIdentity = false;
        observed.Dispose();
        try { observed.Verify(); throw new Exception("disposed lease observed"); }
        catch (ObjectDisposedException) { }

        var a = new N.AddressRow { Luid = 1, Index = 7, CreationTime = 42, PrefixLength = 32 };
        var changedAddress = a; changedAddress.CreationTime++;
        Check(!N.SameAddress(a, changedAddress), "recreated address accepted");
        var row = new N.RouteRow { Luid = 1, Index = 7, Metric = 2 };
        var changedRoute = row; changedRoute.Metric++;
        Check(!N.SameRoute(row, changedRoute), "modified route accepted");
        Check(N.SameRoute(row, row), "identical recreated route is indistinguishable");
    }
    sealed class Permit : INativeAuthorization { public void Check() { } }
    sealed class Fake : N.INetwork
    {
        readonly Guid id = Guid.NewGuid();
        int routeCount;
        internal int FailAtRoute;
        internal bool ChangedIdentity;
        internal bool ChangedRoute;
        internal bool MissingAddress;
        internal uint FailDeleteMetric;
        internal readonly List<uint> DeletedMetrics = [];
        internal readonly List<string> Events = [];
        public N.InterfaceIdentity Interface(uint index) => new(index, ChangedIdentity ? 99UL : 1UL, id, 53, false, "Kermaria VPN " + id.ToString("N"));
        public N.AddressRow CreateAddress(N.InterfaceIdentity identity, IPAddress address, byte prefix)
        { Events.Add("address+"); return new N.AddressRow { Luid = identity.Luid, Index = identity.Index }; }
        public N.RouteRow CreateRoute(N.InterfaceIdentity identity, WireGuardAllowedIp route)
        {
            if (++routeCount == FailAtRoute) throw new InvalidOperationException("collision");
            Events.Add("route+"); return new N.RouteRow { Luid = identity.Luid, Index = identity.Index, Metric = (uint)routeCount };
        }
        public void VerifyOwnedAddress(N.AddressRow row)
        { if (MissingAddress) throw new InvalidOperationException("address missing"); }
        public void VerifyOwnedRoute(N.RouteRow row)
        { if (ChangedRoute) throw new InvalidOperationException("route modified"); }
        public void DeleteOwnedAddress(N.AddressRow row) => Events.Add("address-");
        public void DeleteOwnedRoute(N.RouteRow row)
        {
            if (ChangedRoute || row.Metric == FailDeleteMetric) throw new InvalidOperationException("route modified");
            DeletedMetrics.Add(row.Metric);
            Events.Add("route-");
        }
    }
}
