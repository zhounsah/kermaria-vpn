using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace Kermaria.NativeVpn.WireGuard;

/// <summary>Profil sans callback injectable ; le service refuse les profils DNS avant cet appel.</summary>
public sealed class WireGuardManagedConfiguration
{
    public required string LibraryPath { get; init; }
    public required byte[] LibrarySha256 { get; init; }
    public required byte[] PrivateKey { get; init; }
    public required byte[] PeerPublicKey { get; init; }
    public byte[]? PresharedKey { get; init; }
    public required IPEndPoint Endpoint { get; init; }
    public required IPAddress LocalAddress { get; init; }
    public required byte LocalPrefixLength { get; init; }
    public required IReadOnlyList<WireGuardAllowedIp> AllowedIps { get; init; }
    public ushort PersistentKeepaliveSeconds { get; init; }
    public IReadOnlyList<IPAddress>? DnsServers { get; init; }
}

/// <summary>Entrée destinée au service détenteur de l'autorisation et de la carte créée.</summary>
public static class WindowsWireGuardManagedEngine
{
    public static Task<INativeSession> StartWithManagedNetworkAsync(WireGuardManagedConfiguration configuration,
        INativeAuthorization authorization, CancellationToken cancellationToken)
        => StartCoreAsync(configuration, authorization, 0, cancellationToken);

    internal static Task<INativeSession> StartCoreAsync(WireGuardManagedConfiguration configuration,
        INativeAuthorization authorization, ushort listenPort, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(authorization);
        if (configuration.DnsServers is { Count: > 0 })
            throw new NotSupportedException("Les profils contenant des serveurs DNS ne sont pas pris en charge.");
        ArgumentNullException.ThrowIfNull(configuration.LocalAddress);
        ArgumentNullException.ThrowIfNull(configuration.AllowedIps);
        var address = new IPAddress(configuration.LocalAddress.GetAddressBytes());
        var routes = configuration.AllowedIps.Select(x => new WireGuardAllowedIp(new IPAddress(x.Network.GetAddressBytes()), x.PrefixLength)).ToArray();
        byte prefix = configuration.LocalPrefixLength;
        WindowsWireGuardNetwork.Validate(address, prefix, routes);
        var copy = new WireGuardConfiguration
        {
            LibraryPath = configuration.LibraryPath, LibrarySha256 = configuration.LibrarySha256,
            PrivateKey = configuration.PrivateKey, PeerPublicKey = configuration.PeerPublicKey,
            PresharedKey = configuration.PresharedKey, Endpoint = configuration.Endpoint,
            LocalAddress = address, LocalPrefixLength = prefix, AllowedIps = routes,
            PersistentKeepaliveSeconds = configuration.PersistentKeepaliveSeconds,
            ConfigureNetwork = index => WindowsWireGuardNetwork.Configure(index, address, prefix, routes, authorization)
        };
        return WindowsWireGuardEngine.StartCoreAsync(copy, authorization, listenPort, cancellationToken);
    }
}

/// <summary>Configure a point-to-point route while the caller holds a newly created virtual adapter.</summary>
public static class WindowsVirtualPointToPoint
{
    public static IDisposable Configure(uint index, Guid adapterId, string adapterName,
        IPAddress local, IPAddress peer, INativeAuthorization authorization)
        => WindowsWireGuardNetwork.ConfigureOwnedPointToPoint(index, adapterId, adapterName, local, peer, authorization);
}

internal interface IWireGuardNetworkLease : IDisposable
{
    void Verify();
}

// Internal: the index is only trustworthy while the engine holds its newly created adapter handle.
internal static class WindowsWireGuardNetwork
{
    internal static void Validate(IPAddress local, byte prefix, IReadOnlyList<WireGuardAllowedIp> routes)
    {
        ArgumentNullException.ThrowIfNull(local);
        ArgumentNullException.ThrowIfNull(routes);
        if (local.AddressFamily != AddressFamily.InterNetwork || prefix != 32)
            throw new ArgumentException("Adresse IPv4 /32 requise pour éviter une route connectée non autorisée.");
        new WireGuardAllowedIp(local, 32).Validate();
        if (routes.Count is < 1 or > 256) throw new ArgumentException("Entre 1 et 256 routes sont requises.");
        var unique = new HashSet<string>(StringComparer.Ordinal);
        foreach (var route in routes)
        {
            ArgumentNullException.ThrowIfNull(route);
            route.Validate();
            if (!unique.Add($"{route.Network}/{route.PrefixLength}")) throw new ArgumentException("Route dupliquée.");
            if (route.PrefixLength == 32 && route.Network.Equals(local))
                throw new ArgumentException("La route locale automatique ne peut pas être adoptée.");
        }
    }

    internal static IDisposable Configure(uint index, IPAddress local, byte prefix,
        IReadOnlyList<WireGuardAllowedIp> routes, INativeAuthorization authorization)
        => ConfigureCore(index, local, prefix, routes, authorization, new NativeNetwork());

    // Used by the native server while it holds the exact Wintun adapter handle it created.
    internal static IDisposable ConfigureOwnedPointToPoint(uint index, Guid adapterId, string adapterName,
        IPAddress local, IPAddress peer, INativeAuthorization authorization)
    {
        if (adapterId == Guid.Empty || string.IsNullOrWhiteSpace(adapterName))
            throw new ArgumentException("Exact virtual adapter identity required.");
        return ConfigureCore(index, local, 32, [new(peer, 32)], authorization, new NativeNetwork(),
            (adapterId, adapterName));
    }

    internal static IWireGuardNetworkLease ConfigureCore(uint index, IPAddress local, byte prefix,
        IReadOnlyList<WireGuardAllowedIp> routes, INativeAuthorization authorization, INetwork native,
        (Guid Id, string Name)? ownedAdapter = null)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        Validate(local, prefix, routes);
        if (index == 0) throw new ArgumentOutOfRangeException(nameof(index));
        authorization.Check();
        var identity = native.Interface(index);
        VerifyIdentity(identity, index, ownedAdapter);
        var lease = new Lease(native, identity);
        try
        {
            authorization.Check();
            lease.CheckInterface();
            var address = native.CreateAddress(identity, local, prefix);
            lease.Address = address;
            foreach (var route in routes)
            {
                authorization.Check();
                lease.CheckInterface();
                lease.Routes.Add(native.CreateRoute(identity, route));
            }
            return lease;
        }
        catch (Exception failure)
        {
            try { lease.Dispose(); }
            catch (Exception cleanup) { throw new AggregateException("Configuration réseau et retour arrière en échec.", failure, cleanup); }
            throw;
        }
    }

    private static void VerifyIdentity(InterfaceIdentity id, uint index, (Guid Id, string Name)? ownedAdapter)
    {
        bool exact = ownedAdapter is { } expected
            ? id.Guid == expected.Id && string.Equals(id.Alias, expected.Name, StringComparison.Ordinal)
            : id.Alias.StartsWith("Kermaria VPN ", StringComparison.Ordinal) && Guid.TryParseExact(id.Alias[13..], "N", out _);
        if (id.Index != index || id.Luid == 0 || id.Guid == Guid.Empty || id.Type != 53 || id.Hardware || !exact)
            throw new InvalidOperationException("La carte ne correspond pas à une interface Kermaria VPN virtuelle.");
    }

    internal readonly record struct InterfaceIdentity(uint Index, ulong Luid, Guid Guid, uint Type, bool Hardware, string Alias);
    internal interface INetwork
    {
        InterfaceIdentity Interface(uint index);
        AddressRow CreateAddress(InterfaceIdentity identity, IPAddress address, byte prefix);
        RouteRow CreateRoute(InterfaceIdentity identity, WireGuardAllowedIp route);
        void VerifyOwnedAddress(AddressRow row);
        void VerifyOwnedRoute(RouteRow row);
        void DeleteOwnedAddress(AddressRow row);
        void DeleteOwnedRoute(RouteRow row);
    }

    private sealed class Lease(INetwork native, InterfaceIdentity identity) : IWireGuardNetworkLease
    {
        internal AddressRow? Address;
        internal readonly List<RouteRow> Routes = [];
        private bool disposed;
        internal void CheckInterface()
        {
            var current = native.Interface(identity.Index);
            if (current.Index != identity.Index || current.Luid != identity.Luid || current.Guid != identity.Guid || current.Type != identity.Type || current.Hardware)
                throw new InvalidOperationException("Identité de l'interface modifiée.");
        }
        public void Verify()
        {
            lock (Routes)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                CheckInterface();
                if (Address is not { } address) throw new InvalidOperationException("Adresse WireGuard absente.");
                native.VerifyOwnedAddress(address);
                foreach (var route in Routes) native.VerifyOwnedRoute(route);
            }
        }
        public void Dispose()
        {
            lock (Routes)
            {
                if (disposed) return;
                var errors = new List<Exception>();
                try { CheckInterface(); }
                catch (Exception error) { throw new InvalidOperationException("Retour arrière refusé : identité de l'interface modifiée.", error); }
                for (int i = Routes.Count - 1; i >= 0; i--)
                {
                    try
                    {
                        native.DeleteOwnedRoute(Routes[i]);
                        Routes.RemoveAt(i);
                    }
                    catch (Exception error) { errors.Add(error); }
                }
                // A failed route removal may indicate an external change. Avoid further
                // indirect routing changes from removing the address in that case.
                if (errors.Count == 0 && Address is { } address)
                {
                    try
                    {
                        native.DeleteOwnedAddress(address);
                        Address = null;
                    }
                    catch (Exception error) { errors.Add(error); }
                }
                if (errors.Count != 0) throw new AggregateException("Retour arrière réseau incomplet.", errors);
                disposed = true;
            }
        }
    }

    [StructLayout(LayoutKind.Explicit, Size = 28, Pack = 8)]
    internal unsafe struct SocketAddress
    {
        [FieldOffset(0)] internal ushort Family;
        [FieldOffset(2)] internal ushort Port;
        [FieldOffset(4)] internal uint Alignment;
        [FieldOffset(4)] internal fixed byte Data[24];
        internal static SocketAddress V4(IPAddress address)
        {
            var result = new SocketAddress { Family = 2 };
            byte[] bytes = address.GetAddressBytes();
            for (int i = 0; i < 4; i++) result.Data[i] = bytes[i];
            return result;
        }
        internal bool Same(SocketAddress other)
        {
            if (Family != other.Family || Port != other.Port) return false;
            for (int i = 0; i < 24; i++) if (Data[i] != other.Data[i]) return false;
            return true;
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    internal struct AddressRow
    {
        internal SocketAddress Address;
        internal ulong Luid;
        internal uint Index, PrefixOrigin, SuffixOrigin, ValidLifetime, PreferredLifetime;
        internal byte PrefixLength, SkipAsSource;
        internal uint DadState, ScopeId;
        internal long CreationTime;
    }
    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    internal struct IpPrefix { internal SocketAddress Address; internal byte Length; }
    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    internal struct RouteRow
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
    [StructLayout(LayoutKind.Sequential, Pack = 8, CharSet = CharSet.Unicode)]
    internal unsafe struct InterfaceRow
    {
        internal ulong Luid;
        internal uint Index;
        internal Guid Guid;
        internal fixed char Alias[257];
        internal fixed char Description[257];
        internal uint PhysicalAddressLength;
        internal fixed byte PhysicalAddress[32];
        internal fixed byte PermanentPhysicalAddress[32];
        internal uint Mtu, Type, TunnelType, MediaType, PhysicalMediumType, AccessType, DirectionType;
        internal byte Flags;
        internal uint OperStatus, AdminStatus, MediaConnectState;
        internal Guid NetworkGuid;
        internal uint ConnectionType;
        internal fixed ulong Statistics[20];
    }

    private sealed class NativeNetwork : INetwork
    {
        private const uint NotFound = 1168;
        private static void Check(uint error, string operation) { if (error != 0) throw new Win32Exception((int)error, operation); }
        public unsafe InterfaceIdentity Interface(uint index)
        {
            var row = new InterfaceRow { Index = index };
            Check(GetIfEntry2(ref row), "Lecture de l'interface impossible");
            return new(row.Index, row.Luid, row.Guid, row.Type, (row.Flags & 1) != 0, new string(row.Alias));
        }
        public AddressRow CreateAddress(InterfaceIdentity identity, IPAddress address, byte prefix)
        {
            var row = new AddressRow();
            InitializeUnicastIpAddressEntry(ref row);
            row.Address = SocketAddress.V4(address); row.Luid = identity.Luid; row.Index = identity.Index; row.PrefixLength = prefix;
            Check(CreateUnicastIpAddressEntry(ref row), "Création de l'adresse IPv4 impossible");
            // CreationTime provides an OS-generated identity for the created address.
            var current = row;
            uint error = GetUnicastIpAddressEntry(ref current);
            if (error != 0) Check(error, "Adresse créée mais lecture de propriété impossible ; fermeture de la carte requise");
            return current;
        }
        public RouteRow CreateRoute(InterfaceIdentity identity, WireGuardAllowedIp prefix)
        {
            var row = new RouteRow();
            InitializeIpForwardEntry(ref row);
            row.Luid = identity.Luid; row.Index = identity.Index;
            row.Destination = new IpPrefix { Address = SocketAddress.V4(prefix.Network), Length = prefix.PrefixLength };
            row.NextHop = SocketAddress.V4(IPAddress.Any);
            Check(CreateIpForwardEntry2(ref row), "Création de la route IPv4 impossible");
            var current = row;
            uint error = GetIpForwardEntry2(ref current);
            if (error != 0) Check(error, "Route créée mais lecture de propriété impossible ; fermeture de la carte requise");
            return current;
        }
        public void VerifyOwnedAddress(AddressRow row)
        {
            var current = row;
            Check(GetUnicastIpAddressEntry(ref current), "Lecture de l'adresse WireGuard impossible");
            if (!SameAddress(current, row)) throw new InvalidOperationException("Adresse WireGuard modifiée.");
        }
        public void VerifyOwnedRoute(RouteRow row)
        {
            var current = row;
            Check(GetIpForwardEntry2(ref current), "Lecture de la route WireGuard impossible");
            if (!SameRoute(current, row)) throw new InvalidOperationException("Route WireGuard modifiée.");
        }
        public void DeleteOwnedAddress(AddressRow row)
        {
            var current = row;
            uint error = GetUnicastIpAddressEntry(ref current);
            if (error == NotFound) return;
            Check(error, "Lecture avant suppression d'adresse impossible");
            if (!SameAddress(current, row))
                throw new InvalidOperationException("Adresse modifiée : suppression refusée.");
            Check(DeleteUnicastIpAddressEntry(ref row), "Suppression de l'adresse impossible");
        }
        public void DeleteOwnedRoute(RouteRow row)
        {
            var current = row;
            uint error = GetIpForwardEntry2(ref current);
            if (error == NotFound) return;
            Check(error, "Lecture avant suppression de route impossible");
            if (!SameRoute(current, row))
                throw new InvalidOperationException("Route modifiée : suppression refusée.");
            Check(DeleteIpForwardEntry2(ref row), "Suppression de la route impossible");
        }
    }

    internal static bool SameAddress(AddressRow current, AddressRow owned) =>
        current.Luid == owned.Luid && current.Index == owned.Index && current.Address.Same(owned.Address) &&
        current.PrefixLength == owned.PrefixLength && current.CreationTime == owned.CreationTime &&
        current.PrefixOrigin == owned.PrefixOrigin && current.SuffixOrigin == owned.SuffixOrigin &&
        current.ValidLifetime == owned.ValidLifetime && current.PreferredLifetime == owned.PreferredLifetime &&
        current.SkipAsSource == owned.SkipAsSource && current.ScopeId == owned.ScopeId;

    // Windows offers no immutable generation token or conditional delete for routes.
    internal static bool SameRoute(RouteRow current, RouteRow owned) =>
        current.Luid == owned.Luid && current.Index == owned.Index && current.Destination.Length == owned.Destination.Length &&
        current.Destination.Address.Same(owned.Destination.Address) && current.NextHop.Same(owned.NextHop) &&
        current.Metric == owned.Metric && current.Protocol == owned.Protocol && current.Origin == owned.Origin &&
        current.SitePrefixLength == owned.SitePrefixLength && current.ValidLifetime == owned.ValidLifetime &&
        current.PreferredLifetime == owned.PreferredLifetime && current.Loopback == owned.Loopback &&
        current.AutoconfigureAddress == owned.AutoconfigureAddress && current.Publish == owned.Publish && current.Immortal == owned.Immortal;

    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint GetIfEntry2(ref InterfaceRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern void InitializeUnicastIpAddressEntry(ref AddressRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint CreateUnicastIpAddressEntry(ref AddressRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint GetUnicastIpAddressEntry(ref AddressRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint DeleteUnicastIpAddressEntry(ref AddressRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern void InitializeIpForwardEntry(ref RouteRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint CreateIpForwardEntry2(ref RouteRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint GetIpForwardEntry2(ref RouteRow row);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint DeleteIpForwardEntry2(ref RouteRow row);
}
