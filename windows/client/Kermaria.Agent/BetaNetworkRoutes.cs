using System.ComponentModel;
using System.Net;
using System.Numerics;
using System.Runtime.InteropServices;
using Kermaria.NetworkAccess;

namespace Kermaria.Agent;

internal sealed class BetaNetworkRoutes : IDisposable
{
    private readonly IWindowsRouteApi api;
    private readonly uint index;
    private readonly IPAddress gateway;
    private readonly Dictionary<IPAddress, NativeIpv4Route> controlRoutes;
    private readonly HashSet<IPAddress> protectedEndpoints = [];
    private readonly Dictionary<string, NativeIpv4Route> owned = [];
    private NativeIpv4Route? pendingCreation;
    private readonly object disposeGate = new();
    private AggregateException? disposalFailure;
    private bool disposed;
    private bool internetEgress;
    private readonly WindowsRouteChangeSource changes;
    private readonly RouteValidationCache validation;

    [DllImport("iphlpapi.dll")] private static extern uint GetBestRoute(uint destination, uint source, out NativeIpv4Route row);

    internal BetaNetworkRoutes(uint index, IPAddress gateway, IPAddress transport, IWindowsRouteApi? api = null,
        IEnumerable<IPAddress>? additionalEndpoints = null)
        : this(index, gateway, (additionalEndpoints ?? []).Append(transport), api ?? new WindowsRouteApi())
    {
    }

    internal BetaNetworkRoutes(uint index, IPAddress gateway, IEnumerable<IPAddress> endpoints, IWindowsRouteApi api)
    {
        this.api = api;
        this.index = index;
        this.gateway = gateway;
        controlRoutes = endpoints.Distinct().ToDictionary(address => address, PhysicalRoute);
        changes = new WindowsRouteChangeSource();
        validation = new RouteValidationCache(CheckNative, () => changes.Generation);
    }

    private NativeIpv4Route PhysicalRoute(IPAddress address)
    {
        uint destination = Number(address);
        uint status = GetBestRoute(destination, 0, out var physical);
        if (status != 0)
            throw new Win32Exception((int)status);
        if (physical.InterfaceIndex == index)
            throw new InvalidDataException("Point de contrôle déjà dirigé dans le tunnel.");

        var candidates = api.List().Where(row => row.InterfaceIndex == physical.InterfaceIndex &&
            (destination & row.Mask) == row.Destination).OrderByDescending(row => BitOperations.PopCount(row.Mask))
            .ThenBy(row => row.Metric1).ToArray();
        if (candidates.Length == 0)
            throw new InvalidDataException("Route physique de contrôle non observée.");

        physical = candidates[0];
        physical.Destination = destination;
        physical.Mask = uint.MaxValue;
        physical.Policy = 0;
        physical.Protocol = 3;
        physical.Age = 0;
        physical.Metric1 = Math.Max(256, physical.Metric1);
        return physical;
    }

    private void ProtectEndpoint(IPAddress address)
    {
        if (protectedEndpoints.Contains(address))
            return;
        var physical = controlRoutes[address];
        var existing = api.List().Where(row => row.Destination == physical.Destination && row.Mask == physical.Mask).ToArray();
        if (existing.Length == 0)
            Add("control:" + address, physical);
        else if (existing.Any(row => row.InterfaceIndex != physical.InterfaceIndex || row.NextHop != physical.NextHop))
            throw new InvalidDataException("Exception de contrôle ambiguë.");
        protectedEndpoints.Add(address);
    }

    internal void Apply(NetworkGrant grant)
        => Apply(grant.AllowedPrefixes, grant.AllowInternetEgress);

    // The caller must pass prefixes from a verified, session-bound grant.
    internal void Apply(IReadOnlyCollection<string> prefixes, bool allowInternetEgress = false)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        RequireConfirmedCreation();
        var desired = prefixes.Select(NetworkGrantVerifier.Prefix)
            .Concat(allowInternetEgress ? InternetIpv4.RoutingPrefixes : []).ToDictionary(prefix => prefix.ToString());
        foreach (var endpoint in controlRoutes.Keys)
            if (desired.Values.Any(prefix => prefix.Contains(endpoint)))
                ProtectEndpoint(endpoint);
        internetEgress = allowInternetEgress;
        validation.Check(force: true);

        foreach (var (key, network) in desired.Where(item => !owned.ContainsKey(item.Key)))
        {
            byte[] mask = new byte[4];
            for (int bit = 0; bit < network.PrefixLength; bit++)
                mask[bit / 8] |= (byte)(1 << (7 - bit % 8));
            Add(key, new NativeIpv4Route
            {
                Destination = Number(network.BaseAddress), Mask = BitConverter.ToUInt32(mask), NextHop = Number(gateway),
                InterfaceIndex = index, Type = 4, Protocol = 3, Metric1 = 1024, Metric2 = uint.MaxValue, Metric3 = uint.MaxValue,
                Metric4 = uint.MaxValue, Metric5 = uint.MaxValue
            });
        }
        foreach (var key in owned.Keys.Where(key => !key.StartsWith("control:", StringComparison.Ordinal) && !desired.ContainsKey(key)).ToArray())
            Remove(key);
        validation.Check(force: true);
    }

    private void Add(string key, NativeIpv4Route row)
    {
        bool Identity(NativeIpv4Route current) => current.Destination == row.Destination && current.Mask == row.Mask &&
            current.NextHop == row.NextHop && current.InterfaceIndex == row.InterfaceIndex && current.Protocol == row.Protocol;
        if (api.List().Any(Identity))
            throw new InvalidDataException("Route non détenue déjà présente.");
        // A failing native call or readback can leave a route whose owner is unknown.
        pendingCreation = row;
        api.Create(row);
        var created = api.List().Where(Identity).ToArray();
        if (created.Length != 1)
            throw new InvalidDataException("Création de route non confirmée.");
        owned.Add(key, created[0]);
        pendingCreation = null;
    }

    internal void Check()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        RequireConfirmedCreation();
        validation.Check();
    }

    private void RequireConfirmedCreation()
    {
        if (pendingCreation is not null)
            throw new InvalidDataException("Création de route non confirmée.");
    }

    private void CheckNative()
    {
        var rows = api.List();
        foreach (var row in owned.Values)
            if (rows.Count(current => Same(current, row)) != 1)
                throw new InvalidDataException("Route possédée absente ou ambiguë.");
        foreach (var endpoint in protectedEndpoints)
        {
            var expected = controlRoutes[endpoint];
            if (GetBestRoute(expected.Destination, 0, out var best) != 0 ||
                best.InterfaceIndex != expected.InterfaceIndex || best.NextHop != expected.NextHop)
                throw new InvalidDataException("Exception de contrôle perdue.");
        }
        if (internetEgress)
            foreach (var row in rows.Where(row => row.InterfaceIndex != index))
            {
                int length = BitOperations.PopCount(row.Mask);
                var destination = new IPAddress(BitConverter.GetBytes(row.Destination));
                bool controlException = row.Mask == uint.MaxValue && protectedEndpoints.Contains(destination) &&
                    controlRoutes[destination].InterfaceIndex == row.InterfaceIndex && controlRoutes[destination].NextHop == row.NextHop;
                if (!controlException && InternetIpv4.RoutingPrefixes.Any(prefix =>
                    length >= prefix.PrefixLength && prefix.Contains(destination)))
                    throw new InvalidDataException("Route IPv4 publique concurrente hors du tunnel.");
            }
    }

    private void Remove(string key)
    {
        var row = owned[key];
        var matches = api.List().Where(current => Same(current, row)).ToArray();
        if (matches.Length != 1)
            throw new InvalidDataException("Propriété de route incertaine ; nettoyage interdit.");
        api.Delete(matches[0]);
        if (api.List().Any(current => Same(current, row)))
            throw new IOException("Retrait de route non confirmé.");
        owned.Remove(key);
    }

    private void ConfirmPendingAbsent()
    {
        if (pendingCreation is not { } row)
            return;
        if (api.List().Any(current => current.Destination == row.Destination && current.Mask == row.Mask))
            throw new InvalidDataException("Création de route incertaine ; nettoyage interdit.");
        pendingCreation = null;
    }

    public void Dispose()
    {
        lock (disposeGate)
        {
            // A second caller must wait for the first cleanup and see its
            // failure; disposed means no more mutations, not proven rollback.
            if (disposed)
            {
                if (disposalFailure is { } failure)
                    throw new AggregateException(failure.Message, failure.InnerExceptions);
                return;
            }
            disposed = true;
            var failures = new List<Exception>();
            void Attempt(Action cleanup)
            {
                try { cleanup(); }
                catch (Exception error) { failures.Add(error); }
            }
            try
            {
                Attempt(ConfirmPendingAbsent);
                foreach (var key in owned.Keys.Reverse().ToArray())
                    Attempt(() => Remove(key));
            }
            finally { Attempt(changes.Dispose); }
            if (failures.Count != 0)
            {
                disposalFailure = new AggregateException("Nettoyage des routes du tunnel incomplet.", failures);
                throw disposalFailure;
            }
        }
    }

    private static uint Number(IPAddress ip) => BitConverter.ToUInt32(ip.GetAddressBytes());
    private static bool Same(NativeIpv4Route a, NativeIpv4Route b) => a.Destination == b.Destination && a.Mask == b.Mask &&
        a.NextHop == b.NextHop && a.InterfaceIndex == b.InterfaceIndex && a.Protocol == b.Protocol && a.Type == b.Type &&
        a.Policy == b.Policy && a.Metric1 == b.Metric1;
}
