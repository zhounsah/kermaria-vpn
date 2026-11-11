using System.Collections.Immutable;
using System.Net;

namespace Kermaria.ManagedAdapters;

public sealed record ManagedSessionLease(Guid Id, SessionTarget Target, TrafficMode Mode);

public static class ManagedSessionPolicy
{
    public static MachineProfile RequireCompatible(DesiredConfiguration configuration, SessionTarget requested,
        TrafficMode mode, ImmutableArray<ManagedSessionLease> existing)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(requested);
        if (existing.IsDefault)
            throw new InvalidDataException("Inventaire de sessions indisponible.");
        var profile = Resolve(configuration, requested, mode);
        if (existing.Any(lease => lease?.Target is null || lease.Id == Guid.Empty) ||
            existing.Select(lease => lease.Id).Distinct().Count() != existing.Length ||
            existing.Select(lease => lease.Target.AdapterId).Distinct().Count() != existing.Length)
            throw new InvalidDataException("Inventaire de sessions incohérent.");

        var routes = Networks(profile);
        var dns = profile.Network.DnsServers.Select(IPAddress.Parse).ToArray();
        foreach (var lease in existing)
        {
            var current = Resolve(configuration, lease.Target, lease.Mode);
            if (lease.Target.AdapterId == requested.AdapterId)
                throw new InvalidOperationException("Une session utilise déjà cette carte.");
            if (current.AccessProfileId == profile.AccessProfileId)
                throw new InvalidOperationException("Ce profil d’accès est déjà utilisé.");
            // Two clients in DHCP cannot predict whether the leases will overlap.
            if (current.Network.AddressMode == AddressMode.Dhcp || profile.Network.AddressMode == AddressMode.Dhcp)
                throw new InvalidOperationException("Vérifier les réseaux DHCP avant toute coexistence.");
            if (mode == TrafficMode.FullTunnel || lease.Mode == TrafficMode.FullTunnel)
                throw new InvalidOperationException("Le mode Tout Internet exige l’exclusivité.");

            var currentRoutes = Networks(current);
            if (routes.Any(prefix => currentRoutes.Any(other => Overlap(prefix, other))))
                throw new InvalidOperationException("Les routes des deux sessions se recouvrent.");

            var currentDns = current.Network.DnsServers.Select(IPAddress.Parse).ToArray();
            if (dns.Length != 0 && currentDns.Length != 0 && !dns.SequenceEqual(currentDns) ||
                dns.Any(server => currentRoutes.Any(prefix => prefix.Contains(server))) ||
                currentDns.Any(server => routes.Any(prefix => prefix.Contains(server))))
                throw new InvalidOperationException("Les deux sessions ont des paramètres DNS incompatibles.");
        }

        return profile;
    }

    private static MachineProfile Resolve(DesiredConfiguration configuration, SessionTarget target, TrafficMode mode)
    {
        var adapter = configuration.Adapters.SingleOrDefault(item => item.Id == target.AdapterId &&
            item.Generation == target.AdapterGeneration);
        var profile = configuration.Profiles.SingleOrDefault(item => item.Id == target.ProfileId &&
            item.AdapterId == target.AdapterId);
        if (adapter is null || profile is null || adapter.Kind != profile.Kind || !profile.AllowedTrafficModes.Contains(mode))
            throw new InvalidDataException("Session liée à une carte, à un profil ou à un mode invalide.");
        return profile;
    }

    public static bool CoversTransport(NetworkSettings network, IEnumerable<IPAddress> endpoints)
    {
        var prefixes = NetworkPrefixes(network);
        return endpoints.Any(endpoint => prefixes.Any(prefix => prefix.BaseAddress.AddressFamily == endpoint.AddressFamily &&
            prefix.Contains(endpoint)));
    }

    private static IPNetwork[] Networks(MachineProfile profile) => NetworkPrefixes(profile.Network);

    public static IPNetwork[] NetworkPrefixes(NetworkSettings network) =>
        [.. network.Routes.Select(IPNetwork.Parse), .. network.Addresses.Select(InterfaceNetwork)];

    private static IPNetwork InterfaceNetwork(string value)
    {
        int separator = value.IndexOf('/');
        byte[] address = IPAddress.Parse(value[..separator]).GetAddressBytes();
        int length = int.Parse(value[(separator + 1)..], System.Globalization.CultureInfo.InvariantCulture);
        for (int index = 0; index < address.Length; index++)
        {
            int bits = Math.Clamp(length - index * 8, 0, 8);
            address[index] &= (byte)(0xff << (8 - bits));
        }
        return new IPNetwork(new IPAddress(address), length);
    }

    private static bool Overlap(IPNetwork left, IPNetwork right) =>
        left.BaseAddress.AddressFamily == right.BaseAddress.AddressFamily &&
        (left.Contains(right.BaseAddress) || right.Contains(left.BaseAddress));
}
