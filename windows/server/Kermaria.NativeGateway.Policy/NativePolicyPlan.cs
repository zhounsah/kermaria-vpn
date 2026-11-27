using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Kermaria.NativeGateway.Policy;

/// <summary>Réseau IPv4 canonique. Aucune adresse ni plage par défaut.</summary>
public readonly record struct Ipv4Prefix
{
    public uint Network { get; }
    public byte Length { get; }
    public uint Mask => Length == 0 ? 0u : uint.MaxValue << (32 - Length);
    public Ipv4Prefix(uint network, byte length)
    {
        if (length > 32) throw new ArgumentOutOfRangeException(nameof(length));
        uint mask = length == 0 ? 0u : uint.MaxValue << (32 - length);
        if ((network & mask) != network) throw new ArgumentException("Préfixe non canonique.");
        Network = network; Length = length;
    }
    public static Ipv4Prefix Parse(string value)
    {
        var parts = value.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork || !byte.TryParse(parts[1], out var length))
            throw new ArgumentException("Préfixe IPv4 invalide.", nameof(value));
        return new(BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes()), length);
    }
    public bool Contains(uint address) => (address & Mask) == Network;
    public bool Overlaps(Ipv4Prefix other) => Contains(other.Network) || other.Contains(Network);
    public override string ToString() => $"{new IPAddress(new byte[] { (byte)(Network >> 24), (byte)(Network >> 16), (byte)(Network >> 8), (byte)Network })}/{Length}";
}

public enum PolicyLayer { Forward, InboundTransport }
public enum MatchField { Source, Destination, Remote, Local }
public readonly record struct AddressMatch(MatchField Field, Ipv4Prefix Prefix);
public sealed record PolicyRule(PolicyLayer Layer, bool Permit, IReadOnlyList<AddressMatch> Addresses, byte? Protocol = null, ushort? LocalPort = null, byte? IcmpType = null, ulong? InterfaceLuid = null, bool InterfaceIsDestination = false);

/// <summary>Plan déterministe sans mutation Windows, à appliquer uniquement après autorisation serveur.</summary>
public sealed class NativePolicyPlan
{
    public IReadOnlyList<Ipv4Prefix> Pools { get; }
    public IReadOnlyList<Ipv4Prefix> ExistingPointToPoint { get; }
    public IReadOnlyList<Ipv4Prefix> GatewayAddresses { get; }
    public IReadOnlyList<PolicyRule> Baseline { get; }
    public NativePolicyPlan(IEnumerable<Ipv4Prefix> pools, IEnumerable<Ipv4Prefix> existingPointToPoint, IEnumerable<Ipv4Prefix>? gatewayAddresses = null)
    {
        var p = pools?.ToArray() ?? throw new ArgumentNullException(nameof(pools));
        var old = existingPointToPoint?.ToArray() ?? throw new ArgumentNullException(nameof(existingPointToPoint));
        if (p.Length == 0 || old.Length == 0) throw new ArgumentException("Fournir explicitement les pools et les exclusions point à point existantes.");
        for (int i = 0; i < p.Length; i++)
        {
            if (p[i].Length > 30 || !new[] { ParsePrivate("10.0.0.0/8"), ParsePrivate("172.16.0.0/12"), ParsePrivate("192.168.0.0/16") }.Any(r => r.Length <= p[i].Length && r.Contains(p[i].Network))) throw new ArgumentException("Pool hors IPv4 privée ou taille refusée.");
            if (old.Any(p[i].Overlaps) || p.Take(i).Any(p[i].Overlaps)) throw new ArgumentException("Collision entre pools ou avec un réseau existant.");
        }
        Pools = Array.AsReadOnly(p); ExistingPointToPoint = Array.AsReadOnly(old);
        var gateways = gatewayAddresses?.ToArray() ?? [];
        if (gateways.Distinct().Count() != gateways.Length || gateways.Any(g => g.Length != 32 || p.Count(pool => pool.Contains(g.Network) && g.Network != pool.Network && g.Network != (pool.Network | ~pool.Mask)) != 1))
            throw new ArgumentException("Passerelles natives /32 explicites hors pools, réseau/diffusion ou dupliquées.");
        GatewayAddresses = Array.AsReadOnly(gateways);
        Baseline = Array.AsReadOnly(p.SelectMany(pool => new[] {
            Rule(PolicyLayer.Forward, false, new AddressMatch(MatchField.Source,pool)),
            Rule(PolicyLayer.Forward, false, new AddressMatch(MatchField.Destination,pool)),
            Rule(PolicyLayer.InboundTransport, false, new AddressMatch(MatchField.Remote,pool))
        }).ToArray());
    }
    private static Ipv4Prefix ParsePrivate(string value) => Ipv4Prefix.Parse(value);
    private static PolicyRule Rule(PolicyLayer layer, bool permit, params AddressMatch[] matches) => new(layer, permit, Array.AsReadOnly(matches));

    /// <summary>Les plages autorisées ne peuvent recouvrir aucun pool natif ni réseau historique exclu.</summary>
    public IReadOnlyList<PolicyRule> BuildClientPermit(Ipv4Prefix client, IEnumerable<Ipv4Prefix> allowedPrefixes, Ipv4Prefix controlAddress, ushort controlPort, ulong interfaceLuid)
    {
        if (interfaceLuid == 0) throw new ArgumentException("LUID de session crypto requis.", nameof(interfaceLuid));
        if (client.Length != 32 || Pools.Count(p => p.Contains(client.Network)) != 1) throw new ArgumentException("Adresse cliente hors pool ou non /32.");
        var pool = Pools.Single(p => p.Contains(client.Network));
        if (client.Network == pool.Network || client.Network == (pool.Network | ~pool.Mask)) throw new ArgumentException("Adresse de réseau ou de diffusion refusée.");
        if (controlAddress.Length != 32 || controlPort == 0 || controlAddress == client || Pools.Any(p => p != pool && p.Overlaps(controlAddress)) || ExistingPointToPoint.Any(p => p.Overlaps(controlAddress))) throw new ArgumentException("Contrôle invalide ou dans une plage exclue.");
        if (Pools.Any(p => p.Contains(controlAddress.Network)) && !GatewayAddresses.Contains(controlAddress)) throw new ArgumentException("Passerelle native non déclarée.");
        var allowed = allowedPrefixes?.ToArray() ?? throw new ArgumentNullException(nameof(allowedPrefixes));
        if (allowed.Length == 0 || allowed.Distinct().Count() != allowed.Length || allowed.Any(a => a.Length == 0 || Pools.Any(a.Overlaps) || ExistingPointToPoint.Any(a.Overlaps)))
            throw new ArgumentException("AllowedPrefixes vides, dupliqués ou en collision avec une plage interdite.");
        var result = new List<PolicyRule>();
        foreach (var prefix in allowed)
        {
            result.Add(Rule(PolicyLayer.Forward, true, new(MatchField.Source, client), new(MatchField.Destination, prefix)));
            result.Add(Rule(PolicyLayer.Forward, true, new(MatchField.Source, prefix), new(MatchField.Destination, client)));
            result.Add(Rule(PolicyLayer.InboundTransport, true, new(MatchField.Remote, client), new(MatchField.Local, prefix)));
        }
        // Exception de bootstrap restreinte au pair, à l'adresse serveur et au port explicitement configurés.
        result.Add(new(PolicyLayer.InboundTransport, true, Array.AsReadOnly(new[] { new AddressMatch(MatchField.Remote, client), new AddressMatch(MatchField.Local, controlAddress) }), 6, controlPort));
        foreach (byte type in new byte[] { 0, 8 })
            result.Add(new(PolicyLayer.InboundTransport, true, Array.AsReadOnly(new[] { new AddressMatch(MatchField.Remote, client), new AddressMatch(MatchField.Local, controlAddress) }), 1, null, type));
        return Array.AsReadOnly(result.Select(r => r with { InterfaceLuid = interfaceLuid, InterfaceIsDestination = r.Layer == PolicyLayer.Forward && r.Addresses.Any(a => a.Field == MatchField.Destination && a.Prefix == client) }).ToArray());
    }

    /// <summary>Avant confirmation tunnel : uniquement le port de contrôle mTLS configuré, aucun trafic LAN ni ICMP.</summary>
    public IReadOnlyList<PolicyRule> BuildBootstrap(Ipv4Prefix client, Ipv4Prefix gateway, ushort controlPort, ulong interfaceLuid)
    {
        if (controlPort == 0 || interfaceLuid == 0 || client.Length != 32 || client == gateway || !GatewayAddresses.Contains(gateway)) throw new ArgumentException("Bootstrap limité à la passerelle native et au port de contrôle déclarés.");
        var pool = Pools.SingleOrDefault(p => p.Contains(gateway.Network));
        if (pool.Length == 0 || !pool.Contains(client.Network) || client.Network == pool.Network || client.Network == (pool.Network | ~pool.Mask)) throw new ArgumentException("Client bootstrap hors du sous-bloc natif.");
        return Array.AsReadOnly(new[] { new PolicyRule(PolicyLayer.InboundTransport, true, Array.AsReadOnly(new[] { new AddressMatch(MatchField.Remote, client), new AddressMatch(MatchField.Local, gateway) }), 6, controlPort, null, interfaceLuid) });
    }
}





