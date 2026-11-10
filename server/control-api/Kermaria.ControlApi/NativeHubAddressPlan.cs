using System.Buffers.Binary;
using System.Net;
using Kermaria.NetworkAccess;

internal sealed record NativeTransportAddressBlock(string Provider, string Prefix, string GatewayIp,
    string FirstClientIp, string LastClientIp, uint AddressCapacity, string[] Protocols);
internal sealed record NativeHubAddressPlan(string Organization, string Hub, string PoolPrefix,
    string[] ExistingReservations, NativeTransportAddressBlock Ras, NativeTransportAddressBlock WireGuard,
    string State = "planned_not_applied");

// This computes an address plan from an explicitly configured hub pool. It does
// not reserve an address, start a provider, or infer availability from LAN routes.
internal static class NativeHubAddressPlanning
{
    internal static NativeHubAddressPlan Plan(string organization, string hub, string pool,
        IReadOnlyList<string> observedHubIds, NetworkBindings bindings,
        IReadOnlyList<NetworkAccessNetwork> routedNetworks, IReadOnlyList<string> otherHubPools)
    {
        ArgumentNullException.ThrowIfNull(observedHubIds);
        ArgumentNullException.ThrowIfNull(bindings);
        ArgumentNullException.ThrowIfNull(routedNetworks);
        ArgumentNullException.ThrowIfNull(otherHubPools);
        if (!LabSettings.ValidId(organization) || !LabSettings.ValidId(hub) ||
            !observedHubIds.Contains(hub, StringComparer.Ordinal) || bindings.Organization != organization ||
            bindings.Schema != "kermaria-network-bindings-v1" || bindings.Peers is null || bindings.Peers.Length > 256 ||
            routedNetworks.Count > 1024 || otherHubPools.Count > 256)
            throw new InvalidDataException("Hub, organisation ou inventaire d'adresses invalide");
        var parent = Range(pool);
        if (parent.Prefix is < 16 or > 28) throw new InvalidDataException("Pool natif explicite /16 a /28 requis");
        foreach (string prefix in routedNetworks.Select(x => x.PrefixIPv4).Concat(otherHubPools))
            if (Overlaps(parent, Range(prefix))) throw new InvalidDataException("Pool natif en conflit avec un reseau ou un autre hub");
        var reserved = new HashSet<string>(StringComparer.Ordinal);
        foreach (var peer in bindings.Peers)
        {
            if (peer is null || !IPAddress.TryParse(peer.ClientIp, out var client) || !IPAddress.TryParse(peer.GatewayIp, out var gateway) ||
                client.ToString() != peer.ClientIp || gateway.ToString() != peer.GatewayIp ||
                client.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork || gateway.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                throw new InvalidDataException("Allocation existante invalide");
            uint c = Number(client), g = Number(gateway), start = c & 0xFFFFFFFCu;
            if ((c & 3) is 0 or 3 || (g & 3) is 0 or 3 || c == g || (g & 0xFFFFFFFCu) != start)
                throw new InvalidDataException("Paire existante hors /30");
            string prefix = Address(start) + "/30";
            var range = Range(prefix);
            if (Overlaps(parent, range)) reserved.Add(prefix);
        }
        var exclusions = reserved.Select(Range).ToArray();
        for (byte length = (byte)(parent.Prefix + 1); length <= 30; length++)
        {
            ulong size = 1UL << (32 - length);
            var chosen = new List<(uint Start, uint End, byte Prefix)>();
            for (ulong start = parent.Start; start + size - 1 <= parent.End; start += size)
            {
                var candidate = ((uint)start, (uint)(start + size - 1), length);
                if (exclusions.Any(x => Overlaps(candidate, x))) continue;
                chosen.Add(candidate);
                if (chosen.Count == 2)
                    return new(organization, hub, pool, reserved.Order(StringComparer.Ordinal).ToArray(),
                        Block("rras", chosen[0], ["ikev2", "l2tp_ipsec"]),
                        Block("wireguard", chosen[1], ["wireguard"]));
            }
        }
        throw new InvalidDataException("Pool insuffisant apres reservation des allocations existantes");
    }

    private static NativeTransportAddressBlock Block(string provider, (uint Start, uint End, byte Prefix) r, string[] protocols)
        => new(provider, Address(r.Start) + "/" + r.Prefix, Address(r.Start + 1), Address(r.Start + 2),
            Address(r.End - 1), r.End - r.Start - 2, protocols);
    private static bool Overlaps((uint Start, uint End, byte Prefix) a, (uint Start, uint End, byte Prefix) b)
        => a.Start <= b.End && b.Start <= a.End;
    private static (uint Start, uint End, byte Prefix) Range(string prefix)
    {
        var network = NetworkGrantVerifier.Prefix(prefix);
        uint start = Number(network.BaseAddress);
        uint hostMask = network.PrefixLength == 32 ? 0 : uint.MaxValue >> network.PrefixLength;
        return (start, start | hostMask, checked((byte)network.PrefixLength));
    }
    private static uint Number(IPAddress address) => BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());
    private static string Address(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return new IPAddress(bytes).ToString();
    }
}
