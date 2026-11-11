using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Kermaria.NetworkAccess;

public static class InternetIpv4
{
    // Special-use, documentation, private and multicast ranges stay outside Internet egress.
    private static readonly IPNetwork[] Excluded =
    [
        IPNetwork.Parse("0.0.0.0/8"), IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("127.0.0.0/8"), IPNetwork.Parse("169.254.0.0/16"), IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.0.0.0/24"), IPNetwork.Parse("192.0.2.0/24"), IPNetwork.Parse("192.88.99.0/24"),
        IPNetwork.Parse("192.168.0.0/16"), IPNetwork.Parse("198.18.0.0/15"), IPNetwork.Parse("198.51.100.0/24"),
        IPNetwork.Parse("203.0.113.0/24"), IPNetwork.Parse("224.0.0.0/4"), IPNetwork.Parse("240.0.0.0/4")
    ];

    public static IReadOnlyList<IPNetwork> RoutingPrefixes { get; } =
        Array.AsReadOnly(Build(new IPNetwork(IPAddress.Any, 0)).ToArray());

    public static bool Allows(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork && !Excluded.Any(network => network.Contains(address));

    private static IEnumerable<IPNetwork> Build(IPNetwork network)
    {
        if (Excluded.Any(excluded => excluded.PrefixLength <= network.PrefixLength && excluded.Contains(network.BaseAddress)))
            yield break;
        if (!Excluded.Any(excluded => network.Contains(excluded.BaseAddress)))
        {
            yield return network;
            yield break;
        }

        int length = network.PrefixLength + 1;
        byte[] bytes = network.BaseAddress.GetAddressBytes();
        BinaryPrimitives.WriteUInt32BigEndian(bytes, BinaryPrimitives.ReadUInt32BigEndian(bytes) | (1u << (32 - length)));
        foreach (var child in Build(new IPNetwork(network.BaseAddress, length)).Concat(Build(new IPNetwork(new IPAddress(bytes), length))))
            yield return child;
    }
}
