using System.Net;
using System.Net.Sockets;
using Kermaria.Rras;

namespace Kermaria.NativeGateway.Transport;

public enum RrasTransportProtocol { Ikev2, L2tpIpsec }
public sealed record HubAddressRange(IPAddress First, IPAddress Last);
public sealed record RrasRoleConfiguration(string HubId, IReadOnlyList<RrasTransportProtocol> Protocols,
    IReadOnlyList<HubAddressRange> SharedHubAddressRanges);

/// <summary>A validated intent, never evidence that Windows has applied it.</summary>
public sealed record RrasRolePlan(string HubId, IReadOnlyList<RrasTransportProtocol> Protocols,
    IReadOnlyList<HubAddressRange> SharedHubAddressRanges)
{
    public bool Applied => false;
}

/// <summary>Builds explicit role intent; contains no installation, service or configuration mutations.</summary>
public sealed partial class RoleConfigurer
{
    private readonly IRrasInventory inventory;
    public RoleConfigurer() : this(new WindowsRrasInventory()) { }
    public RoleConfigurer(IRrasInventory inventory) => this.inventory = inventory ?? throw new ArgumentNullException(nameof(inventory));

    public RrasRolePlan Plan(RrasRoleConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        if (string.IsNullOrWhiteSpace(configuration.HubId) || configuration.HubId.Length > 128 || configuration.HubId.Any(char.IsControl))
            throw new ArgumentException("Identifiant de hub explicite requis.");
        ArgumentNullException.ThrowIfNull(configuration.Protocols);
        ArgumentNullException.ThrowIfNull(configuration.SharedHubAddressRanges);
        var protocols = configuration.Protocols.ToArray();
        if (protocols.Length is < 1 or > 2 || protocols.Distinct().Count() != protocols.Length || protocols.Any(x => !Enum.IsDefined(x)))
            throw new ArgumentException("Protocoles RRAS explicites et uniques requis.");
        var ranges = configuration.SharedHubAddressRanges.Select(r => r is null || r.First is null || r.Last is null ? throw new ArgumentException("Plage absente.") :
            new HubAddressRange(new IPAddress(r.First.GetAddressBytes()), new IPAddress(r.Last.GetAddressBytes()))).ToArray();
        if (ranges.Length is < 1 or > 256) throw new ArgumentException("Plan d'adressage de hub explicite requis.");
        var intervals = ranges.Select(r => (First: Address(r.First), Last: Address(r.Last))).OrderBy(r => r.First).ToArray();
        for (int i = 0; i < intervals.Length; i++)
        {
            var r = intervals[i];
            if (r.First > r.Last || PrivateBlock(r.First) == 0 || PrivateBlock(r.First) != PrivateBlock(r.Last) ||
                (i > 0 && intervals[i - 1].Last >= r.First)) throw new ArgumentException("Plages privées ordonnées et sans chevauchement requises.");
        }
        return new(configuration.HubId, Array.AsReadOnly(protocols), Array.AsReadOnly(ranges));
    }

    public RrasInventory ObserveService() => inventory.Read(); // SCM observation only, not role readiness.

    private static uint Address(IPAddress value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.AddressFamily != AddressFamily.InterNetwork) throw new ArgumentException("IPv4 requis.");
        byte[] b = value.GetAddressBytes();
        return (uint)b[0] << 24 | (uint)b[1] << 16 | (uint)b[2] << 8 | b[3];
    }
    private static int PrivateBlock(uint address) => (address & 0xff000000) == 0x0a000000 ? 1 :
        (address & 0xfff00000) == 0xac100000 ? 2 : (address & 0xffff0000) == 0xc0a80000 ? 3 : 0;
}
