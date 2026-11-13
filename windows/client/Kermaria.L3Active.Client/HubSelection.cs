namespace Kermaria.L3Active.Client;

// Hub = logical destination; available protocols are the intersection of the
// product catalog and the profiles actually assigned to the machine.
internal sealed record HubChoice(string Key, string Name);
internal static class HubSelection
{
    internal static string? Key(ClientProfile profile) =>
        string.IsNullOrWhiteSpace(profile.Organization) || string.IsNullOrWhiteSpace(profile.Hub)
            ? null : profile.Organization + "/" + profile.Hub;

    internal static HubChoice[] Hubs(ClientInfo? info) =>
        info?.Profiles.Select(profile => (Key: Key(profile), Name: profile.Hub))
            .Where(item => item.Key is not null)
            .GroupBy(item => item.Key!, StringComparer.Ordinal)
            .Select(group => new HubChoice(group.Key, group.First().Name!))
            .OrderBy(item => item.Name, StringComparer.Ordinal)
            .ThenBy(item => item.Key, StringComparer.Ordinal)
            .ToArray() ?? [];

    internal static ClientProfile[] Profiles(ClientInfo? info, string? hubKey) =>
        string.IsNullOrWhiteSpace(hubKey) ? [] :
            info?.Profiles.Where(profile => Key(profile) == hubKey).ToArray() ?? [];

    internal static Kermaria.ServiceProtocol.VpnProtocolInfo[] Protocols(ClientInfo? info, string? hubKey)
    {
        var allowed = Profiles(info, hubKey).Select(profile => profile.Protocol)
            .ToHashSet(StringComparer.Ordinal);
        return Kermaria.ServiceProtocol.VpnProtocols.Catalog()
            .Where(protocol => allowed.Contains(protocol.Id)).ToArray();
    }

    internal static bool CanConnect(ClientInfo? info, string? hubKey, string profileId, string protocol) =>
        Profiles(info, hubKey).Any(profile => profile.Id == profileId && profile.Protocol == protocol) &&
        ActiveProtocol.CanConnect(info, profileId, protocol);
}