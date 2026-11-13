namespace Kermaria.L3Active.Client;

// A hub does not select or restrict protocols; the catalog is global.
// Each connection chooses exactly one protocol and requires a matching client access profile.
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

    // Global client capabilities, independent of the hub. A configured access
    // profile determines whether the client can establish this one connection;
    // its absence never means that the hub rejects the protocol.
    internal static Kermaria.ServiceProtocol.VpnProtocolInfo[] Protocols(ClientInfo? info) =>
        info?.Protocols?.Where(protocol => protocol.State == "implemented" &&
            Kermaria.ServiceProtocol.VpnProtocols.ImplementedInActiveClient(protocol.Id)).ToArray() ?? [];
    internal static bool CanConnect(ClientInfo? info, string? hubKey, string profileId, string protocol) =>
        Profiles(info, hubKey).Any(profile => profile.Id == profileId && profile.Protocol == protocol) &&
        ActiveProtocol.CanConnect(info, profileId, protocol);
}