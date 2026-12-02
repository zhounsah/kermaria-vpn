using Kermaria.ServiceProtocol;

namespace Kermaria.L3Active.Client;

internal sealed record ConnectionChoice(ClientProfile Profile)
{
    public string Label => $"{Profile.Name} — {Profile.Server} / {Profile.Hub} ({Profile.Organization}, {(Profile.Protocol == VpnProtocols.Kermaria ? "Kermaria" : VpnProtocols.Label(Profile.Protocol))})";
}

// Selecting a connection selects its configured endpoint, hub and protocol together.
// This is only a UI choice: the service still validates the profile and admission.
internal sealed class ConnectionSelection
{
    internal ClientProfile? Selected { get; private set; }
    private bool explicitChoiceRequired;

    internal static ConnectionChoice[] Choices(ClientInfo? info) =>
        info?.Profiles.Where(profile => (info.PresentationPolicy?.ForcedProfileId is not { } forced || forced == profile.Id) &&
            !string.IsNullOrWhiteSpace(profile.Server) &&
            HubSelection.Key(profile) is not null &&
            HubSelection.Protocols(info).Any(protocol => protocol.Id == profile.Protocol) &&
            ActiveProtocol.CanConnect(info, profile.Id, profile.Protocol))
            .Select(profile => new ConnectionChoice(profile))
            .OrderBy(choice => choice.Profile.Name, StringComparer.Ordinal)
            .ThenBy(choice => choice.Label, StringComparer.Ordinal).ToArray() ?? [];

    internal void Refresh(ClientInfo? info)
    {
        var choices = Choices(info);
        if (Selected is { } previous)
        {
            var current = choices.FirstOrDefault(choice => choice.Profile.Id == previous.Id)?.Profile;
            // A removed/rebound profile must never silently retarget the next login.
            if (current is null || current.Server != previous.Server || current.Hub != previous.Hub ||
                current.Organization != previous.Organization || current.Protocol != previous.Protocol ||
                current.Authentication != previous.Authentication || current.EthernetDhcp != previous.EthernetDhcp ||
                current.ProfileHash != previous.ProfileHash)
            {
                Selected = null;
                explicitChoiceRequired = true;
            }
            else Selected = current;
        }
        else if ((!explicitChoiceRequired || info?.PresentationPolicy?.ForcedProfileId is not null) && choices.Length == 1)
            Selected = choices[0].Profile;
    }

    internal void Choose(ClientInfo? info, string? id)
    {
        Selected = Choices(info).FirstOrDefault(choice => choice.Profile.Id == id)?.Profile;
        explicitChoiceRequired = true;
    }

    internal void Invalidate()
    {
        Selected = null;
        explicitChoiceRequired = true;
    }

    internal static bool CanChooseLayer(ClientProfile? profile) =>
        profile?.Protocol == VpnProtocols.Kermaria &&
        profile.Authentication is "DirectoryPassword" or "CommercialCertificate";

    internal static int LayerFor(ClientProfile? profile, int requested) =>
        CanChooseLayer(profile) && profile!.EthernetDhcp ? 2 : requested;

    internal static bool CanStart(ClientProfile? profile) => profile is not null &&
        (!CanChooseLayer(profile) || ActiveProtocol.ValidHash(profile.ProfileHash));

    internal static string? AccountName(string input, bool localAccount)
    {
        string name = input.Trim();
        if (!localAccount) return name;
        if (name.StartsWith("local\\", StringComparison.Ordinal)) name = name[6..];
        if (name.Length is < 1 or > 64 ||
            name.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '_' or '-')))
            return null;
        return "local\\" + name;
    }

    internal static Guid? SelectAdapter(EthernetAdapter[]? adapters, Guid? previous) =>
        adapters?.Any(adapter => adapter.InterfaceGuid == previous) == true ? previous :
        previous is null && adapters is { Length: 1 } ? adapters[0].InterfaceGuid : null;
}
