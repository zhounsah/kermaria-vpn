using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;

public sealed record ProductionProfileInspection(string Id, string TypedHash, string PhysicalLocalIp, string PhysicalPeerIp, ushort TcpPort);

// Pure public-data inspection, NOT an authorization, trust-store lookup or key use.
public static class ProductionProfileReview
{
    public static ProductionProfileInspection Inspect(byte[] document, string id)
    {
        if (document.Length is < 1 or > 1048576) throw new InvalidDataException("Bounded profile document required");
        using var json = JsonDocument.Parse(document, new JsonDocumentOptions { MaxDepth = 8 });
        PilotProfilesLab.ValidateUnique(json.RootElement);
        if (json.RootElement.GetProperty("Mode").GetString() != "ACTIVE_CANDIDATE") throw new InvalidDataException("Actual active profile document required");
        var candidates = json.RootElement.GetProperty("Profiles").EnumerateArray().ToArray();
        if (candidates.Length > 128) throw new InvalidDataException("Profile count exceeds bound");
        var matches = candidates.Where(x => x.GetProperty("Id").GetString() == id).ToArray();
        if (matches.Length != 1) throw new InvalidDataException("Exact unique profile required");
        var profile = matches[0].Deserialize<L3ActiveProfile>(new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow }) ?? throw new InvalidDataException();
        if (profile.Protocol != Kermaria.ServiceProtocol.VpnProtocols.Kermaria || profile.LabAuthorization is not null ||
            !CandidateVpnRevocation.ValidScope(profile.DeploymentScope) || profile.WssEndpoint is not null || profile.HttpProxy is not null)
            throw new InvalidDataException("First TLS qualification requires the strict direct TCP profile, without a LAB envelope or protocol fallback");
        _ = ActiveTlsSelection.ProfileEndpoints(profile);
        return new(profile.Id, InstalledPolicy.Hash(profile), profile.TransportLocalIp, profile.TransportRemoteIp, profile.TransportRemotePort);
    }
}
