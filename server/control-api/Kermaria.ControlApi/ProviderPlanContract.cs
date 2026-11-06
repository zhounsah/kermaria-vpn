using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

// Contract preparation only: this does not authenticate a source, verify a
// signature, reserve resources, send a request, or authorize a candidate.
public sealed record PlanRoute(string Prefix, [property: JsonPropertyName("next_hop")] string NextHop);
public sealed record PlanDns(string Suffix, string[] Servers);
public sealed record InternalProviderPlan(string Organization, string HubId, uint PortId, string Generation,
    ulong PolicyRevision, string PolicySha256, string ProviderId, string Protocol, string Layer,
    PlanRoute[] Routes, PlanDns[] Dns, string IdempotencyKey, string ReasonHash, string CorrelationId);

public static class ProviderPlanContract
{
    // The session selection must be explicit. The caller must obtain both
    // snapshots from the authenticated engine; this method is not a trust boundary.
    public static InternalProviderPlan? Prepare(Principal actor, ProviderPlanInput intent, SessionTarget? target,
        EffectiveSessions? sessions, EffectiveL3Grant? grant, Guid key, string reasonHash, string correlationId)
    {
        if (actor is null || !LabAuthorization.Allows(actor, "engine.provider.plan") || !LabSettings.ValidId(actor.Organization ?? "") ||
            intent is null || !LabSettings.ValidId(intent.ProviderId ?? "") ||
            intent.Protocol is not ("quic" or "ikev2" or "openvpn" or "sstp" or "wireguard") ||
            intent.Layer is not ("L2" or "L3") || (intent.Protocol != "quic" && intent.Layer != "L3") ||
            key == Guid.Empty || !EngineStatusClient.ValidThumbprint(reasonHash) || !ValidCorrelationId(correlationId) ||
            target is null || !LabSettings.ValidId(target.HubId ?? "") || target.PortId == 0 || !EngineStatusClient.ValidGeneration(target.Generation) ||
            sessions is null || sessions.Mode != "LAB_ONLY" || sessions.Organization != actor.Organization ||
            !ulong.TryParse(sessions.Revision, NumberStyles.None, CultureInfo.InvariantCulture, out var revision) || revision == 0 ||
            revision.ToString(CultureInfo.InvariantCulture) != sessions.Revision || sessions.Sessions is null || sessions.Sessions.Length > 256 ||
            sessions.Sessions.Any(s => s is null || !LabSettings.ValidId(s.HubId ?? "") || s.PortId == 0 || !EngineStatusClient.ValidGeneration(s.Generation) || s.State != "connected" || !EngineStatusClient.ValidThumbprint(s.CertificateThumbprint)) ||
            sessions.Sessions.Select(s => (s.HubId, s.PortId)).Distinct().Count() != sessions.Sessions.Length ||
            grant is null || grant.Mode != "LAB_ONLY" || grant.Organization != actor.Organization || grant.HubId != target.HubId ||
            grant.PortId != target.PortId || grant.Generation != target.Generation || grant.Revision != sessions.Revision ||
            !EngineStatusClient.ValidThumbprint(grant.CertificateSha256) || !EngineStatusClient.ValidThumbprint(grant.PolicySha256)) return null;
        var session = sessions.Sessions.SingleOrDefault(s => s.HubId == target.HubId && s.PortId == target.PortId && s.Generation == target.Generation);
        if (session is null || session.CertificateThumbprint != grant.CertificateSha256) return null;
        try
        {
            if (grant.PolicyDocumentBase64 is null || grant.PolicyDocumentBase64.Length > 200000 || grant.PolicySignatureBase64 is null || grant.PolicySignatureBase64.Length > 128) return null;
            var document = Convert.FromBase64String(grant.PolicyDocumentBase64);
            var signature = Convert.FromBase64String(grant.PolicySignatureBase64);
            if (document.Length is 0 or > 131072 || signature.Length != 64 || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(document), Convert.FromHexString(grant.PolicySha256))) return null;
            if (grant.Routes is null || grant.Routes.Length > 32 || grant.Dns is null || grant.Dns.Length > 16 || intent.Routes is null || intent.DnsSuffixes is null) return null;
            var routes = grant.Routes.Select(ParseRoute).ToArray();
            var dns = grant.Dns.Select(ParseDns).ToArray();
            if (routes.Any(r => r is null) || dns.Any(d => d is null)) return null;
            var prefixes = routes.Select(r => r!.Prefix).ToArray();
            var suffixes = dns.Select(d => d!.Suffix).ToArray();
            if (!SameUnique(prefixes, intent.Routes) || !SameUnique(suffixes, intent.DnsSuffixes)) return null;
            return new InternalProviderPlan(actor.Organization, target.HubId, target.PortId, target.Generation, revision,
                grant.PolicySha256, intent.ProviderId!, intent.Protocol, intent.Layer.ToLowerInvariant(), routes.Select(r => r!).ToArray(),
                dns.Select(d => d!).ToArray(), key.ToString("D"), reasonHash, correlationId);
        }
        catch (Exception e) when (e is FormatException or InvalidOperationException or ArgumentException) { return null; }
    }

    // Matches the server-generated Guid N form; bounded ASCII is safe for logs.
    public static bool ValidCorrelationId(string? value) => value is { Length: 32 } &&
        value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static bool SameUnique(string[] expected, string[] requested) => requested.All(ValidText) &&
        expected.Length == requested.Length && expected.Distinct(StringComparer.Ordinal).Count() == expected.Length &&
        requested.Distinct(StringComparer.Ordinal).Count() == requested.Length && expected.ToHashSet(StringComparer.Ordinal).SetEquals(requested);
    private static bool ValidText(string? value) => value is { Length: > 0 and <= 253 } && value == value.Trim() && !value.Any(char.IsControl);
    private static bool Fields(JsonElement item, params string[] fields) => item.ValueKind == JsonValueKind.Object &&
        item.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).SequenceEqual(fields.Order(StringComparer.Ordinal));
    private static PlanRoute? ParseRoute(JsonElement item)
    {
        if (!Fields(item, "prefix", "next_hop") || item.GetProperty("prefix").ValueKind != JsonValueKind.String || item.GetProperty("next_hop").ValueKind != JsonValueKind.String) return null;
        var prefix = item.GetProperty("prefix").GetString(); var nextHop = item.GetProperty("next_hop").GetString();
        return ValidText(prefix) && ValidText(nextHop) ? new(prefix!, nextHop!) : null;
    }
    private static PlanDns? ParseDns(JsonElement item)
    {
        if (!Fields(item, "suffix", "servers") || item.GetProperty("suffix").ValueKind != JsonValueKind.String || item.GetProperty("servers").ValueKind != JsonValueKind.Array) return null;
        var suffix = item.GetProperty("suffix").GetString(); var servers = item.GetProperty("servers");
        if (!ValidText(suffix) || servers.GetArrayLength() is 0 or > 16 || servers.EnumerateArray().Any(s => s.ValueKind != JsonValueKind.String || !ValidText(s.GetString()))) return null;
        var values = servers.EnumerateArray().Select(s => s.GetString()!).ToArray();
        return values.Distinct(StringComparer.Ordinal).Count() == values.Length ? new(suffix!, values) : null;
    }
}
