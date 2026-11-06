using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

public sealed record AuthorityPort(string HubId, uint PortId, bool Enabled, string Session, string? Generation);
public sealed record AuthorityRouterPort(string HubId, uint PortId, bool Enabled);
public sealed record AuthorityInventory(string Provenance, ulong Epoch, ulong CapturedAt, ulong ExpiresAt,
    ulong PolicyRevision, string PolicySha256, int HubsObserved, AuthorityPort[] Ports, int SessionsObserved, AuthorityRouterPort[] RouterPorts);
public sealed record ProviderAuthorityEvidence(int Version, string Mode, string Organization, string Source, string Scope,
    string Coverage, AuthorityInventory Inventory, string MachineOwnership, string Activation, bool? Fallback, string[] Blockers)
{
    public bool IsCurrent(DateTimeOffset now)
    {
        var seconds = now.ToUnixTimeSeconds();
        return Inventory is not null && seconds >= 0 && Inventory.CapturedAt <= (ulong)seconds &&
            Inventory.ExpiresAt > (ulong)seconds && Inventory.ExpiresAt > Inventory.CapturedAt &&
            Inventory.ExpiresAt - Inventory.CapturedAt <= 5;
    }
}

// This diagnostic bridge preserves the engine's limited scope. It cannot create
// a planning snapshot, reserve OS resources, or authorize provider activation.
public static class ProviderAuthorityContract
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
        { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 6 };
    private static readonly string[] Blockers = ["machine_provider_inventory_missing", "os_route_ownership_missing",
        "os_dns_ownership_missing", "atomic_resource_reservation_missing", "continuous_certificate_revocation_missing", "independent_revision_anchor_missing"];
    private static bool Fields(JsonElement value, params string[] expected) => value.ValueKind == JsonValueKind.Object &&
        value.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).SequenceEqual(expected.Order(StringComparer.Ordinal));
    public static ProviderAuthorityEvidence? Parse(byte[] bytes, string organization, DateTimeOffset now)
    {
        if (bytes.Length is 0 or > 131072 || !LabSettings.ValidId(organization)) return null;
        try
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 6 });
            var root = document.RootElement;
            if (!Fields(root, "version", "mode", "organization", "source", "scope", "coverage", "inventory", "machineOwnership", "activation", "fallback", "blockers")) return null;
            var inventory = root.GetProperty("inventory");
            if (!Fields(inventory, "provenance", "epoch", "capturedAt", "expiresAt", "policyRevision", "policySha256", "hubsObserved", "ports", "sessionsObserved", "routerPorts")) return null;
            var ports = inventory.GetProperty("ports"); var routers = inventory.GetProperty("routerPorts");
            if (ports.ValueKind != JsonValueKind.Array || routers.ValueKind != JsonValueKind.Array || ports.GetArrayLength() > 256 || routers.GetArrayLength() > 256 ||
                ports.EnumerateArray().Any(p => !Fields(p, "hubId", "portId", "enabled", "session", "generation")) ||
                routers.EnumerateArray().Any(p => !Fields(p, "hubId", "portId", "enabled"))) return null;
            var value = root.Deserialize<ProviderAuthorityEvidence>(Options);
            if (value is null || value.Version != 1 || value.Mode != "LAB_ONLY" || value.Organization != organization || value.Source != "engine" ||
                value.Scope != "engine_virtual_resources" || value.Coverage != "configured_resources_only" || value.MachineOwnership != "unavailable" ||
                value.Activation != "unavailable" || value.Fallback != false || !value.IsCurrent(now) || value.Blockers is null ||
                !value.Blockers.Order(StringComparer.Ordinal).SequenceEqual(Blockers.Order(StringComparer.Ordinal))) return null;
            var observed = value.Inventory;
            if (observed.Provenance is null || !observed.Provenance.StartsWith("engine-", StringComparison.Ordinal) ||
                !EngineStatusClient.ValidGeneration(observed.Provenance[7..]) || observed.Epoch == 0 || observed.PolicyRevision == 0 ||
                !EngineStatusClient.ValidThumbprint(observed.PolicySha256) || observed.HubsObserved is < 0 or > 256 ||
                observed.SessionsObserved < 0 || observed.SessionsObserved != observed.Ports.Count(p => p.Session != "absent") ||
                observed.Ports.Any(p => !LabSettings.ValidId(p.HubId ?? "") || p.PortId == 0 || p.Session is not ("absent" or "pending" or "admitted") ||
                    (p.Session == "absent" ? p.Generation is not null : !EngineStatusClient.ValidGeneration(p.Generation) || p.Generation == new string('0', 32))) ||
                observed.RouterPorts.Any(p => !LabSettings.ValidId(p.HubId ?? "") || p.PortId == 0) ||
                observed.Ports.Select(p => (p.HubId, p.PortId)).Concat(observed.RouterPorts.Select(p => (p.HubId, p.PortId))).Distinct().Count() != observed.Ports.Length + observed.RouterPorts.Length ||
                observed.Ports.Select(p => p.HubId).Concat(observed.RouterPorts.Select(p => p.HubId)).Distinct(StringComparer.Ordinal).Count() > observed.HubsObserved) return null;
            return value;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException or OverflowException) { return null; }
    }
}

public sealed partial class EngineStatusClient
{
    public async Task<ProviderAuthorityEvidence?> ReadProviderAuthority(string organization, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0 || organization != settings.Organization || !LabSettings.ValidId(organization)) return null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/provider-authority?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.ControlToken);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true || response.Content.Headers.ContentLength is > 131072) return null;
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var buffer = new MemoryStream(); var chunk = new byte[4096]; int count;
            while ((count = await stream.ReadAsync(chunk, deadline.Token)) != 0)
            {
                if (buffer.Length + count > 131072) return null;
                buffer.Write(chunk, 0, count);
            }
            return ProviderAuthorityContract.Parse(buffer.ToArray(), organization, clock.GetUtcNow());
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException) { return null; }
    }
}
