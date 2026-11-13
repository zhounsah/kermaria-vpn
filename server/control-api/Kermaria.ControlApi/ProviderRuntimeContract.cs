using System.Net;
using System.Text.Json;

public sealed record ProviderRunObservation(string ProviderId, string HubId, uint PortId, string Generation, ulong PolicyRevision,
    string PolicySha256, string CorrelationId, string Phase, ulong ObservedAt, string? StopReason, uint? BackendPid, string Activation);
public sealed record ProviderRuntimeEvidence(int Version, string Mode, string Organization, string Source, string Scope,
    string Activation, bool? Fallback, ulong CapturedAt, ProviderRunObservation[] Runs)
{
    // Runs are historical observations, not continuously verified current leases.
    public bool IsCurrent(DateTimeOffset now) => now.ToUnixTimeSeconds() >= 0 && CapturedAt <= (ulong)now.ToUnixTimeSeconds() &&
        (ulong)now.ToUnixTimeSeconds() - CapturedAt < 5;
}

public static class ProviderRuntimeContract
{
    private static bool Fields(JsonElement value, params string[] expected) => value.ValueKind == JsonValueKind.Object &&
        value.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).SequenceEqual(expected.Order(StringComparer.Ordinal));
    public static ProviderRuntimeEvidence? Parse(byte[] bytes, string organization, DateTimeOffset now)
    {
        if (bytes.Length is 0 or > 131072 || !LabSettings.ValidId(organization)) return null;
        try
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 4 });
            var root = document.RootElement;
            if (!Fields(root, "version", "mode", "organization", "source", "scope", "activation", "fallback", "capturedAt", "runs")) return null;
            var runs = root.GetProperty("runs");
            if (runs.ValueKind != JsonValueKind.Array || runs.GetArrayLength() > 256 || runs.EnumerateArray().Any(r => !Fields(r,
                "providerId", "hubId", "portId", "generation", "policyRevision", "policySha256", "correlationId", "phase", "observedAt", "stopReason", "backendPid", "activation"))) return null;
            var value = root.Deserialize<ProviderRuntimeEvidence>(new JsonSerializerOptions(JsonSerializerDefaults.Web));
            if (value is null || value.Version != 1 || value.Mode != "LAB_ONLY" || value.Organization != organization || value.Source != "engine" ||
                value.Scope != "provider_held_lifecycle" || value.Activation != "unavailable" || value.Fallback != false || !value.IsCurrent(now) ||
                value.Runs.Select(r => r.ProviderId).Distinct(StringComparer.Ordinal).Count() != value.Runs.Length ||
                value.Runs.Any(r => !LabSettings.ValidId(r.ProviderId ?? "") || !LabSettings.ValidId(r.HubId ?? "") || r.PortId == 0 ||
                    !EngineStatusClient.ValidGeneration(r.Generation) || r.Generation == new string('0', 32) || r.PolicyRevision == 0 || !EngineStatusClient.ValidThumbprint(r.PolicySha256) ||
                    !ProviderPlanContract.ValidCorrelationId(r.CorrelationId) || r.Activation != "unavailable" || r.ObservedAt == 0 || r.ObservedAt > value.CapturedAt ||
                    r.Phase is not ("preparing" or "held" or "stopping" or "stopped" or "quarantine") || r.BackendPid == 0 ||
                    (r.StopReason is not null && r.StopReason is not ("requested" or "lease_expired" or "authority_lost" or "backend_failed" or "cleanup_unconfirmed" or "interrupted")) ||
                    (r.Phase == "held" && (r.BackendPid is null || r.StopReason is not null)) ||
                    (r.Phase is "stopped" or "quarantine" && (r.BackendPid is not null || r.StopReason is null)))) return null;
            return value;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException or OverflowException) { return null; }
    }
}

public sealed partial class EngineStatusClient
{
    public async Task<ProviderRuntimeEvidence?> ReadProviderRuntime(string organization, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0 || organization != settings.Organization || !LabSettings.ValidId(organization)) return null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{settings.EnginePort}/internal/v1/provider-runtime?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", settings.ControlToken);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode != HttpStatusCode.OK || response.Headers.CacheControl?.NoStore != true || response.Content.Headers.ContentLength is > 131072) return null;
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var buffer = new MemoryStream(); var chunk = new byte[4096]; int count;
            while ((count = await stream.ReadAsync(chunk, deadline.Token)) != 0) {
                if (buffer.Length + count > 131072) return null;
                buffer.Write(chunk, 0, count);
            }
            return ProviderRuntimeContract.Parse(buffer.ToArray(), organization, clock.GetUtcNow());
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException) { return null; }
    }
}
