using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

public sealed record PortChangeInput(string HubId, uint PortId, string CertificateThumbprint,
    ulong BaseRevision, string BaseSha256, PortChangeOperation Change);
public sealed record PortChangeOperation(string Operation, string? Mac, EnrollmentRule[]? Acl);

public static class PortChangeEndpoints
{
    private const string Permission = "engine.port.change";
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 8, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    public static void Map(WebApplication app, LabState state, EngineStatusClient engine)
    {
        app.MapGet("/api/v1/engine/port-changes/base", (Func<HttpContext, Task<IResult>>)(c => Read(c, state, engine, false)));
        app.MapGet("/api/v1/engine/port-changes/pending/{key}", (HttpContext c, string key) => Read(c, state, engine, true, key));
        app.MapPost("/api/v1/engine/port-changes", (Func<HttpContext, Task<IResult>>)(c => Write(c, state, engine, false)));
        app.MapPost("/api/v1/engine/port-changes/confirm", (Func<HttpContext, Task<IResult>>)(c => Write(c, state, engine, true)));
    }
    private static IResult Finish(LabState state, Principal p, string correlation, string target, string result, IResult response) =>
        state.Audit(p, Permission, target, result, correlation) ? response : Results.StatusCode(503);
    private static async Task<IResult> Read(HttpContext c, LabState state, EngineStatusClient engine, bool pending, string? key = null)
    {
        var p = (Principal)c.Items["principal"]!; var correlation = (string)c.Items["correlation"]!;
        if (!LabAuthorization.Allows(p, Permission)) return Finish(state, p, correlation, "", "forbidden", Results.StatusCode(403));
        if (pending && (!Guid.TryParseExact(key, "D", out var parsed) || parsed == Guid.Empty || parsed.ToString("D") != key)) return Results.BadRequest();
        var (status, value) = await engine.PortChangeRead(p.Organization, pending ? key : null, c.RequestAborted);
        return Finish(state, p, correlation, pending ? "pending" : "base", status.ToString(), value is null ? Results.StatusCode(status) : Results.Json(value.Value, statusCode: status));
    }
    private static async Task<IResult> Write(HttpContext c, LabState state, EngineStatusClient engine, bool confirm)
    {
        var p = (Principal)c.Items["principal"]!; var correlation = (string)c.Items["correlation"]!;
        if (!LabAuthorization.Allows(p, Permission)) return Finish(state, p, correlation, "", "forbidden", Results.StatusCode(403));
        if (!c.Request.HasJsonContentType()) return Results.StatusCode(415);
        if (c.Request.ContentLength is > 16384) return Results.StatusCode(413);
        PortChangeInput? input;
        try {
            using var buffer = new MemoryStream(); var chunk = new byte[1024]; int count;
            while ((count = await c.Request.Body.ReadAsync(chunk, c.RequestAborted)) > 0) { if (buffer.Length + count > 16384) return Results.StatusCode(413); buffer.Write(chunk, 0, count); }
            using var doc = JsonDocument.Parse(buffer.ToArray());
            if (!ListenerContract.Unique(doc.RootElement)) return Results.BadRequest();
            input = doc.RootElement.Deserialize<PortChangeInput>(Options);
        } catch (JsonException) { return Results.BadRequest(); }
        var reason = c.Request.Headers["X-Action-Reason"].ToString().Trim();
        if (!Valid(input) || c.Request.Headers["Idempotency-Key"].Count != 1 ||
            !Guid.TryParseExact(c.Request.Headers["Idempotency-Key"].ToString(), "D", out var key) || key == Guid.Empty ||
            c.Request.Headers["X-Action-Reason"].Count != 1 || reason.Length is < 3 or > 200 || reason.Any(char.IsControl)) return Results.BadRequest();
        var target = $"{input!.HubId}/{input.PortId}";
        var reasonHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(reason)));
        var fingerprint = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { p.Organization, input, reasonHash }, Options)));
        var begin = confirm ? state.CheckPortChange(p, key, fingerprint, target, correlation) : state.BeginProviderPlan(p, key, fingerprint, target, correlation, Permission);
        if (begin != 200) return Results.StatusCode(begin);
        var request = new { organization = p.Organization, input.HubId, input.PortId, input.CertificateThumbprint, input.BaseRevision, input.BaseSha256, idempotencyKey = key.ToString("D"), reasonHash, input.Change };
        var (status, value) = await engine.PortChangeWrite(p.Organization, key.ToString("D"), input.BaseRevision, request, confirm, c.RequestAborted);
        return Finish(state, p, correlation, target, status.ToString(), value is null ? Results.StatusCode(status) : Results.Json(value.Value, statusCode: status));
    }
    private static bool Valid(PortChangeInput? input) {
        if (input is null || !LabSettings.ValidId(input.HubId ?? "") || input.PortId == 0 || input.BaseRevision == 0 ||
            !EngineStatusClient.ValidThumbprint(input.CertificateThumbprint) || !EngineStatusClient.ValidThumbprint(input.BaseSha256) || input.Change is null) return false;
        var change = input.Change;
        if (change.Operation == "revoke_certificate") return change.Mac is null && change.Acl is null;
        if (change.Operation != "edit" || change.Mac is null || !System.Text.RegularExpressions.Regex.IsMatch(change.Mac, "^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$") ||
            change.Mac == "00:00:00:00:00:00" || (Convert.ToByte(change.Mac[..2], 16) & 1) != 0 || change.Acl is not { Length: <= 256 }) return false;
        return change.Acl.All(r => r is not null && r.FromPort != 0 && r.ToPort != 0 && r.FromPort != r.ToPort && (r.FromPort == input.PortId || r.ToPort == input.PortId)) && change.Acl.Distinct().Count() == change.Acl.Length;
    }
}

public sealed partial class EngineStatusClient
{
    private async Task<(int Status, JsonElement? Value)> PortChangeCall(HttpMethod method, string path, object? body, CancellationToken cancellation)
    {
        if (settings.EnginePort is null || settings.ControlToken.Length == 0 || settings.EngineMode == "ACTIVE_CANDIDATE") return (503, null);
        try {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(3));
            using var request = new HttpRequestMessage(method, $"http://127.0.0.1:{settings.EnginePort}{path}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", settings.ControlToken);
            if (body is not null) request.Content = new StringContent(JsonSerializer.Serialize(body, new JsonSerializerOptions(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull }), Encoding.UTF8, "application/json");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            int status = (int)response.StatusCode;
            if (status is not (200 or 201)) return (status is 400 or 403 or 404 or 409 or 429 ? status : 503, null);
            if (response.Content.Headers.ContentLength is not > 0 or > 262144) return (503, null);
            var bytes = await response.Content.ReadAsByteArrayAsync(deadline.Token); if (bytes.Length > 262144) return (503, null);
            using var doc = JsonDocument.Parse(bytes); if (!ListenerContract.Unique(doc.RootElement) || doc.RootElement.ValueKind != JsonValueKind.Object) return (503, null);
            return (status, doc.RootElement.Clone());
        } catch (Exception e) when (e is HttpRequestException or IOException or JsonException or OperationCanceledException) { return (503, null); }
    }
    public async Task<(int Status, JsonElement? Value)> PortChangeRead(string organization, string? key, CancellationToken cancellation)
    {
        if (organization != settings.Organization || !LabSettings.ValidId(organization)) return (403, null);
        var path = key is null ? $"/internal/v1/port-changes/base?organization={Uri.EscapeDataString(organization)}" : $"/internal/v1/port-changes/pending?organization={Uri.EscapeDataString(organization)}&idempotencyKey={Uri.EscapeDataString(key)}";
        var (status, value) = await PortChangeCall(HttpMethod.Get, path, null, cancellation);
        try {
            if (value is null) return (status, null); var root = value.Value;
            if (root.GetProperty("organization").GetString() != organization) return (503, null);
            if (key is not null) {
                if (root.GetProperty("idempotencyKey").GetString() != key) return (503, null);
            } else {
                if (root.GetProperty("mode").GetString() != "LAB_ONLY" || root.GetProperty("revision").GetUInt64() == 0) return (503, null);
                var hash = root.GetProperty("policySha256").GetString(); var document = Convert.FromBase64String(root.GetProperty("policyDocumentBase64").GetString()!);
                var signature = Convert.FromBase64String(root.GetProperty("policySignatureBase64").GetString()!);
                if (!ValidThumbprint(hash) || signature.Length != 64 || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(document), Convert.FromHexString(hash!))) return (503, null);
            }
            return (status, root);
        } catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException or FormatException or ArgumentNullException) { return (503, null); }
    }
    public async Task<(int Status, JsonElement? Value)> PortChangeWrite(string organization, string key, ulong baseRevision, object body, bool confirm, CancellationToken cancellation)
    {
        if (organization != settings.Organization) return (403, null);
        var (status, value) = await PortChangeCall(HttpMethod.Post, "/internal/v1/port-changes" + (confirm ? "/apply" : ""), body, cancellation);
        try {
            if (value is null) return (status, null); var root = value.Value;
            var revision = root.GetProperty("revision").GetUInt64();
            if (root.GetProperty("mode").GetString() != "LAB_ONLY" || root.GetProperty("organization").GetString() != organization || root.GetProperty("idempotencyKey").GetString() != key ||
                root.GetProperty("state").GetString() != (confirm ? "applied" : "requested") || (confirm ? status != 200 || revision <= baseRevision || !ValidThumbprint(root.GetProperty("policySha256").GetString()) : revision != baseRevision)) return (503, null);
            return (status, root);
        } catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException or FormatException) { return (503, null); }
    }
}
