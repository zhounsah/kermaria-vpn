using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

public sealed record ListenerConfig([property: JsonPropertyName("schema_version"), JsonRequired] int SchemaVersion,
    [property: JsonPropertyName("revision"), JsonRequired] ulong Revision,
    [property: JsonPropertyName("listeners"), JsonRequired] ListenerDefinition[] Listeners);
public sealed record ListenerDefinition([property: JsonPropertyName("id"), JsonRequired] string Id,
    [property: JsonPropertyName("enabled"), JsonRequired] bool Enabled,
    [property: JsonPropertyName("type"), JsonRequired] string Type,
    [property: JsonPropertyName("bind"), JsonRequired] string Bind,
    [property: JsonPropertyName("port"), JsonRequired] ushort Port,
    [property: JsonPropertyName("certificate_ref"), JsonRequired] string CertificateRef);

public static class ListenerContract
{
    internal static readonly JsonSerializerOptions Options = new() { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 5 };
    internal static bool Unique(JsonElement e) => e.ValueKind switch {
        JsonValueKind.Object => e.EnumerateObject().Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() == e.EnumerateObject().Count() && e.EnumerateObject().All(p => Unique(p.Value)),
        JsonValueKind.Array => e.EnumerateArray().All(Unique), _ => true };
    internal static bool ValidInstanceId(string? value) => value is { Length: > 0 and <= 128 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    internal static bool ValidAddress(string? address) {
        if (address is null || !IPAddress.TryParse(address, out var ip) || ip.ToString() != address) return false;
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6) return ip.Equals(IPAddress.IPv6Loopback);
        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        var bytes = ip.GetAddressBytes();
        return bytes[0] == 127 || (bytes[0] == 198 && bytes[1] is 18 or 19);
    }
    internal static bool Valid(ListenerConfig? c) => c is { SchemaVersion: 1, Listeners.Length: >= 1 and <= 32 } &&
        c.Listeners.Any(x => x is not null && x.Enabled) &&
        c.Revision > 0 && c.Listeners.All(x => x is not null && LabSettings.ValidId(x.Id ?? "") &&
            x.Type is "quic_udp" or "tls_tcp" && ValidAddress(x.Bind) && x.Port != 0 && x.CertificateRef == "configured") &&
        c.Listeners.Select(x => x.Id).Distinct(StringComparer.Ordinal).Count() == c.Listeners.Length &&
        c.Listeners.Select(x => (x.Type, x.Bind, x.Port)).Distinct().Count() == c.Listeners.Length;
    internal static ListenerConfig? ParseConfig(byte[] bytes) {
        try { using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 5 });
            if (!Unique(doc.RootElement)) return null;
            var config = doc.RootElement.Deserialize<ListenerConfig>(Options); return Valid(config) ? config : null;
        } catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException) { return null; }
    }
    internal static JsonElement? ParseStatus(byte[] bytes, string organization) {
        try {
            using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 6 }); var root = doc.RootElement;
            if (!Unique(root) || root.ValueKind != JsonValueKind.Object || root.GetProperty("version").GetInt32() != 1 ||
                root.GetProperty("mode").GetString() != "LAB_ONLY" || root.GetProperty("organization_id").GetString() != organization ||
                !root.GetProperty("revision").TryGetUInt64(out _)) return null;
            var config = root.GetProperty("configuration").Deserialize<ListenerConfig>(Options);
            if (!Valid(config) || config!.Revision != root.GetProperty("revision").GetUInt64()) return null;
            var items = root.GetProperty("listeners");
            // Current config has at most 32 entries; up to 128 old instances may drain.
            if (items.ValueKind != JsonValueKind.Array || items.GetArrayLength() > 160) return null;
            var instanceIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in items.EnumerateArray()) {
                var instanceId = item.GetProperty("instance_id").GetString();
                var id = item.GetProperty("id").GetString();
                var error = item.GetProperty("last_error");
                if (!LabSettings.ValidId(id ?? "") || !ValidInstanceId(instanceId) || !instanceIds.Add(instanceId!) || item.GetProperty("type").GetString() is not ("quic_udp" or "tls_tcp") ||
                    !ValidAddress(item.GetProperty("bind").GetString()) || !item.GetProperty("port").TryGetUInt16(out var port) || port == 0 ||
                    item.GetProperty("state").GetString() is not ("starting" or "listening" or "failed" or "draining" or "disabled" or "stopped") ||
                    (error.ValueKind != JsonValueKind.Null && (error.ValueKind != JsonValueKind.String || error.GetString()!.Length > 512 || error.GetString()!.Any(char.IsControl))) ||
                    !item.GetProperty("active_sessions").TryGetUInt64(out _) || !item.GetProperty("frames_sent").TryGetUInt64(out _) ||
                    !item.GetProperty("frames_received").TryGetUInt64(out _) || !item.GetProperty("bytes_sent").TryGetUInt64(out _) || !item.GetProperty("bytes_received").TryGetUInt64(out _)) return null;
            }
            return root.Clone();
        } catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException or FormatException or OverflowException or ArgumentException) { return null; }
    }
}

public static class ListenerEndpoints
{
    public static void Map(WebApplication app, LabState state, EngineStatusClient engine) {
        app.MapGet("/api/v1/engine/listeners", (Func<HttpContext, Task<IResult>>)(c => Read(c, state, engine)));
        app.MapPut("/api/v1/engine/listeners/config", (Func<HttpContext, Task<IResult>>)(c => Write(c, state, engine)));
    }
    private static async Task<IResult> Read(HttpContext c, LabState state, EngineStatusClient engine) {
        var p = (Principal)c.Items["principal"]!; var correlation = (string)c.Items["correlation"]!; const string action = "engine.listeners.read";
        IResult Finish(string result, IResult response) => state.Audit(p, action, "status", result, correlation) ? response : Results.StatusCode(503);
        if (!LabAuthorization.Allows(p, action)) return Finish("forbidden", Results.StatusCode(403));
        if (c.Request.Query.Count != 0) return Finish("invalid_request", Results.BadRequest());
        if (!state.Audit(p, action, "status", "intent", correlation)) return Results.StatusCode(503);
        var snapshot = await engine.ReadListeners(p.Organization, c.RequestAborted);
        return snapshot is null ? Finish("unavailable", Results.StatusCode(503)) : Finish("observed", Results.Json(snapshot.Value));
    }
    private static async Task<IResult> Write(HttpContext c, LabState state, EngineStatusClient engine) {
        var p = (Principal)c.Items["principal"]!; var correlation = (string)c.Items["correlation"]!; const string action = "engine.listeners.write";
        IResult Finish(string result, IResult response) => state.Audit(p, action, "config", result, correlation) ? response : Results.StatusCode(503);
        if (!LabAuthorization.Allows(p, action)) return Finish("forbidden", Results.StatusCode(403));
        if (!c.Request.HasJsonContentType()) return Finish("invalid_content_type", Results.StatusCode(415));
        var reason = c.Request.Headers["X-Action-Reason"].ToString();
        if (c.Request.Query.Count != 0 || c.Request.Headers["Idempotency-Key"].Count != 1 ||
            !Guid.TryParseExact(c.Request.Headers["Idempotency-Key"].ToString(), "D", out var key) || key == Guid.Empty ||
            c.Request.Headers["X-Action-Reason"].Count != 1 || reason != reason.Trim() || reason.Length is < 3 or > 200 || reason.Any(char.IsControl)) return Finish("invalid_request", Results.BadRequest());
        if (c.Request.ContentLength is > 8192) return Finish("too_large", Results.StatusCode(413));
        byte[] body;
        using (var buffer = new MemoryStream()) { var chunk = new byte[1024]; int count;
            while ((count = await c.Request.Body.ReadAsync(chunk, c.RequestAborted)) != 0) { if (buffer.Length + count > 8192) return Finish("too_large", Results.StatusCode(413)); buffer.Write(chunk, 0, count); }
            body = buffer.ToArray(); }
        var input = ListenerContract.ParseConfig(body); if (input is null || input.Revision == ulong.MaxValue) return Finish("invalid_request", Results.BadRequest());
        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(reason)));
        var fingerprint = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new { p.Organization, input, hash })));
        var begin = state.BeginProviderPlan(p, key, fingerprint, "config", correlation, action, out var retry);
        if (begin != 200) return Results.Json(new { error = begin == 409 ? "idempotency_conflict" : begin == 429 ? "idempotency_capacity" : "audit_unavailable" }, statusCode: begin);
        // The caller sends the observed base revision; Rust atomically accepts the next revision,
        // or the identical current config for a replay. The journal binds the key to actor and body.
        var target = input with { Revision = input.Revision + 1 };
        var prior = await engine.ReadListeners(p.Organization, c.RequestAborted);
        if (prior is null) return Finish("status_unavailable", Results.Json(new { error = "status_unavailable" }, statusCode: 503));
        var current = prior.Value.GetProperty("configuration").Deserialize<ListenerConfig>(ListenerContract.Options)!;
        var sameTarget = current.Revision == target.Revision && current.Listeners.SequenceEqual(target.Listeners);
        if (current.Revision != input.Revision && !(retry && sameTarget))
            return Finish("revision_conflict", Results.Json(new { error = "revision_conflict" }, statusCode: 409));
        var status = await engine.PutListenerConfig(p.Organization, target, key, c.RequestAborted);
        if (status == 409) {
            // Rust may report an audit failure after swapping the configuration. Re-read before calling it rejected.
            var afterFailure = await engine.ReadListeners(p.Organization, c.RequestAborted);
            if (afterFailure is null) return Finish("unconfirmed", Results.Json(new { error = "unconfirmed" }, statusCode: 503));
            var afterConfig = afterFailure.Value.GetProperty("configuration").Deserialize<ListenerConfig>(ListenerContract.Options)!;
            if (sameTarget || afterConfig.Revision != current.Revision || !afterConfig.Listeners.SequenceEqual(current.Listeners))
                return Finish("unconfirmed", Results.Json(new { error = "unconfirmed" }, statusCode: 503));
            return Finish("engine_rejected", Results.Json(new { error = "engine_rejected" }, statusCode: 409));
        }
        if (status != 200) return Finish("unconfirmed", Results.Json(new { error = "unconfirmed" }, statusCode: 503));
        var observed = await engine.ReadListeners(p.Organization, c.RequestAborted);
        if (observed is null) return Finish("unconfirmed", Results.Json(new { error = "unconfirmed" }, statusCode: 503));
        var actual = observed.Value.GetProperty("configuration").Deserialize<ListenerConfig>(ListenerContract.Options)!;
        if (actual.Revision != target.Revision || !actual.Listeners.SequenceEqual(target.Listeners))
            return Finish("unconfirmed", Results.Json(new { error = "unconfirmed" }, statusCode: 503));
        return Finish(retry && sameTarget ? "replayed" : "configuration_observed", Results.Json(observed.Value));
    }
}

public sealed partial class EngineStatusClient
{
    private async Task<(int Status, byte[]? Body)> ListenerRequest(string organization, string path, HttpMethod method, ListenerConfig? config, Guid? key, CancellationToken cancellation) {
        if (settings.EnginePort is null || organization != settings.Organization || !LabSettings.ValidId(organization) || ExpectedMode != "LAB_ONLY") return (503, null);
        var token = method != HttpMethod.Get ? settings.ControlToken : settings.EngineToken;
        if (token.Length == 0) return (503, null);
        try {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var request = new HttpRequestMessage(method, $"http://127.0.0.1:{settings.EnginePort}{path}?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            if (config is not null) { request.Content = new StringContent(JsonSerializer.Serialize(config, ListenerContract.Options), Encoding.UTF8, "application/json"); request.Headers.Add("Idempotency-Key", key!.Value.ToString("D")); }
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode == HttpStatusCode.Conflict) return (409, null);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength is > 65536) return (503, null);
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token); using var buffer = new MemoryStream(); var chunk = new byte[4096]; int count;
            while ((count = await stream.ReadAsync(chunk, deadline.Token)) != 0) { if (buffer.Length + count > 65536) return (503, null); buffer.Write(chunk, 0, count); }
            return (200, buffer.ToArray());
        } catch (Exception e) when (e is HttpRequestException or IOException or OperationCanceledException) { return (503, null); }
    }
    public async Task<JsonElement?> ReadListeners(string organization, CancellationToken cancellation) {
        var result = await ListenerRequest(organization, "/internal/v1/listeners", HttpMethod.Get, null, null, cancellation);
        return result.Body is null ? null : ListenerContract.ParseStatus(result.Body, organization);
    }
    public async Task<int> PutListenerConfig(string organization, ListenerConfig config, Guid key, CancellationToken cancellation) =>
        (await ListenerRequest(organization, "/internal/v1/listeners", HttpMethod.Put, config, key, cancellation)).Status;
}
