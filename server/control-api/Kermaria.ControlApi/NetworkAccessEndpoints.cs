using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

public static class NetworkAccessEndpoints
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 16 };
    public static NetworkAccessStore? Map(WebApplication app, LabState audit, string organization, TimeProvider clock, string? configuredRoot = null)
    {
        NetworkAccessStore? store = null;
        var root = configuredRoot ?? app.Configuration["NetworkAccess:RootPath"];
        if (!string.IsNullOrWhiteSpace(root)) {
            try { store = new NetworkAccessStore(root, organization); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.SecurityException or ArgumentException or PlatformNotSupportedException or JsonException) { }
        }
        if (store is not null) app.Lifetime.ApplicationStopped.Register(store.Dispose);
        app.MapGet("/api/v1/network-access/configuration", (HttpContext c) => {
            var actor = (Principal)c.Items["principal"]!;
            if (!LabAuthorization.Allows(actor, "observe")) return Results.StatusCode(403);
            if (store is null) return Results.Json(new { status = "unavailable_unconfigured" }, statusCode: 503);
            try { var configuration = store.Read(); c.Response.Headers.ETag = $"\"{configuration.Revision}\""; return Results.Ok(new { configuration.Revision, configuration.Networks, configuration.Profiles, configuration.Assignments, status = configuration.Revision == 0 ? "unavailable_unconfigured" : "configured_not_applied" }); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.SecurityException) { return Results.StatusCode(503); }
        });
        app.MapGet("/api/v1/network-access/effective", (HttpContext c) => {
            var actor = (Principal)c.Items["principal"]!;
            if (actor.Role != "admin") return Results.StatusCode(403);
            if (store is null) return Results.StatusCode(503);
            if (c.Request.Query["clientId"].Count != 1 || !LabSettings.ValidId(c.Request.Query["clientId"].ToString())) return Results.BadRequest();
            try { return Results.Ok(store.Preview(c.Request.Query["clientId"].ToString())); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.SecurityException) { return Results.StatusCode(503); }
        });
        app.MapPut("/api/v1/network-access/configuration", async (HttpContext c) => {
            const string action = "network-access.configuration.put";
            var actor = (Principal)c.Items["principal"]!;
            IResult Finish(string outcome, IResult result) => audit.Audit(actor, action, "", outcome, (string)c.Items["correlation"]!) ? result : Results.StatusCode(503);
            if (actor.Role != "admin") return Finish("forbidden", Results.StatusCode(403));
            var reason = c.Request.Headers["X-Action-Reason"].ToString();
            if (c.Request.Headers["Idempotency-Key"].Count != 1 || !Guid.TryParseExact(c.Request.Headers["Idempotency-Key"], "D", out var key) || key == Guid.Empty || c.Request.Headers["X-Action-Reason"].Count != 1 || reason != reason.Trim() || reason.Length is < 3 or > 200 || reason.Any(char.IsControl)) return Finish("invalid_request", Results.BadRequest());
            if (!audit.Audit(actor, action, "", "intent", (string)c.Items["correlation"]!)) return Results.StatusCode(503);
            if (store is null) return Finish("unavailable", Results.StatusCode(503));
            try {
                if (!c.Request.HasJsonContentType() || c.Request.ContentLength > 1024 * 1024) return Finish("invalid_request", Results.BadRequest());
                using var output = new MemoryStream(); var buffer = new byte[8192]; int count;
                while ((count = await c.Request.Body.ReadAsync(buffer, c.RequestAborted)) != 0) { if (output.Length + count > 1024 * 1024) return Finish("invalid_request", Results.BadRequest()); output.Write(buffer, 0, count); }
                using var doc = JsonDocument.Parse(output.ToArray()); UpdateStore.NoDuplicates(doc.RootElement);
                var input = doc.Deserialize<NetworkAccessConfiguration>(Json) ?? throw new JsonException();
                if (c.Request.Headers.IfMatch.Count > 0 && (c.Request.Headers.IfMatch.Count != 1 || c.Request.Headers.IfMatch.ToString() != $"\"{input.Revision}\"")) return Finish("revision_conflict", Results.Conflict());
                var result = store.Put(actor, key, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(reason))), input, clock.GetUtcNow());
                c.Response.Headers.ETag = $"\"{result.Configuration.Revision}\"";
                return Finish(result.Created ? "stored" : "replay", Results.Ok(result.Configuration));
            } catch (Exception e) when (e is JsonException or BadHttpRequestException or ArgumentException) { return Finish("invalid_request", Results.BadRequest()); }
            catch (InvalidDataException) { return Finish("conflict", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or System.Security.SecurityException) { return Finish("unavailable", Results.StatusCode(503)); }
        });
        return store;
    }
}
