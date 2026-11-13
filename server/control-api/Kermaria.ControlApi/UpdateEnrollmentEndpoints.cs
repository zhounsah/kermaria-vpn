using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography.X509Certificates;

public sealed record UpdateEnrollmentRequest(string ClientId, Guid RequestId, string CsrDerBase64);
public sealed record UpdateEnrollmentApproval(string CertificateDerBase64);

public static class UpdateEnrollmentEndpoints
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, MaxDepth = 8
    };

    public static void Map(WebApplication app, LabState audit, TimeProvider clock, Func<X509Certificate2, CancellationToken, Task>? verifyFreshCrl = null)
    {
        app.MapGet("/api/v1/updates/enrollments/audit", (HttpContext c) =>
        {
            var actor = (Principal)c.Items["principal"]!;
            if (!LabAuthorization.Allows(actor, "observe")) return Results.StatusCode(403);
            try { return Results.Ok(new { mode = (string)c.Items["deploymentScope"]!, organization = actor.Organization,
                events = audit.UpdateEnrollments.ReadAudit(actor.Organization) }); }
            catch (IOException) { return Results.StatusCode(503); }
        });

        app.MapGet("/api/v1/updates/enrollments", (HttpContext c) =>
        {
            var actor = (Principal)c.Items["principal"]!;
            if (!LabAuthorization.Allows(actor, "observe")) return Results.StatusCode(403);
            try
            {
                var entries = audit.UpdateEnrollments.Read(actor.Organization).Select(e => new {
                    e.ClientId, e.RequestId, status = e.State == "requested" ? "pending" : e.State,
                    e.CertificateSha256, e.NotAfter, e.UpdatedAt
                }).ToArray();
                return Results.Ok(new { mode = (string)c.Items["deploymentScope"]!, organization = actor.Organization, enrollments = entries });
            }
            catch (IOException) { return Results.StatusCode(503); }
        });

        app.MapPost("/api/v1/updates/enrollments/requests", async (HttpContext c) =>
        {
            const string action = "update.enrollment.request";
            var (actor, key, reasonHash, failure) = Begin(c, audit, action);
            if (failure is not null) return failure;
            try
            {
                var input = await Read<UpdateEnrollmentRequest>(c);
                var csr = Convert.FromBase64String(input.CsrDerBase64);
                var result = audit.UpdateEnrollments.Request(actor!, key, reasonHash!, input.ClientId, input.RequestId, csr, clock.GetUtcNow());
                return Finish(c, audit, actor!, action, result.Created ? "requested" : "replay", Results.Json(new { mode = (string)c.Items["deploymentScope"]!, result.Entry.ClientId, result.Entry.RequestId, status = "pending" }, statusCode: result.Created ? 201 : 200));
            }
            catch (Exception e) when (e is JsonException or FormatException or BadHttpRequestException or CryptographicException or ArgumentException) { return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest()); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, action, "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
        });

        app.MapPost("/api/v1/updates/enrollments/{requestId}/approve", async (HttpContext c, string requestId) =>
        {
            const string action = "update.enrollment.approve";
            var (actor, key, reasonHash, failure) = Begin(c, audit, action);
            if (failure is not null) return failure;
            try
            {
                if (!Guid.TryParseExact(requestId, "D", out var id)) return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest());
                var input = await Read<UpdateEnrollmentApproval>(c);
                var certificateBytes = Convert.FromBase64String(input.CertificateDerBase64);
                if ((string)c.Items["deploymentScope"]! == "PREPRODUCTION_CANDIDATE" || verifyFreshCrl is not null) {
                    using var candidate = X509CertificateLoader.LoadCertificate(certificateBytes);
                    try { await FreshCrlConsumer.VerifyEnrollmentAsync((string)c.Items["deploymentScope"]!, candidate, verifyFreshCrl, c.RequestAborted); }
                    catch (OperationCanceledException) when (c.RequestAborted.IsCancellationRequested) { throw; }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or CryptographicException or HttpRequestException or OperationCanceledException or System.Security.SecurityException or ArgumentException or FormatException or PlatformNotSupportedException or JsonException)
                    { return Finish(c, audit, actor!, action, "fresh_crl_unavailable", Results.StatusCode(503)); }
                }
                var result = audit.UpdateEnrollments.Approve(actor!, key, reasonHash!, id, certificateBytes, clock.GetUtcNow());
                return Finish(c, audit, actor!, action, result.Created ? "approved" : "replay", Results.Json(new { mode = (string)c.Items["deploymentScope"]!, result.Entry.ClientId, result.Entry.RequestId, status = "approved" }, statusCode: result.Created ? 201 : 200));
            }
            catch (Exception e) when (e is JsonException or FormatException or BadHttpRequestException or CryptographicException or ArgumentException) { return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest()); }
            catch (UpdateEnrollmentAuthorityUnavailableException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, action, "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
        });

        app.MapPost("/api/v1/updates/enrollments/{requestId}/revoke", async (HttpContext c, string requestId) =>
        {
            const string action = "update.enrollment.revoke";
            var (actor, key, reasonHash, failure) = Begin(c, audit, action);
            if (failure is not null) return failure;
            try
            {
                if (!Guid.TryParseExact(requestId, "D", out var id)) return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest());
                var document = await Read<JsonElement>(c);
                if (document.ValueKind != JsonValueKind.Object || document.EnumerateObject().Any()) return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest());
                var result = audit.UpdateEnrollments.Revoke(actor!, key, reasonHash!, id, clock.GetUtcNow());
                return Finish(c, audit, actor!, action, result.Created ? "revoked" : "replay", Results.Json(new { mode = (string)c.Items["deploymentScope"]!, result.Entry.ClientId, result.Entry.RequestId, status = "revoked" }, statusCode: result.Created ? 201 : 200));
            }
            catch (Exception e) when (e is JsonException or BadHttpRequestException or ArgumentException) { return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest()); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, action, "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
        });
    }

    private static (Principal?, Guid, string?, IResult?) Begin(HttpContext c, LabState audit, string action)
    {
        var actor = (Principal)c.Items["principal"]!;
        if (actor.Role != "admin") return (actor, default, null, Finish(c, audit, actor, action, "forbidden", Results.StatusCode(403)));
        var reason = c.Request.Headers["X-Action-Reason"].ToString();
        if (c.Request.Headers["Idempotency-Key"].Count != 1 || !Guid.TryParseExact(c.Request.Headers["Idempotency-Key"], "D", out var key) || key == Guid.Empty ||
            c.Request.Headers["X-Action-Reason"].Count != 1 || reason != reason.Trim() || reason.Length is < 3 or > 200 || reason.Any(char.IsControl))
            return (actor, default, null, Finish(c, audit, actor, action, "invalid_request", Results.BadRequest()));
        if (!audit.Audit(actor, action, "", "intent", (string)c.Items["correlation"]!)) return (actor, default, null, Results.StatusCode(503));
        return (actor, key, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(reason))), null);
    }

    private static IResult Finish(HttpContext c, LabState audit, Principal actor, string action, string outcome, IResult response) =>
        audit.Audit(actor, action, "", outcome, (string)c.Items["correlation"]!) ? response : Results.StatusCode(503);

    private static async Task<T> Read<T>(HttpContext c)
    {
        if (!c.Request.HasJsonContentType() || c.Request.ContentLength > 16384) throw new BadHttpRequestException("Corps invalide.");
        using var output = new MemoryStream();
        var buffer = new byte[4096]; int count;
        while ((count = await c.Request.Body.ReadAsync(buffer, c.RequestAborted)) != 0)
        { if (output.Length + count > 16384) throw new BadHttpRequestException("Corps trop grand."); output.Write(buffer, 0, count); }
        using var doc = JsonDocument.Parse(output.ToArray());
        UpdateStore.NoDuplicates(doc.RootElement);
        return doc.Deserialize<T>(Json) ?? throw new JsonException("Corps vide.");
    }
}
