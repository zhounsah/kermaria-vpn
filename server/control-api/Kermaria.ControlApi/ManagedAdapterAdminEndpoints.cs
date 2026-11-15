using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.ManagedAdapters;
using Microsoft.AspNetCore.Http.Features;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal static class ManagedAdapterAdminEndpoints
{
    private const string RootPath = "/api/v1/managed-adapters";
    private const string BasePath = RootPath + "/{client}";

    private sealed record PasswordRequest(string Password);
    private sealed record EnrollmentRequest(Guid CertificateRequestId, DateTimeOffset ExpiresAt);
    private sealed record RotationRequest(Guid EnrollmentId, Guid CertificateRequestId, string ExpectedCurrentPin,
        string CertificateDerBase64, DateTimeOffset ExpiresAt);
    private static readonly JsonSerializerOptions EnrollmentJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false
    };

    private static readonly JsonSerializerOptions OutputJson = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false) }
    };

    internal static void Map(WebApplication app, ManagedAdapterEndpoint authority, LabState audit, TimeProvider clock,
        MachineEndpointSettings? machineSettings = null,
        Func<X509Certificate2, CancellationToken, Task<bool>>? validateRotationCertificate = null)
    {
        app.MapGet(BasePath + "/enrollment-file", (HttpContext context, string client) =>
            ExecuteAsync(context, client, "managed.adapter.enrollment", audit, actor =>
            {
                if (machineSettings is not { Mode: "LAB_ONLY" } settings ||
                    (settings.ServerDnsName is not null ? !MachineEndpointSettings.ValidServerDnsName(settings.ServerDnsName) :
                        !System.Net.IPAddress.TryParse(settings.Addresses, out _)))
                    return Task.FromResult<IResult>(Results.StatusCode(503));
                var binding = authority.ExportBinding(actor.Organization, client, clock.GetUtcNow());
                var endpoint = new UriBuilder("wss", settings.ServerDnsName ?? System.Net.IPAddress.Parse(settings.Addresses).ToString(), settings.Port, ManagementChannel.Path).Uri.AbsoluteUri;
                var bundle = new ManagedEnrollmentBundle("kermaria-managed-enrollment-v1", "LAB_ONLY", binding.Enrollment.Scope,
                    endpoint, settings.ServerCertificateSha256, binding.CertificateSha256,
                    binding.ExpiresAt < clock.GetUtcNow().AddHours(24) ? binding.ExpiresAt : clock.GetUtcNow().AddHours(24));
                bundle.Validate(clock.GetUtcNow());
                return Task.FromResult<IResult>(Results.Json(bundle, OutputJson));
            }));
        Func<HttpContext, Task<IResult>> list = context =>
            ExecuteAsync(context, null, "managed.adapter.observe", audit, actor =>
                Task.FromResult<IResult>(Results.Json(new
                {
                    organization = actor.Organization,
                    devices = authority.List(actor.Organization, clock.GetUtcNow())
                }, OutputJson)));
        app.MapGet(RootPath, list);

        app.MapGet(BasePath, (HttpContext context, string client) =>
            ExecuteAsync(context, client, "managed.adapter.observe", audit, actor =>
            {
                var snapshot = authority.WithEnrollment(actor.Organization, client, clock.GetUtcNow(),
                    (journal, _) => journal.Read());
                JsonElement? configurationDocument = null;
                if (snapshot.Desired is { } desired)
                {
                    using var document = JsonDocument.Parse(ManagedJson.WriteConfiguration(desired, snapshot.Scope));
                    configurationDocument = document.RootElement.Clone();
                }
                return Task.FromResult<IResult>(Results.Json(new
                {
                    online = authority.IsOnline(actor.Organization, client),
                    snapshot,
                    configurationDocument
                }, OutputJson));
            }));

        app.MapPut(RootPath + "/override-password/{revision:long}", (HttpContext context, long revision) =>
            ExecuteAsync(context, null, "managed.adapter.override", audit, async actor =>
            {
                if (!context.Request.IsHttps)
                    throw new UnauthorizedAccessException("HTTPS requis pour le mot de passe de dérogation.");
                var request = JsonSerializer.Deserialize<PasswordRequest>(await ReadBodyAsync(context, 1024), EnrollmentJson)
                    ?? throw new InvalidDataException("Mot de passe de dérogation absent.");
                bool created = authority.StoreOverridePassword(actor.Organization, revision, request.Password);
                return Results.Json(new { revision, state = created ? "stored" : "replay" });
            }));

        app.MapPost(BasePath + "/override-recovery/{revision:long}", (HttpContext context, string client, long revision) =>
            ExecuteAsync(context, client, "managed.adapter.override", audit, actor =>
            {
                if (!context.Request.IsHttps)
                    throw new UnauthorizedAccessException("HTTPS requis pour le code de secours.");
                string code = authority.IssueOverrideRecovery(actor.Organization, client, revision, clock.GetUtcNow());
                return Task.FromResult<IResult>(Results.Json(new { revision, code }, statusCode: 201));
            }));

        app.MapPut(BasePath + "/enrollment/{enrollmentId:guid}", (HttpContext context, string client, Guid enrollmentId) =>
            ExecuteAsync(context, client, "managed.adapter.enrollment", audit, async actor =>
            {
                byte[] document = await ReadBodyAsync(context, 2048);
                var request = JsonSerializer.Deserialize<EnrollmentRequest>(document, EnrollmentJson)
                    ?? throw new InvalidDataException("Demande d’enrôlement absente.");
                var now = clock.GetUtcNow();
                var result = audit.UpdateEnrollments.WithApproved(actor.Organization, entries =>
                {
                    var source = entries.SingleOrDefault(entry => entry.RequestId == request.CertificateRequestId &&
                        entry.ClientId == client && entry.State == "approved" && entry.NotAfter >= request.ExpiresAt);
                    if (source?.CertificateSha256 is not { } pin || request.ExpiresAt <= now)
                        throw new UnauthorizedAccessException("Identité machine approuvée manquante ou expirée.");
                    return authority.Enroll(actor.Organization, client, enrollmentId, pin, request.ExpiresAt, now);
                });
                return Results.Ok(result.Enrollment);
            }));

        // LAB_ONLY: callback must perform the pinned-chain AND fresh-CRL checks of MachineEndpoint.
        // Body: enrollment_id, certificate_request_id, expected_current_pin, certificate_der_base64, expires_at.
        app.MapPut(BasePath + "/certificate", (HttpContext context, string client) =>
            ExecuteAsync(context, client, "managed.adapter.enrollment", audit, async actor =>
            {
                if (actor.Role != "admin") throw new UnauthorizedAccessException("Rôle administrateur requis.");
                if (machineSettings is not { Mode: "LAB_ONLY", AdcsEnrollment: not null } || validateRotationCertificate is null)
                    return Results.StatusCode(503);
                var request = JsonSerializer.Deserialize<RotationRequest>(await ReadBodyAsync(context, 16384), EnrollmentJson)
                    ?? throw new InvalidDataException("Demande de rotation absente.");
                byte[] der;
                try { der = Convert.FromBase64String(request.CertificateDerBase64); }
                catch (Exception e) when (e is FormatException or ArgumentNullException) { throw new InvalidDataException("Certificat invalide.", e); }
                if (der.Length is < 128 or > 8192) throw new InvalidDataException("Taille de certificat invalide.");
                using var certificate = X509CertificateLoader.LoadCertificate(der);
                var now = clock.GetUtcNow();
                var policy = machineSettings.AdcsEnrollment.CreatePolicy();
                var pin = Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));
                if (certificate.NotBefore.ToUniversalTime() > now.UtcDateTime || certificate.NotAfter.ToUniversalTime() <= now.UtcDateTime ||
                    request.ExpiresAt <= now || request.ExpiresAt > new DateTimeOffset(certificate.NotAfter.ToUniversalTime()) ||
                    !policy.ValidateCertificate(certificate, client))
                    throw new UnauthorizedAccessException("Identité ou durée du certificat invalide.");
                if (!await validateRotationCertificate(certificate, context.RequestAborted))
                    throw new UnauthorizedAccessException("Chaîne ou révocation non validée.");
                var result = audit.UpdateEnrollments.WithApproved(actor.Organization, entries =>
                {
                    var source = entries.SingleOrDefault(entry => entry.RequestId == request.CertificateRequestId &&
                        entry.ClientId == client && entry.State == "approved" && entry.NotAfter >= request.ExpiresAt);
                    if (source is null || UpdateMachineIdentity.Resolve(certificate, entries, clock.GetUtcNow(), policy) != client)
                        throw new UnauthorizedAccessException("Approbation courante de l'identité absente.");
                    if (!audit.Audit(actor, "managed.adapter.certificate.intent", client,
                        $"{request.EnrollmentId:D}:{request.ExpectedCurrentPin}:{pin}", Correlation(context)))
                        throw new IOException("Audit de rotation indisponible.");
                    return authority.RotateCertificate(actor.Organization, client, request.EnrollmentId,
                        request.ExpectedCurrentPin, pin, request.ExpiresAt, clock.GetUtcNow());
                });
                return Results.Json(new { enrollment = result.Enrollment, certificate_sha256 = result.CertificateSha256,
                    expires_at = result.ExpiresAt }, OutputJson);
            }));

        app.MapDelete(BasePath + "/enrollment/{enrollmentId:guid}", (HttpContext context, string client, Guid enrollmentId) =>
            ExecuteAsync(context, client, "managed.adapter.enrollment", audit, actor =>
                Task.FromResult<IResult>(Results.Ok(authority.Revoke(actor.Organization, client, enrollmentId)))));

        app.MapPut(BasePath + "/configuration", (HttpContext context, string client) =>
            ExecuteAsync(context, client, "managed.adapter.configuration", audit, async actor =>
            {
                byte[] document = await ReadBodyAsync(context, ManagedJson.MaxDocumentBytes);
                var result = authority.WithEnrollment(actor.Organization, client, clock.GetUtcNow(), (journal, scope) =>
                {
                    var configuration = ManagedJson.ReadConfiguration(document, scope);
                    var current = journal.Read();
                    if (current.Operations.Any(entry => entry.Result.Status == OperationStatus.Pending) &&
                        configuration.Revision != current.Desired?.Revision)
                        throw new InvalidOperationException("Attendre le résultat de l’ordre en attente.");
                    return journal.AcceptConfiguration(configuration);
                });
                return Results.Json(new { state = "requested", duplicate = result == RevisionDecision.Duplicate }, statusCode: 202);
            }));

        app.MapPost(BasePath + "/operations", (HttpContext context, string client) =>
            ExecuteAsync(context, client, "managed.adapter.operation", audit, async actor =>
            {
                byte[] document = await ReadBodyAsync(context, 8192);
                var operation = ManagedJson.ReadOperation(document);
                var key = context.Request.Headers["Idempotency-Key"];
                if (key.Count != 1 || !Guid.TryParseExact(key[0], "D", out var id) || id != operation.Id)
                    throw new InvalidDataException("Clé d’idempotence de l’ordre invalide.");
                if (!audit.Audit(actor, "managed.adapter.operation.intent", operation.Id.ToString("D"), "requested", Correlation(context)))
                    throw new IOException("Audit indisponible.");
                var result = authority.WithEnrollment(actor.Organization, client, clock.GetUtcNow(),
                    (journal, _) => journal.Begin(operation, clock.GetUtcNow()));
                return Results.Json(result.Result, OutputJson, statusCode: result.MayStart ? 202 : 200);
            }));
    }

    private static async Task<IResult> ExecuteAsync(HttpContext context, string? client, string action, LabState audit,
        Func<Principal, Task<IResult>> operation)
    {
        var actor = (Principal)context.Items["principal"]!;
        if (!LabAuthorization.Allows(actor, action))
            return Finish(context, actor, "", action, audit, "denied", Results.StatusCode(403));
        if (client is not null && !LabSettings.ValidId(client))
            return Finish(context, actor, "", action, audit, "invalid", Results.BadRequest());
        client ??= "";
        if (!audit.Audit(actor, action, client, "attempt", Correlation(context)))
            return Results.StatusCode(503);
        try
        {
            return Finish(context, actor, client, action, audit, "accepted", await operation(actor));
        }
        catch (UnauthorizedAccessException)
        {
            return Finish(context, actor, client, action, audit, "denied", Results.StatusCode(403));
        }
        catch (Exception error) when (error is JsonException or BadHttpRequestException)
        {
            return Finish(context, actor, client, action, audit, "invalid", Results.BadRequest());
        }
        catch (Exception error) when (error is InvalidDataException or InvalidOperationException)
        {
            return Finish(context, actor, client, action, audit, "refused", Results.Conflict());
        }
        catch (Exception error) when (error is IOException or System.Security.Cryptography.CryptographicException or System.Security.SecurityException)
        {
            return Finish(context, actor, client, action, audit, "unavailable", Results.StatusCode(503));
        }
    }

    private static IResult Finish(HttpContext context, Principal actor, string client, string action, LabState audit,
        string outcome, IResult response) =>
        audit.Audit(actor, action, client, outcome, Correlation(context)) ? response : Results.StatusCode(503);

    private static string Correlation(HttpContext context) => (string)context.Items["correlation"]!;

    private static async Task<byte[]> ReadBodyAsync(HttpContext context, int maximum)
    {
        if (!context.Request.HasJsonContentType() || context.Request.ContentLength > maximum)
            throw new BadHttpRequestException("Corps JSON administré invalide.");
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
            limit.MaxRequestBodySize = maximum;
        using var content = new MemoryStream();
        var buffer = new byte[4096];
        int count;
        while ((count = await context.Request.Body.ReadAsync(buffer, context.RequestAborted)) != 0)
        {
            if (content.Length + count > maximum)
                throw new BadHttpRequestException("Corps JSON administré trop volumineux.");
            content.Write(buffer, 0, count);
        }
        return content.ToArray();
    }
}
