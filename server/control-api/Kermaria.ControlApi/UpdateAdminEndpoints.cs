using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http.Features;

public sealed record UpdateRolloutRequest(long CatalogRevision, string Version, string[] Clients,
    DateTimeOffset NotBefore, int BatchSize, int IntervalMinutes);
public sealed record UpdateApprovalRequest(long CatalogRevision);
public sealed record UpdateOrderCloseRequest(string ClientId, string RecoveryEvidenceSha256);
public sealed record UpdateGroupRolloutRequest(long CatalogRevision, string Version, string GroupId, long GroupRevision,
    DateTimeOffset NotBefore, int BatchSize, int IntervalMinutes);

// The existing middleware authenticates and enforces browser CSRF before these handlers.
public static class UpdateAdminEndpoints
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true, MaxDepth = 16
    };

    public static void Map(WebApplication app, UpdateStore? store, LabState audit, TimeProvider clock, UpdateMachineJournal? journal = null, MachineInventoryStore? inventory = null)
    {
        app.MapGet("/api/v1/updates/renewal-mandates", (HttpContext c) => {
            var actor = (Principal)c.Items["principal"]!;
            if (!LabAuthorization.Allows(actor, "observe")) return Results.StatusCode(403);
            if (store is null) return Results.StatusCode(503);
            try { return Results.Ok(store.ReadRenewalStatus(actor.Organization, clock.GetUtcNow())); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { return Results.StatusCode(503); }
        });
        app.MapPost("/api/v1/updates/renewal-mandates", async (HttpContext c) => {
            const string action = "update.renewal-mandate.approve";
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, action);
            if (failure is not null) return failure;
            try {
                var mandate = await ReadJson<UpdateRenewalMandate>(c, 128 * 1024);
                var created = store!.ApproveRenewalMandate(actor!, key, mandate, clock.GetUtcNow(), reasonHash!);
                return Finish(c, audit, actor!, action, created ? "approved" : "replay", Results.Json(new { mandate.MandateId, status = "approved", mandate.ExpiresAt }, statusCode: created ? 201 : 200));
            } catch (Exception e) when (e is JsonException or BadHttpRequestException or ArgumentException) { return Finish(c, audit, actor!, action, "invalid", Results.BadRequest()); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, action, "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
        });
        app.MapPost("/api/v1/updates/renewal-mandates/{mandateId}/revoke", (HttpContext c, string mandateId) => {
            const string action = "update.renewal-mandate.revoke";
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, action);
            if (failure is not null) return failure;
            if (!Guid.TryParseExact(mandateId, "D", out var id) || id == Guid.Empty) return Finish(c, audit, actor!, action, "invalid", Results.BadRequest());
            try {
                var created = store!.RevokeRenewalMandate(actor!, key, id, clock.GetUtcNow(), reasonHash!);
                return Finish(c, audit, actor!, action, created ? "revoked" : "replay", Results.Json(new { mandateId = id, status = "revoked" }));
            } catch (InvalidDataException) { return Finish(c, audit, actor!, action, "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
        });
        app.MapPost("/api/v1/updates/group-rollouts/{rolloutId}/close", (HttpContext c, string rolloutId) => {
            const string action = "update.group-rollout.close";
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, action);
            if (failure is not null) return failure;
            if (!Guid.TryParseExact(rolloutId, "D", out var id) || id == Guid.Empty)
                return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest());
            try {
                var created = store!.CloseGroupRollout(actor!, key, id, clock.GetUtcNow(), reasonHash);
                return Finish(c, audit, actor!, action, created ? "closed" : "replay", Results.Json(new { rolloutId = id, status = "closed" }, statusCode: created ? 201 : 200));
            } catch (InvalidDataException) { return Finish(c, audit, actor!, action, "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
        });
        app.MapGet("/api/v1/updates/groups", (HttpContext c) => {
            var actor = (Principal)c.Items["principal"]!;
            if (!LabAuthorization.Allows(actor, "observe")) return Results.StatusCode(403);
            if (store is null) return Results.StatusCode(503);
            try { return Results.Ok(store.ReadGroupPolicy(actor.Organization, clock.GetUtcNow())); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or CryptographicException) { return Results.StatusCode(503); }
        });
        app.MapPost("/api/v1/updates/group-policy", async (HttpContext c) => {
            const string action = "update.group-policy.store";
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, action);
            if (failure is not null) return failure;
            try {
                if (!c.Request.HasJsonContentType()) return Finish(c, audit, actor!, action, "invalid_content_type", Results.StatusCode(415));
                var envelope = await ReadJson<SignedUpdateCatalog>(c, 256 * 1024);
                var created = store!.StoreGroupPolicy(actor!, key, envelope, clock.GetUtcNow(), reasonHash);
                return Finish(c, audit, actor!, action, created ? "stored" : "replay", Results.Json(new { mode = (string)c.Items["deploymentScope"]!, organization = actor!.Organization, status = "stored" }, statusCode: created ? 201 : 200));
            } catch (Exception e) when (e is JsonException or BadHttpRequestException or FormatException or ArgumentException) { return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest()); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, action, "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
        });
        app.MapPost("/api/v1/updates/group-rollouts", async (HttpContext c) => {
            const string action = "update.group-rollout.store";
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, action);
            if (failure is not null) return failure;
            try {
                if (!c.Request.HasJsonContentType()) return Finish(c, audit, actor!, action, "invalid_content_type", Results.StatusCode(415));
                var input = await ReadJson<UpdateGroupRolloutRequest>(c, 8192);
                if (input.CatalogRevision <= 0 || input.GroupRevision <= 0 || !LabSettings.ValidId(input.GroupId ?? "")) return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest());
                var created = store!.StoreAuthorizedGroupRollout(actor!, key, input.Version, input.GroupId!, input.GroupRevision, input.NotBefore, input.BatchSize, input.IntervalMinutes, audit, clock, input.CatalogRevision, reasonHash, journal);
                return Finish(c, audit, actor!, action, created ? "planned" : "replay", Results.Json(new { rolloutId = key, catalogRevision = input.CatalogRevision, groupId = input.GroupId, groupRevision = input.GroupRevision, status = "planned" }, statusCode: created ? 201 : 200));
            } catch (Exception e) when (e is JsonException or BadHttpRequestException or ArgumentException) { return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest()); }
            catch (PublicationPolicyUnavailableException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, action, "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
        });
        app.MapGet("/api/v1/updates/status", (HttpContext c) =>
        {
            var actor = (Principal)c.Items["principal"]!;
            if (store is null) return Results.StatusCode(503);
            if (!LabAuthorization.Allows(actor, "observe")) return Results.StatusCode(403);
            try { return Results.Ok(store.Status(actor.Organization, clock.GetUtcNow(),
                UpdateStatusObservations.Results(journal, actor.Organization), UpdateStatusObservations.Inventory(inventory, actor.Organization))); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { return Results.StatusCode(503); }
        });

        app.MapGet("/api/v1/updates/inventory", (HttpContext c) =>
        {
            var actor = (Principal)c.Items["principal"]!;
            if (!LabAuthorization.Allows(actor, "observe")) return Results.StatusCode(403);
            if (inventory is null) return Results.StatusCode(503);
            try {
                var rows = inventory.Read(actor.Organization).Select(e => new {
                    clientId = e.ClientId, productVersion = e.Report.ProductVersion, productCode = e.Report.ProductCode,
                    receivedAt = e.ReceivedAt, source = "machine_report"
                }).ToArray();
                return Results.Ok(new { mode = (string)c.Items["deploymentScope"]!, organization = actor.Organization, reports = rows });
            } catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { return Results.StatusCode(503); }
        });

        app.MapPost("/api/v1/updates/orders/{deploymentId}/close", async (HttpContext c, string deploymentId) =>
        {
            const string action = "update.order.close";
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, action);
            if (failure is not null) return failure;
            try {
                if (journal is null) return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503));
                if (!c.Request.HasJsonContentType()) return Finish(c, audit, actor!, action, "invalid_content_type", Results.StatusCode(415));
                if (!Guid.TryParseExact(deploymentId, "D", out var id) || id == Guid.Empty || deploymentId != id.ToString("D"))
                    return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest());
                var input = await ReadJson<UpdateOrderCloseRequest>(c, 8192);
                if (!LabSettings.ValidId(input.ClientId ?? "") || input.RecoveryEvidenceSha256 is not { Length: 64 } ||
                    !input.RecoveryEvidenceSha256.All(ch => ch is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F'))
                    return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest());
                var created = store!.CloseOrder(journal, actor!, key, id, input.ClientId!, input.RecoveryEvidenceSha256.ToUpperInvariant(), reasonHash!, clock.GetUtcNow());
                return Finish(c, audit, actor!, action, created ? "closed" : "replay", Results.Json(new {
                    deploymentId, clientId = input.ClientId, status = "manual_review_closed", installation = "not_asserted"
                }, statusCode: created ? 201 : 200));
            } catch (Exception e) when (e is JsonException or BadHttpRequestException or ArgumentException) { return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest()); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, action, "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
        });

        app.MapGet("/api/v1/updates/orders/closures", (HttpContext c) =>
        {
            var actor = (Principal)c.Items["principal"]!;
            if (!LabAuthorization.Allows(actor, "observe")) return Results.StatusCode(403);
            if (journal is null) return Results.StatusCode(503);
            try {
                var rows = journal.Read(actor.Organization).Where(e => e.Kind == "closed").Select(e => new {
                    deploymentId = e.Binding.DeploymentId, clientId = e.Binding.ClientId, version = e.Binding.Version,
                    status = "manual_review_closed", at = e.At, actor = e.Closure!.Actor,
                    recoveryEvidenceSha256 = e.Closure.RecoveryEvidenceSha256, reasonHash = e.Closure.ReasonHash
                }).ToArray();
                return Results.Ok(new { organization = actor.Organization, closures = rows });
            } catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { return Results.StatusCode(503); }
        });

        app.MapGet("/api/v1/updates/results", (HttpContext c) =>
        {
            var actor = (Principal)c.Items["principal"]!;
            if (!LabAuthorization.Allows(actor, "observe")) return Results.StatusCode(403);
            if (journal is null) return Results.StatusCode(503);
            try {
                var rows = journal.Read(actor.Organization).Where(e => e.Kind == "result").Select(e => {
                    var report = UpdateMachineResultContract.Parse(Convert.FromBase64String(e.ResultBase64!), e.EventId!);
                    return new { clientId = e.Binding.ClientId, version = e.Binding.Version, state = report.State, at = e.At };
                }).ToArray();
                return Results.Ok(new { mode = (string)c.Items["deploymentScope"]!, organization = actor.Organization, results = rows });
            } catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or FormatException) { return Results.StatusCode(503); }
        });

        app.MapPost("/api/v1/updates/machine-policy", async (HttpContext c) =>
        {
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, "update.machine-policy.store");
            if (failure is not null) return failure;
            try {
                if (!c.Request.HasJsonContentType()) return Finish(c, audit, actor!, "update.machine-policy.store", "invalid_content_type", Results.StatusCode(415));
                var envelope = await ReadJson<SignedUpdateCatalog>(c, 256 * 1024);
                var created = store!.StoreMachinePolicy(actor!, key, envelope, clock.GetUtcNow(), reasonHash);
                return Finish(c, audit, actor!, "update.machine-policy.store", created ? "stored" : "replay", Results.Json(new { mode = (string)c.Items["deploymentScope"]!, organization = actor!.Organization, status = "stored" }, statusCode: created ? 201 : 200));
            } catch (Exception e) when (e is JsonException or BadHttpRequestException or FormatException or ArgumentException) { return Finish(c, audit, actor!, "update.machine-policy.store", "invalid_request", Results.BadRequest()); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, "update.machine-policy.store", "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return Finish(c, audit, actor!, "update.machine-policy.store", "unavailable", Results.StatusCode(503)); }
        });

        app.MapPost("/api/v1/updates/catalogs", async (HttpContext c) =>
        {
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, "update.catalog.store");
            if (failure is not null) return failure;
            try
            {
                if (!c.Request.HasJsonContentType()) return Finish(c, audit, actor!, "update.catalog.store", "invalid_content_type", Results.StatusCode(415));
                var envelope = await ReadJson<SignedUpdateCatalog>(c, 256 * 1024);
                bool created = store!.StoreCatalog(actor!, key, envelope, clock.GetUtcNow(), reasonHash);
                using var payload = JsonDocument.Parse(Convert.FromBase64String(envelope.Payload));
                var result = new { organization = actor!.Organization, revision = payload.RootElement.GetProperty("revision").GetInt64(), status = "stored" };
                return Finish(c, audit, actor, "update.catalog.store", created ? "stored" : "replay", Results.Json(result, statusCode: created ? 201 : 200));
            }
            catch (Exception e) when (e is JsonException or BadHttpRequestException or FormatException or ArgumentException) { return Finish(c, audit, actor!, "update.catalog.store", "invalid_request", Results.BadRequest()); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, "update.catalog.store", "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return Finish(c, audit, actor!, "update.catalog.store", "unavailable", Results.StatusCode(503)); }
        });

        app.MapPost("/api/v1/updates/packages/{version}", (HttpContext c, string version) =>
        {
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, "update.package.store");
            if (failure is not null) return failure;
            try
            {
                if (!string.Equals(c.Request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
                    return Finish(c, audit, actor!, "update.package.store", "invalid_content_type", Results.StatusCode(415));
                if (c.Request.Query["catalogRevision"].Count != 1 || !long.TryParse(c.Request.Query["catalogRevision"], out var revision) || revision <= 0)
                    return Finish(c, audit, actor!, "update.package.store", "invalid_request", Results.BadRequest());
                var package = store!.PackageForRequest(actor!.Organization, revision, version);
                if (c.Request.ContentLength != package.Size) return Finish(c, audit, actor, "update.package.store", "invalid_size", Results.BadRequest());
                var maxBody = c.Features.Get<IHttpMaxRequestBodySizeFeature>();
                if (maxBody is null || maxBody.IsReadOnly) return Finish(c, audit, actor, "update.package.store", "unavailable", Results.StatusCode(503));
                maxBody.MaxRequestBodySize = package.Size;
                var bodyControl = c.Features.Get<IHttpBodyControlFeature>();
                if (bodyControl is null) return Finish(c, audit, actor, "update.package.store", "unavailable", Results.StatusCode(503));
                bodyControl.AllowSynchronousIO = true;
                bool created = store.StorePackage(actor, key, version, c.Request.Body, clock.GetUtcNow(), revision, reasonHash);
                var result = new { version, catalogRevision = revision, sha256 = package.Sha256, status = "quarantined" };
                return Finish(c, audit, actor, "update.package.store", created ? "stored_quarantined" : "replay", Results.Json(result, statusCode: created ? 201 : 200));
            }
            catch (InvalidDataException) { return Finish(c, audit, actor!, "update.package.store", "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or BadHttpRequestException) { return Finish(c, audit, actor!, "update.package.store", "unavailable", Results.StatusCode(503)); }
        });

        app.MapPost("/api/v1/updates/packages/{version}/approval", async (HttpContext c, string version) =>
        {
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, "update.package.approval");
            if (failure is not null) return failure;
            try
            {
                if (!c.Request.HasJsonContentType()) return Finish(c, audit, actor!, "update.package.approval", "invalid_content_type", Results.StatusCode(415));
                var input = await ReadJson<UpdateApprovalRequest>(c, 8192);
                if (input.CatalogRevision <= 0) return Finish(c, audit, actor!, "update.package.approval", "invalid_request", Results.BadRequest());
                bool created = store!.ApprovePackage(actor!, key, version, input.CatalogRevision, clock.GetUtcNow(), reasonHash);
                var result = new { version, catalogRevision = input.CatalogRevision, status = "approval_recorded_historical", packageStatus = "quarantined" };
                return Finish(c, audit, actor!, "update.package.approval", created ? "recorded" : "replay", Results.Json(result, statusCode: created ? 201 : 200));
            }
            catch (Exception e) when (e is JsonException or BadHttpRequestException or ArgumentException) { return Finish(c, audit, actor!, "update.package.approval", "invalid_request", Results.BadRequest()); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, "update.package.approval", "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or PlatformNotSupportedException) { return Finish(c, audit, actor!, "update.package.approval", "unavailable", Results.StatusCode(503)); }
        });

        app.MapPost("/api/v1/updates/packages/{version}/publish", async (HttpContext c, string version) =>
        {
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, "update.package.publish");
            if (failure is not null) return failure;
            try
            {
                if (!c.Request.HasJsonContentType()) return Finish(c, audit, actor!, "update.package.publish", "invalid_content_type", Results.StatusCode(415));
                var input = await ReadJson<UpdateApprovalRequest>(c, 8192);
                if (input.CatalogRevision <= 0) return Finish(c, audit, actor!, "update.package.publish", "invalid_request", Results.BadRequest());
                bool created = store!.PublishPackage(actor!, key, version, input.CatalogRevision, clock, reasonHash);
                var response = new { version, catalogRevision = input.CatalogRevision, status = "publication_recorded", packageStatus = "publication_recorded", delivery = "not_asserted" };
                return Finish(c, audit, actor!, "update.package.publish", created ? "recorded" : "replay", Results.Json(response, statusCode: created ? 201 : 200));
            }
            catch (Exception e) when (e is JsonException or BadHttpRequestException or ArgumentException) { return Finish(c, audit, actor!, "update.package.publish", "invalid_request", Results.BadRequest()); }
            catch (PackagePublicationUnavailableException) { return Finish(c, audit, actor!, "update.package.publish", "unavailable", Results.StatusCode(503)); }
            catch (PackagePublicationConflictException) { return Finish(c, audit, actor!, "update.package.publish", "conflict", Results.Conflict()); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, "update.package.publish", "unavailable", Results.StatusCode(503)); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or PlatformNotSupportedException) { return Finish(c, audit, actor!, "update.package.publish", "unavailable", Results.StatusCode(503)); }
        });

        app.MapPost("/api/v1/updates/automatic-policy", async (HttpContext c) =>
        {
            const string action = "update.automatic-policy.store";
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, action);
            if (failure is not null) return failure;
            try
            {
                if (!c.Request.HasJsonContentType()) return Finish(c, audit, actor!, action, "invalid_content_type", Results.StatusCode(415));
                var policy = await ReadJson<AutomaticUpdatePolicy>(c, 1024 * 1024);
                var created = store!.StoreAutomaticPolicy(actor!, key, policy, audit, clock, reasonHash);
                return Finish(c, audit, actor!, action, created ? "stored" : "replay", Results.Json(new { mode = (string)c.Items["deploymentScope"]!, status = "stored", policy.Enabled }, statusCode: created ? 201 : 200));
            }
            catch (Exception e) when (e is JsonException or BadHttpRequestException or ArgumentException) { return Finish(c, audit, actor!, action, "invalid_request", Results.BadRequest()); }
            catch (PublicationPolicyUnavailableException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, action, "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or PlatformNotSupportedException) { return Finish(c, audit, actor!, action, "unavailable", Results.StatusCode(503)); }
        });

        app.MapPost("/api/v1/updates/rollouts", async (HttpContext c) =>
        {
            var (actor, key, reasonHash, failure) = Begin(c, store, audit, "update.rollout.store");
            if (failure is not null) return failure;
            try
            {
                if (!c.Request.HasJsonContentType()) return Finish(c, audit, actor!, "update.rollout.store", "invalid_content_type", Results.StatusCode(415));
                var input = await ReadJson<UpdateRolloutRequest>(c, 1024 * 1024);
                if (input.CatalogRevision <= 0) return Finish(c, audit, actor!, "update.rollout.store", "invalid_request", Results.BadRequest());
                var plan = new UpdateRollout(actor!.Organization, input.Version, input.Clients, input.NotBefore, input.BatchSize, input.IntervalMinutes);
                bool created = store!.StoreAuthorizedRollout(actor, key, plan, audit, clock, input.CatalogRevision, reasonHash, journal);
                var result = new { rolloutId = key, catalogRevision = input.CatalogRevision, status = "planned", targetVerification = "unavailable" };
                return Finish(c, audit, actor, "update.rollout.store", created ? "planned" : "replay", Results.Json(result, statusCode: created ? 201 : 200));
            }
            catch (Exception e) when (e is JsonException or BadHttpRequestException or ArgumentException) { return Finish(c, audit, actor!, "update.rollout.store", "invalid_request", Results.BadRequest()); }
            catch (PublicationPolicyUnavailableException) { return Finish(c, audit, actor!, "update.rollout.store", "unavailable", Results.StatusCode(503)); }
            catch (InvalidDataException) { return Finish(c, audit, actor!, "update.rollout.store", "refused", Results.Conflict()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return Finish(c, audit, actor!, "update.rollout.store", "unavailable", Results.StatusCode(503)); }
        });
    }

    private static (Principal? Actor, Guid Key, string? ReasonHash, IResult? Failure) Begin(HttpContext c, UpdateStore? store, LabState audit, string action)
    {
        var actor = (Principal)c.Items["principal"]!;
        if (actor.Role != "admin") return (actor, default, null, Finish(c, audit, actor, action, "forbidden", Results.StatusCode(403)));
        if (store is null) return (actor, default, null, Finish(c, audit, actor, action, "unavailable", Results.StatusCode(503)));
        var reason = c.Request.Headers["X-Action-Reason"].ToString().Trim();
        if (c.Request.Headers["Idempotency-Key"].Count != 1 || !Guid.TryParseExact(c.Request.Headers["Idempotency-Key"], "D", out var key) || key == Guid.Empty ||
            c.Request.Headers["X-Action-Reason"].Count != 1 || reason.Length is < 3 or > 200 || reason.Any(char.IsControl))
            return (actor, default, null, Finish(c, audit, actor, action, "invalid_request", Results.BadRequest()));
        if (!audit.Audit(actor, action, "", "intent", (string)c.Items["correlation"]!)) return (actor, default, null, Results.StatusCode(503));
        return (actor, key, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(reason))), null);
    }
    private static IResult Finish(HttpContext c, LabState audit, Principal actor, string action, string outcome, IResult response) =>
        audit.Audit(actor, action, "", outcome, (string)c.Items["correlation"]!) ? response : Results.StatusCode(503);

    private static async Task<T> ReadJson<T>(HttpContext c, int maximum)
    {
        var limit = c.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (limit is null || limit.IsReadOnly) throw new InvalidDataException("Limite indisponible.");
        limit.MaxRequestBodySize = maximum;
        using var output = new MemoryStream();
        var buffer = new byte[8192]; int n;
        while ((n = await c.Request.Body.ReadAsync(buffer, c.RequestAborted)) != 0)
        {
            if (output.Length + n > maximum) throw new BadHttpRequestException("Taille invalide.");
            output.Write(buffer, 0, n);
        }
        using var json = JsonDocument.Parse(output.ToArray(), new JsonDocumentOptions { MaxDepth = 16 });
        UpdateStore.NoDuplicates(json.RootElement);
        return json.Deserialize<T>(Json) ?? throw new JsonException("Document vide.");
    }
}
