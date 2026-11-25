using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;

internal sealed partial class CommercialConfigurationAuthority
{
    private sealed record PendingExternalOutcome(Guid OperationId, object Record);
    private PendingExternalOutcome? pendingExternalOutcome;

    private void MapExternalExclusion(WebApplication app, Func<string> actor)
    {
        if (settings.ExternalExclusion is not { } configured) return;
        app.MapPost("/api/v1/ha/configuration/acquire-after-exclusion", (Func<HttpContext, Task<IResult>>)(context =>
            AcquireExternalAsync(context, actor, HaExclusiveRole.Configuration, configured)));
        if (ingressVip is not null)
            app.MapPost("/api/v1/ha/ingress-vip/acquire-after-exclusion", (Func<HttpContext, Task<IResult>>)(context =>
                AcquireExternalAsync(context, actor, HaExclusiveRole.IngressVip, configured)));
    }

    private async Task<IResult> AcquireExternalAsync(HttpContext context, Func<string> actor,
        HaExclusiveRole role, CommercialHaExternalExclusionSettings configured)
    {
        var stop = context.RequestAborted;
        if (!await transition.WaitAsync(0, stop))
            return Results.Conflict(new { error = "configuration_authority_busy" });
        var operationId = Guid.NewGuid();
        bool prepared = false, receiptVerified = false;
        string? who = null, reason = null;
        HaRoleState? before = null;
        FileStream? auditGate = null;
        try
        {
            var localListener = Volatile.Read(ref peer);
            if (localListener is null)
                return Results.Json(new { error = "configuration_peer_listener_unavailable" }, statusCode: StatusCodes.Status503ServiceUnavailable);
            reason = CommercialAuditReason.Read(context);
            who = actor();
            auditGate = LockAuthorityAudit("configuration-ha-external.lock");
            FlushExternalOutcome();
            ReconcileExternalAudits();
            before = authority.Read(role);
            EngineProvisionApi.AuditExternalExclusion(root, operationId, "prepared", new
            {
                role, actor = who, reason, before, settings.Topology.ClusterId, settings.Topology.Generation,
                settings.Topology.LocalNode, settings.Topology.PeerNode
            });
            prepared = true;

            byte[] signingKey = configured.GetSigningKey();
            string signerSha256 = Convert.ToHexStringLower(SHA256.HashData(signingKey));
            using var identity = CommercialHaConfiguration.OpenCertificate(configured.ClientCertificateSha256);
            using var provider = new CommercialHaExternalExclusionClient(configured, identity);
            HaExternalExclusionEnvelope? envelope = null;
            async Task<HaExternalExclusionEnvelope?> Query(HaExternalExclusionChallenge challenge, CancellationToken cancellation)
            {
                envelope = await provider.QueryAsync(challenge, cancellation);
                return envelope;
            }
            void AuditReceipt(HaExternalExclusionReceipt receipt)
            {
                var signed = envelope ?? throw new InvalidOperationException("Missing signed external exclusion envelope.");
                EngineProvisionApi.AuditExternalExclusion(root, operationId, "verified", new
                {
                    role, actor = who, reason, signerSha256, signerPublicKeySpki = configured.SigningKeySpki,
                    signed, receipt
                });
                receiptVerified = true;
            }

            HaRoleState acquired;
            if (role == HaExclusiveRole.Configuration)
                acquired = await AcquireConfigurationCoreAsync(localListener, (digest, cancellation) =>
                    authority.AcquireAfterExternalExclusionAsync(before, digest, signingKey,
                        Query, AuditReceipt, cancellation), stop);
            else
            {
                var vip = ingressVip ?? throw new InvalidOperationException("Ingress VIP is not configured.");
                using var relay = EngineProvisionApi.GuardExistingRelayForVip(root);
                acquired = await vip.AcquireAfterExternalExclusionAsync(before, signingKey, Query, AuditReceipt,
                    () => Volatile.Read(ref peer) == localListener, stop);
            }

            bool auditOutcomeRecorded = RecordExternalOutcome(operationId,
                new { role, actor = who, reason, before, state = acquired, outcome = "activated", receiptVerified });
            return Results.Json(new { operationId, state = acquired, auditOutcomeRecorded });
        }
        catch (Exception error) when (IsRefusal(error) || error is HttpRequestException or TimeoutException)
        {
            var observed = prepared ? TryReadExternalState(role) : null;
            if (prepared) RecordExternalOutcome(operationId, new
            {
                role, actor = who, reason, before, observed, receiptVerified,
                outcome = receiptVerified ? "activation-unconfirmed" : "rejected-before-acquisition"
            });
            return Results.Conflict(new { error = "external_exclusion_acquisition_refused", operationId, observed });
        }
        finally
        {
            auditGate?.Dispose();
            transition.Release();
        }
    }

    private bool RecordExternalOutcome(Guid id, object record)
    {
        pendingExternalOutcome = new(id, record);
        try { FlushExternalOutcome(); return true; }
        catch (Exception error) when (IsRefusal(error)) { return false; }
    }

    private void FlushExternalOutcome()
    {
        if (pendingExternalOutcome is not { } pending) return;
        EngineProvisionApi.AuditExternalExclusion(root, pending.OperationId, "outcome", pending.Record);
        pendingExternalOutcome = null;
    }

    private void ReconcileExternalAudits()
    {
        const string prefix = "configuration-ha-external-";
        const string suffix = "-prepared.json";
        foreach (string path in Directory.EnumerateFiles(root, prefix + "*" + suffix))
        {
            string name = Path.GetFileName(path);
            if (!name.StartsWith(prefix, StringComparison.Ordinal) || !name.EndsWith(suffix, StringComparison.Ordinal) ||
                !Guid.TryParseExact(name.AsSpan(prefix.Length, name.Length - prefix.Length - suffix.Length), "N", out Guid id) ||
                id == Guid.Empty) throw new InvalidDataException("Invalid external exclusion audit filename.");
            string outcome = Path.Combine(root, $"{prefix}{id:N}-outcome.json");
            if (File.Exists(outcome))
            {
                var recorded = ReadExternalAuditRecord(outcome, id, "outcome");
                if (!recorded.TryGetProperty("outcome", out var status) || status.ValueKind != JsonValueKind.String ||
                    status.GetString() is not ("activated" or "activation-unconfirmed" or "rejected-before-acquisition" or "interrupted-unknown"))
                    throw new InvalidDataException("Invalid external exclusion audit outcome.");
                continue;
            }
            var prepared = ReadExternalAuditRecord(path, id, "prepared");
            if (!prepared.TryGetProperty("role", out var number) || !number.TryGetInt32(out int role) ||
                role is not ((int)HaExclusiveRole.Configuration or (int)HaExclusiveRole.IngressVip))
                throw new InvalidDataException("Invalid external exclusion audit role.");
            EngineProvisionApi.AuditExternalExclusion(root, id, "outcome", new
            {
                outcome = "interrupted-unknown", prepared, observed = TryReadExternalState((HaExclusiveRole)role)
            });
        }
    }

    private static JsonElement ReadExternalAuditRecord(string path, Guid id, string expectedPhase)
    {
        StorageSecurity.Verify(path, confidential: true);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is < 2 or > 32768) throw new InvalidDataException("Invalid external exclusion audit size.");
        using var document = JsonDocument.Parse(input, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 12 });
        var entry = document.RootElement;
        if (entry.ValueKind != JsonValueKind.Object ||
            !entry.TryGetProperty("operationId", out var operation) || operation.ValueKind != JsonValueKind.String ||
            !operation.TryGetGuid(out Guid actual) || actual != id ||
            !entry.TryGetProperty("phase", out var phase) || phase.ValueKind != JsonValueKind.String || phase.GetString() != expectedPhase ||
            !entry.TryGetProperty("record", out var record) || record.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Invalid external exclusion audit.");
        return record.Clone();
    }

    private HaRoleState? TryReadExternalState(HaExclusiveRole role)
    {
        try { return authority.ReadIfInitialized(role); }
        catch (Exception error) when (IsRefusal(error)) { return null; }
    }
}
