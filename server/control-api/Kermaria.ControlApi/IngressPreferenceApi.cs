using System.Text.Json;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private sealed record PreferenceRequest(ulong BaseRevision, string PreferredBackendId, Guid Key, string ExpectedScope);
    private sealed record PreferenceContext(string ConfigHash, string Scope, string[] BackendIds, string Path);

    private static string PreferenceHash(object value) => Hash(JsonSerializer.SerializeToUtf8Bytes(value, IngressJson)).ToLowerInvariant();
    private static bool LowerDigest(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    private static string IngressPreferenceScope(string role, string registration, string digest) =>
        PreferenceHash(new { schema = "kermaria-ingress-preference-scope-v1", role, registration, configSha256 = digest });

    private static async Task<PreferenceRequest> ReadPreferenceRequest(HttpContext context)
    {
        if (!context.Request.HasJsonContentType() || context.Request.ContentLength is null or < 1 or > 8192)
            throw new Refusal("invalid_request");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var bytes = new byte[(int)context.Request.ContentLength.Value];
        await context.Request.Body.ReadExactlyAsync(bytes, deadline.Token);
        using var doc = JsonDocument.Parse(bytes);
        var json = doc.RootElement;
        ConfigurationStore.Unique(json);
        if (json.ValueKind != JsonValueKind.Object || json.EnumerateObject().Count() != 4 ||
            !json.TryGetProperty("baseRevision", out var revision) || !revision.TryGetUInt64(out var baseRevision) ||
            !json.TryGetProperty("preferredBackendId", out var backend) || backend.ValueKind != JsonValueKind.String ||
            !json.TryGetProperty("key", out var key) || key.ValueKind != JsonValueKind.String ||
            !json.TryGetProperty("expectedScope", out var scope) || scope.ValueKind != JsonValueKind.String)
            throw new Refusal("invalid_request");
        string? keyText = key.GetString(), scopeText = scope.GetString(), backendId = backend.GetString();
        if (!Guid.TryParseExact(keyText, "D", out var operation) || operation == Guid.Empty ||
            keyText != operation.ToString("D") || !LowerDigest(scopeText) || string.IsNullOrWhiteSpace(backendId))
            throw new Refusal("invalid_request");
        return new PreferenceRequest(baseRevision, backendId, operation, scopeText!);
    }

    // Registration validated these exact bytes. Writers also hold the relay operation lock.
    private static PreferenceContext CurrentPreferenceContext(string root, IngressRole role)
    {
        var owner = FindIngressOwner(root, role) ?? throw new Refusal("ingress_ownership_missing");
        AssertService(owner.Command, role.Service, exact: true);
        string path = IngressConfig(root, role);
        byte[] bytes = Read(path, 65536, true);
        string digest = Hash(bytes).ToLowerInvariant();
        if (!Equal(digest, owner.ConfigSha256)) throw new Refusal("ingress_owned_config_changed");
        using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
        ConfigurationStore.Unique(doc.RootElement);
        var config = doc.RootElement;
        if (config.ValueKind != JsonValueKind.Object ||
            !config.TryGetProperty("dynamicPreference", out var enabled) || enabled.ValueKind != JsonValueKind.True ||
            !config.TryGetProperty("backends", out var backends) || backends.ValueKind != JsonValueKind.Array ||
            backends.GetArrayLength() is < 1 or > 32)
            throw new Refusal("dynamic_preference_not_configured");
        var ids = new List<string>();
        foreach (var backend in backends.EnumerateArray())
        {
            if (backend.ValueKind != JsonValueKind.Object || !backend.TryGetProperty("id", out var id) ||
                id.ValueKind != JsonValueKind.String || id.GetString() is not { Length: > 0 and <= 128 } value ||
                string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl))
                throw new Refusal("ingress_config_invalid");
            ids.Add(value);
        }
        if (ids.Distinct(StringComparer.Ordinal).Count() != ids.Count) throw new Refusal("ingress_config_invalid");
        string scope = IngressPreferenceScope(role.Id, owner.OperationId, digest);
        return new PreferenceContext(digest, scope, ids.ToArray(), IngressPreferenceState.PathFor(path, digest));
    }

    private static IngressPreferenceState? ReadPreference(PreferenceContext current)
    {
        // Open first: File.Exists hides access and I/O failures. Only a missing file is uninitialized.
        StorageSecurity.Verify(Path.GetDirectoryName(current.Path)!, false);
        FileStream stream;
        try { stream = new FileStream(current.Path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete); }
        catch (FileNotFoundException) { return null; }
        using (stream)
        {
            StorageSecurity.Verify(current.Path, true);
            if (stream.Length is < 1 or > IngressPreferenceState.MaxBytes) throw new Refusal("preference_unavailable");
            var bytes = new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
            return IngressPreferenceState.Parse(bytes, current.ConfigHash, current.BackendIds);
        }
    }

    private static object PreferenceResult(PreferenceContext current, IngressPreferenceState? state) => new
    {
        scope = current.Scope, allowedBackendIds = current.BackendIds,
        revision = state?.Revision ?? 0, preferredBackendId = state?.PreferredBackendId
    };

    private static IngressPreferenceState PlanPreference(
        PreferenceContext current, PreferenceRequest request, IngressPreferenceState? state, string actor, string reason)
    {
        if (request.ExpectedScope != current.Scope) throw new Refusal("stale_scope");
        if (!current.BackendIds.Contains(request.PreferredBackendId, StringComparer.Ordinal)) throw new Refusal("backend_not_allowed");
        string fingerprint = PreferenceHash(new { schema = "kermaria-ingress-preference-request-v1", key = request.Key.ToString("D"),
            scope = current.Scope, actor, reason, request.PreferredBackendId, request.BaseRevision });
        if (state is not null && state.OperationId == request.Key)
        {
            if (state.RequestSha256 != fingerprint) throw new Refusal("operation_key_conflict");
            return state;
        }
        if ((state?.Revision ?? 0) != request.BaseRevision) throw new Refusal("revision_conflict");
        if (request.BaseRevision == ulong.MaxValue) throw new Refusal("revision_exhausted");
        return new IngressPreferenceState(IngressPreferenceState.Schema, current.ConfigHash, request.BaseRevision + 1,
            request.PreferredBackendId, request.Key, fingerprint);
    }

    private static void MapIngressPreference(WebApplication app, string root, Func<string> actor)
    {
        const string route = "/api/v1/engine-setup/ingress/relay/preference";
        static IResult Refused(Exception failure)
        {
            string reason = failure is Refusal ? failure.Message : "preference_unavailable";
            return Results.Conflict(new { reason, error = reason });
        }
        app.MapGet(route, (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            try
            {
                if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
                var role = IngressRoles.Single(r => r.Id == "relay");
                var current = CurrentPreferenceContext(root, role);
                var state = ReadPreference(current);
                if (CurrentPreferenceContext(root, role).Scope != current.Scope) throw new Refusal("stale_scope");
                return Results.Json(PreferenceResult(current, state));
            }
            catch (Exception error) when (Known(error)) { return Refused(error); }
        });
        app.MapPut(route, async (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            try
            {
                if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
                var request = await ReadPreferenceRequest(context);
                string reason = CommercialAuditReason.Read(context), who = actor();
                if (string.IsNullOrWhiteSpace(who) || who.Length > 256 || who.Any(char.IsControl)) throw new Refusal("invalid_actor");
                var role = IngressRoles.Single(r => r.Id == "relay");
                using var guard = LockIngressRole(root, role);
                var current = CurrentPreferenceContext(root, role);
                var state = ReadPreference(current);
                var next = PlanPreference(current, request, state, who, reason);
                string auditId = Guid.NewGuid().ToString("N");
                void AuditPreference(string phase) => Write(Path.Combine(root, $"ingress-preference-{auditId}-{phase}.json"),
                    JsonSerializer.SerializeToUtf8Bytes(new { phase, operationId = request.Key, scope = current.Scope,
                        actor = who, reason, target = request.PreferredBackendId, baseRevision = request.BaseRevision,
                        requestSha256 = next.RequestSha256, at = DateTimeOffset.UtcNow }, IngressJson));
                if (ReferenceEquals(state, next))
                {
                    AuditPreference("replayed");
                    return Results.Json(PreferenceResult(current, next));
                }
                // Check the shared contract before changing the protected on-disk state.
                byte[] encoded = next.Serialize();
                _ = IngressPreferenceState.Parse(encoded, current.ConfigHash, current.BackendIds);
                AuditPreference("prepared");
                try
                {
                    WriteIngressAtomic(current.Path, encoded, overwrite: state is not null);
                    AuditPreference("completed");
                }
                catch (Exception error) when (Known(error))
                {
                    try { AuditPreference("unconfirmed"); }
                    catch (Exception auditError) when (Known(auditError)) { }
                    throw;
                }
                return Results.Json(PreferenceResult(current, next));
            }
            catch (Exception error) when (Known(error)) { return Refused(error); }
        });
    }
}
