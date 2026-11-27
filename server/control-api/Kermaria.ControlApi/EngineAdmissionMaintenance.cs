using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private static readonly HttpClient AdmissionClient = new(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false }) { Timeout = Timeout.InfiniteTimeSpan };
    internal sealed record IndexedAdmissionPolicy(ulong Revision, string Sha256);
    private sealed record AdmissionInput(ulong BaseRevision, string Admission, string Key, string? ExpectedScope,
        bool DisconnectExisting = false, IndexedAdmissionPolicy? ExpectedPolicy = null);
    internal sealed record IndexedAdmissionSnapshot(ulong Revision, string Mode, ulong ActiveSessions, ulong PendingSessions, string Scope);
    private sealed class AdmissionAuditOutcome { internal bool Intent; internal bool Outcome; }
    private sealed record AdmissionState(int Version, string Mode, string Organization, ulong Revision, string Admission, ulong ActiveSessions, ulong PendingSessions);

    private static AdmissionInput ParseAdmissionInput(byte[] bytes)
    {
        using var doc = JsonDocument.Parse(bytes);
        var obj = doc.RootElement;
        ConfigurationStore.Unique(obj);
        if (obj.ValueKind != JsonValueKind.Object) throw new Refusal("invalid_request");
        bool scoped = obj.TryGetProperty("expectedScope", out var scope);
        if (obj.EnumerateObject().Count() != (scoped ? 4 : 3) ||
            (scoped && (scope.ValueKind != JsonValueKind.String || !ValidAdmissionScope(scope.GetString()))) ||
            !obj.TryGetProperty("baseRevision", out var revision) || revision.ValueKind != JsonValueKind.Number || !revision.TryGetUInt64(out var number) || number == ulong.MaxValue ||
            !obj.TryGetProperty("admission", out var admission) || admission.ValueKind != JsonValueKind.String || admission.GetString() is not ("open" or "draining") ||
            !obj.TryGetProperty("key", out var key) || key.ValueKind != JsonValueKind.String ||
            !Guid.TryParseExact(key.GetString(), "D", out var id) || id == Guid.Empty || key.GetString() != id.ToString("D"))
            throw new Refusal("invalid_request");
        return new(number, admission.GetString()!, key.GetString()!, scoped ? scope.GetString() : null);
    }

    private static bool ValidAdmissionScope(string? value) =>
        value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static string AdmissionScope(string operation, string configSha256, string organization) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"kermaria-admission-maintenance-v1\0{operation}\0{configSha256.ToLowerInvariant()}\0{organization}")));

    private static void RequireAdmissionScope(string? expected, string actual)
    {
        if (expected is not null && expected != actual) throw new Refusal("engine_admission_scope_changed");
    }

    private static AdmissionState ParseAdmissionState(byte[] bytes, string organization)
    {
        using var doc = JsonDocument.Parse(bytes);
        var obj = doc.RootElement;
        ConfigurationStore.Unique(obj);
        if (obj.ValueKind != JsonValueKind.Object || obj.EnumerateObject().Count() != 7 ||
            !obj.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int v) || v != 1 ||
            !obj.TryGetProperty("mode", out var mode) || mode.ValueKind != JsonValueKind.String || mode.GetString() != "COMMERCIAL" ||
            !obj.TryGetProperty("organization", out var org) || org.ValueKind != JsonValueKind.String || org.GetString() != organization ||
            !obj.TryGetProperty("revision", out var revision) || revision.ValueKind != JsonValueKind.Number || !revision.TryGetUInt64(out ulong rev) ||
            !obj.TryGetProperty("admission", out var admission) || admission.ValueKind != JsonValueKind.String || admission.GetString() is not ("open" or "draining") ||
            !obj.TryGetProperty("activeSessions", out var active) || active.ValueKind != JsonValueKind.Number || !active.TryGetUInt64(out ulong a) ||
            !obj.TryGetProperty("pendingSessions", out var pending) || pending.ValueKind != JsonValueKind.Number || !pending.TryGetUInt64(out ulong p))
            throw new Refusal("engine_response_unverified");
        return new(v, "COMMERCIAL", organization, rev, admission.GetString()!, a, p);
    }

    private static void AdmissionAudit(string root, string id, string phase, string actor, string reason, string organization, AdmissionInput input)
    {
        if (string.IsNullOrWhiteSpace(actor) || actor.Length > 256 || actor.Any(char.IsControl)) throw new Refusal("invalid_actor");
        Write(Path.Combine(root, $"engine-provision-{id}-admission-{phase}.json"), JsonSerializer.SerializeToUtf8Bytes(new
        {
            operationId = id, phase, actor, reason, organization, input.BaseRevision, input.Admission, input.Key, input.ExpectedScope, input.DisconnectExisting, input.ExpectedPolicy,
            at = DateTimeOffset.UtcNow
        }));
    }

    internal static void MapAdmissionMaintenance(WebApplication app, string root, Func<string> actor)
    {
        app.MapGet("/api/v1/engine-setup/admission-maintenance", (Delegate)((HttpContext c) => AdmissionMaintenance(c, root, actor, false)));
        app.MapPut("/api/v1/engine-setup/admission-maintenance", (Delegate)((HttpContext c) => AdmissionMaintenance(c, root, actor, true)));
    }

    // Callers hold Gate for the full read/modify/write operation.
    internal static async Task<IndexedAdmissionSnapshot> GetIndexedAdmission(string root, CancellationToken cancellationToken)
    {
        var (state, scope) = await ExchangeAdmission(root, null, null, null, new AdmissionAuditOutcome(), cancellationToken);
        return Snapshot(state, scope);
    }

    // The supplied snapshot binds the compare-and-set to the engine configuration that was observed.
    internal static async Task<IndexedAdmissionSnapshot> SetIndexedAdmission(string root, IndexedAdmissionSnapshot expected,
        string admission, Guid key, string actor, string reason, bool disconnectExisting, CancellationToken cancellationToken,
        IndexedAdmissionPolicy? expectedPolicy = null)
    {
        ArgumentNullException.ThrowIfNull(expected);
        if (!ValidAdmissionScope(expected.Scope) || expected.Revision == ulong.MaxValue ||
            admission is not ("open" or "draining") || key == Guid.Empty || (disconnectExisting && admission != "draining") ||
            (expectedPolicy is not null && (admission != "open" || expectedPolicy.Revision == 0 ||
                !CommercialCheckpointClient.Digest(expectedPolicy.Sha256))))
            throw new Refusal("invalid_request");
        ValidateAdmissionReason(reason);
        var input = new AdmissionInput(expected.Revision, admission, key.ToString("D"), expected.Scope, disconnectExisting, expectedPolicy);
        var (state, scope) = await ExchangeAdmission(root, input, actor, reason, new AdmissionAuditOutcome(), cancellationToken);
        return Snapshot(state, scope);
    }

    private static IndexedAdmissionSnapshot Snapshot(AdmissionState state, string scope) =>
        new(state.Revision, state.Admission, state.ActiveSessions, state.PendingSessions, scope);

    private static void ValidateAdmissionReason(string reason)
    {
        if (string.IsNullOrWhiteSpace(reason) || reason.Length > 1024 || reason.Any(char.IsControl))
            throw new InvalidDataException("Explicit audit reason required");
    }

    private static HttpContent AdmissionContent(string organization, AdmissionInput input, string reasonHash)
    {
        if (input.DisconnectExisting)
            return JsonContent.Create(new { organization, input.BaseRevision, input.Admission, reasonHash, input.Key, disconnectExisting = true });
        if (input.ExpectedPolicy is not null)
            return JsonContent.Create(new { organization, input.BaseRevision, input.Admission, reasonHash, input.Key, input.ExpectedPolicy });
        return JsonContent.Create(new { organization, input.BaseRevision, input.Admission, reasonHash, input.Key });
    }

    private static async Task<(AdmissionState State, string Scope)> ExchangeAdmission(string root, AdmissionInput? input,
        string? actor, string? reason, AdmissionAuditOutcome audit, CancellationToken cancellationToken)
    {
        string? auditId = null, organization = null;
        try
        {
            if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
            var owner = Owner(root);
            using var service = new ServiceController(ServiceName);
            service.Refresh();
            if (service.Status != ServiceControllerStatus.Running) throw new Refusal("engine_not_running");
            var configBytes = Read(EngineConfig(root), 65536, true);
            if (!Equal(Hash(configBytes), owner.EngineConfigSha256)) throw new Refusal("ownership_changed");
            using var config = JsonDocument.Parse(configBytes);
            var cfg = config.RootElement;
            ConfigurationStore.Unique(cfg);
            organization = cfg.GetProperty("policy_organization").GetString() ?? "";
            if (cfg.GetProperty("mode").GetString() != "COMMERCIAL" || organization.Length is < 1 or > 128 ||
                organization.Any(x => !char.IsAsciiLetterOrDigit(x) && x is not ('-' or '_' or '.'))) throw new Refusal("invalid_engine_configuration");
            string scope = AdmissionScope(owner.OperationId, owner.EngineConfigSha256, organization);
            RequireAdmissionScope(input?.ExpectedScope, scope);
            var admin = cfg.GetProperty("administration");
            int port = admin.GetProperty("port").GetInt32();
            string tokenPath = admin.GetProperty("control_token_file").GetString() ?? "";
            if (port is < 1 or > 65535) throw new Refusal("invalid_engine_configuration");
            using var token = CommercialSessionsApi.ReadToken(tokenPath);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(5));
            using var request = new HttpRequestMessage(input is null ? HttpMethod.Get : HttpMethod.Put, $"http://127.0.0.1:{port}/internal/v1/admission-maintenance?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Value);
            if (input is not null)
            {
                ValidateAdmissionReason(reason!);
                string reasonHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(reason!)));
                request.Content = AdmissionContent(organization, input, reasonHash);
                auditId = Guid.NewGuid().ToString("N");
                AdmissionAudit(root, auditId, "prepared", actor!, reason!, organization, input);
                audit.Intent = true;
            }
            using var response = await AdmissionClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode) throw new Refusal(response.StatusCode == System.Net.HttpStatusCode.Conflict ? "engine_revision_or_key_conflict" : "engine_unavailable");
            if (response.Content.Headers.ContentLength > 4096) throw new Refusal("engine_response_unverified");
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var result = new MemoryStream();
            byte[] chunk = new byte[1024]; int count;
            while ((count = await stream.ReadAsync(chunk, deadline.Token)) != 0)
            {
                if (result.Length + count > 4096) throw new Refusal("engine_response_unverified");
                result.Write(chunk, 0, count);
            }
            var state = ParseAdmissionState(result.ToArray(), organization);
            if (input is not null && (state.Admission != input.Admission || state.Revision != input.BaseRevision + 1)) throw new Refusal("engine_response_unverified");
            if (Owner(root) != owner) throw new Refusal("ownership_changed");
            service.Refresh();
            if (service.Status != ServiceControllerStatus.Running) throw new Refusal("engine_not_running");
            if (input is not null)
            {
                AdmissionAudit(root, auditId!, "verified", actor!, reason!, organization, input);
                audit.Outcome = true;
            }
            return (state, scope);
        }
        catch (Exception e) when (Known(e) || e is HttpRequestException)
        {
            if (audit.Intent && !audit.Outcome)
            {
                try { AdmissionAudit(root, auditId!, "unverified", actor!, reason!, organization!, input!); audit.Outcome = true; }
                catch (Exception failure) when (Known(failure)) { }
            }
            throw;
        }
    }

    private static async Task<IResult> AdmissionMaintenance(HttpContext context, string root, Func<string> actor, bool update)
    {
        if (!await Gate.WaitAsync(0, context.RequestAborted)) return Results.Conflict(new { error = "operation_in_progress" });
        var audit = new AdmissionAuditOutcome();
        try
        {
            AdmissionInput? input = null;
            string? reason = null, who = null;
            if (update)
            {
                if (!context.Request.HasJsonContentType() || context.Request.ContentLength is null or < 1 or > 4096) throw new Refusal("invalid_request");
                using var requestDeadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
                requestDeadline.CancelAfter(TimeSpan.FromSeconds(5));
                using var body = new MemoryStream();
                byte[] buffer = new byte[1024]; int n;
                while ((n = await context.Request.Body.ReadAsync(buffer, requestDeadline.Token)) != 0)
                {
                    if (body.Length + n > 4096) throw new Refusal("invalid_request");
                    body.Write(buffer, 0, n);
                }
                input = ParseAdmissionInput(body.ToArray());
                reason = CommercialAuditReason.Read(context); who = actor();
                if (HasPendingIndexedPolicyChange(root))
                    throw new Refusal("indexed_policy_change_pending");
            }
            var (state, scope) = await ExchangeAdmission(root, input, who, reason, audit, context.RequestAborted);
            return Results.Json(new { state.Version, state.Mode, state.Organization, state.Revision, state.Admission,
                state.ActiveSessions, state.PendingSessions, scope });
        }
        catch (Exception e) when (Known(e) || e is HttpRequestException)
        {
            string error = e is Refusal ? e.Message : e is InvalidDataException && e.Message is ("Invalid audit reason encoding" or "Explicit audit reason required") ? "invalid_audit_reason" : "engine_unavailable";
            return Results.Json(new { error, outcomeAuditWritten = !audit.Intent || audit.Outcome }, statusCode:
                error is "invalid_request" or "invalid_audit_reason" ? 400 :
                error is "engine_revision_or_key_conflict" or "engine_admission_scope_changed" or "indexed_policy_change_pending" ? 409 : 503);
        }
        finally { Gate.Release(); }
    }
}
