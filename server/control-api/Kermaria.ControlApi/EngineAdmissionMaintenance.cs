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
    private sealed record AdmissionInput(ulong BaseRevision, string Admission, string Key, string? ExpectedScope);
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
            operationId = id, phase, actor, reason, organization, input.BaseRevision, input.Admission, input.Key, input.ExpectedScope,
            at = DateTimeOffset.UtcNow
        }));
    }

    internal static void MapAdmissionMaintenance(WebApplication app, string root, Func<string> actor)
    {
        app.MapGet("/api/v1/engine-setup/admission-maintenance", (Delegate)((HttpContext c) => AdmissionMaintenance(c, root, actor, false)));
        app.MapPut("/api/v1/engine-setup/admission-maintenance", (Delegate)((HttpContext c) => AdmissionMaintenance(c, root, actor, true)));
    }

    private static async Task<IResult> AdmissionMaintenance(HttpContext context, string root, Func<string> actor, bool update)
    {
        if (!await Gate.WaitAsync(0, context.RequestAborted)) return Results.Conflict(new { error = "operation_in_progress" });
        string? auditId = null, who = null, reason = null, organization = null;
        AdmissionInput? input = null;
        bool intent = false, outcome = false;
        try
        {
            if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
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
            }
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
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            deadline.CancelAfter(TimeSpan.FromSeconds(5));
            using var request = new HttpRequestMessage(update ? HttpMethod.Put : HttpMethod.Get, $"http://127.0.0.1:{port}/internal/v1/admission-maintenance?organization={Uri.EscapeDataString(organization)}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Value);
            if (input is not null)
            {
                string reasonHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(reason!)));
                request.Content = JsonContent.Create(new { organization, input.BaseRevision, input.Admission, reasonHash, input.Key });
                auditId = Guid.NewGuid().ToString("N");
                AdmissionAudit(root, auditId, "prepared", who!, reason!, organization, input);
                intent = true;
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
                AdmissionAudit(root, auditId!, "verified", who!, reason!, organization, input);
                outcome = true;
            }
            return Results.Json(new { state.Version, state.Mode, state.Organization, state.Revision, state.Admission,
                state.ActiveSessions, state.PendingSessions, scope });
        }
        catch (Exception e) when (Known(e) || e is HttpRequestException)
        {
            if (intent && !outcome)
            {
                try { AdmissionAudit(root, auditId!, "unverified", who!, reason!, organization!, input!); outcome = true; }
                catch (Exception failure) when (Known(failure)) { }
            }
            string error = e is Refusal ? e.Message : e is InvalidDataException && e.Message is ("Invalid audit reason encoding" or "Explicit audit reason required") ? "invalid_audit_reason" : "engine_unavailable";
            return Results.Json(new { error, outcomeAuditWritten = !intent || outcome }, statusCode:
                error is "invalid_request" or "invalid_audit_reason" ? 400 :
                error is "engine_revision_or_key_conflict" or "engine_admission_scope_changed" ? 409 : 503);
        }
        finally { Gate.Release(); }
    }
}
