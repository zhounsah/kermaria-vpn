using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Kermaria.Server.Admin;

internal sealed record AdministratorSession(string AdministratorId, string? HaAdministrationMode, bool IngressVipAdministrationEnabled = false, bool EngineAdmissionMaintenanceEnabled = false, bool IngressPreferenceAdministrationEnabled = false, bool IngressRuntimeObservationEnabled = false);
internal enum ConfigurationHaOperation { Initialize, Acquire, Release, FinishRelease, CatchUp, ConfirmReplica, MigrateAccounts }
internal sealed record ConfigurationHaState(string ClusterId, ulong Generation, string LocalNode, string PeerNode, int Role, ulong Epoch, string Holder, int Phase, Guid Transfer);
internal sealed record ConfigurationHaPeriodicReplication(string Status, DateTimeOffset? ConfirmedAt, ulong? Revision);
internal sealed record ConfigurationHaStatus(string Scope, bool PeerListenerRunning, bool JournalInitialized, ConfigurationHaState? State, bool LocalPermit, bool ForwardPeerMutations, bool ReplicateLocalHubAccounts, int? ReplicationIntervalMs, ulong? LocalRevision, ConfigurationHaPeriodicReplication? PeriodicReplication);
internal sealed record HaMigrationPlan(ulong ConfigurationRevision, string ConfigurationSha256, ulong AccountRevision, string AccountSha256);
internal sealed record HaMigrationReview(string ClusterId, ulong Generation, ulong Epoch, string Holder, string Peer, HaMigrationPlan Plan);
internal sealed record ConfigurationHaResult(ConfigurationHaOperation Operation, Guid OperationId, ConfigurationHaState? State = null, ulong? Revision = null, bool? Applied = null, ulong? ConfigurationRevision = null, ulong? AccountRevision = null, bool? AlreadyCommitted = null, string? Sha256 = null, ulong? Epoch = null, bool? PeerHistoryConfirmed = null, bool? ArchiveRetained = null);

internal sealed partial class ConfigurationHaClient : IDisposable
{
    private const string Route = "/api/v1/ha/configuration";
    private readonly HttpClient client;
    private readonly CookieContainer cookies = new();
    private string? token;
    private bool cookieSession;
    private bool authenticated;
    private string? haAdministrationMode;
    private bool ingressVipAdministrationEnabled;
    private bool engineAdmissionMaintenanceEnabled;
    private bool ingressPreferenceAdministrationEnabled;
    private bool ingressRuntimeObservationEnabled;

    internal ConfigurationHaClient(Uri endpoint)
    {
        var uri = ParseEndpoint(endpoint?.OriginalString ?? throw new ArgumentNullException(nameof(endpoint)));
        client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false, UseCookies = true, CookieContainer = cookies }) { BaseAddress = uri, MaxResponseContentBufferSize = 1024 * 1024 };
    }

    internal static Uri ParseEndpoint(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value != value.Trim() || value.Any(char.IsControl) || value.Contains('\\') ||
            !Regex.IsMatch(value, @"\Ahttps?://(?:\[[^\]]+\]|[^/:?#@]+)(?::[0-9]{1,5})?/?\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant) ||
            !Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Port is < 1 or > 65535 || uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 || uri.AbsolutePath != "/" ||
            (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && uri.Host == "127.0.0.1" && Regex.IsMatch(value, @"\Ahttp://127\.0\.0\.1:", RegexOptions.IgnoreCase))))
            throw new ArgumentException("invalid_endpoint", nameof(value));
        return uri;
    }

    internal async Task<AdministratorSession> SignInAsync(string administrator, string password, CancellationToken ct)
    {
        if (authenticated || cookieSession || token != null) throw new InvalidOperationException("already_authenticated");
        if (!Actor(administrator) || string.IsNullOrEmpty(password)) throw new ArgumentException("invalid_credentials");
        try
        {
            // A successful login can set a cookie even if subsequent validation fails.
            cookieSession = true;
            using var login = await Send(HttpMethod.Post, "/api/v1/admin/login", new { username = administrator, password }, ct);
            if (!Bool(login.RootElement, "authenticated")) throw new InvalidOperationException("invalid_session");
            var session = await ReadSession("password", ct);
            if (session.AdministratorId != administrator) throw new InvalidOperationException("invalid_session");
            authenticated = true;
            return session;
        }
        catch
        {
            using var cleanup = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cleanup.CancelAfter(TimeSpan.FromSeconds(2));
            try { await SignOutAsync(cleanup.Token); } catch { }
            throw;
        }
    }

    internal async Task<AdministratorSession> SignInWithTokenAsync(string value, CancellationToken ct)
    {
        if (authenticated || cookieSession || token != null) throw new InvalidOperationException("already_authenticated");
        if (string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl)) throw new ArgumentException("invalid_token");
        token = value;
        try { var session = await ReadSession("legacy_token", ct); authenticated = true; return session; }
        catch { token = null; throw; }
    }

    private async Task<AdministratorSession> ReadSession(string mode, CancellationToken ct)
    {
        using var doc = await Send(HttpMethod.Get, "/api/v1/admin/session", null, ct);
        var x = doc.RootElement;
        if (!Bool(x, "authenticated") || Str(x, "role") != "admin" || Str(x, "authenticationMode") != mode || !Actor(Str(x, "administratorId"))) throw new InvalidOperationException("invalid_session");
        string? ha = null;
        if (x.TryGetProperty("haAdministrationMode", out var m)) ha = m.ValueKind == JsonValueKind.String && (m.GetString() == "configuration-history" || m.GetString() == "windows-engine") ? m.GetString() : "unavailable";
        haAdministrationMode = ha;
        ingressVipAdministrationEnabled = x.TryGetProperty("ingressVipAdministrationEnabled", out var vip) && vip.ValueKind == JsonValueKind.True;
        engineAdmissionMaintenanceEnabled = x.TryGetProperty("engineAdmissionMaintenanceEnabled", out var maintenance) && maintenance.ValueKind == JsonValueKind.True;
        ingressPreferenceAdministrationEnabled = x.TryGetProperty("ingressPreferenceAdministrationEnabled", out var preference) && preference.ValueKind == JsonValueKind.True;
        ingressRuntimeObservationEnabled = x.TryGetProperty("ingressRuntimeObservationEnabled", out var runtime) && runtime.ValueKind == JsonValueKind.True;
        return new(Str(x, "administratorId"), ha, ingressVipAdministrationEnabled, engineAdmissionMaintenanceEnabled, ingressPreferenceAdministrationEnabled, ingressRuntimeObservationEnabled);
    }

    internal async Task SignOutAsync(CancellationToken ct)
    {
        try { if (cookieSession) { using var ignored = await Send(HttpMethod.Post, "/api/v1/admin/logout", null, ct); } }
        finally { cookieSession = false; authenticated = false; token = null; haAdministrationMode = null; ingressVipAdministrationEnabled = false; engineAdmissionMaintenanceEnabled = false; maintenanceObservation = null; ingressPreferenceObservation = null; ingressPreferenceAdministrationEnabled = false; ingressRuntimeObservationEnabled = false; cookies.GetCookies(client.BaseAddress!).Cast<Cookie>().ToList().ForEach(c => c.Expired = true); }
    }

    internal async Task<ConfigurationHaStatus> ReadStatusAsync(CancellationToken ct)
    {
        RequireSession();
        using var doc = await Send(HttpMethod.Get, Route, null, ct);
        try { return ParseStatus(doc.RootElement); } catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_configuration_ha_status"); }
    }
    internal async Task<HaMigrationReview> ReadMigrationReviewAsync(CancellationToken ct)
    {
        RequireSession();
        using var doc = await Send(HttpMethod.Get, Route + "/local-accounts-migration", null, ct);
        try { return ParseReview(doc.RootElement); } catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_ha_migration_review"); }
    }

    internal static IReadOnlyList<ConfigurationHaOperation> AvailableOperations(ConfigurationHaStatus status)
    {
        try { ValidateStatus(status); } catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_configuration_ha_status"); }
        var ops = new List<ConfigurationHaOperation>();
        if (!status.PeerListenerRunning) return ops;
        var s = status.State;
        if (s == null) { ops.Add(ConfigurationHaOperation.Initialize); return ops; }
        if (!status.LocalPermit && s.Phase is 1 or 2 or 4) ops.Add(ConfigurationHaOperation.Acquire);
        if (status.LocalPermit) { ops.Add(ConfigurationHaOperation.Release); ops.Add(ConfigurationHaOperation.ConfirmReplica); }
        if (s.Phase == 3 && s.Transfer != Guid.Empty) ops.Add(ConfigurationHaOperation.FinishRelease);
        if (s.Phase is 1 or 4 && s.Holder == s.PeerNode) ops.Add(ConfigurationHaOperation.CatchUp);
        if (status.ReplicateLocalHubAccounts && !status.LocalPermit && s.Phase is 1 or 2 && s.Holder == s.LocalNode) ops.Add(ConfigurationHaOperation.MigrateAccounts);
        return ops;
    }
    internal static bool MatchesMigrationReview(ConfigurationHaStatus status, HaMigrationReview review)
    {
        try { ValidateStatus(status); ValidateReview(review); } catch (Exception e) when (Invalid(e)) { return false; }
        if (!AvailableOperations(status).Contains(ConfigurationHaOperation.MigrateAccounts)) return false;
        var s = status.State!; var p = review.Plan;
        return review.ClusterId == s.ClusterId && review.Generation == s.Generation && review.Epoch == s.Epoch && review.Holder == s.LocalNode && review.Peer == s.PeerNode &&
            (p.ConfigurationRevision == status.LocalRevision || (s.Phase == 2 && p.ConfigurationRevision < ulong.MaxValue && p.ConfigurationRevision + 1 == status.LocalRevision));
    }

    internal async Task<ConfigurationHaResult> ExecuteAsync(ConfigurationHaOperation operation, ConfigurationHaStatus status, string reason, HaMigrationReview? review, CancellationToken ct)
    {
        RequireSession();
        if (!AvailableOperations(status).Contains(operation)) throw new InvalidOperationException("configuration_ha_operation_unavailable");
        if (string.IsNullOrWhiteSpace(reason) || reason.Length > 1024 || reason.Any(c => c <= 0x1f || c is >= '\x7f' and <= '\x9f') || !ValidUnicode(reason)) throw new ArgumentException("configuration_ha_audit_reason_required");
        if (operation == ConfigurationHaOperation.MigrateAccounts && (review == null || !MatchesMigrationReview(status, review))) throw new InvalidOperationException("ha_migration_review_mismatch");
        string path = operation switch { ConfigurationHaOperation.Initialize => "initialize", ConfigurationHaOperation.Acquire => "acquire", ConfigurationHaOperation.Release => "release", ConfigurationHaOperation.FinishRelease => "finish-release/" + status.State!.Transfer.ToString("D"), ConfigurationHaOperation.CatchUp => "catch-up", ConfigurationHaOperation.ConfirmReplica => "confirm-replica", ConfigurationHaOperation.MigrateAccounts => "local-accounts-migration", _ => throw new InvalidOperationException() };
        using var doc = await Send(HttpMethod.Post, Route + "/" + path, operation == ConfigurationHaOperation.MigrateAccounts ? review : null, ct, reason);
        try
        {
            var x = doc.RootElement; var id = Uuid(x, "operationId"); if (id == Guid.Empty) throw new FormatException();
            if (operation is ConfigurationHaOperation.Initialize or ConfigurationHaOperation.Acquire or ConfigurationHaOperation.Release or ConfigurationHaOperation.FinishRelease)
            {
                var s = ParseState(Prop(x, "state")); var prev = status.State;
                if (s.Phase != (operation == ConfigurationHaOperation.Initialize ? 1 : operation == ConfigurationHaOperation.Acquire ? 2 : 4)) throw new FormatException();
                if (prev != null && (s.ClusterId != prev.ClusterId || s.Generation != prev.Generation || s.LocalNode != prev.LocalNode || s.PeerNode != prev.PeerNode ||
                    s.Epoch != checked(prev.Epoch + (operation == ConfigurationHaOperation.Acquire && prev.Holder == prev.LocalNode ? 0UL : 1UL)) || (operation == ConfigurationHaOperation.FinishRelease && s.Transfer != prev.Transfer))) throw new FormatException();
                return new(operation, id, State: s);
            }
            if (operation == ConfigurationHaOperation.CatchUp) return new(operation, id, Revision: Num(x, "revision"), Applied: Bool(x, "applied"), Sha256: Sha(x, "sha256"));
            if (operation == ConfigurationHaOperation.ConfirmReplica)
            {
                var epoch = Num(x, "epoch", true); if (epoch != status.State?.Epoch || !Bool(x, "peerHistoryConfirmed")) throw new FormatException();
                return new(operation, id, Revision: Num(x, "revision"), Sha256: Sha(x, "sha256"), Epoch: epoch, PeerHistoryConfirmed: true);
            }
            var cr = Num(x, "configurationRevision"); var ar = Num(x, "accountRevision");
            if (review == null || review.Plan.ConfigurationRevision == ulong.MaxValue || cr != review.Plan.ConfigurationRevision + 1 || ar != review.Plan.AccountRevision || !Bool(x, "archiveRetained")) throw new FormatException();
            return new(operation, id, ConfigurationRevision: cr, AccountRevision: ar, AlreadyCommitted: Bool(x, "alreadyCommitted"), ArchiveRetained: true);
        }
        catch (Exception e) when (Invalid(e)) { throw new InvalidOperationException("invalid_configuration_ha_response"); }
    }

    private async Task<JsonDocument> Send(HttpMethod method, string path, object? body, CancellationToken ct, string? reason = null)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(90));
        ct = deadline.Token;
        using var req = new HttpRequestMessage(method, path);
        if (method != HttpMethod.Get) req.Headers.TryAddWithoutValidation("Origin", client.BaseAddress!.GetLeftPart(UriPartial.Authority));
        if (token != null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        req.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        if (reason != null) { req.Headers.TryAddWithoutValidation("X-Change-Reason", EscapeReason(reason)); req.Headers.TryAddWithoutValidation("X-Change-Reason-Encoding", "uri-component"); }
        if (body != null) req.Content = new StringContent(JsonSerializer.Serialize(body, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }), Encoding.UTF8, "application/json");
        using var response = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode)
        {
            string code = "http_" + (int)response.StatusCode;
            if (response.StatusCode is not (HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) &&
                response.Content.Headers.ContentLength is > 0 and <= 4096 && response.Content.Headers.ContentType?.MediaType == "application/json")
            {
                try
                {
                    using var fault = await ReadDocumentAsync(response.Content, 4096, ct);
                    var value = Str(fault.RootElement, "error");
                    if (Regex.IsMatch(value, @"\A[a-z_]{1,80}\z")) code = value;
                }
                catch (Exception error) when (Invalid(error) || error is JsonException) { }
            }
            throw new HttpRequestException(code, null, response.StatusCode);
        }
        return await ReadDocumentAsync(response.Content, 1024 * 1024, ct);
    }

    private static async Task<JsonDocument> ReadDocumentAsync(HttpContent content, int limit, CancellationToken ct)
    {
        if (content.Headers.ContentLength > limit) throw new InvalidOperationException("response_too_large");
        using var stream = await content.ReadAsStreamAsync(ct);
        using var memory = new System.IO.MemoryStream(); var buffer = new byte[8192]; int n;
        while ((n = await stream.ReadAsync(buffer.AsMemory(), ct)) != 0) { if (memory.Length + n > limit) throw new InvalidOperationException("response_too_large"); memory.Write(buffer, 0, n); }
        memory.Position = 0;
        return await JsonDocument.ParseAsync(memory, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 16 }, ct);
    }
    private static string EscapeReason(string value) => Uri.EscapeDataString(value).Replace("%21", "!").Replace("%27", "'").Replace("%28", "(").Replace("%29", ")").Replace("%2A", "*");
    private static bool ValidUnicode(string s) { for (int i = 0; i < s.Length; i++) { if (char.IsHighSurrogate(s[i])) { if (++i >= s.Length || !char.IsLowSurrogate(s[i])) return false; } else if (char.IsLowSurrogate(s[i])) return false; } return true; }
    private void RequireSession() { if (!authenticated || haAdministrationMode != "configuration-history") throw new InvalidOperationException("configuration_ha_session_required"); }
    public void Dispose() { token = null; authenticated = false; ingressVipAdministrationEnabled = false; ingressPreferenceAdministrationEnabled = false; ingressPreferenceObservation = null; ingressRuntimeObservationEnabled = false; client.Dispose(); }

    private static bool Invalid(Exception e) => e is FormatException or InvalidOperationException or KeyNotFoundException or ArgumentException or OverflowException or NullReferenceException;
    private static JsonElement Prop(JsonElement x, string name) { if (x.ValueKind != JsonValueKind.Object || !x.TryGetProperty(name, out var p)) throw new FormatException(); return p; }
    private static string Str(JsonElement x, string name) { var p = Prop(x, name); return p.ValueKind == JsonValueKind.String ? p.GetString()! : throw new FormatException(); }
    private static bool Bool(JsonElement x, string name) { var p = Prop(x, name); return p.ValueKind is JsonValueKind.True or JsonValueKind.False ? p.GetBoolean() : throw new FormatException(); }
    private static ulong Num(JsonElement x, string name, bool positive = false) { var p = Prop(x, name); if (p.ValueKind != JsonValueKind.Number || !p.TryGetUInt64(out var n) || (positive && n == 0)) throw new FormatException(); return n; }
    private static ulong? NullableNum(JsonElement x, string name) => Prop(x, name).ValueKind == JsonValueKind.Null ? null : Num(x, name);
    private static string Id(JsonElement x, string name) { var s = Str(x, name); return IdValid(s) ? s : throw new FormatException(); }
    private static bool IdValid(string? s) => s != null && Regex.IsMatch(s, @"\A[A-Za-z0-9_-]{1,64}\z", RegexOptions.CultureInvariant);
    private static bool Actor(string? s) => s != null && Regex.IsMatch(s, @"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\z", RegexOptions.CultureInvariant);
    private static string Sha(JsonElement x, string name) { var s = Str(x, name); return Regex.IsMatch(s, @"\A[0-9a-f]{64}\z", RegexOptions.CultureInvariant) ? s : throw new FormatException(); }
    private static Guid Uuid(JsonElement x, string name) { var s = Str(x, name); return Regex.IsMatch(s, @"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z") && Guid.TryParseExact(s, "D", out var id) ? id : throw new FormatException(); }
    private static ConfigurationHaState ParseState(JsonElement x) { var s = new ConfigurationHaState(Id(x, "clusterId"), Num(x, "generation", true), Id(x, "localNode"), Id(x, "peerNode"), checked((int)Num(x, "role")), Num(x, "epoch", true), Id(x, "holder"), checked((int)Num(x, "phase")), Uuid(x, "transfer")); ValidateState(s); return s; }
    private static void ValidateState(ConfigurationHaState s)
    {
        if (s == null || !IdValid(s.ClusterId) || !IdValid(s.LocalNode) || !IdValid(s.PeerNode) || string.Equals(s.LocalNode, s.PeerNode, StringComparison.OrdinalIgnoreCase) || s.Generation == 0 || s.Epoch == 0 || s.Role != 1 || (s.Holder != s.LocalNode && s.Holder != s.PeerNode) ||
            !(s.Phase switch { 1 => s.Epoch == 1 && s.Transfer == Guid.Empty, 2 => s.Holder == s.LocalNode, 3 => s.Holder == s.LocalNode && s.Transfer != Guid.Empty, 4 => s.Holder == s.PeerNode && s.Transfer != Guid.Empty, _ => false })) throw new FormatException();
    }
    private static ConfigurationHaStatus ParseStatus(JsonElement x)
    {
        var st = Prop(x, "state"); var per = Prop(x, "periodicReplication"); ConfigurationHaPeriodicReplication? p = null;
        if (per.ValueKind != JsonValueKind.Null) { var at = Prop(per, "confirmedAt"); DateTimeOffset? date = at.ValueKind == JsonValueKind.Null ? null : DateTimeOffset.TryParse(Str(per, "confirmedAt"), out var parsed) ? parsed : throw new FormatException(); p = new(Str(per, "status"), date, NullableNum(per, "revision")); }
        var interval = NullableNum(x, "replicationIntervalMs");
        var result = new ConfigurationHaStatus(Str(x, "scope"), Bool(x, "peerListenerRunning"), Bool(x, "journalInitialized"), st.ValueKind == JsonValueKind.Null ? null : ParseState(st), Bool(x, "localPermit"), Bool(x, "forwardPeerMutations"), Bool(x, "replicateLocalHubAccounts"), interval == null ? null : checked((int)interval.Value), NullableNum(x, "localRevision"), p);
        ValidateStatus(result); return result;
    }
    private static void ValidateStatus(ConfigurationHaStatus s)
    {
        if (s == null || s.Scope != "configuration-history" || s.JournalInitialized != (s.State != null) || (s.ReplicationIntervalMs != null && s.ReplicationIntervalMs is < 250 or > 60000)) throw new FormatException();
        if (s.State != null) ValidateState(s.State);
        if (s.LocalPermit && (!s.PeerListenerRunning || s.State == null || s.State.Phase != 2 || s.State.Holder != s.State.LocalNode)) throw new FormatException();
        var p = s.PeriodicReplication; if (p != null && (!(p.Status is "skipped" or "not-applicable" or "applied" or "current" or "refused") || ((p.Status is "applied" or "current") ? p.ConfirmedAt == null || p.Revision == null : p.ConfirmedAt != null || p.Revision != null))) throw new FormatException();
    }
    private static HaMigrationReview ParseReview(JsonElement x) { var p = Prop(x, "plan"); var r = new HaMigrationReview(Id(x, "clusterId"), Num(x, "generation", true), Num(x, "epoch", true), Id(x, "holder"), Id(x, "peer"), new(Num(p, "configurationRevision"), Sha(p, "configurationSha256"), Num(p, "accountRevision", true), Sha(p, "accountSha256"))); ValidateReview(r); return r; }
    private static void ValidateReview(HaMigrationReview r)
    {
        if (r == null || !IdValid(r.ClusterId) || !IdValid(r.Holder) || !IdValid(r.Peer) || string.Equals(r.Holder, r.Peer, StringComparison.OrdinalIgnoreCase) || r.Generation == 0 || r.Epoch == 0 || r.Plan == null || r.Plan.AccountRevision == 0 || !Regex.IsMatch(r.Plan.ConfigurationSha256 ?? "", @"\A[0-9a-f]{64}\z") || !Regex.IsMatch(r.Plan.AccountSha256 ?? "", @"\A[0-9a-f]{64}\z")) throw new FormatException();
    }
}
