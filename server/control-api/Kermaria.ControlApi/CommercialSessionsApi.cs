using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

public static class CommercialSessionsApi
{
    private sealed record Connection(int Port, string ControlTokenFile);
    private sealed record ConnectionAudit(ulong Revision, string Actor, string Reason, DateTimeOffset At, string OrganizationId, int Port);
    private sealed record Connections(ulong Revision, Dictionary<string, Connection> Organizations, ConnectionAudit[]? Audit = null);
    private sealed record ConnectionInput(string? OrganizationId, int Port, string? ControlTokenFile);
    private sealed record DisconnectRequest(uint PortId, string? Generation, string? Reason, string? IdempotencyKey);
    private sealed record EngineSession(string HubId, uint PortId, string Generation, string State, string? CertificateThumbprint,
        [property:JsonPropertyName("identity_type")] string? IdentityType=null,
        [property:JsonPropertyName("directory_subject_id")] string? DirectorySubjectId=null,
        [property:JsonPropertyName("certificate_sha256")] string? CertificateSha256=null, string? Layer=null,
        [property:JsonPropertyName("local_account_id"),JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] string? LocalAccountId=null);
    private sealed record EngineSessions(string Mode, string Organization, string Revision, EngineSession[] Sessions);
    internal sealed record LocalPolicyGrant(string SubjectId, string[] AllowedModes);
    internal sealed record EngineLocalPolicy(int Version, string Mode, string Source, string Organization, string? Hub,
        string PolicyRevision, string PolicySha256, LocalPolicyGrant[] Grants);
    private sealed record EngineAck(string Mode, string Organization, string Id, string Result);
    internal sealed record DeliveryQueueCounters(string PolicyRevision, string Full, string Closed)
    {
        internal bool Valid() => PolicyRevision != "0" && DecimalCounter(PolicyRevision) &&
            DecimalCounter(Full) && DecimalCounter(Closed);
    }
    private sealed record StatusPort(uint Id, string State, DeliveryQueueCounters? DeliveryQueue = null);
    private sealed record StatusCounters(string Received, string ReceivedBytes, string Forwarded, string ForwardedBytes, string Dropped, string RateLimited, string MacFlaps);
    private sealed record StatusIngressRateLimitPort(uint PortId, string PolicyRevision, string RefusedFrames, ulong? LastRefusalUnixMs)
    {
        internal bool Valid() => PortId != 0 && PolicyRevision != "0" && DecimalCounter(PolicyRevision) &&
            RefusedFrames != "0" && DecimalCounter(RefusedFrames);
    }
    private sealed record StatusHub(string Id, StatusPort[] Ports, StatusCounters Counters,
        StatusIngressRateLimitPort[]? RateLimitedIngressPorts = null);
    private sealed record RuntimeHub(string Id, object[] Ports,
        [property:JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        StatusIngressRateLimitPort[]? RateLimitedIngressPorts);
    private sealed record StatusSession(string HubId, uint PortId, string State, string Transport, string ListenerId);
    private sealed record StatusLocalPort(string HubId, uint PortId, [property:JsonPropertyName("type")] string Type);
    internal sealed record BridgeCounters(string PolicyRevision, string CapturedFrames, string InjectedFrames)
    {
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? OversizedCaptureRejections { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? IngressRateLimitRejections { get; init; }
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public DeliveryQueueCounters? DeliveryQueue { get; init; }
    }
    internal sealed record BridgeTrunkStatus(ushort[] AllowedVlans, ushort? NativeVlan);
    internal sealed record StatusBridge(string HubId, uint PortId, string InterfaceId, string State, BridgeCounters? Counters = null,
        ushort? VlanId = null, [property:JsonIgnore(Condition=JsonIgnoreCondition.WhenWritingNull)] BridgeTrunkStatus? Trunk = null);
    internal sealed record PortRuntime(object[] Hubs, StatusBridge[]? Bridges, string Semantics);
    private sealed record StatusSnapshot(int Version, string Mode, string Organization, string EngineState, StatusHub[] Hubs, StatusSession[] Sessions, StatusLocalPort[] LocalPorts, StatusBridge[]? Bridges = null);
    internal sealed record ExpiredListenerBinding(string Address, int Port);
    internal sealed record ExpiredEngineStatus(int Version, string Mode, string Organization, string EngineState,
        string Reason, string PolicyRevision, string PolicyExpiresAt, string PolicySha256,
        string? ListenerRevision = null, ExpiredListenerBinding[]? BoundListeners = null);
    private sealed record ListenerSpec(string Id, bool Enabled, [property:JsonPropertyName("type")] string Type, string Bind, int Port, [property:JsonPropertyName("certificate_ref")] string CertificateRef);
    private sealed record ListenerConfig([property:JsonPropertyName("schema_version")] int SchemaVersion, ulong Revision, ListenerSpec[] Listeners);
    private sealed record ListenerItem(string Id, [property:JsonPropertyName("instance_id")] string InstanceId, [property:JsonPropertyName("type")] string Type, string Bind, int Port, string State, [property:JsonPropertyName("last_error")] string? LastError, [property:JsonPropertyName("active_sessions")] ulong? ActiveSessions, [property:JsonPropertyName("frames_sent")] ulong? FramesSent, [property:JsonPropertyName("frames_received")] ulong? FramesReceived, [property:JsonPropertyName("bytes_sent")] ulong? BytesSent, [property:JsonPropertyName("bytes_received")] ulong? BytesReceived, [property:JsonPropertyName("metrics_unavailable")] string[]? MetricsUnavailable=null);
    private sealed record ListenerSnapshot(int Version, string Mode, [property:JsonPropertyName("organization_id")] string OrganizationId, ulong Revision, ListenerItem[] Listeners, ListenerConfig Configuration, [property:JsonPropertyName("last_attempts")] JsonElement LastAttempts, [property:JsonPropertyName("audit_error")] JsonElement AuditError,
        [property:JsonPropertyName("hot_add_available")] bool HotAddAvailable = false);
    internal sealed record ObservedTlsListeners(ulong Revision, bool HotAddAvailable);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 12 };
    private static readonly JsonSerializerOptions RuntimeJson = new(JsonSerializerDefaults.Web) { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectRequiredConstructorParameters = true, MaxDepth = 16 };
    private static readonly HttpClient Client = new(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false }) { Timeout = Timeout.InfiniteTimeSpan };

    // The host must authenticate both GET routes and apply its normal mutation/origin checks.
    public static void MapCommercialSessionsApi(WebApplication app, ConfigurationStore store, string dataDirectory, Func<string>? actor = null)
    {
        var state = new ConnectionStore(dataDirectory);
        app.MapGet("/api/v1/engine-connection", () => {
            try {
                var value = state.Read(); var configured = store.Read().Organizations.Select(x => x.Id).ToHashSet(StringComparer.Ordinal);
                var ids = value.Organizations.Keys.Where(configured.Contains).OrderBy(x => x, StringComparer.Ordinal).ToArray();
                return Results.Json(new { configured = ids.Length != 0, organizationIds = ids, revision = value.Revision.ToString(CultureInfo.InvariantCulture), port = ids.Length == 1 ? (int?)value.Organizations[ids[0]].Port : null, directoryPath = state.DirectoryPath, rootIdentityDirectoryPath = Path.Combine(state.DirectoryPath, "hub-identities.json") });
            } catch (Exception e) when (StorageFailure(e)) { return Unavailable("configuration_unavailable"); }
        });
        app.MapPut("/api/v1/engine-connection", async (HttpContext context) => {
            try {
                var input = await ReadInput<ConnectionInput>(context, 8192);
                if (input is null || !ProductConfiguration.Id(input.OrganizationId) || input.Port is < 1 or > 65535 || input.ControlTokenFile is null || !store.Read().Organizations.Any(x => x.Id == input.OrganizationId)) return Results.BadRequest();
                if (!ParseRevision(context.Request.Headers.IfMatch.ToString(), out var revision)) return Results.BadRequest(new { error = "expected_connection_revision_required" });
                string? currentActor = actor?.Invoke(); string reason = CommercialAuditReason.Read(context);
                if (string.IsNullOrWhiteSpace(currentActor) || currentActor.Length > 256 || string.IsNullOrWhiteSpace(reason) || reason.Length > 1024) return Results.BadRequest(new { error = "actor_and_change_reason_required" });
                using (var token = ReadToken(input.ControlTokenFile)) { }
                var next = state.Put(input.OrganizationId!, new Connection(input.Port, Path.GetFullPath(input.ControlTokenFile)), revision, currentActor, reason);
                return Results.Json(new { configured = true, organizationIds = next.Organizations.Keys.OrderBy(x => x, StringComparer.Ordinal).ToArray(), revision = next.Revision.ToString(CultureInfo.InvariantCulture), port = input.Port, directoryPath = state.DirectoryPath, rootIdentityDirectoryPath = Path.Combine(state.DirectoryPath, "hub-identities.json") });
            } catch (InvalidOperationException) { return Results.Conflict(new { error = "connection_revision_conflict" }); }
            catch (Exception e) when (StorageFailure(e) || e is JsonException or ArgumentException or OperationCanceledException) { return Results.BadRequest(new { error = "invalid_engine_connection" }); }
        });
        app.MapGet("/api/v1/hubs/{org}/{hub}/sessions", async (string org, string hub, HttpContext context) => {
            try {
                if (!ValidScope(store, org, hub)) return Results.NotFound();
                var connection = state.Get(org); if (connection is null) return Unavailable("unconfigured");
                var snapshot = await FetchSessions(connection, org, context.RequestAborted, includeLocalAccount: true);
                if (snapshot is null) return Unavailable("unreachable_or_invalid_engine_response");
                return Results.Json(new { available = true, source = "engine", revision = snapshot.Revision, sessions = snapshot.Sessions.Where(x => x.HubId == hub).ToArray() });
            } catch (Exception e) when (StorageFailure(e) || e is ArgumentException) { return Unavailable("configuration_unavailable"); }
        });
        app.MapPost("/api/v1/hubs/{org}/{hub}/sessions/disconnect", async (string org, string hub, HttpContext context) => {
            try {
                if (!ValidScope(store, org, hub)) return Results.NotFound();
                var input = await ReadInput<DisconnectRequest>(context, 8192);
                if (input is null || input.PortId == 0 || !LowerHex(input.Generation, 32) || string.IsNullOrWhiteSpace(input.Reason) || input.Reason.Length > 1024 || !Guid.TryParseExact(input.IdempotencyKey, "D", out var key) || key == Guid.Empty || input.IdempotencyKey != key.ToString("D")) return Results.BadRequest();
                var connection = state.Get(org); if (connection is null) return Unavailable("unconfigured");
                // The engine checks the exact generation and its idempotency journal. A
                // preliminary GET would reject a safe replay after an ACK was lost.
                string hash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(input.Reason)));
                var (status, ack) = await SendDisconnect(connection, org, hub, input.PortId, input.Generation!, hash, key, context.RequestAborted);
                if (status == 200) return Results.Json(new { available = true, source = "engine", result = ack!.Result });
                if (status is 403 or 409 or 429) return Results.StatusCode(status);
                return Unavailable("unreachable_or_invalid_engine_response");
            } catch (Exception e) when (StorageFailure(e) || e is ArgumentException or JsonException or OperationCanceledException) { return Unavailable("configuration_unavailable"); }
        });
    }

    private static bool StorageFailure(Exception e) => e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or System.Security.SecurityException or NotSupportedException or OverflowException;
    private static IResult Unavailable(string reason) => Results.Json(new { available = false, reason }, statusCode: 503);
    private static bool ValidScope(ConfigurationStore store, string org, string hub) => ProductConfiguration.Id(org) && ProductConfiguration.Id(hub) && store.Read().Hubs.Any(x => x.Id == hub && x.OrganizationId == org);
    private static bool LowerHex(string? s, int length) => s is not null && s.Length == length && s.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    private static bool ParseRevision(string text, out ulong n) => ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out n) && n.ToString(CultureInfo.InvariantCulture) == text;
    private static bool ValidMode(string? mode) => mode is "ACTIVE_CANDIDATE" or "PRODUCTION_TARGET" or "COMMERCIAL";

    private static async Task<T?> ReadInput<T>(HttpContext context, int max) where T : class
    {
        if (context.Request.ContentLength is null or < 1 || context.Request.ContentLength > max) throw new InvalidDataException();
        byte[] bytes = await ReadBounded(context.Request.Body, max, context.RequestAborted);
        using var doc = JsonDocument.Parse(bytes); ConfigurationStore.Unique(doc.RootElement);
        return doc.Deserialize<T>(Json);
    }
    private static async Task<byte[]> ReadBounded(Stream stream, int max, CancellationToken token)
    {
        using var output = new MemoryStream(); var buffer = new byte[4096]; int n;
        while ((n = await stream.ReadAsync(buffer, token)) != 0) { if (output.Length + n > max) throw new InvalidDataException(); output.Write(buffer, 0, n); }
        if (output.Length == 0) throw new InvalidDataException(); return output.ToArray();
    }
    private static async Task<T> ReadResponse<T>(HttpResponseMessage response, int max, CancellationToken token)
    {
        if (response.Content.Headers.ContentLength > max) throw new InvalidDataException();
        await using var stream = await response.Content.ReadAsStreamAsync(token);
        byte[] bytes = await ReadBounded(stream, max, token);
        using var doc = JsonDocument.Parse(bytes); ConfigurationStore.Unique(doc.RootElement);
        return doc.Deserialize<T>(Json) ?? throw new InvalidDataException();
    }
    private static HttpRequestMessage Request(HttpMethod method, Connection connection, string path, string token)
    {
        var request = new HttpRequestMessage(method, $"http://127.0.0.1:{connection.Port}{path}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token); return request;
    }
    private static bool ValidSessionIdentity(EngineSession value)
    {
        static bool Hash(string? hash)=>hash is {Length:64}&&hash.All(Uri.IsHexDigit);
        if(value.IdentityType=="directory")return value.State=="admitted"&&value.CertificateThumbprint is null&&value.CertificateSha256 is null&&value.LocalAccountId is null&&value.Layer is ("L2" or "L3")&&value.DirectorySubjectId is {Length:>0 and <=184}&&
            (LocalHubAccounts.ValidSubjectId(value.DirectorySubjectId)||System.Text.RegularExpressions.Regex.IsMatch(value.DirectorySubjectId,@"^S-1-(?:[0-9]+-){1,14}[0-9]+$"));
        bool legacy=value.State=="connected"&&value.Layer is null;
        bool commercial=value.IdentityType=="certificate"&&value.State=="admitted"&&value.Layer is ("L2" or "L3");
        if(value.LocalAccountId is not null&&(!commercial||!LocalHubAccounts.ValidSubjectId(value.LocalAccountId)||!Hash(value.CertificateSha256)))return false;
        return (value.IdentityType is null or "certificate")&&(legacy||commercial)&&Hash(value.CertificateThumbprint)&&value.DirectorySubjectId is null&&(value.CertificateSha256 is null||string.Equals(value.CertificateSha256,value.CertificateThumbprint,StringComparison.OrdinalIgnoreCase));
    }
    private static async Task<EngineSessions?> FetchSessions(Connection connection, string org, CancellationToken cancellation, bool includeLocalAccount = false)
    {
        try {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var token = ReadToken(connection.ControlTokenFile);
            string path = "/internal/v1/effective-sessions?organization=" + Uri.EscapeDataString(org);
            if (includeLocalAccount) path += "&include_local_account=true";
            using var request = Request(HttpMethod.Get, connection, path, token.Value);
            using var response = await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode) return null;
            var value = await ReadResponse<EngineSessions>(response, 262144, deadline.Token);
            if (!ValidMode(value.Mode) || value.Organization != org || !ParseRevision(value.Revision, out var revision) || revision == 0 || value.Sessions is null || value.Sessions.Length > 256 || value.Sessions.Any(x => x is null || !ProductConfiguration.Id(x.HubId) || x.PortId == 0 || !LowerHex(x.Generation, 32) || !ValidSessionIdentity(x) || x.LocalAccountId is not null && (!includeLocalAccount || value.Mode != "COMMERCIAL")) || value.Sessions.Select(x => (x.HubId, x.PortId)).Distinct().Count() != value.Sessions.Length) return null;
            return value;
        } catch (Exception e) when (StorageFailure(e) || e is HttpRequestException or JsonException or OperationCanceledException or ArgumentException) { return null; }
    }
    internal static async Task<EngineLocalPolicy?> ReadLocalPolicy(string root, string org, string? hub, CancellationToken cancellation)
        => (await ObserveLocalPolicy(root, org, hub, cancellation)).Policy;

    internal static async Task<(EngineLocalPolicy? Policy, string Status)> ObserveLocalPolicy(
        string root, string org, string? hub, CancellationToken cancellation)
    {
        try
        {
            if (!new ConnectionStore(root).Read().Organizations.TryGetValue(org, out var connection))
                return (null, "not_configured");
            var policy = await FetchLocalPolicy(connection, org, hub, cancellation);
            return (policy, policy is null ? "error" : "observed");
        }
        catch (Exception e) when (StorageFailure(e) || e is ArgumentException) { return (null, "error"); }
    }

    private static async Task<EngineLocalPolicy?> FetchLocalPolicy(Connection connection, string org, string? hub, CancellationToken cancellation)
    {
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var token = ReadToken(connection.ControlTokenFile);
            string route = "/internal/v1/hub-local-policy?organization=" + Uri.EscapeDataString(org);
            if (hub is not null) route += "&hub=" + Uri.EscapeDataString(hub);
            using var request = Request(HttpMethod.Get, connection, route, token.Value);
            using var response = await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode) return null;
            var value = await ReadResponse<EngineLocalPolicy>(response, 262144, deadline.Token);
            if (value.Version != 1 || value.Mode != "COMMERCIAL" || value.Source != "engine" ||
                value.Organization != org || value.Hub != hub ||
                !ParseRevision(value.PolicyRevision, out var revision) || revision == 0 ||
                !LowerHex(value.PolicySha256, 64) || value.Grants is not { Length: <= 256 } ||
                (hub is null && value.Grants.Length != 0) ||
                value.Grants.Any(grant => grant is null || !LocalHubAccounts.ValidSubjectId(grant.SubjectId) ||
                    grant.AllowedModes is not { Length: > 0 and <= 2 } || grant.AllowedModes.Any(mode => mode is not ("l2" or "l3")) ||
                    grant.AllowedModes.Distinct(StringComparer.Ordinal).Count() != grant.AllowedModes.Length) ||
                value.Grants.Select(grant => grant.SubjectId).Distinct(StringComparer.Ordinal).Count() != value.Grants.Length)
                return null;
            return value;
        }
        catch (Exception e) when (StorageFailure(e) || e is HttpRequestException or JsonException or OperationCanceledException or ArgumentException)
        {
            cancellation.ThrowIfCancellationRequested();
            return null;
        }
    }

    // Wizard calls this only after validating the fixed SCM service and its protected configuration.
    internal static Task<EngineLocalPolicy?> ReadBoundLocalPolicy(string organization, int port, string controlTokenFile,
        CancellationToken cancellation)
    {
        if (!ProductConfiguration.Id(organization) || port is < 1 or > 65535)
            throw new InvalidDataException("Exact engine control scope required");
        return FetchLocalPolicy(new Connection(port, controlTokenFile), organization, hub: null, cancellation: cancellation);
    }

    internal static async Task<bool> ProbeAndSaveConnection(string dataDirectory, string organization, int port, string tokenFile, string actor, string reason,
        CancellationToken cancellation, ulong? expectedPolicyRevision = null, string? expectedPolicySha256 = null)
    {
        if (!ProductConfiguration.Id(organization) || port is < 1 or > 65535 || string.IsNullOrWhiteSpace(actor) || actor.Length > 256 || string.IsNullOrWhiteSpace(reason) || reason.Length > 1024) throw new InvalidDataException();
        var connection = new Connection(port, tokenFile);
        if (await FetchSessions(connection, organization, cancellation) is null) return false;
        if (expectedPolicyRevision is not null || expectedPolicySha256 is not null)
        {
            if (expectedPolicyRevision is null || !LowerHex(expectedPolicySha256, 64)) throw new InvalidDataException("Expected signed policy required");
            var loaded = await FetchLocalPolicy(connection, organization, hub: null, cancellation: cancellation);
            if (loaded is null || loaded.PolicyRevision != expectedPolicyRevision.Value.ToString(CultureInfo.InvariantCulture) ||
                loaded.PolicySha256 != expectedPolicySha256)
                return false;
        }
        new ConnectionStore(dataDirectory).PutCurrent(organization, connection, actor, reason);
        return true;
    }
    internal static void ValidateWizardToken(string path) { using var token = ReadToken(path); }
    internal static async Task<ExpiredEngineStatus?> ReadExpiredStatus(string organization, int port, string readTokenFile,
        CancellationToken cancellation)
    {
        if (!ProductConfiguration.Id(organization) || port is < 1 or > 65535) return null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var token = ReadToken(readTokenFile);
            using var request = Request(HttpMethod.Get, new Connection(port, readTokenFile),
                "/internal/v1/status?organization=" + Uri.EscapeDataString(organization), token.Value);
            using var response = await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode) return null;
            var value = await ReadResponse<ExpiredEngineStatus>(response, 4096, deadline.Token);
            return value.Version == 2 && value.Mode == "COMMERCIAL" && value.Organization == organization &&
                value.EngineState == "administration_only" && value.Reason == "policy_expired" &&
                ParseRevision(value.PolicyRevision, out var revision) && revision > 0 &&
                ParseRevision(value.PolicyExpiresAt, out var expires) && expires > 0 &&
                expires <= (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds() && LowerHex(value.PolicySha256, 64) ? value : null;
        }
        catch (Exception e) when (StorageFailure(e) || e is HttpRequestException or OperationCanceledException or ArgumentException)
        { return null; }
    }
    internal sealed record AdministrationSession(string HubId, uint PortId, string Generation, string State, string? IdentityType, string? Layer);
    internal sealed record AdministrationOrganization(string OrganizationId, string State, string? Revision, AdministrationSession[]? Sessions);
    internal sealed record RuntimeOrganization(string OrganizationId, string State, object? Data);
    private static bool ValidId(string? id) => id is { Length: > 0 and <= 64 } && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    private static bool ValidListenerId(string? id) => id is { Length: > 0 and <= 160 } && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    private static bool ValidListenerMetrics(ListenerItem listener)
    {
        string[] missing = listener.MetricsUnavailable ?? [];
        return missing.Length <= 8 && missing.Distinct(StringComparer.Ordinal).Count() == missing.Length &&
            missing.All(metric => metric is "connections_accepted" or "admissions_rejected" or "connections_dropped" or
                "active_sessions" or "frames_sent" or "frames_received" or "bytes_sent" or "bytes_received") &&
            MissingCounterMatches(listener.ActiveSessions, "active_sessions") && MissingCounterMatches(listener.FramesSent, "frames_sent") &&
            MissingCounterMatches(listener.FramesReceived, "frames_received") && MissingCounterMatches(listener.BytesSent, "bytes_sent") &&
            MissingCounterMatches(listener.BytesReceived, "bytes_received");

        bool MissingCounterMatches(ulong? counter, string metric) => (counter is null) == missing.Contains(metric, StringComparer.Ordinal);
    }
    private static bool DecimalCounter(string? x) => ulong.TryParse(x, NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n.ToString(CultureInfo.InvariantCulture) == x;
    internal static async Task<bool> ObserveBoundTlsListeners(string organization, int controlPort, string tokenFile,
        IPEndPoint[] expected, IReadOnlySet<int> wssPorts, CancellationToken cancellation)
        => await ReadBoundTlsListeners(organization, controlPort, tokenFile, expected, wssPorts, cancellation) is not null;

    internal static async Task<ObservedTlsListeners?> ReadBoundTlsListeners(string organization, int controlPort, string tokenFile,
        IPEndPoint[] expected, IReadOnlySet<int> wssPorts, CancellationToken cancellation)
    {
        if (!ProductConfiguration.Id(organization) || controlPort is < 1 or > 65535 || expected.Length is < 1 or > 32)
            throw new InvalidDataException("Exact TLS listener scope required");
        return await FetchRuntime(new Connection(controlPort, tokenFile), organization, listeners: true, cancellation, expected, wssPorts) as ObservedTlsListeners;
    }

    internal static async Task<string?> AppendTlsListener(string organization, int controlPort, string controlTokenFile,
        byte[] configuration)
    {
        if (!ProductConfiguration.Id(organization) || controlPort is < 1 or > 65535 || configuration.Length is < 1 or > 16384)
            throw new InvalidDataException("Exact TLS listener configuration required");
        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var token = ReadToken(controlTokenFile);
            using var request = Request(HttpMethod.Put, new Connection(controlPort, controlTokenFile),
                "/internal/v1/listeners?organization=" + Uri.EscapeDataString(organization), token.Value);
            request.Content = new ByteArrayContent(configuration);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            using var response = await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.IsSuccessStatusCode) return null;
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var error = JsonDocument.Parse(await ReadBounded(stream, 4096, deadline.Token));
            var code = error.RootElement.GetProperty("error").GetString();
            return code is "listeners_changed_or_invalid" or "listener_address_in_use" or "listener_address_unavailable"
                or "listener_bind_denied" or "listener_config_unavailable" or "listener_persistence_failed"
                or "listener_engine_unavailable" or "listener_bind_failed" ? code : "listener_configuration_rejected";
        }
        catch (Exception error) when (StorageFailure(error) || error is HttpRequestException or JsonException
            or OperationCanceledException or ArgumentException or KeyNotFoundException or InvalidOperationException)
        { return "listener_result_unknown"; }
    }

    private sealed record EngineServerCertificate(int Version, string Mode, string Organization, string CertificateSha256);

    internal static async Task<string?> ReadBoundServerCertificate(string organization, int port, string readTokenFile, CancellationToken cancellation)
    {
        if (!ProductConfiguration.Id(organization) || port is < 1 or > 65535) return null;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
            deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var token = ReadToken(readTokenFile);
            using var request = Request(HttpMethod.Get, new Connection(port, readTokenFile),
                "/internal/v1/server-certificate?organization=" + Uri.EscapeDataString(organization), token.Value);
            using var response = await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode) return null;
            var observed = await ReadResponse<EngineServerCertificate>(response, 4096, deadline.Token);
            return observed.Version == 1 && observed.Mode == "COMMERCIAL" && observed.Organization == organization &&
                LowerHex(observed.CertificateSha256, 64) ? observed.CertificateSha256 : null;
        }
        catch (Exception error) when (StorageFailure(error) || error is HttpRequestException or JsonException or OperationCanceledException or ArgumentException)
        {
            cancellation.ThrowIfCancellationRequested();
            return null;
        }
    }

    private static async Task<object?> FetchRuntime(Connection connection, string org, bool listeners, CancellationToken cancellation,
        IPEndPoint[]? expectedTls = null, IReadOnlySet<int>? wssPorts = null)
    {
        try {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var token = ReadToken(connection.ControlTokenFile);
            using var request = Request(HttpMethod.Get, connection, "/internal/v1/" + (listeners ? "listeners" : "status") + "?organization=" + Uri.EscapeDataString(org), token.Value);
            using var response = await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > 262144) return null;
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
            byte[] bytes = await ReadBounded(stream, 262144, deadline.Token);
            return ParseRuntimeCore(bytes, org, listeners, expectedTls, wssPorts);
        } catch (Exception e) when (StorageFailure(e) || e is HttpRequestException or JsonException or OperationCanceledException or ArgumentException) { return null; }
    }
    private static object? ParseRuntime(byte[] bytes, string org, bool listeners) => ParseRuntimeCore(bytes, org, listeners, null);
    private static object? ParseRuntimeCore(byte[] bytes, string org, bool listeners, IPEndPoint[]? expectedTls, IReadOnlySet<int>? wssPorts = null)
    {
            using var json = JsonDocument.Parse(bytes); ConfigurationStore.Unique(json.RootElement);
            if (listeners) {
                var v = json.Deserialize<ListenerSnapshot>(RuntimeJson);
                if (v is null || v.Version != 1 || !ValidMode(v.Mode) || v.OrganizationId != org || v.Revision == 0 || v.Listeners is null || v.Listeners.Length > 96 || v.Configuration is null || v.Configuration.SchemaVersion != 1 || v.Configuration.Revision != v.Revision || v.Configuration.Listeners is null || v.Configuration.Listeners.Length > 32 || v.LastAttempts.ValueKind != JsonValueKind.Array || v.LastAttempts.GetArrayLength() > 256 || v.AuditError.ValueKind is not (JsonValueKind.Null or JsonValueKind.String)) return null;
                if (v.Configuration.Listeners.Any(x => x is null || !ValidId(x.Id) || x.Type is not ("tls_tcp" or "quic_udp" or "wss_data") || !IPAddress.TryParse(x.Bind, out _) || x.Port is < 1 or > 65535 || x.CertificateRef != "configured") || v.Configuration.Listeners.Select(x=>x.Id).Distinct(StringComparer.Ordinal).Count()!=v.Configuration.Listeners.Length) return null;
                if (v.Listeners.Any(x => x is null || !ValidId(x.Id) || !ValidListenerId(x.InstanceId) || x.Type is not ("tls_tcp" or "quic_udp" or "wss_data") || !IPAddress.TryParse(x.Bind, out _) || x.Port is < 1 or > 65535 || (x.State is not ("listening" or "draining" or "disabled")&&!(v.Mode=="COMMERCIAL"&&x.State=="stopped")) || x.LastError is { Length: > 1024 } || !ValidListenerMetrics(x)) || v.Listeners.Select(x=>x.InstanceId).Distinct(StringComparer.Ordinal).Count()!=v.Listeners.Length) return null;
                if (expectedTls is not null)
                {
                    if (v.Mode != "COMMERCIAL" || v.Listeners.Length != expectedTls.Length ||
                        v.Configuration.Listeners.Length != expectedTls.Length || expectedTls.Length == 0 ||
                        wssPorts?.Contains(expectedTls[0].Port) == true ||
                        wssPorts?.Any(port => !expectedTls.Any(endpoint => endpoint.Port == port)) == true) return null;
                    foreach (var endpoint in expectedTls)
                    {
                        string type = wssPorts?.Contains(endpoint.Port) == true ? "wss_data" : "tls_tcp";
                        var configured = v.Configuration.Listeners.Where(spec => spec.Enabled && spec.Type == type &&
                            spec.Port == endpoint.Port && IPAddress.Parse(spec.Bind).Equals(endpoint.Address)).ToArray();
                        if (configured.Length != 1 || v.Listeners.Count(live =>
                            live.Id == configured[0].Id && live.State == "listening" && live.Type == type &&
                            live.Port == endpoint.Port && IPAddress.Parse(live.Bind).Equals(endpoint.Address)) != 1)
                            return null;
                    }
                    return new ObservedTlsListeners(v.Revision, v.HotAddAvailable);
                }
                return new { revision = v.Revision.ToString(CultureInfo.InvariantCulture), listeners = v.Listeners.Select(x => new { x.Id, x.InstanceId, x.Type, x.Bind, x.Port, x.State, metricsUnavailable=x.MetricsUnavailable??[], activeSessions = x.ActiveSessions?.ToString(CultureInfo.InvariantCulture), framesSent = x.FramesSent?.ToString(CultureInfo.InvariantCulture), framesReceived = x.FramesReceived?.ToString(CultureInfo.InvariantCulture), bytesSent = x.BytesSent?.ToString(CultureInfo.InvariantCulture), bytesReceived = x.BytesReceived?.ToString(CultureInfo.InvariantCulture) }).ToArray() };
            }
            var s = json.Deserialize<StatusSnapshot>(RuntimeJson);
            if (s is null || s.Version != 2 || !ValidMode(s.Mode) || s.Organization != org || s.EngineState != "available" || s.Hubs is null || s.Hubs.Length > 256 || s.Sessions is null || s.Sessions.Length > 256 || s.LocalPorts is null || s.LocalPorts.Length > 256) return null;
            if (s.Hubs.Any(h => h is null || !ValidId(h.Id) || h.Ports is null || h.Ports.Length > 256 || h.Counters is null || new[]{h.Counters.Received,h.Counters.ReceivedBytes,h.Counters.Forwarded,h.Counters.ForwardedBytes,h.Counters.Dropped,h.Counters.RateLimited,h.Counters.MacFlaps}.Any(x=>!DecimalCounter(x)) || h.Ports.Any(p => p is null || p.Id == 0 || p.State is not ("connected" or "disconnected") ||
                        p.DeliveryQueue is { } queue && (s.Mode != "COMMERCIAL" || !queue.Valid())) || h.Ports.Select(p=>p.Id).Distinct().Count()!=h.Ports.Length) || s.Hubs.Select(h=>h.Id).Distinct(StringComparer.Ordinal).Count()!=s.Hubs.Length) return null;
            if (s.Hubs.Any(h => h.RateLimitedIngressPorts is { } rates &&
                (s.Mode != "COMMERCIAL" || rates.Length > 512 || rates.Any(rate => rate is null || !rate.Valid()) ||
                 rates.Select(rate => rate.PortId).Distinct().Count() != rates.Length ||
                 rates.Select(rate => rate.PolicyRevision).Distinct().Skip(1).Any()))) return null;
            if (s.Sessions.Any(x => x is null || !ValidId(x.HubId) || x.PortId == 0 || x.State is not ("connected" or "admitted") || x.Transport is not ("tls_tcp" or "quic_udp" or "wss_data") || !ValidListenerId(x.ListenerId)) || s.LocalPorts.Any(x => x is null || !ValidId(x.HubId) || x.PortId == 0 || x.Type != "local_wintun")) return null;
            if (s.Bridges is { } bridges && (s.Mode != "COMMERCIAL" || bridges.Length > 16 ||
                bridges.Any(b => b is null || !ValidId(b.HubId) || b.PortId == 0 ||
                    !Guid.TryParseExact(b.InterfaceId, "D", out var id) || id == Guid.Empty || id.ToString("D") != b.InterfaceId ||
                    b.VlanId is < 1 or > 4094 || b.State is not ("open" or "blocked" or "unavailable" or "idle") ||
                    b.State == "idle" && (b.Counters is not null || b.VlanId is null) ||
                    b.Trunk is { } trunk && (trunk.AllowedVlans is not { Length: > 0 and <= 256 } ||
                        trunk.AllowedVlans.Any(vlan => vlan is < 1 or > 4094) || trunk.AllowedVlans.Distinct().Count() != trunk.AllowedVlans.Length ||
                        b.VlanId is not ushort anchor || !trunk.AllowedVlans.Contains(anchor) ||
                        trunk.NativeVlan is ushort native && !trunk.AllowedVlans.Contains(native)) ||
                    b.Counters is { } counts && (counts.PolicyRevision == "0" || !DecimalCounter(counts.PolicyRevision)
                        || !DecimalCounter(counts.CapturedFrames) || !DecimalCounter(counts.InjectedFrames)
                        || counts.OversizedCaptureRejections is { } oversized && !DecimalCounter(oversized)
                        || counts.IngressRateLimitRejections is { } rateLimited && !DecimalCounter(rateLimited)
                        || counts.DeliveryQueue is { } queue && (!queue.Valid() || queue.PolicyRevision != counts.PolicyRevision))) ||
                bridges.Select(b => b.InterfaceId).Distinct(StringComparer.Ordinal).Count() != bridges.Length)) return null;
            return new PortRuntime(
                s.Hubs.Select(h => new RuntimeHub(h.Id, h.Ports.Select(p => new {
                    p.Id, admission = p.State == "connected" ? "admitted" : "not_admitted", p.DeliveryQueue
                }).ToArray(), h.RateLimitedIngressPorts)).ToArray(),
                s.Bridges, "engine_policy_admission_not_connectivity");
    }
    internal static async Task<RuntimeOrganization[]> ReadAdministrationRuntime(ConfigurationStore store, string directory, bool listeners, CancellationToken cancellation)
    {
        var ids = store.Read().Organizations.Select(x=>x.Id).OrderBy(x=>x,StringComparer.Ordinal).ToArray();
        if (ids.Length == 0) return [];
        var connections = new ConnectionStore(directory).Read();
        using var gate = new SemaphoreSlim(8); using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(4));
        return await Task.WhenAll(ids.Select(async org => {
            if (!connections.Organizations.TryGetValue(org, out var connection)) return new RuntimeOrganization(org,"unconfigured",null);
            try { await gate.WaitAsync(deadline.Token); } catch (OperationCanceledException) when (!cancellation.IsCancellationRequested) { return new RuntimeOrganization(org,"unavailable",null); }
            try { var data = await FetchRuntime(RuntimeObservationConnection(directory, org, connection),org,listeners,deadline.Token); cancellation.ThrowIfCancellationRequested(); return new RuntimeOrganization(org,data is null?"unavailable":"observed",data); } finally { gate.Release(); }
        }));
    }

    private static Connection RuntimeObservationConnection(string root, string organization, Connection connection)
    {
        // Commercial status and listeners authenticate with the read credential.
        // Reuse it only for the exact protected binding of the locally owned engine.
        string? token = EngineProvisionApi.RuntimeObservationTokenFile(root, organization, connection.Port, connection.ControlTokenFile);
        return token is null ? connection : connection with { ControlTokenFile = token };
    }

    internal static async Task<StatusBridge[]?> ReadBridgeObservations(string root, string organization, CancellationToken stop)
    {
        var connection = new ConnectionStore(root).Get(organization);
        return connection is null ? null :
            (await FetchRuntime(RuntimeObservationConnection(root, organization, connection), organization, listeners: false, stop) as PortRuntime)?.Bridges;
    }
    // Reuse the same protected connection store, bearer token and strict engine response validation as the hub API.
    internal static async Task<AdministrationOrganization[]> ReadAdministrationSessions(ConfigurationStore store, string directory, CancellationToken cancellation)
    {
        var organizations = store.Read().Organizations.Select(x => x.Id).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        if (organizations.Length == 0) return [];
        var connections = new ConnectionStore(directory).Read();
        using var gate = new SemaphoreSlim(8);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        // A large installation or unresponsive engine must not hold a management request
        // for one timeout per batch. Unprobed organizations remain unavailable.
        deadline.CancelAfter(TimeSpan.FromSeconds(4));
        return await Task.WhenAll(organizations.Select(async org => {
            if (!connections.Organizations.TryGetValue(org, out var connection)) return new AdministrationOrganization(org, "unconfigured", null, null);
            try { await gate.WaitAsync(deadline.Token); }
            catch (OperationCanceledException) when (!cancellation.IsCancellationRequested) { return new AdministrationOrganization(org, "unavailable", null, null); }
            try {
                var value = await FetchSessions(connection, org, deadline.Token);
                cancellation.ThrowIfCancellationRequested();
                return value is null ? new AdministrationOrganization(org, "unavailable", null, null) :
                    new AdministrationOrganization(org, "observed", value.Revision, value.Sessions.Select(s => new AdministrationSession(s.HubId, s.PortId, s.Generation, s.State, s.IdentityType, s.Layer)).ToArray());
            } finally { gate.Release(); }
        }));
    }
    private static async Task<(int, EngineAck?)> SendDisconnect(Connection connection, string org, string hub, uint port, string generation, string hash, Guid key, CancellationToken cancellation)
    {
        try {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation); deadline.CancelAfter(TimeSpan.FromSeconds(2));
            using var token = ReadToken(connection.ControlTokenFile);
            using var request = Request(HttpMethod.Post, connection, "/internal/v1/sessions/disconnect", token.Value);
            request.Content = System.Net.Http.Json.JsonContent.Create(new { organization = org, id = hub, name = $"{port}-{generation}", reasonHash = hash, key = key.ToString("D") });
            using var response = await Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            int status = (int)response.StatusCode; if (status != 200) return (status is 403 or 409 or 429 ? status : 503, null);
            var ack = await ReadResponse<EngineAck>(response, 4096, deadline.Token);
            return ValidMode(ack.Mode) && ack.Organization == org && ack.Id == hub && ack.Result is "disconnected" or "replayed" ? (200, ack) : (503, null);
        } catch (Exception e) when (StorageFailure(e) || e is HttpRequestException or JsonException or OperationCanceledException or ArgumentException) { return (503, null); }
    }

    internal sealed class Token : IDisposable
    {
        private readonly byte[] bytes;
        public Token(byte[] bytes) => this.bytes = bytes;
        public string Value => Encoding.ASCII.GetString(bytes);
        public void Dispose() => CryptographicOperations.ZeroMemory(bytes);
    }
    internal static Token ReadToken(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) || Directory.Exists(path)) throw new InvalidDataException();
        StorageSecurity.Verify(path, true); RequireMachineOwner(path);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 32 or > 256) throw new InvalidDataException();
        var bytes = new byte[(int)stream.Length]; stream.ReadExactly(bytes);
        if (bytes.Any(x => !(x is >= (byte)'0' and <= (byte)'9' or >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z'))) { CryptographicOperations.ZeroMemory(bytes); throw new InvalidDataException(); }
        return new Token(bytes);
    }
    private static void RequireMachineOwner(string path)
    {
        if (!OperatingSystem.IsWindows()) return;
        var owner = new FileInfo(path).GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || !(owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))) throw new InvalidDataException();
    }
    private sealed class ConnectionStore
    {
        public string DirectoryPath { get; }
        private readonly string path, lockPath;
        public ConnectionStore(string directory) { if (!Path.IsPathFullyQualified(directory)) throw new InvalidDataException(); DirectoryPath = Path.GetFullPath(directory); path = Path.Combine(DirectoryPath, "engine-connections.json"); lockPath = Path.Combine(DirectoryPath, "engine-connections.lock"); }
        private FileStream OpenPrivate(string file, FileMode mode)
        {
            if (OperatingSystem.IsWindows()) return new FileInfo(file).Create(mode, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.WriteThrough, StorageSecurity.CreateMachineCredentialSecurity());
            return new FileStream(file, new FileStreamOptions { Mode = mode, Access = FileAccess.ReadWrite, Share = FileShare.None, Options = FileOptions.WriteThrough, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });
        }
        private FileStream Lock()
        {
            StorageSecurity.Verify(DirectoryPath, false);
            if (File.Exists(lockPath)) { StorageSecurity.Verify(lockPath, true); RequireMachineOwner(lockPath); }
            return OpenPrivate(lockPath, FileMode.OpenOrCreate);
        }
        private Connections Load()
        {
            if (!File.Exists(path)) return new Connections(0, new Dictionary<string, Connection>(StringComparer.Ordinal));
            StorageSecurity.Verify(path, true); RequireMachineOwner(path);
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (file.Length is < 1 or > 1048576) throw new InvalidDataException();
            var bytes = new byte[(int)file.Length]; file.ReadExactly(bytes);
            using var doc = JsonDocument.Parse(bytes); ConfigurationStore.Unique(doc.RootElement);
            var state = doc.Deserialize<Connections>(Json) ?? throw new InvalidDataException();
            if (state.Revision == 0 || state.Organizations is null || state.Organizations.Count > 4096 || state.Organizations.Any(x => !ProductConfiguration.Id(x.Key) || x.Value is null || x.Value.Port is < 1 or > 65535 || string.IsNullOrEmpty(x.Value.ControlTokenFile) || !Path.IsPathFullyQualified(x.Value.ControlTokenFile))) throw new InvalidDataException();
            if (state.Audit is { } audit && (audit.Length > 1024 || audit.Any(x => x is null || x.Revision == 0 || x.Revision > state.Revision || string.IsNullOrWhiteSpace(x.Actor) || x.Actor.Length > 256 || string.IsNullOrWhiteSpace(x.Reason) || x.Reason.Length > 1024 || !ProductConfiguration.Id(x.OrganizationId) || x.Port is < 1 or > 65535) || audit.Zip(audit.Skip(1), (a,b) => a.Revision >= b.Revision).Any(x => x) || audit.Length > 0 && audit[^1].Revision != state.Revision)) throw new InvalidDataException();
            return state;
        }
        public Connections Read()
        {
            StorageSecurity.Verify(DirectoryPath, false);
            // Reading a fresh installation does not create machine-owned files.
            // The first writer still owns the creation and publication of state.
            try { _ = File.GetAttributes(path); }
            catch (FileNotFoundException) { return new Connections(0, new Dictionary<string, Connection>(StringComparer.Ordinal)); }
            using var guard = Lock();
            return Load();
        }
        public Connection? Get(string org) { var s = Read(); return s.Organizations.GetValueOrDefault(org); }
        public void PutCurrent(string org, Connection connection, string actor, string reason)
        {
            using var guard = Lock(); var current = Load();
            if (current.Organizations.TryGetValue(org, out var prior) && prior == connection) return;
            Save(org, connection, current, current.Revision, actor, reason);
        }
        public Connections Put(string org, Connection connection, ulong expected, string actor, string reason)
        {
            using var guard = Lock(); var current = Load(); if (current.Revision != expected) throw new InvalidOperationException();
            return Save(org, connection, current, expected, actor, reason);
        }
        private Connections Save(string org, Connection connection, Connections current, ulong expected, string actor, string reason)
        {
            var audit = current.Audit ?? []; if (audit.Length >= 1024) throw new InvalidDataException("Connection audit capacity reached");
            current.Organizations[org] = connection; ulong revision = checked(expected + 1);
            var next = current with { Revision = revision, Audit = [..audit, new ConnectionAudit(revision, actor, reason, DateTimeOffset.UtcNow, org, connection.Port)] };
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(next, Json); if (bytes.Length > 1048576) throw new InvalidDataException();
            string temp = Path.Combine(DirectoryPath, "engine-connections-" + Guid.NewGuid().ToString("N") + ".tmp");
            using (var file = OpenPrivate(temp, FileMode.CreateNew)) { file.Write(bytes); file.Flush(true); }
            File.Move(temp, path, true); return next;
        }
    }
}
