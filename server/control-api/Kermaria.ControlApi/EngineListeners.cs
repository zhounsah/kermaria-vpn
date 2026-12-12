using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Kermaria.Configuration;

public static partial class EngineProvisionApi
{
    private const int MaxCommercialTlsListeners = 32;
    private sealed record StoredListener(string Id, bool Enabled, string Type, string Bind, int Port,
        [property: JsonPropertyName("certificate_ref")] string CertificateRef);
    private sealed record StoredListenerConfiguration([property: JsonPropertyName("schema_version")] int SchemaVersion,
        ulong Revision, StoredListener[] Listeners);
    private sealed record AddListenerInput(string OrganizationId, string ExpectedRevision, string Address, int Port,
        bool AcceptSessionInterruption = false, string Type = "tls_tcp");

    private static bool ValidCommercialBind(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork
            ? !address.Equals(IPAddress.Broadcast) && address.GetAddressBytes()[0] is not (>= 224 and <= 239)
            : address.AddressFamily == AddressFamily.InterNetworkV6 && !address.IsIPv6Multicast && address.ScopeId == 0;

    private static StoredListenerConfiguration ReadCommercialListenerConfiguration(JsonElement profile)
    {
        string path = profile.GetProperty("listeners_file").GetString() ?? "";
        var config = JsonSerializer.Deserialize<StoredListenerConfiguration>(Read(path, 16384, false), CommercialCheckpointClient.Json);
        int adminPort = profile.GetProperty("administration").GetProperty("port").GetInt32();
        if (config is not { SchemaVersion: 1, Revision: > 0, Listeners.Length: > 0 and <= MaxCommercialTlsListeners })
            throw new Refusal("invalid_listener_configuration");
        var ports = new HashSet<int>();
        for (int index = 0; index < config.Listeners.Length; index++)
        {
            var listener = config.Listeners[index];
            if (listener is null || listener.Id != FormattableString.Invariant($"ssl-tls-{index}") ||
                !listener.Enabled || listener.Type is not ("tls_tcp" or "wss_data") || listener.CertificateRef != "configured" ||
                !IPAddress.TryParse(listener.Bind, out var address) || !ValidCommercialBind(address) ||
                listener.Port is < 1 or > 65535 || listener.Port == adminPort || !ports.Add(listener.Port))
                throw new Refusal("invalid_listener_configuration");
        }

        var primary = config.Listeners[0];
        string bind = profile.GetProperty("bind_ip").GetString() ?? "";
        if (primary.Type != "tls_tcp" || !IPAddress.Parse(primary.Bind).Equals(IPAddress.Parse(bind)) || primary.Port != profile.GetProperty("port").GetInt32())
            throw new Refusal("invalid_listener_configuration");
        if (profile.TryGetProperty("certificate_port", out var certificatePort))
        {
            string certificateBind = profile.TryGetProperty("certificate_bind_ip", out var explicitBind) ? explicitBind.GetString() ?? "" : bind;
            if (config.Listeners.Length < 2 || config.Listeners[1].Type != "tls_tcp" || config.Listeners[1].Port != certificatePort.GetInt32() ||
                !IPAddress.Parse(config.Listeners[1].Bind).Equals(IPAddress.Parse(certificateBind)))
                throw new Refusal("invalid_listener_configuration");
        }
        return config;
    }

    private static void MapEngineListeners(WebApplication app, ConfigurationStore store, string root, Func<string> actor)
    {
        const string route = "/api/v1/engine-setup/provision/listeners";
        app.MapGet(route, (Delegate)((HttpContext context) => ReadConfiguredEngineListeners(root, store, context.RequestAborted)));
        app.MapPost(route, async (HttpContext context) =>
        {
            if (!await Gate.WaitAsync(0, context.RequestAborted))
                return Results.Conflict(new { ok = false, status = "refused", reason = "operation_in_progress" });
            try
            {
                var input = await TransitionBody<AddListenerInput>(context);
                if (!ProductConfiguration.Id(input.OrganizationId) || input.Type is not ("tls_tcp" or "wss_data") ||
                    input.Port is < 1 or > 65535 || !IPAddress.TryParse(input.Address, out var address) || !ValidCommercialBind(address) ||
                    !ulong.TryParse(input.ExpectedRevision, NumberStyles.None, CultureInfo.InvariantCulture, out ulong revision) ||
                    revision == 0 || revision == ulong.MaxValue)
                    return Results.BadRequest(new { ok = false, status = "refused", reason = "invalid_listener_request" });
                string administrator = actor();
                _ = SessionBinding(context, administrator);
                string reason = CommercialAuditReason.Read(context);
                if (!OperatingSystem.IsWindows()) throw new Refusal("windows_required");
                return await AddEngineListener(root, store, input.OrganizationId, revision, new IPEndPoint(address, input.Port),
                    input.Type, input.AcceptSessionInterruption, administrator, reason, context.RequestAborted);
            }
            catch (Exception failure) when (Known(failure) || failure is FormatException)
            {
                return Results.Conflict(new { ok = false, status = "refused",
                    reason = failure is Refusal ? failure.Message : "listener_precheck_failed" });
            }
            finally { Gate.Release(); }
        });
    }

    private static IPEndPoint[]? ExpiredListenerBindings(CommercialSessionsApi.ExpiredEngineStatus? expired, EngineObservationScope scope)
    {
        if (expired is null || expired.ListenerRevision != scope.ListenerRevision.ToString(CultureInfo.InvariantCulture) ||
            expired.BoundListeners is not { Length: <= MaxCommercialTlsListeners } reported)
            return null;
        var bound = new List<IPEndPoint>(reported.Length);
        foreach (var listener in reported)
        {
            if (listener is null || !IPAddress.TryParse(listener.Address, out var address) || listener.Port is < 1 or > 65535)
                return null;
            var endpoint = new IPEndPoint(address, listener.Port);
            if (!scope.Listeners.Contains(endpoint) || bound.Contains(endpoint)) return null;
            bound.Add(endpoint);
        }
        return bound.ToArray();
    }

    private static async Task<IResult> ReadConfiguredEngineListeners(string root, ConfigurationStore store, CancellationToken stop)
    {
        if (!OperatingSystem.IsWindows()) return Results.Ok(new { state = "unavailable" });
        try
        {
            if (!Exists()) return Results.Ok(new { state = "not_configured" });
            _ = Owner(root);
            var scope = ReadEngineObservationScope(root);
            bool standalone = HasStandaloneRenewalAuthority(root, store);
            using var service = new ServiceController(ServiceName);
            var serviceState = service.Status;
            bool running = serviceState == ServiceControllerStatus.Running;
            var runtime = running
                ? await CommercialSessionsApi.ReadBoundTlsListeners(scope.Organization, scope.Port, scope.ReadTokenFile, scope.Listeners, scope.WssPorts, stop)
                : null;
            bool observed = runtime?.Revision == scope.ListenerRevision;
            var expired = running && !observed
                ? await ObserveInstalledPolicyExpiry(root, scope.Organization, stop) : null;
            var expiredBindings = ExpiredListenerBindings(expired, scope);
            var expiry = expired is null ? null : new
            {
                revision = expired.PolicyRevision,
                expiresAtUtc = DateTimeOffset.FromUnixTimeSeconds(long.Parse(expired.PolicyExpiresAt, CultureInfo.InvariantCulture)),
                authorityId = InstalledCatalogAuthority(root, scope.Organization)
            };
            return Results.Ok(new { state = observed ? "observed" : "unverified", organizationId = scope.Organization,
                revision = scope.ListenerRevision.ToString(CultureInfo.InvariantCulture),
                canAdd = standalone && scope.Listeners.Length < MaxCommercialTlsListeners && (observed || expiredBindings is not null),
                requiresRestart = !observed || runtime?.HotAddAvailable != true,
                canStart = standalone && serviceState == ServiceControllerStatus.Stopped,
                primaryAddress = scope.Listeners[0].Address.ToString(), policyExpiry = expiry, supportsWss = true,
                listeners = scope.Listeners.Select(endpoint => new { address = endpoint.Address.ToString(), endpoint.Port,
                    type = scope.WssPorts.Contains(endpoint.Port) ? "wss_data" : "tls_tcp",
                    bound = observed || expiredBindings?.Contains(endpoint) == true }) });
        }
        catch (Exception failure) when (Known(failure) || failure is FormatException)
        { return Results.Ok(new { state = "unavailable" }); }
    }

    [SupportedOSPlatform("windows")]
    private static async Task<IResult> AddEngineListener(string root, ConfigurationStore store, string organization,
        ulong revision, IPEndPoint endpoint, string type, bool acceptSessionInterruption, string administrator, string reason, CancellationToken stop)
    {
        RequireEngineRestartAvailable(root, store);
        var previous = ReadOwnedEngineConfiguration(root);
        var scope = ReadEngineObservationScope(root);
        if (scope.Organization != organization) throw new Refusal("invalid_listener_scope");
        if (scope.ListenerRevision != revision) throw new Refusal("listeners_changed");
        if (scope.Listeners.Length >= MaxCommercialTlsListeners) throw new Refusal("listener_limit_reached");
        if (scope.Port == endpoint.Port || scope.Listeners.Any(listener => listener.Port == endpoint.Port))
            throw new Refusal("listener_port_already_configured");
        var package = ReadRestartPackage(root, previous.Ownership);
        using var document = JsonDocument.Parse(previous.Engine);
        var current = ReadCommercialListenerConfiguration(document.RootElement);
        if (current.Revision != revision) throw new Refusal("listeners_changed");

        var added = new StoredListener(FormattableString.Invariant($"ssl-tls-{current.Listeners.Length}"), true,
            type, endpoint.Address.ToString(), endpoint.Port, "configured");
        var next = current with { Revision = revision + 1, Listeners = [.. current.Listeners, added] };
        var nextScope = scope with {
            Listeners = [.. scope.Listeners, endpoint], ListenerRevision = next.Revision,
            WssPorts = next.Listeners.Where(listener => listener.Type == "wss_data").Select(listener => listener.Port).ToHashSet()
        };
        var runtime = await CommercialSessionsApi.ReadBoundTlsListeners(scope.Organization, scope.Port, scope.ReadTokenFile,
            scope.Listeners, scope.WssPorts, stop);
        if (runtime?.HotAddAvailable == true)
        {
            if (runtime.Revision != scope.ListenerRevision) throw new Refusal("listeners_changed");
            return await AddObservedTlsListener(root, scope, nextScope, endpoint, next, administrator, reason, stop);
        }
        if (!acceptSessionInterruption) throw new Refusal("listener_restart_consent_required");

        string operation = Guid.NewGuid().ToString("N");
        string directory = Path.Combine(Dir(root), "transition-" + operation);
        StorageSecurity.EnsurePrivateDirectory(directory, machineOwned: true);
        string listenersPath = Path.Combine(directory, "listeners.json");
        Write(listenersPath, JsonSerializer.SerializeToUtf8Bytes(next, CommercialCheckpointClient.Json));
        var candidate = JsonNode.Parse(previous.Engine)!.AsObject();
        candidate["listeners_file"] = listenersPath;
        string certificate = document.RootElement.GetProperty("server_certificate_sha256").GetString()!;
        var change = new ObservedEngineConfigurationChange("listener-addition", operation, previous, package, scope, nextScope,
            JsonSerializer.SerializeToUtf8Bytes(candidate), certificate, certificate,
            new { address = endpoint.Address.ToString(), endpoint.Port, type, previousRevision = revision, nextRevision = next.Revision },
            AllowExpiredListeners: true);
        var outcome = await ApplyObservedEngineConfiguration(root, store, change, administrator, reason, stop);
        return outcome.Status == "applied"
            ? Results.Json(new { ok = true, status = outcome.Status, operationId = operation, address = endpoint.Address.ToString(), endpoint.Port, type,
                outcome.VpnAccessSuspended })
            : Results.Conflict(new { ok = false, status = outcome.Status, operationId = operation, reason = outcome.Reason });
    }

    private static async Task<IResult> AddObservedTlsListener(string root, EngineObservationScope scope, EngineObservationScope nextScope,
        IPEndPoint endpoint, StoredListenerConfiguration next, string actor, string reason, CancellationToken stop)
    {
        string operation = Guid.NewGuid().ToString("N");
        stop.ThrowIfCancellationRequested();
        Audit(root, operation, "listener-hot-add-requested", actor, reason);
        var error = await CommercialSessionsApi.AppendTlsListener(scope.Organization, scope.Port, scope.ControlTokenFile,
            JsonSerializer.SerializeToUtf8Bytes(next, CommercialCheckpointClient.Json));
        using var verification = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var observed = await CommercialSessionsApi.ReadBoundTlsListeners(scope.Organization, scope.Port, scope.ReadTokenFile,
            nextScope.Listeners, nextScope.WssPorts, verification.Token);
        if (observed?.Revision == nextScope.ListenerRevision)
        {
            Audit(root, operation, "listener-hot-add-applied", actor, reason);
            return Results.Json(new { ok = true, status = "applied", operationId = operation,
                address = endpoint.Address.ToString(), endpoint.Port, type = next.Listeners[^1].Type, vpnAccessSuspended = false });
        }
        bool uncertain = error is null or "listener_result_unknown";
        Audit(root, operation, uncertain ? "listener-hot-add-unconfirmed" : "listener-hot-add-refused", actor, reason);
        return Results.Conflict(new { ok = false, status = uncertain ? "pending" : "refused", operationId = operation,
            reason = error ?? "listener_result_unknown" });
    }
}
