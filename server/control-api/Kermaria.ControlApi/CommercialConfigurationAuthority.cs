using System.Security.Cryptography;
using System.Security.Authentication;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.ServerProduction;
using Kermaria.TcpIngress;

internal sealed partial class CommercialConfigurationAuthority : BackgroundService
{
    private const HaExclusiveRole Role = HaExclusiveRole.Configuration;
    private static readonly JsonSerializerOptions MigrationJson = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 4
    };
    private readonly string root;
    private readonly string journalDirectory;
    private readonly CommercialHaConfiguration settings;
    private readonly ConfigurationStore store;
    private readonly HaRoleAuthority authority;
    private readonly HaIngressVip? ingressVip;
    private readonly SemaphoreSlim transition = new(1, 1);
    private RemoteRoleEvidenceClient? peer;
    private HaRoleLease? lease;
    private PeriodicReplicationObservation? periodicReplication;

    private sealed record PeriodicReplicationObservation(string Status, DateTimeOffset? ConfirmedAt = null,
        ulong? Revision = null);

    internal CommercialConfigurationAuthority(string root, CommercialHaConfiguration settings, ConfigurationStore store)
    {
        this.root = root;
        this.settings = settings;
        this.store = store;
        journalDirectory = ConfigurationStore.AuthorityDirectory(root);
        authority = new HaRoleAuthority(journalDirectory, settings.Topology);
        heartbeat = settings.Coordination is { } coordination ? new HaPeerEvidenceMonitor(coordination) : null;
        supervision = settings.Zabbix is { } zabbix ? new HaSupervisionMonitor(zabbix.MaxAgeMs) : null;
        if (settings.IngressVip is { } vip)
            ingressVip = new HaIngressVip(authority, journalDirectory, vip.IdentitySha256, vip.InterfaceId,
                new(stop => WindowsHaAddress.Observe(vip, stop), stop => WindowsHaAddress.Assign(vip, stop),
                    stop => WindowsHaAddress.Withdraw(vip, stop)));
    }

    internal HaRoleLease? Lease => Volatile.Read(ref peer) is not null && Volatile.Read(ref lease) is { IsLive: true } live
        ? live : null;
    internal bool ForwardsPeerMutations => settings.ForwardPeerMutations;
    internal bool ReplicatesLocalHubAccounts => settings.ReplicateLocalHubAccounts;
    internal bool ManagesIngressVip => ingressVip is not null;

    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        using var serverIdentity = CommercialHaConfiguration.OpenCertificate(settings.ServerCertificateSha256);
        using var clientIdentity = CommercialHaConfiguration.OpenCertificate(settings.ClientCertificateSha256);
        var client = new RemoteRoleEvidenceClient(settings.Peer, settings.PeerServerName,
            settings.PeerServerSha256, clientIdentity, settings.Timeout);
        var configurationPublisher = HaRolePeerExchange.ForConfigurationPublisher(authority, store,
            () => Volatile.Read(ref peer) is not null && Volatile.Read(ref lease) is not { IsLive: true },
            () => Lease, allowLocalHubAccounts: settings.ReplicateLocalHubAccounts);
        var rolePublisher = ingressVip?.WithConfigurationPublisher(configurationPublisher) ?? configurationPublisher;
        var publisher = new RemoteRoleEvidencePublisher(settings.Listen, serverIdentity, settings.PeerClientSha256,
            settings.MaxConcurrentClients, settings.Timeout,
            HaPeerHeartbeat.Wrap(settings.Topology, rolePublisher), HaConfigurationReplication.MaxReplyBytes,
            configurationMutation: settings.ForwardPeerMutations ? AcceptMutationAsync : null);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var listening = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task listener = publisher.RunAsync(_ =>
        {
            Volatile.Write(ref peer, client);
            listening.TrySetResult();
        }, lifetime.Token);
        Task poll = settings.ReplicationIntervalMs is int interval
            ? PollAfterListeningAsync(listening.Task, TimeSpan.FromMilliseconds(interval), client, lifetime.Token)
            : Task.Delay(Timeout.InfiniteTimeSpan, lifetime.Token);
        Task coordinationPoll = heartbeat is not null
            ? CoordinateAfterListeningAsync(listening.Task, client, lifetime.Token)
            : Task.Delay(Timeout.InfiniteTimeSpan, lifetime.Token);
        Task heartbeatPoll = heartbeat is not null
            ? ProbePeerAfterListeningAsync(listening.Task, client, lifetime.Token)
            : Task.Delay(Timeout.InfiniteTimeSpan, lifetime.Token);
        Task supervisionPoll = settings.Zabbix is { } zabbix
            ? ProbeSupervisionAfterListeningAsync(listening.Task, zabbix, lifetime.Token)
            : Task.Delay(Timeout.InfiniteTimeSpan, lifetime.Token);
        try
        {
            await Task.WhenAny(listener, poll, coordinationPoll, heartbeatPoll, supervisionPoll);
            Volatile.Write(ref peer, null);
            lifetime.Cancel();
            try { await Task.WhenAll(listener, poll, coordinationPoll, heartbeatPoll, supervisionPoll); }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        }
        finally
        {
            try { if (ingressVip is not null) await ingressVip.StopAsync(); }
            finally
            {
                await transition.WaitAsync(CancellationToken.None);
                try { Interlocked.Exchange(ref lease, null)?.Dispose(); }
                finally { transition.Release(); }
            }
        }
    }

    internal void Map(WebApplication app, Func<string> actor)
    {
        app.MapGet("/api/v1/ha/coordination", (CancellationToken stop) => ReadCoordinationAsync(stop));
        MapExternalExclusion(app, actor);
        const string route = "/api/v1/ha/configuration";
        app.MapGet(route, () =>
        {
            try
            {
                var state = ReadOrMissing();
                var local = Lease;
                ulong? localRevision;
                try { localRevision = store.Read().Revision; }
                catch (Exception error) when (IsRefusal(error)) { localRevision = null; }
                return Results.Json(new
                {
                    scope = "configuration-history",
                    peerListenerRunning = Volatile.Read(ref peer) is not null,
                    journalInitialized = state is not null,
                    state,
                    localPermit = state is { Phase: HaLocalRolePhase.Held } && local?.State == state,
                    externalExclusionConfigured = settings.ExternalExclusion is not null,
                    forwardPeerMutations = settings.ForwardPeerMutations,
                    replicateLocalHubAccounts = settings.ReplicateLocalHubAccounts,
                    replicationIntervalMs = settings.ReplicationIntervalMs,
                    localRevision,
                    periodicReplication = Volatile.Read(ref periodicReplication)
                });
            }
            catch (Exception error) when (IsRefusal(error))
            {
                return Results.Json(new { error = "configuration_authority_unverifiable", localPermit = false },
                    statusCode: StatusCodes.Status503ServiceUnavailable);
            }
        });
        app.MapPost(route + "/initialize", (Func<HttpContext, Task<IResult>>)(context =>
            Transition(context, actor, "initialize", _ =>
            {
                StorageSecurity.EnsurePrivateDirectory(journalDirectory, machineOwned: true);
                authority.Initialize(Role);
                return Task.FromResult(authority.Read(Role));
            })));
        app.MapPost(route + "/acquire", (Func<HttpContext, Task<IResult>>)(context =>
            Transition(context, actor, "acquire", client => AcquireAsync(client, context.RequestAborted))));
        app.MapPost(route + "/release", (Func<HttpContext, Task<IResult>>)(context =>
            Transition(context, actor, "release", client => ReleaseAsync(client, context.RequestAborted))));
        app.MapPost(route + "/finish-release/{operation:guid}", (Guid operation, HttpContext context) =>
            Transition(context, actor, "finish-release", _ => Task.FromResult(FinishPendingRelease(operation))));
        app.MapPost(route + "/catch-up", (Func<HttpContext, Task<IResult>>)(context =>
            AuditedOperation(context, actor, "catch-up", async (client, id) =>
            {
                var replica = await HaConfigurationReplication.CatchUpAsync(authority, client, store, context.RequestAborted,
                    includeLocalHubAccounts: settings.ReplicateLocalHubAccounts);
                return Results.Json(new { operationId = id, replica.Revision, replica.Sha256, replica.Applied });
            })));
        app.MapPost(route + "/confirm-replica", (Func<HttpContext, Task<IResult>>)(context =>
            AuditedOperation(context, actor, "confirm-replica", async (client, id) =>
            {
                var current = Lease ?? throw new InvalidOperationException("A live configuration permit is required.");
                var (revision, digest, _) = store.ExportForReplication(current);
                if (!await HaRolePeerExchange.ConfirmConfigurationAsync(current.State, client, digest,
                        context.RequestAborted) ||
                    !current.Execute(() => Volatile.Read(ref peer) == client && store.HistorySha256() == digest))
                    throw new InvalidOperationException("The peer history is unverified.");
                return Results.Json(new { operationId = id, current.State.Epoch, revision,
                    sha256 = digest, peerHistoryConfirmed = true });
            })));
        if (settings.ReplicateLocalHubAccounts)
            MapLocalAccountMigration(app, actor, route + "/local-accounts-migration");
        if (ingressVip is { } vip && settings.IngressVip is { } vipSettings)
            MapIngressVip(app, actor, vip, vipSettings);
    }

    private void MapIngressVip(WebApplication app, Func<string> actor, HaIngressVip vip, CommercialIngressVip vipSettings)
    {
        const string route = "/api/v1/ha/ingress-vip";
        app.MapGet(route, async (HttpContext context) =>
        {
            try
            {
                var observed = await vip.ObserveAsync(context.RequestAborted);
                return Results.Json(new
                {
                    scope = "ingress-vip",
                    peerListenerRunning = Volatile.Read(ref peer) is not null,
                    journalInitialized = observed.State is not null,
                    observed.State,
                    presence = observed.Presence?.ToString().ToLowerInvariant(),
                    observed.LocalPermit,
                    observed.RelayAdmissionPublished,
                    externalExclusionConfigured = settings.ExternalExclusion is not null,
                    vipSettings.ServiceAddress,
                    vipSettings.PrefixLength
                });
            }
            catch (Exception error) when (IsRefusal(error))
            { return Results.Json(new { error = "ingress_vip_observation_unavailable" }, statusCode: StatusCodes.Status503ServiceUnavailable); }
        });
        app.MapPost(route + "/initialize", (Func<HttpContext, Task<IResult>>)(context =>
            Transition(context, actor, "ingress-vip-initialize", _ =>
            {
                StorageSecurity.EnsurePrivateDirectory(journalDirectory, machineOwned: true);
                return vip.InitializeAsync(context.RequestAborted);
            })));
        app.MapPost(route + "/acquire", (Func<HttpContext, Task<IResult>>)(context =>
            Transition(context, actor, "ingress-vip-acquire", client => AcquireVipAsync(client, context.RequestAborted))));
        app.MapPost(route + "/release", (Func<HttpContext, Task<IResult>>)(context =>
            Transition(context, actor, "ingress-vip-release", _ => vip.ReleaseAsync(context.RequestAborted))));
        app.MapPost(route + "/finish-release/{transfer:guid}", (Guid transfer, HttpContext context) =>
            Transition(context, actor, "ingress-vip-finish-release", _ => vip.FinishReleaseAsync(transfer, context.RequestAborted)));
    }

    private void MapLocalAccountMigration(WebApplication app, Func<string> actor, string route)
    {
        app.MapGet(route, () =>
        {
            if (!transition.Wait(0))
                return Results.Conflict(new { error = "configuration_authority_busy" });
            try { return Results.Json(HaLocalAccountMigration.Review(authority, store)); }
            catch (Exception error) when (IsRefusal(error))
            { return Results.Conflict(new { error = "local_accounts_migration_unavailable" }); }
            finally { transition.Release(); }
        });

        app.MapPost(route, (Func<HttpContext, Task<IResult>>)(async context =>
        {
            const int maxReviewBytes = 4096;
            if (!context.Request.HasJsonContentType()) return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
            if (context.Request.ContentLength is null or < 1 or > maxReviewBytes)
                return Results.BadRequest(new { error = "bounded_migration_review_required" });
            HaLocalAccountMigrationReview? review;
            try
            {
                review = await context.Request.ReadFromJsonAsync<HaLocalAccountMigrationReview>(MigrationJson,
                    context.RequestAborted);
            }
            catch (Exception error) when (error is JsonException or InvalidOperationException)
            { return Results.BadRequest(new { error = "invalid_local_accounts_migration_review" }); }
            if (review?.Plan is null)
                return Results.BadRequest(new { error = "invalid_local_accounts_migration_review" });
            return await AuditedOperation(context, actor, "local-accounts-migration", async (client, id) =>
            {
                var result = await HaLocalAccountMigration.ApplyAsync(authority, client, store, review,
                    actor(), CommercialAuditReason.Read(context), () => Volatile.Read(ref peer) == client,
                    context.RequestAborted);
                return Results.Json(new { operationId = id, result.ConfigurationRevision, result.AccountRevision,
                    result.AlreadyCommitted, archiveRetained = true });
            });
        }));
    }

    internal async Task<ConfigurationMutationResult?> MutateAsync(Guid operationId, ulong expected, string actor,
        string reason, byte[]? configuration, ulong? rollbackRevision, CancellationToken stop)
    {
        var next = configuration is null ? null : ConfigurationStore.Parse(configuration);
        if (!settings.ForwardPeerMutations || !await transition.WaitAsync(0, stop))
            throw new ConfigurationAuthorityUnavailableException("Configuration mutation is busy or disabled.");
        try
        {
            if (Lease is { } local)
                return store.CommitHaMutation(local, operationId, expected, actor, reason, next, rollbackRevision);
            if (Volatile.Read(ref peer) is not { } client || ReadOrMissing() is not { } follower)
                throw new ConfigurationAuthorityUnavailableException("Configuration role is unavailable.");
            return await HaConfigurationMutation.ForwardAsync(follower, client, operationId, expected, actor, reason,
                configuration, rollbackRevision, stop);
        }
        finally { transition.Release(); }
    }

    private Task<byte[]?> AcceptMutationAsync(byte[] frame, CancellationToken stop)
    {
        if (!transition.Wait(0, stop)) return Task.FromResult<byte[]?>(null);
        try { return Task.FromResult(HaConfigurationMutation.Apply(frame, store, Lease, stop)); }
        finally { transition.Release(); }
    }

    internal LocalHubAccountsView CommitLocalHubAccounts(string org, string hub, LocalHubAccountChange input,
        ulong expected, string actor, string reason)
    {
        if (!settings.ReplicateLocalHubAccounts || !transition.Wait(0))
            throw new ConfigurationAuthorityUnavailableException("Local hub account mutation is busy or disabled.");
        try
        {
            var current = Lease ?? throw new ConfigurationAuthorityUnavailableException("A live configuration permit is required.");
            return store.CommitHaLocalAccounts(current, org, hub, input, expected, actor, reason);
        }
        finally { transition.Release(); }
    }

    private async Task PollAfterListeningAsync(Task listening, TimeSpan interval, RemoteRoleEvidenceClient client,
        CancellationToken stop)
    {
        await listening.WaitAsync(stop);
        await RunPeriodicAsync(interval, token => PollTickAsync(client, token), stop);
    }

    internal static async Task RunPeriodicAsync(TimeSpan interval, Func<CancellationToken, Task> tick,
        CancellationToken stop)
    {
        using var timer = new PeriodicTimer(interval);
        while (await timer.WaitForNextTickAsync(stop))
            await tick(stop);
    }

    private async Task PollTickAsync(RemoteRoleEvidenceClient client, CancellationToken stop)
    {
        if (!await transition.WaitAsync(0, stop))
        {
            Volatile.Write(ref periodicReplication, new("skipped"));
            return;
        }
        try
        {
            var state = ReadOrMissing();
            if (Volatile.Read(ref peer) != client || state is null ||
                state.Phase is not (HaLocalRolePhase.Initial or HaLocalRolePhase.Released) ||
                state.Holder != state.PeerNode)
            {
                Volatile.Write(ref periodicReplication, new("not-applicable"));
                return;
            }
            var result = await HaConfigurationReplication.CatchUpAsync(authority, client, store, stop,
                includeLocalHubAccounts: settings.ReplicateLocalHubAccounts);
            Volatile.Write(ref periodicReplication, new(result.Applied ? "applied" : "current",
                DateTimeOffset.UtcNow, result.Revision));
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { throw; }
        catch (Exception error) when (IsRefusal(error))
        {
            Volatile.Write(ref periodicReplication, new("refused"));
        }
        finally { transition.Release(); }
    }

    private Task<HaRoleState> AcquireAsync(RemoteRoleEvidenceClient client, CancellationToken stop,
        HaRoleState? expectedCurrent = null) =>
        AcquireConfigurationCoreAsync(client, (digest, cancellation) =>
            HaRolePeerExchange.AcquireConfigurationAsync(authority, client, digest, cancellation, expectedCurrent), stop);

    private async Task<HaRoleState> AcquireConfigurationCoreAsync(RemoteRoleEvidenceClient client,
        Func<string, CancellationToken, Task<HaRoleLease>> acquire, CancellationToken stop)
    {
        if (Volatile.Read(ref lease) is { IsLive: true })
            throw new InvalidOperationException("The local permit is already held.");
        Interlocked.Exchange(ref lease, null)?.Dispose();
        string reviewed = store.HistorySha256();
        var acquired = await acquire(reviewed, stop);
        try
        {
            if (Volatile.Read(ref peer) != client || store.HistorySha256() != reviewed || stop.IsCancellationRequested)
                throw new InvalidOperationException("The local observation changed during acquisition.");
            Volatile.Write(ref lease, acquired);
            return acquired.State;
        }
        catch
        {
            acquired.Dispose();
            throw;
        }
    }

    private async Task<HaRoleState> AcquireVipAsync(RemoteRoleEvidenceClient client, CancellationToken stop,
        HaRoleState? expectedCurrent = null)
    {
        var vip = ingressVip ?? throw new InvalidOperationException("Ingress VIP is not configured.");
        using var relay = EngineProvisionApi.GuardExistingRelayForVip(root);
        return await vip.AcquireAsync(client, () => Volatile.Read(ref peer) == client, stop, expectedCurrent);
    }

    private async Task<HaRoleState> ReleaseAsync(RemoteRoleEvidenceClient client, CancellationToken stop)
    {
        var current = Lease ?? throw new InvalidOperationException("A live configuration permit is required.");
        var reviewed = current.Execute(store.HistorySha256);
        if (!await HaRolePeerExchange.ConfirmConfigurationAsync(current.State, client, reviewed, stop))
            throw new InvalidOperationException("The peer configuration is unverified.");
        stop.ThrowIfCancellationRequested();
        var fencing = current.BeginRelease(() => Volatile.Read(ref peer) == client && store.HistorySha256() == reviewed);
        Interlocked.Exchange(ref lease, null)?.Dispose();
        return authority.CompleteRelease(Role, fencing.Transfer, () => Volatile.Read(ref lease) is null);
    }

    private HaRoleState FinishPendingRelease(Guid operation)
    {
        var state = authority.Read(Role);
        if (state.Phase is not (HaLocalRolePhase.Fencing or HaLocalRolePhase.Released) ||
            state.Transfer != operation || operation == Guid.Empty)
            throw new InvalidOperationException("Exact pending configuration release required.");
        Interlocked.Exchange(ref lease, null)?.Dispose();
        return authority.CompleteRelease(Role, operation, () => Volatile.Read(ref lease) is null);
    }

    private HaRoleState? ReadOrMissing() => authority.ReadIfInitialized(Role);

    private Task<IResult> Transition(HttpContext context, Func<string> actor, string operation,
        Func<RemoteRoleEvidenceClient, Task<HaRoleState>> action) =>
        AuditedOperation(context, actor, operation, async (client, id) =>
            Results.Json(new { operationId = id, state = await action(client) }));

    private async Task<IResult> AuditedOperation(HttpContext context, Func<string> actor, string operation,
        Func<RemoteRoleEvidenceClient, Guid, Task<IResult>> action)
    {
        if (!await transition.WaitAsync(0, context.RequestAborted))
            return Results.Conflict(new { error = "configuration_authority_busy" });
        try
        {
            var client = Volatile.Read(ref peer);
            if (client is null)
                return Results.Json(new { error = "configuration_peer_listener_unavailable" },
                    statusCode: StatusCodes.Status503ServiceUnavailable);
            string reason = CommercialAuditReason.Read(context);
            string who = actor();
            Guid id = Guid.NewGuid();
            EngineProvisionApi.AuditConfigurationAuthority(root, id, operation + "-prepared", who, reason);
            var response = await action(client, id);
            EngineProvisionApi.AuditConfigurationAuthority(root, id, operation + "-completed", who, reason);
            return response;
        }
        catch (Exception error) when (IsRefusal(error))
        {
            return Results.Conflict(new { error = operation switch
            {
                "catch-up" => "configuration_catch_up_refused",
                "local-accounts-migration" => "local_accounts_migration_refused",
                "ingress-vip-initialize" or "ingress-vip-acquire" or "ingress-vip-release" or "ingress-vip-finish-release"
                    => "ingress_vip_transition_refused",
                _ => "configuration_authority_transition_refused"
            } });
        }
        finally { transition.Release(); }
    }

    private static bool IsRefusal(Exception error) => error is InvalidOperationException or
        IOException or InvalidDataException or UnauthorizedAccessException or JsonException or
        ArgumentException or OperationCanceledException or CryptographicException or SocketException or AuthenticationException or
        System.Security.SecurityException or System.ComponentModel.Win32Exception;
}
