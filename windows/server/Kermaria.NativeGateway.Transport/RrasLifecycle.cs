using System.Security.Cryptography;
using Kermaria.NetworkAccess;
using Kermaria.Rras;

namespace Kermaria.NativeGateway.Transport;

/// <summary>Owned RRAS leases only. Never installs/configures RRAS, NAT, WFP, NPS or AD.</summary>
public sealed class RrasLifecycle : IAsyncDisposable
{
    private readonly object gate = new();
    private readonly RrasTransportPlan plan;
    private readonly IRrasLifecycleAuthority authority;
    private readonly IRrasLifecyclePlatform platform;
    private readonly TimeProvider clock;
    private readonly Dictionary<Guid, Lease> leases = [];
    private readonly HashSet<Guid> requests = [];
    private readonly CancellationTokenSource shutdown = new();
    private Task? monitor;
    private bool disposed;
    public string? MonitorFailure { get; private set; }

    public RrasLifecycle(RrasTransportPlan plan, IRrasLifecycleAuthority authority)
        : this(plan, authority, WindowsPlatform(), TimeProvider.System) { }
    public RrasLifecycle(RrasTransportPlan plan, IRrasLifecycleAuthority authority, IRrasLifecyclePlatform platform, TimeProvider clock)
    {
        RrasTransportValidation.Plan(plan);
        this.plan = plan;
        this.authority = authority ?? throw new ArgumentNullException(nameof(authority));
        this.platform = platform ?? throw new ArgumentNullException(nameof(platform));
        this.clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }
    private static IRrasLifecyclePlatform WindowsPlatform() => OperatingSystem.IsWindowsVersionAtLeast(6, 1)
        ? new WindowsRrasLifecyclePlatform() : throw new PlatformNotSupportedException("Windows RRAS requis.");

    public Task<NativeBackendReply> HandleAsync(NativeBackendRequest request, CancellationToken cancellationToken)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            ArgumentNullException.ThrowIfNull(request);
            if (request.RequestId == Guid.Empty || request.LeaseId == Guid.Empty || request.Operation is not ("stage" or "confirm" or "stop" or "renew"))
                return Task.FromResult(new NativeBackendReply(false, "RequestRejected"));
            request = request with { Context = request.Context is null ? null : Freeze(request.Context) };
            authority.CheckOperation(request, plan);
            platform.CheckLocalMachine(plan);
            if (requests.Count >= 8192 || !requests.Add(request.RequestId)) return Task.FromResult(new NativeBackendReply(false, "RequestRejected"));
            NativeBackendReply result = request.Operation switch
            {
                "stage" => Stage(request),
                "confirm" => Confirm(request),
                "stop" => StopInternal(request.LeaseId, "ParentStop"),
                "renew" => RenewInternal(request),
                _ => new(false, "UnsupportedRrasOperation")
            };
            return Task.FromResult(result);
        }
    }

    public NativeBackendReply CallbackAuth(RrasCryptoAssociation association)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            ArgumentNullException.ThrowIfNull(association);
            platform.CheckLocalMachine(plan);
            if (!leases.TryGetValue(association.LeaseId, out var lease) || lease.Closing) return new(false, "LeaseMissingOrClosing");
            EnsureLive(lease);
            if (lease.Association is not null) return new(false, "CryptoAssociationAlreadyBound");
            if (association.RrasSessionId == Guid.Empty || association.Protocol != lease.Context.Protocol ||
                association.SubjectSid != lease.Context.SubjectSid || !string.Equals(association.ClientCertificateSha256, lease.Context.ClientCertificateSha256, StringComparison.OrdinalIgnoreCase) ||
                association.ExpiresAt <= clock.GetUtcNow() || association.ExpiresAt > lease.Context.ExpiresAt ||
                association.ExpiresAt.Offset != TimeSpan.Zero || string.IsNullOrWhiteSpace(association.EvidenceId) || association.EvidenceId.Length > 256 || association.EvidenceId.Any(char.IsControl) ||
                leases.Values.Any(v => v.Association?.RrasSessionId == association.RrasSessionId)) return new(false, "CryptoAssociationMismatch");
            var row = Find(association.RrasSessionId);
            if (lease.ObservedSessionId is not null && lease.ObservedSessionId != association.RrasSessionId) return new(false, "ObservedSessionMismatch");
            if (row is null || !Coordinates(lease, row) || !NativeProtocolCompatible(lease, row)) return new(false, "NativeConnectionMismatch");
            lease.ValidateTransportEvidence?.Invoke(row);
            // For PPP the parent MUST prove specifically L2TP/IPsec; this component never infers it from PPP/IP.
            authority.VerifyCryptoAssociation(lease.Context, row, association);
            lease.Association = association;
            return new(true, "CryptoAssociated", ClientIp: row.ClientIp, PeerIp: plan.GatewayIp, InterfaceLuid: row.InterfaceLuid);
        }
    }

    public IReadOnlyList<AuthenticatedRrasConnection> QueryAuthenticatedConnections()
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            platform.CheckLocalMachine(plan);
            var result = new List<AuthenticatedRrasConnection>();
            foreach (var lease in leases.Values.ToArray())
            {
                if (lease.Association is null || lease.Closing) continue;
                try
                {
                    var row = ValidateAssociation(lease);
                    result.Add(new(lease.Context.LeaseId, row));
                }
                catch
                {
                    var stopped = StopInternal(lease.Context.LeaseId, "AssociationOrNatLost");
                    if (!stopped.Success) throw new InvalidOperationException("Fermeture d'une session RRAS non confirmée.");
                }
            }
            return result.AsReadOnly();
        }
    }

    public NativeBackendReply Stop(NativeBackendRequest request) => HandleAsync(request with { Operation = "stop" }, CancellationToken.None).GetAwaiter().GetResult();
    public NativeBackendReply Renew(NativeBackendRequest request) => HandleAsync(request with { Operation = "renew" }, CancellationToken.None).GetAwaiter().GetResult();

    public NativeBackendReply ConfirmActive(NativeBackendContext activeContext, RrasCryptoAssociation trustedFresh)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            activeContext = Freeze(activeContext);
            if (!leases.TryGetValue(activeContext.LeaseId, out var lease) || lease.Closing || lease.Confirmed) return new(false, "StageMissingOrAlreadyConfirmed");
            RrasTransportValidation.Context(activeContext, plan, clock.GetUtcNow());
            if (!SameIdentity(lease.Context, activeContext) || activeContext.ExpiresAt > lease.Context.ExpiresAt ||
                trustedFresh.ExpiresAt < activeContext.ExpiresAt) return new(false, "ActiveContextMismatch");
            var request = new NativeBackendRequest("confirm", Guid.NewGuid(), activeContext.LeaseId, activeContext);
            authority.CheckOperation(request, plan); platform.CheckLocalMachine(plan);
            var associated = CallbackAuth(trustedFresh);
            if (!associated.Success) return associated;
            var row = ValidateAssociation(lease);
            authority.VerifyCryptoAssociation(activeContext, row, trustedFresh);
            if (lease.Account is not null) platform.RenewLocalAccount(lease.Account, activeContext.ExpiresAt);
            lease.Context = activeContext; lease.Started = clock.GetTimestamp(); lease.Duration = activeContext.ExpiresAt - clock.GetUtcNow();
            return Confirm(request with { ClientIp = row.ClientIp, LocalIp = plan.GatewayIp });
        }
    }

    internal void TrackObservedConnection(Guid leaseId, RrasConnectionEvidence row)
    {
        lock (gate)
        {
            if (!leases.TryGetValue(leaseId, out var lease)) throw new UnauthorizedAccessException("Bail RRAS absent.");
            EnsureLive(lease);
            if (!Coordinates(lease, row) || !NativeProtocolCompatible(lease, row) || row.SessionId == Guid.Empty ||
                lease.ObservedSessionId is not null && lease.ObservedSessionId != row.SessionId ||
                leases.Values.Any(l => l != lease && (l.ObservedSessionId == row.SessionId || l.Association?.RrasSessionId == row.SessionId)))
                throw new UnauthorizedAccessException("Session native observée ambiguë.");
            lease.ObservedSessionId = row.SessionId; lease.ObservedIdentity = row.ReportedIdentity;
        }
    }

    internal void RegisterPendingObservation(Guid leaseId, Func<IReadOnlyList<RrasConnectionEvidence>, RrasConnectionEvidence?> findOwned)
    {
        lock (gate)
        {
            if (!leases.TryGetValue(leaseId, out var lease) || lease.Closing) throw new UnauthorizedAccessException("Bail RRAS absent.");
            lease.FindPendingOwnedConnection = findOwned;
        }
    }

    internal void RegisterTransportEvidenceValidator(Guid leaseId, Action<RrasConnectionEvidence> validate)
    {
        lock (gate)
        {
            if (!leases.TryGetValue(leaseId, out var lease) || lease.Closing) throw new UnauthorizedAccessException("Bail RRAS absent.");
            lease.ValidateTransportEvidence = validate;
        }
    }

    /// <summary>Renew with fresh parent cryptographic evidence; never extends the old proof implicitly.</summary>
    public NativeBackendReply Renew(NativeBackendRequest request, RrasCryptoAssociation refreshedAssociation)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            ArgumentNullException.ThrowIfNull(request);
            ArgumentNullException.ThrowIfNull(refreshedAssociation);
            request = request with { Operation = "renew", Context = request.Context is null ? null : Freeze(request.Context) };
            if (request.RequestId == Guid.Empty || request.LeaseId == Guid.Empty) return new(false, "RequestRejected");
            authority.CheckOperation(request, plan); platform.CheckLocalMachine(plan);
            if (requests.Count >= 8192 || !requests.Add(request.RequestId)) return new(false, "RequestRejected");
            if (!leases.TryGetValue(request.LeaseId, out var lease) || lease.Closing || !lease.Confirmed) return new(false, "LeaseNotConfirmed");
            var row = ValidateAssociation(lease);
            var next = request.Context ?? throw new InvalidDataException("Contexte renouvelé requis.");
            RrasTransportValidation.Context(next, plan, clock.GetUtcNow());
            if (!SameIdentity(lease.Context, next) || next.ExpiresAt <= lease.Context.ExpiresAt ||
                refreshedAssociation.LeaseId != next.LeaseId || refreshedAssociation.RrasSessionId != row.SessionId ||
                refreshedAssociation.Protocol != next.Protocol || refreshedAssociation.SubjectSid != next.SubjectSid ||
                !string.Equals(refreshedAssociation.ClientCertificateSha256, next.ClientCertificateSha256, StringComparison.OrdinalIgnoreCase) ||
                refreshedAssociation.ExpiresAt < next.ExpiresAt || refreshedAssociation.ExpiresAt - clock.GetUtcNow() > TimeSpan.FromMinutes(3) ||
                refreshedAssociation.ExpiresAt.Offset != TimeSpan.Zero || string.IsNullOrWhiteSpace(refreshedAssociation.EvidenceId) ||
                refreshedAssociation.EvidenceId.Length > 256 || refreshedAssociation.EvidenceId.Any(char.IsControl) || refreshedAssociation.EvidenceId == lease.Association!.EvidenceId)
                return new(false, "FreshCryptoAssociationRequired");
            authority.VerifyCryptoAssociation(next, row, refreshedAssociation);
            if (lease.Account is not null) platform.RenewLocalAccount(lease.Account, next.ExpiresAt);
            lease.Context = next; lease.Association = refreshedAssociation;
            lease.Started = clock.GetTimestamp(); lease.Duration = next.ExpiresAt - clock.GetUtcNow();
            return new(true, "Renewed", ClientIp: row.ClientIp, PeerIp: plan.GatewayIp, InterfaceLuid: row.InterfaceLuid);
        }
    }

    private NativeBackendReply Stage(NativeBackendRequest request)
    {
        var context = request.Context ?? throw new InvalidDataException("Contexte backend requis.");
        RrasTransportValidation.Context(context, plan, clock.GetUtcNow());
        if (context.LeaseId != request.LeaseId || leases.ContainsKey(context.LeaseId) || leases.Count >= 128) return new(false, "LeaseRejected");
        RequireNat();
        var lease = new Lease(context, clock.GetTimestamp(), context.ExpiresAt - clock.GetUtcNow());
        byte[] secret = [];
        try
        {
            if (context.Protocol == "l2tp_ipsec")
            {
                var created = platform.CreateLocalAccount(context.LeaseId, context.ExpiresAt);
                lease.Account = created.Account; secret = created.PasswordUtf8;
            }
            RequireNat();
            RrasTransportValidation.Context(context, plan, clock.GetUtcNow());
            if (clock.GetElapsedTime(lease.Started) >= lease.Duration) throw new UnauthorizedAccessException("Bail expiré durant la préparation SAM.");
            leases.Add(context.LeaseId, lease);
            monitor ??= Task.Run(MonitorAsync);
            return new(true, "Staged", new(plan.GatewayIp, plan.ClientPool, null,
                context.Protocol == "ikev2" ? plan.Ikev2EndpointPort : plan.L2tpEndpointPort, plan.ServerCertificateThumbprint,
                lease.Account?.UserName, lease.Account is null ? null : plan.ServerMachineName, null, secret));
        }
        catch (Exception failure)
        {
            CryptographicOperations.ZeroMemory(secret);
            if (lease.Account is not null)
            {
                // Retain failed owned resources for monitor retries instead of losing the cleanup obligation.
                leases.TryAdd(context.LeaseId, lease);
                monitor ??= Task.Run(MonitorAsync);
                if (!StopInternal(context.LeaseId, "StageFailed").Success)
                    throw new AggregateException("Stage refusé ; nettoyage SAM/RRAS non confirmé et conservé pour nouvelle tentative.", failure);
            }
            throw;
        }
    }
    private NativeBackendReply Confirm(NativeBackendRequest request)
    {
        if (!leases.TryGetValue(request.LeaseId, out var lease) || lease.Closing) return new(false, "LeaseMissingOrClosing");
        var row = ValidateAssociation(lease);
        if (request.ClientIp != row.ClientIp || request.LocalIp != plan.GatewayIp || row.InterfaceLuid is null or 0)
            return new(false, "AddressOrInterfaceMismatch");
        lease.Confirmed = true;
        return new(true, "ConfirmedAfterParentCrypto", ClientIp: row.ClientIp, PeerIp: plan.GatewayIp, InterfaceLuid: row.InterfaceLuid);
    }
    private NativeBackendReply RenewInternal(NativeBackendRequest request)
    {
        if (!leases.TryGetValue(request.LeaseId, out var lease) || lease.Closing || !lease.Confirmed) return new(false, "LeaseNotConfirmed");
        var row = ValidateAssociation(lease);
        var next = request.Context ?? throw new InvalidDataException("Contexte renouvelé requis.");
        RrasTransportValidation.Context(next, plan, clock.GetUtcNow());
        if (!SameIdentity(lease.Context, next) || next.ExpiresAt <= lease.Context.ExpiresAt || next.LeaseId != request.LeaseId)
            return new(false, "RenewalContextMismatch");
        if (lease.Association!.ExpiresAt < next.ExpiresAt) return new(false, "FreshCryptoAssociationRequired");
        // Parent verifier must refresh its independently held cryptographic/revocation evidence for this context.
        authority.VerifyCryptoAssociation(next, row, lease.Association!);
        if (lease.Account is not null) platform.RenewLocalAccount(lease.Account, next.ExpiresAt);
        lease.Context = next; lease.Started = clock.GetTimestamp(); lease.Duration = next.ExpiresAt - clock.GetUtcNow();
        return new(true, "Renewed", ClientIp: row.ClientIp, PeerIp: plan.GatewayIp, InterfaceLuid: row.InterfaceLuid);
    }
    private NativeBackendReply StopInternal(Guid id, string reason)
    {
        if (!leases.TryGetValue(id, out var lease)) return new(true, "AlreadyStopped");
        lease.Closing = true;
        var errors = new List<Exception>();
        if (lease.Account is not null) Try(() => platform.DisableLocalAccount(lease.Account));
        Try(() => authority.RevokeAdmission(lease.Context, reason));
        if (lease.Account is null && lease.ObservedSessionId is null && lease.FindPendingOwnedConnection is not null)
            Try(() =>
            {
                var pending = lease.FindPendingOwnedConnection(platform.ReadConnections());
                if (pending is not null)
                {
                    if (!Coordinates(lease, pending) || !NativeProtocolCompatible(lease, pending)) throw new UnauthorizedAccessException("Connexion de fermeture native incohérente.");
                    lease.ObservedSessionId = pending.SessionId; lease.ObservedIdentity = pending.ReportedIdentity;
                }
            });
        var targetIds = new HashSet<Guid>();
        if (lease.Association is not null) targetIds.Add(lease.Association.RrasSessionId);
        if (lease.ObservedSessionId is not null) targetIds.Add(lease.ObservedSessionId.Value);
        if (lease.Account is not null) Try(() =>
        {
            foreach (var row in platform.ReadConnections().Where(r => TechnicalIdentity(lease, r))) targetIds.Add(row.SessionId);
        });
        foreach (var target in targetIds) Try(() => platform.DisconnectOwnedConnection(target, lease.Account is null ? lease.ObservedIdentity : new(lease.Account.UserName, plan.ServerMachineName)));
        bool closed = false;
        Try(() => closed = !platform.ReadConnections().Any(r => targetIds.Contains(r.SessionId) || lease.Account is not null && TechnicalIdentity(lease, r)));
        if (!closed) errors.Add(new InvalidOperationException("Fermeture RRAS en attente."));
        if (closed && lease.Account is not null)
            Try(() => { platform.DeleteLocalAccount(lease.Account); lease.Account = null; });
        if (errors.Count != 0) return new(false, "CloseUnconfirmed");
        leases.Remove(id);
        return new(true, "Stopped");
        void Try(Action action) { try { action(); } catch (Exception e) { errors.Add(e); } }
    }

    private RrasConnectionEvidence ValidateAssociation(Lease lease)
    {
        EnsureLive(lease);
        var association = lease.Association ?? throw new UnauthorizedAccessException("Association cryptographique parent absente.");
        if (association.ExpiresAt <= clock.GetUtcNow()) throw new UnauthorizedAccessException("Association cryptographique expirée.");
        var row = Find(association.RrasSessionId) ?? throw new UnauthorizedAccessException("Session RRAS disparue.");
        if (!Coordinates(lease, row) || !NativeProtocolCompatible(lease, row)) throw new UnauthorizedAccessException("Session RRAS modifiée.");
        lease.ValidateTransportEvidence?.Invoke(row);
        authority.VerifyCryptoAssociation(lease.Context, row, association);
        return row;
    }
    private RrasConnectionEvidence? Find(Guid id)
    {
        var rows = platform.ReadConnections();
        if (rows.Count > 4096 || rows.Any(r => r.SessionId == Guid.Empty) || rows.Select(r => r.SessionId).Distinct().Count() != rows.Count)
            throw new InvalidDataException("Inventaire RRAS ambigu.");
        return rows.SingleOrDefault(r => r.SessionId == id);
    }
    private bool Coordinates(Lease lease, RrasConnectionEvidence row) => row.ClientIp is not null && row.ServerIp == plan.GatewayIp &&
        row.ClientIp != plan.GatewayIp && RrasTransportValidation.UsableHost(plan.ClientPool, row.ClientIp) &&
        row.Quarantine == 0 && (row.Flags & ~0x3bu) == 0 && (row.Flags & 0x28) == 0 &&
        (lease.Account is null || TechnicalIdentity(lease, row));
    private bool TechnicalIdentity(Lease lease, RrasConnectionEvidence row) => lease.Account is not null &&
        row.ReportedIdentity?.UserName == lease.Account.UserName && row.ReportedIdentity.LogonDomain == plan.ServerMachineName;
    private static bool NativeProtocolCompatible(Lease lease, RrasConnectionEvidence row) => lease.Context.Protocol == "ikev2"
        ? RrasNativeAuthentication.Ikev2CertificateAes256(row) : RrasNativeAuthentication.PppMsChapV2(row);
    private void EnsureLive(Lease lease)
    {
        if (lease.Closing || lease.Context.ExpiresAt <= clock.GetUtcNow() || clock.GetElapsedTime(lease.Started) >= lease.Duration)
            throw new UnauthorizedAccessException("Bail RRAS expiré ou en fermeture.");
        RequireNat();
    }
    private void RequireNat()
    {
        var nat = platform.ReadBorrowedNat(plan.BorrowedNatName);
        if (nat is null || !nat.Active || nat.Name != plan.BorrowedNatName || nat.Prefix != plan.BorrowedNatPrefix)
            throw new UnauthorizedAccessException("NAT emprunté absent ou modifié.");
    }
    private async Task MonitorAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1), clock);
        try
        {
            while (await timer.WaitForNextTickAsync(shutdown.Token))
            {
                lock (gate)
                {
                    if (disposed) break;
                    foreach (var lease in leases.Values.ToArray())
                    {
                        try
                        {
                            platform.CheckLocalMachine(plan);
                            EnsureLive(lease);
                            if (lease.Association is not null) _ = ValidateAssociation(lease);
                        }
                        catch
                        {
                            var result = StopInternal(lease.Context.LeaseId, "ExpiryNatOrAssociationLost");
                            if (!result.Success) MonitorFailure = result.State;
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
        catch (Exception)
        {
            lock (gate)
            {
                MonitorFailure = "MonitorFailed";
                foreach (var id in leases.Keys.ToArray())
                    if (!StopInternal(id, "MonitorFailed").Success) MonitorFailure = "MonitorFailedCloseUnconfirmed";
            }
        }
    }
    public async ValueTask DisposeAsync()
    {
        lock (gate) { if (disposed) return; shutdown.Cancel(); }
        if (monitor is not null) await monitor;
        lock (gate)
        {
            if (disposed) return;
            platform.CheckLocalMachine(plan);
            foreach (var id in leases.Keys.ToArray())
                if (!StopInternal(id, "BackendShutdown").Success) throw new InvalidOperationException("Nettoyage RRAS incomplet.");
            disposed = true;
        }
        shutdown.Dispose();
    }
    private static NativeBackendContext Freeze(NativeBackendContext c) => c.AllowedPrefixes is null || c.DnsServers is null
        ? throw new InvalidDataException("Droits backend absents.") : c with
        { AllowedPrefixes = (string[])c.AllowedPrefixes.Clone(), DnsServers = (string[])c.DnsServers.Clone() };
    private static bool SameIdentity(NativeBackendContext a, NativeBackendContext b) => a with { ExpiresAt = b.ExpiresAt, AllowedPrefixes = b.AllowedPrefixes, DnsServers = b.DnsServers } == b &&
        a.AllowedPrefixes.SequenceEqual(b.AllowedPrefixes) && a.DnsServers.SequenceEqual(b.DnsServers);
    private sealed class Lease(NativeBackendContext context, long started, TimeSpan duration)
    {
        internal NativeBackendContext Context = context;
        internal long Started = started;
        internal TimeSpan Duration = duration;
        internal LocalSamAccount? Account;
        internal RrasCryptoAssociation? Association;
        internal Guid? ObservedSessionId;
        internal RrasReportedIdentity? ObservedIdentity;
        internal Func<IReadOnlyList<RrasConnectionEvidence>, RrasConnectionEvidence?>? FindPendingOwnedConnection;
        internal Action<RrasConnectionEvidence>? ValidateTransportEvidence;
        internal bool Confirmed, Closing;
    }
}
