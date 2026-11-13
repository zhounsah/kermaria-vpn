using Kermaria.NetworkAccess;
using Kermaria.Rras;
using Windows.Win32;
using Windows.Win32.NetworkManagement.Rras;

namespace Kermaria.NativeGateway.Transport;

public sealed record ExpectedIkeMachinePrincipal(string Domain, string UserName, string EvidenceId, DateTimeOffset ExpiresAt);
public interface IIkeMachinePrincipalResolver
{
    ExpectedIkeMachinePrincipal? ResolveExpectedIkeMachinePrincipal(NativeBackendContext context);
}
public sealed record RrasActualCryptoIdentity(string Kind, string Domain, string UserName,
    uint AuthenticationProtocol, uint EncryptionMethod, bool ClientCertificateThumbprintAvailable)
{
    public L2tpIpsecEvidence? IpsecEvidence { get; init; }
}
public sealed record RrasObservedBinding(string ClientIp, string PeerIp, ulong InterfaceLuid,
    Guid InterfaceGuid, Guid RrasSessionId, string Protocol, RrasActualCryptoIdentity ActualCryptoIdentity,
    bool CreatedAfterStage, DateTimeOffset ObservedAt);
public sealed record RrasOpenResult(RrasTransportHolder Holder, NativeBackendStage StageMaterial);

public sealed class RrasTransportHolder
{
    internal readonly object Owner;
    internal NativeBackendContext Context;
    internal ExpectedIkeMachinePrincipal? ExpectedIke;
    internal readonly HashSet<Guid> BeforeStage;
    internal readonly DateTimeOffset StageStartedAt;
    internal readonly string? TechnicalUser;
    internal bool Closed;
    internal bool Observed;
    internal HashSet<ulong> BeforeIpsec = [];
    internal RrasObservedBinding? LastBinding;
    internal RrasTransportHolder(object owner, NativeBackendContext context, ExpectedIkeMachinePrincipal? expected,
        HashSet<Guid> before, DateTimeOffset started, string? technicalUser)
        => (Owner, Context, ExpectedIke, BeforeStage, StageStartedAt, TechnicalUser) = (owner, context, expected, before, started, technicalUser);
    public Guid LeaseId => Context.LeaseId;
    public override string ToString() => "RrasTransportHolder { opaque }";
}

/// <summary>Real local native observation BEFORE parent user/mTLS association. No identity inference from IP.</summary>
public sealed class RrasTransportFacade : IAsyncDisposable
{
    private readonly object owner = new();
    private readonly RrasTransportPlan plan;
    private readonly RrasLifecycle lifecycle;
    private readonly IRrasLifecyclePlatform platform;
    private readonly IIkeMachinePrincipalResolver resolver;
    private readonly TimeProvider clock;
    private readonly IL2tpIpsecEvidenceSource ipsec;
    private readonly RrasL2tpNativePortPolicy? l2tpPortPolicy;
    public RrasTransportFacade(RrasTransportPlan plan, RrasLifecycle lifecycle, IRrasLifecyclePlatform platform,
        IIkeMachinePrincipalResolver resolver, TimeProvider? clock = null,
        IL2tpIpsecEvidenceSource? ipsec = null, RrasL2tpNativePortPolicy? l2tpPortPolicy = null)
    {
        RrasTransportValidation.Plan(plan);
        this.plan = plan; this.lifecycle = lifecycle ?? throw new ArgumentNullException(nameof(lifecycle));
        this.platform = platform ?? throw new ArgumentNullException(nameof(platform));
        this.resolver = resolver ?? throw new ArgumentNullException(nameof(resolver)); this.clock = clock ?? TimeProvider.System;
        this.ipsec = ipsec ?? new WindowsL2tpIpsecEvidenceSource(); this.l2tpPortPolicy = l2tpPortPolicy;
    }

    public static RrasTransportFacade CreateWindows(RrasTransportPlan plan, IRrasLifecycleAuthority authority, IIkeMachinePrincipalResolver resolver)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(6, 1)) throw new PlatformNotSupportedException("Windows RRAS requis.");
        var platform = new WindowsRrasLifecyclePlatform();
        return new(plan, new RrasLifecycle(plan, authority, platform, TimeProvider.System), platform, resolver);
    }

    public static RrasTransportFacade CreateWindows(RrasTransportPlan plan, IRrasLifecycleAuthority authority,
        IIkeMachinePrincipalResolver resolver, RrasL2tpNativePortPolicy l2tpPortPolicy)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(6, 1)) throw new PlatformNotSupportedException("Windows RRAS requis.");
        ArgumentNullException.ThrowIfNull(l2tpPortPolicy);
        var platform = new WindowsRrasLifecyclePlatform();
        return new(plan, new RrasLifecycle(plan, authority, platform, TimeProvider.System), platform, resolver,
            l2tpPortPolicy: l2tpPortPolicy);
    }

    public async Task<RrasOpenResult> OpenAsync(NativeBackendContext context, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        context = context with { AllowedPrefixes = (string[])context.AllowedPrefixes.Clone(), DnsServers = (string[])context.DnsServers.Clone() };
        RrasTransportValidation.Context(context, plan, clock.GetUtcNow());
        ExpectedIkeMachinePrincipal? expected = null;
        if (context.Protocol == "ikev2")
        {
            expected = resolver.ResolveExpectedIkeMachinePrincipal(context);
            if (!ValidExpected(expected, context.ExpiresAt)) throw new UnauthorizedAccessException("Principal machine IKE autoritatif absent, ambigu ou expiré.");
        }
        platform.CheckLocalMachine(plan);
        var started = clock.GetUtcNow();
        var before = platform.ReadConnections().Select(r => r.SessionId).ToHashSet();
        var beforeIpsec = context.Protocol == "l2tp_ipsec" ? ipsec.Read().AllContextIds.ToHashSet() : [];
        var reply = await lifecycle.HandleAsync(new("stage", Guid.NewGuid(), context.LeaseId, context), cancellationToken);
        if (!reply.Success || reply.Stage is null) throw new InvalidOperationException("Stage RRAS refusé : " + reply.State);
        var holder = new RrasTransportHolder(owner, context, expected, before, started, reply.Stage.UserName);
        holder.BeforeIpsec = beforeIpsec;
        if (context.Protocol == "l2tp_ipsec") lifecycle.RegisterTransportEvidenceValidator(context.LeaseId, row => _ = RequireL2tpProtection(holder, row));
        if (expected is not null)
            lifecycle.RegisterPendingObservation(context.LeaseId, rows =>
            {
                var possible = rows.Where(r => !holder.BeforeStage.Contains(r.SessionId) &&
                    string.Equals(r.ReportedIdentity?.UserName, expected.UserName, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(r.ReportedIdentity?.LogonDomain, expected.Domain, StringComparison.OrdinalIgnoreCase)).ToArray();
                var matches = possible.Where(r => CreatedAfter(holder, r) && RrasNativeAuthentication.Ikev2CertificateAes256(r) &&
                    string.Equals(r.ReportedIdentity?.UserName, expected.UserName, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(r.ReportedIdentity?.LogonDomain, expected.Domain, StringComparison.OrdinalIgnoreCase)).ToArray();
                if (matches.Length > 1 || matches.Length != possible.Length) throw new UnauthorizedAccessException("Connexions natives du principal machine ambiguës ou non prouvées après stage ; fermeture refusée.");
                return matches.SingleOrDefault();
            });
        return new(holder, reply.Stage);
    }

    public Task<RrasObservedBinding?> ObserveAsync(RrasTransportHolder holder, string nativeClientIp, CancellationToken cancellationToken)
    {
        Check(holder); cancellationToken.ThrowIfCancellationRequested();
        if (holder.Context.ExpiresAt <= clock.GetUtcNow()) throw new UnauthorizedAccessException("Holder RRAS expiré.");
        platform.CheckLocalMachine(plan);
        var nat = platform.ReadBorrowedNat(plan.BorrowedNatName);
        if (nat is null || !nat.Active || nat.Prefix != plan.BorrowedNatPrefix || nat.Name != plan.BorrowedNatName)
        {
            _ = lifecycle.Stop(new("stop", Guid.NewGuid(), holder.LeaseId));
            throw new UnauthorizedAccessException("NAT emprunté indisponible.");
        }
        if (!RrasTransportValidation.UsableHost(plan.ClientPool, nativeClientIp) || nativeClientIp == plan.GatewayIp) throw new InvalidDataException("IP RRAS hors pool.");
        var all = platform.ReadConnections();
        var candidates = all.Where(r => r.ClientIp == nativeClientIp).ToArray();
        if (candidates.Length == 0) return Task.FromResult<RrasObservedBinding?>(null);
        if (candidates.Length != 1) throw new UnauthorizedAccessException("IP RRAS ambiguë.");
        var row = candidates[0];
        bool created = CreatedAfter(holder, row);
        if (!created || row.ServerIp != plan.GatewayIp || row.Quarantine != 0 || (row.Flags & ~0x3bu) != 0 || (row.Flags & 0x28) != 0 ||
            row.InterfaceLuid is null or 0 || row.InterfaceGuid is null || row.InterfaceGuid == Guid.Empty || row.ReportedIdentity is null)
            throw new UnauthorizedAccessException("Session native absente, ancienne ou incomplète.");
        string protocol, kind;
        L2tpIpsecEvidence? protection = null;
        if (holder.Context.Protocol == "ikev2")
        {
            var expected = holder.ExpectedIke;
            var current = resolver.ResolveExpectedIkeMachinePrincipal(holder.Context);
            if (!ValidExpected(current, holder.Context.ExpiresAt) || current != expected || !RrasNativeAuthentication.Ikev2CertificateAes256(row) ||
                !string.Equals(row.ReportedIdentity.UserName, expected!.UserName, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(row.ReportedIdentity.LogonDomain, expected.Domain, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("Identité machine/certificat IKE rapportée par MPR différente de la source autoritative.");
            protocol = "ikev2"; kind = "MprIkev2CertificateAes256ReportedIdentity";
        }
        else
        {
            if (!RrasNativeAuthentication.PppMsChapV2(row) || row.ReportedIdentity.UserName != holder.TechnicalUser || row.ReportedIdentity.LogonDomain != plan.ServerMachineName)
                throw new UnauthorizedAccessException("Identité SAM technique RRAS différente.");
            protection = RequireL2tpProtection(holder, row);
            protocol = "l2tp_ipsec"; kind = "MprL2tpIpsecCertificateMsChapV2ReportedIdentity";
        }
        lifecycle.TrackObservedConnection(holder.LeaseId, row);
        holder.Observed = true;
        var binding = new RrasObservedBinding(nativeClientIp, plan.GatewayIp, row.InterfaceLuid.Value,
            row.InterfaceGuid.Value, row.SessionId, protocol,
            new(kind, row.ReportedIdentity.LogonDomain, row.ReportedIdentity.UserName, row.AuthenticationProtocol,
                protection?.Cipher ?? row.EncryptionMethod, protection is not null) { IpsecEvidence = protection }, created, row.ObservedAt);
        holder.LastBinding = binding;
        return Task.FromResult<RrasObservedBinding?>(binding);
    }

    public Task<RrasObservedBinding?> ObservePendingAsync(RrasTransportHolder holder, CancellationToken cancellationToken)
    {
        Check(holder); cancellationToken.ThrowIfCancellationRequested(); platform.CheckLocalMachine(plan);
        var rows = platform.ReadConnections().Where(r => CreatedAfter(holder, r) && r.ReportedIdentity is not null &&
            (holder.Context.Protocol == "ikev2"
                ? string.Equals(r.ReportedIdentity.UserName, holder.ExpectedIke?.UserName, StringComparison.OrdinalIgnoreCase) &&
                  string.Equals(r.ReportedIdentity.LogonDomain, holder.ExpectedIke?.Domain, StringComparison.OrdinalIgnoreCase)
                : r.ReportedIdentity.UserName == holder.TechnicalUser && r.ReportedIdentity.LogonDomain == plan.ServerMachineName)).ToArray();
        if (rows.Length == 0) return Task.FromResult<RrasObservedBinding?>(null);
        if (rows.Length != 1 || rows[0].ClientIp is null || PhysicalIp(rows[0].TransportRemoteEndpoint) != holder.Context.TransportClientIp)
            throw new UnauthorizedAccessException("Session RRAS pending ambiguë ou source physique différente.");
        // Client IP is taken from native MPR only, never from a client confirmation claim.
        return ObserveAsync(holder, rows[0].ClientIp!, cancellationToken);
    }

    public async Task<NativeBackendReply> ConfirmAsync(RrasTransportHolder holder, NativeBackendContext activeCtx,
        RrasCryptoAssociation trustedFresh, CancellationToken cancellationToken)
    {
        Check(holder); cancellationToken.ThrowIfCancellationRequested();
        var observed = await ObservePendingAsync(holder, cancellationToken);
        if (observed is null || !observed.CreatedAfterStage || observed.Protocol != holder.Context.Protocol ||
            observed.RrasSessionId != trustedFresh.RrasSessionId || activeCtx.LeaseId != holder.LeaseId ||
            holder.Context.Protocol == "l2tp_ipsec" && observed.ActualCryptoIdentity.IpsecEvidence is null)
            return new(false, "NativeCryptoProofMissing");
        var reply = lifecycle.ConfirmActive(activeCtx, trustedFresh);
        if (reply.Success) holder.Context = activeCtx with { AllowedPrefixes = (string[])activeCtx.AllowedPrefixes.Clone(), DnsServers = (string[])activeCtx.DnsServers.Clone() };
        return reply;
    }

    private L2tpIpsecEvidence RequireL2tpProtection(RrasTransportHolder holder, RrasConnectionEvidence row)
    {
        if (!RrasNativeAuthentication.PppMsChapV2(row)) throw new UnauthorizedAccessException("Authentification PPP MS-CHAPv2 non prouvée.");
        var p = row.NativePort;
        if (p is null || l2tpPortPolicy is null || p.ConnectionHandle == 0 || p.PortHandle == 0 || p.Condition != (uint)RAS_PORT_CONDITION.RAS_PORT_AUTHENTICATED ||
            p.DeviceType != l2tpPortPolicy.DeviceType || p.MediaName != l2tpPortPolicy.MediaName || p.DeviceName != l2tpPortPolicy.DeviceName)
            throw new UnauthorizedAccessException("Marqueurs natifs du port L2TP absents ou non approuvés exactement.");
        string? remote = PhysicalIp(row.TransportRemoteEndpoint), local = PhysicalIp(row.TransportLocalEndpoint);
        if (remote is null || local is null || remote != holder.Context.TransportClientIp) throw new UnauthorizedAccessException("Endpoints physiques RRAS absents ou différents.");
        var snapshot = ipsec.Read();
        if (snapshot.ObservedAt < holder.StageStartedAt || clock.GetUtcNow() - snapshot.ObservedAt > TimeSpan.FromSeconds(5))
            throw new UnauthorizedAccessException("Capture IPsec périmée.");
        var matches = snapshot.ProvenPairs.Where(s => !holder.BeforeIpsec.Contains(s.SaContextId) && s.LocalIp == local && s.RemoteIp == remote &&
            s.LocalPort == 1701 && s.RemotePort == 1701).ToArray();
        if (matches.Length != 1) throw new UnauthorizedAccessException("SA L2TP/IPsec nouvelle absente ou ambiguë.");
        return matches[0];
    }
    private static string? PhysicalIp(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint)) return null;
        if (System.Net.IPAddress.TryParse(endpoint, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && ip.ToString() == endpoint) return endpoint;
        if (System.Net.IPEndPoint.TryParse(endpoint, out var ep) && ep.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) return ep.Address.ToString();
        return null;
    }

    public async Task CloseAsync(RrasTransportHolder holder, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(holder);
        if (!ReferenceEquals(holder.Owner, owner)) throw new UnauthorizedAccessException("Holder RRAS étranger.");
        if (holder.Closed) return;
        long started = clock.GetTimestamp();
        while (true)
        {
            // Cleanup must get one attempt even when the caller's stage/confirm token was cancelled.
            var reply = lifecycle.Stop(new("stop", Guid.NewGuid(), holder.LeaseId));
            if (reply.Success) { holder.Closed = true; return; }
            cancellationToken.ThrowIfCancellationRequested();
            if (clock.GetElapsedTime(started) >= TimeSpan.FromSeconds(10)) throw new TimeoutException("Déconnexion RRAS non confirmée ; utilisateur non supprimé avant disparition de la connexion.");
            await Task.Delay(TimeSpan.FromMilliseconds(200), cancellationToken);
        }
    }

    public ValueTask DisposeAsync() => lifecycle.DisposeAsync();
    private static bool CreatedAfter(RrasTransportHolder holder, RrasConnectionEvidence row) =>
        !holder.BeforeStage.Contains(row.SessionId) && row.ObservedAt >= holder.StageStartedAt &&
        row.ObservedAt.AddSeconds(-(double)row.ConnectionDurationSeconds - 1) >= holder.StageStartedAt;

    public Task<NativeBackendReply> RenewAsync(RrasTransportHolder holder, NativeBackendContext context,
        RrasCryptoAssociation refreshedAssociation, CancellationToken cancellationToken)
    {
        Check(holder); cancellationToken.ThrowIfCancellationRequested();
        ExpectedIkeMachinePrincipal? expected = null;
        if (context.Protocol == "ikev2")
        {
            expected = resolver.ResolveExpectedIkeMachinePrincipal(context);
            if (!ValidExpected(expected, context.ExpiresAt) ||
                !string.Equals(expected!.Domain, holder.ExpectedIke?.Domain, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(expected.UserName, holder.ExpectedIke?.UserName, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException("Principal machine renouvelé absent ou différent.");
        }
        var reply = lifecycle.Renew(new("renew", Guid.NewGuid(), holder.LeaseId, context), refreshedAssociation);
        if (reply.Success)
        {
            holder.Context = context with { AllowedPrefixes = (string[])context.AllowedPrefixes.Clone(), DnsServers = (string[])context.DnsServers.Clone() };
            holder.ExpectedIke = expected;
        }
        return Task.FromResult(reply);
    }
    private void Check(RrasTransportHolder holder)
    {
        ArgumentNullException.ThrowIfNull(holder);
        if (!ReferenceEquals(holder.Owner, owner) || holder.Closed) throw new UnauthorizedAccessException("Holder RRAS étranger ou fermé.");
    }
    private bool ValidExpected(ExpectedIkeMachinePrincipal? value, DateTimeOffset leaseExpiry) => value is not null &&
        !string.IsNullOrWhiteSpace(value.Domain) && value.Domain.Length <= 255 && !value.Domain.Any(char.IsControl) &&
        value.UserName is { Length: > 1 and <= 256 } && value.UserName.EndsWith('$') && !value.UserName.Any(char.IsControl) &&
        !string.IsNullOrWhiteSpace(value.EvidenceId) && value.EvidenceId.Length <= 256 && !value.EvidenceId.Any(char.IsControl) &&
        value.ExpiresAt.Offset == TimeSpan.Zero && value.ExpiresAt > clock.GetUtcNow() && value.ExpiresAt >= leaseExpiry;
}
