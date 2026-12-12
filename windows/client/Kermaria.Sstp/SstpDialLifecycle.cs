namespace Kermaria.Sstp;

public enum SstpLifecyclePhase
{
    ActivationDisabled, Idle, Authorizing, Dialing, Verifying, QualifiedCandidate,
    Stopping, Stopped, Rejected, Quarantine, Busy
}

public enum SstpLifecycleReason
{
    None, MissingNativeGuarantees, AuthorityRejected, Cancelled, Deadline,
    NativeFailure, OwnershipUncertain, EvidenceRejected, TeardownUnconfirmed, AlreadyUsed
}

public sealed record SstpLifecycleResult(SstpLifecyclePhase Phase, SstpLifecycleReason Reason, uint? NativeError = null)
{
    public bool LaunchEnabled => false;
    public SstpConnectionState Connection => SstpConnectionState.Unknown;
}

// No public factory for a capability, adapter injection, environment switch, or dial parameters.
// Caller-provided inspection data never becomes authorization.
public sealed class WindowsSstpLifecycle
{
    public Task<SstpLifecycleResult> ConnectAsync(SstpInspectionRequest request, CancellationToken cancellationToken = default) =>
        Task.FromResult(new SstpLifecycleResult(SstpLifecyclePhase.ActivationDisabled,
            cancellationToken.IsCancellationRequested ? SstpLifecycleReason.Cancelled : SstpLifecycleReason.MissingNativeGuarantees));
}

internal enum DialOwnership { None, Exclusive, ReferencedOrAmbiguous }
internal readonly record struct DialStart(uint Error, nint Handle, DialOwnership Ownership);
internal readonly record struct DialNotice(uint State, uint Error);
internal readonly record struct DialStatus(uint Error, uint State, uint ConnectionError);
internal readonly record struct DialProjection(uint Error, bool IsPpp, uint Ipv4Error, uint ClientIpv4)
{
    // Raw RAS projection observations. None proves the principal, transport, or server TLS identity.
    internal uint? ServerIpv4 { get; init; }
    internal uint Ipv6Error { get; init; }
    internal uint CcpError { get; init; }
    internal uint ClientAuthenticationProtocol { get; init; }
    internal uint? ClientAuthenticationData { get; init; }
    internal uint ServerAuthenticationProtocol { get; init; }
    internal uint? ServerAuthenticationData { get; init; }
    internal uint EapTypeId { get; init; }
    internal uint? ServerEapTypeId { get; init; }
    internal bool ClientUsesEap => ClientAuthenticationProtocol ==
        (uint)Windows.Win32.NetworkManagement.Rras.RASPPP_PROJECTION_INFO_SERVER_AUTH_PROTOCOL.RASLCPAP_EAP;
    internal bool Multilink { get; init; }
    public override string ToString() => "DialProjection [masquée]";
}

// Implementations are a trust boundary, not a collection of claims accepted from a public caller.
// There is deliberately no production implementation of the authority lease.
internal interface IDialAuthority
{
    ValueTask<DialAuthorityLease?> AcquireAsync(CancellationToken cancellationToken);
}

internal abstract class DialAuthorityLease : IDisposable
{
    internal abstract SstpInspectionRequest Request { get; }
    internal abstract Guid SessionId { get; }
    internal abstract Guid PolicyId { get; }
    internal abstract RouteSnapshotRequest Routes { get; }
    internal abstract uint ApprovedEapTypeId { get; }
    // Must include signed L3 policy, principal/EAP binding, revocation, PBK path stability,
    // exclusive ownership covering other processes, and a bounded validity period.
    internal abstract bool IsCurrent { get; }
    internal abstract bool OwnsExclusiveConnection { get; }
    // No override: fixture authority can never mint a native dial capability.
    internal NativeDialCapability? NativeCapability => null;
    public abstract void Dispose();
    public override string ToString() => "DialAuthorityLease [masquée]";
}

// Freeze the objects and identifiers used for one attempt. Request and route objects are
// immutable through their normal API; an authority must replace the lease to change them.
// This detects observed drift, it does not authenticate the authority or prevent ABA races.
internal sealed class DialAuthoritySnapshot
{
    internal readonly SstpInspectionRequest Request;
    internal readonly RouteSnapshotRequest Routes;
    internal readonly Guid SessionId, PolicyId;
    internal readonly uint EapTypeId;

    private DialAuthoritySnapshot(DialAuthorityLease lease)
    {
        Request = lease.Request; Routes = lease.Routes;
        SessionId = lease.SessionId; PolicyId = lease.PolicyId; EapTypeId = lease.ApprovedEapTypeId;
    }

    internal static DialAuthoritySnapshot? Capture(DialAuthorityLease lease)
    {
        var snapshot = new DialAuthoritySnapshot(lease);
        return snapshot.SessionId != Guid.Empty && snapshot.PolicyId != Guid.Empty && snapshot.EapTypeId != 0 &&
            WindowsSstpInspector.ValidRequest(snapshot.Request) && WindowsRouteSnapshotObserver.ValidRequest(snapshot.Routes) &&
            snapshot.Matches(lease) ? snapshot : null;
    }

    internal bool Matches(DialAuthorityLease lease) =>
        ReferenceEquals(Request, lease.Request) && ReferenceEquals(Routes, lease.Routes) &&
        SessionId == lease.SessionId && PolicyId == lease.PolicyId && EapTypeId == lease.ApprovedEapTypeId;

    public override string ToString() => "DialAuthoritySnapshot [masquée]";
}

internal interface IRasDialAdapter
{
    // A callback can arrive BEFORE Start returns. An exception means effects are unknown.
    DialStart Start(DialAuthorityLease lease, Action<DialNotice> callback);
    DialStatus Status(nint handle);
    DialProjection Projection(nint handle);
    uint HangUp(nint handle);
    void ReleaseAfterTeardown();
}

// Evidence provider must bind the OS interface/PPP address to this exact owned session,
// attest native SSTP transport, and reconcile baseline/after routes against signed policy.
// The existing route observer alone cannot provide these guarantees.
internal sealed class SessionRouteEvidence
{
    internal required nint ConnectionHandle { get; init; }
    internal required Guid SessionId { get; init; }
    internal required Guid PolicyId { get; init; }
    internal required ulong InterfaceLuid { get; init; }
    internal required uint InterfaceIndex { get; init; }
    internal required uint ClientIpv4 { get; init; }
    internal required bool SstpTransportVerified { get; init; }
    internal required bool BaselineReconciled { get; init; }
    internal required bool Ipv6AndDnsPolicyVerified { get; init; }
    internal required RouteRow[] Rows { get; init; }
    public override string ToString() => "SessionRouteEvidence [masquée]";
}

internal interface ISessionEvidence
{
    bool CaptureBaseline(DialAuthorityLease lease);
    SessionRouteEvidence? Observe(DialAuthorityLease lease, nint handle, DialProjection projection);
    bool ConfirmRoutesRestored(DialAuthorityLease lease);
}

internal sealed record DialTiming(TimeSpan PollInterval, TimeSpan ConnectTimeout, TimeSpan TeardownTimeout)
{
    internal TimeSpan SupervisionInterval { get; init; } = TimeSpan.FromSeconds(1);
    internal bool IsValid => PollInterval >= TimeSpan.FromMilliseconds(1) &&
        PollInterval <= TimeSpan.FromSeconds(1) && ConnectTimeout >= PollInterval &&
        ConnectTimeout <= TimeSpan.FromMinutes(2) && TeardownTimeout >= PollInterval &&
        TeardownTimeout <= TimeSpan.FromMinutes(1) && SupervisionInterval >= TimeSpan.FromMilliseconds(10) &&
        SupervisionInterval <= TimeSpan.FromSeconds(1);
}

// Single use: no adoption by name, reconnect, implicit retry, finalizer hangup, or global cleanup.
internal sealed partial class SstpDialLifecycle
{
    internal const uint Connected = 0x2000, Disconnected = 0x2001, InvalidHandle = 6;
    private readonly IDialAuthority authority;
    private readonly IRasDialAdapter native;
    private readonly ISessionEvidence evidence;
    private readonly DialTiming timing;
    private readonly TimeProvider clock;
    private readonly SemaphoreSlim serial = new(1, 1);
    private readonly CancellationTokenSource stop = new();
    private readonly object notices = new();
    private uint callbackError;
    private bool callbackClosed;
    private bool used, exclusive, hangupIssued;
    private nint handle;
    private DialAuthorityLease? lease;
    private DialAuthoritySnapshot? approved;
    private SstpLifecycleResult result = new(SstpLifecyclePhase.Idle, SstpLifecycleReason.None);
    // Root active AND uncertain cycles even if the caller drops its reference. An unmanaged callback
    // pointer is not a managed GC root. No finalizer or automatic retry can safely replace this.
    private readonly Guid retentionId = Guid.NewGuid();
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, SstpDialLifecycle> retained = [];

    internal SstpDialLifecycle(IDialAuthority authority, IRasDialAdapter native, ISessionEvidence evidence,
        DialTiming timing, TimeProvider? clock = null)
    {
        if (!timing.IsValid) throw new ArgumentOutOfRangeException(nameof(timing));
        this.authority = authority; this.native = native; this.evidence = evidence;
        this.timing = timing; this.clock = clock ?? TimeProvider.System;
    }

    private SstpLifecycleResult Set(SstpLifecyclePhase phase, SstpLifecycleReason reason, uint? error = null)
    {
        result = new(phase, reason, error);
        if (phase is SstpLifecyclePhase.Stopped or SstpLifecyclePhase.Rejected or SstpLifecyclePhase.Quarantine)
            completion.TrySetResult(result);
        return result;
    }

    private void Notify(DialNotice notice)
    {
        // No native calls, waiting, strings, or unbounded queues on the callback thread.
        lock (notices)
        {
            if (callbackClosed) return;
            if (notice.Error != 0) callbackError = callbackError == 0 ? notice.Error : callbackError;
            else if (notice.State == Disconnected || (notice.State & 0x1000) != 0)
                callbackError = callbackError == 0 ? 1u : callbackError; // paused/UI state is fatal
        }
    }

    private uint CallbackError { get { lock (notices) return callbackError; } }

    internal async Task<SstpLifecycleResult> ConnectAsync(CancellationToken cancellationToken = default)
    {
        if (!await serial.WaitAsync(0, CancellationToken.None)) return new(SstpLifecyclePhase.Busy, SstpLifecycleReason.None);
        try
        {
            if (used) return result.Phase == SstpLifecyclePhase.Quarantine ? result :
                new(result.Phase, SstpLifecycleReason.AlreadyUsed);
            used = true;
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, stop.Token);
            var token = linked.Token;
            bool startEntered = false;
            try
            {
                token.ThrowIfCancellationRequested();
                Set(SstpLifecyclePhase.Authorizing, SstpLifecycleReason.None);
                lease = await authority.AcquireAsync(token);
                token.ThrowIfCancellationRequested();
                if (lease is null || !lease.IsCurrent || !lease.OwnsExclusiveConnection ||
                    (approved = DialAuthoritySnapshot.Capture(lease)) is null)
                    return Reject(SstpLifecycleReason.AuthorityRejected);
                if (!evidence.CaptureBaseline(lease) || !lease.IsCurrent || !approved.Matches(lease))
                    return Reject(SstpLifecycleReason.EvidenceRejected);
                token.ThrowIfCancellationRequested();
                if (!lease.IsCurrent || !lease.OwnsExclusiveConnection || !approved.Matches(lease)) return Reject(SstpLifecycleReason.AuthorityRejected);
                Set(SstpLifecyclePhase.Dialing, SstpLifecycleReason.None);
                retained.TryAdd(retentionId, this);
                startEntered = true;
                // Never abandon an in-flight Win32 call on cancellation. Its returned handle must be collected.
                var started = await Task.Run(() => native.Start(lease, Notify), CancellationToken.None);
                handle = started.Handle;
                if (handle == 0)
                    return started.Error != 0 && started.Ownership == DialOwnership.None
                        ? Reject(SstpLifecycleReason.NativeFailure, started.Error)
                        : Quarantine(SstpLifecycleReason.OwnershipUncertain, started.Error);
                exclusive = started.Ownership == DialOwnership.Exclusive && lease.OwnsExclusiveConnection;
                if (!exclusive) return Quarantine(SstpLifecycleReason.OwnershipUncertain);
                if (started.Error != 0) return await TeardownAsync(SstpLifecycleReason.NativeFailure, started.Error);
                long since = clock.GetTimestamp();
                while (clock.GetElapsedTime(since) < timing.ConnectTimeout)
                {
                    token.ThrowIfCancellationRequested();
                    if (!lease.IsCurrent || !lease.OwnsExclusiveConnection || !approved.Matches(lease))
                        return await TeardownAsync(SstpLifecycleReason.AuthorityRejected);
                    uint error = CallbackError;
                    if (error != 0) return await TeardownAsync(SstpLifecycleReason.NativeFailure, error);
                    var status = native.Status(handle);
                    if (status.Error != 0 || status.ConnectionError != 0 || status.State == Disconnected || (status.State & 0x1000) != 0)
                        return await TeardownAsync(SstpLifecycleReason.NativeFailure, status.Error != 0 ? status.Error : status.ConnectionError);
                    if (status.State == Connected)
                    {
                        Set(SstpLifecyclePhase.Verifying, SstpLifecycleReason.None);
                        var projection = native.Projection(handle);
                        var sample = projection.Error == 0 && projection.IsPpp && projection.Ipv4Error == 0 &&
                            projection.ClientUsesEap && projection.EapTypeId == approved.EapTypeId && !projection.Multilink &&
                            PrivateIpv4Prefix.IsPrivateCanonical(projection.ClientIpv4, 32)
                            ? evidence.Observe(lease, handle, projection) : null;
                        var after = native.Status(handle);
                        var projectionAfter = native.Projection(handle);
                        token.ThrowIfCancellationRequested();
                        if (clock.GetElapsedTime(since) >= timing.ConnectTimeout)
                            return await TeardownAsync(SstpLifecycleReason.Deadline);
                        if (!Matches(approved, handle, projection, sample) || after != status || projectionAfter != projection ||
                            CallbackError != 0 || !lease.IsCurrent || !lease.OwnsExclusiveConnection || !approved.Matches(lease))
                            return await TeardownAsync(SstpLifecycleReason.EvidenceRejected);
                        // Internal fixture-testable candidate only. Still never public Connected.
                        qualifiedProjection = projection;
                        Set(SstpLifecyclePhase.QualifiedCandidate, SstpLifecycleReason.None);
                        lifetimeCancellation = cancellationToken.Register(CancelLifetime);
                        supervision = SuperviseAsync();
                        return result;
                    }
                    await Task.Delay(timing.PollInterval, clock, token);
                }
                return await TeardownAsync(SstpLifecycleReason.Deadline);
            }
            catch (OperationCanceledException)
            {
                return handle != 0 ? await TeardownAsync(SstpLifecycleReason.Cancelled) :
                    startEntered ? Quarantine(SstpLifecycleReason.OwnershipUncertain) : Reject(SstpLifecycleReason.Cancelled);
            }
            catch (Exception)
            {
                // Never expose provider exceptions (which can contain credentials or identifiers).
                if (handle != 0) return await TeardownAsync(SstpLifecycleReason.NativeFailure);
                return startEntered ? Quarantine(SstpLifecycleReason.OwnershipUncertain) : Reject(SstpLifecycleReason.AuthorityRejected);
            }
        }
        finally { serial.Release(); }
    }

    private static bool Matches(DialAuthoritySnapshot approved, nint handle, DialProjection projection, SessionRouteEvidence? sample) =>
        sample is not null && sample.ConnectionHandle == handle && sample.SessionId == approved.SessionId && sample.PolicyId == approved.PolicyId &&
        sample.InterfaceLuid == approved.Routes.InterfaceLuid && sample.InterfaceIndex == approved.Routes.InterfaceIndex &&
        sample.ClientIpv4 == projection.ClientIpv4 && sample.SstpTransportVerified && sample.BaselineReconciled &&
        sample.Ipv6AndDnsPolicyVerified && sample.Rows is { Length: <= 4096 } &&
        WindowsRouteSnapshotObserver.Evaluate(approved.Routes, sample.Rows).State == RouteObservationState.ExpectedRoutesObserved;

    internal async Task<SstpLifecycleResult> StopAsync()
    {
        // Also cancels a Connect currently holding the serializer. Cleanup ignores caller cancellation.
        stop.Cancel();
        await serial.WaitAsync(CancellationToken.None);
        try
        {
            if (result.Phase is SstpLifecyclePhase.Quarantine or SstpLifecyclePhase.Stopped or SstpLifecyclePhase.Rejected) return result;
            if (!used) { used = true; return Reject(SstpLifecycleReason.Cancelled); }
            return await TeardownAsync(Volatile.Read(ref callerCancelled) != 0 ? SstpLifecycleReason.Cancelled : SstpLifecycleReason.None);
        }
        finally { serial.Release(); }
    }

    private SstpLifecycleResult Reject(SstpLifecycleReason reason, uint? error = null)
    {
        // No dial handle was acquired. Do not publish Disconnected as an OS observation.
        try { lease?.Dispose(); lease = null; approved = null; }
        catch (Exception) { return Quarantine(SstpLifecycleReason.TeardownUnconfirmed); }
        retained.TryRemove(retentionId, out _);
        return Set(SstpLifecyclePhase.Rejected, reason, error);
    }

    private SstpLifecycleResult Quarantine(SstpLifecycleReason reason, uint? error = null)
    {
        retained.TryAdd(retentionId, this);
        return Set(SstpLifecyclePhase.Quarantine, reason, error);
    }

    private async Task<SstpLifecycleResult> TeardownAsync(SstpLifecycleReason reason, uint? originalError = null)
    {
        if (result.Phase == SstpLifecyclePhase.Quarantine) return result;
        if (handle == 0 || !exclusive || lease is null) return Quarantine(SstpLifecycleReason.OwnershipUncertain);
        Set(SstpLifecyclePhase.Stopping, reason, originalError);
        try
        {
            // Expired authorization still requires cleanup, but lost exclusive ownership forbids it.
            if (!lease.OwnsExclusiveConnection) return Quarantine(SstpLifecycleReason.OwnershipUncertain);
            if (!hangupIssued)
            {
                hangupIssued = true; // before the call: an exception must never trigger a second HangUp
                uint error = native.HangUp(handle);
                if (error is not (0 or InvalidHandle)) return Quarantine(SstpLifecycleReason.TeardownUnconfirmed, error);
            }
            long since = clock.GetTimestamp();
            while (clock.GetElapsedTime(since) < timing.TeardownTimeout)
            {
                if (!lease.OwnsExclusiveConnection) return Quarantine(SstpLifecycleReason.OwnershipUncertain);
                var status = native.Status(handle);
                if (status.Error == InvalidHandle)
                {
                    if (!lease.OwnsExclusiveConnection) return Quarantine(SstpLifecycleReason.OwnershipUncertain);
                    lock (notices) callbackClosed = true;
                    native.ReleaseAfterTeardown();
                    handle = 0;
                    if (approved is null || !approved.Matches(lease) || !evidence.ConfirmRoutesRestored(lease) || !approved.Matches(lease))
                        return Quarantine(SstpLifecycleReason.TeardownUnconfirmed);
                    lease.Dispose(); lease = null; approved = null;
                    lifetimeCancellation.Unregister();
                    retained.TryRemove(retentionId, out _);
                    return Set(SstpLifecyclePhase.Stopped, reason, originalError);
                }
                if (status.Error != 0) return Quarantine(SstpLifecycleReason.TeardownUnconfirmed, status.Error);
                await Task.Delay(timing.PollInterval, clock, CancellationToken.None);
            }
            return Quarantine(SstpLifecycleReason.TeardownUnconfirmed);
        }
        catch (Exception) { return Quarantine(SstpLifecycleReason.TeardownUnconfirmed); }
    }
}
