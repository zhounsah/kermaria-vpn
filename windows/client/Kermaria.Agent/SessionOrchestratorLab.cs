using System.IO;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;

namespace Kermaria.Agent;

// LAB_ONLY. This is a locally supplied authorization profile. It must itself
// be provisioned through a trusted channel; comparing it is not authorization
// from the server and does not activate the kernel data plane.
internal sealed class AuthorizedSessionProfileLab
{
    private readonly byte[] instanceId, mac;
    internal ulong Luid { get; }
    internal string Organization { get; }
    internal string Hub { get; }
    internal ReadOnlySpan<byte> InstanceId => instanceId;
    internal ReadOnlySpan<byte> Mac => mac;

    internal AuthorizedSessionProfileLab(ulong luid, byte[] instanceId, byte[] mac, string organization, string hub)
    {
        ArgumentNullException.ThrowIfNull(instanceId);
        ArgumentNullException.ThrowIfNull(mac);
        if (luid == 0 || instanceId.Length != 16 || instanceId.All(b => b == 0) ||
            mac.Length != 6 || (mac[0] & 3) != 2) throw new ArgumentException("Identité du profil invalide");
        _ = QuicAdmissionLab.Request(organization, hub);
        Luid = luid; this.instanceId = (byte[])instanceId.Clone(); this.mac = (byte[])mac.Clone();
        Organization = organization; Hub = hub;
    }
    internal bool Matches(DriverIdentityLab identity) => identity.Luid == Luid && identity.Generation != 0 &&
        identity.InstanceId.Span.SequenceEqual(instanceId) && identity.Mac.Span.SequenceEqual(mac);
}

// KVK1's 16-byte organization field has no security meaning on its own.
// This stable namespace-separated label is NOT an activation format, a MAC,
// or a substitute for a signed server binding. Kernel/server agreement remains
// required before it can be used in data IOCTLs.
internal static class OrganizationTagLab
{
    internal static byte[] ForId(string organization)
    {
        _ = QuicAdmissionLab.Request(organization, "tag");
        var bytes = Encoding.ASCII.GetBytes("KermariaVPN/KVK1/organization/v1\0" + organization);
        return SHA256.HashData(bytes)[..16];
    }
}

internal interface ISessionControlLab : IDisposable
{
    void VerifyCapabilities();
    DriverIdentityLab QueryIdentity(ulong luid);
    DriverIdentityLab BindIdentity(ulong luid);
    void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl);
    void RenewLease(SessionLeaseProtocolLab proposal, ulong ttl);
    void RevokeLease(SessionLeaseProtocolLab proposal);
}

internal sealed class SessionControlLab(DriverControlLab control) : ISessionControlLab
{
    public void VerifyCapabilities() => control.VerifyCapabilities();
    public DriverIdentityLab QueryIdentity(ulong luid) => control.QueryIdentity(luid);
    public DriverIdentityLab BindIdentity(ulong luid) => control.BindIdentity(luid);
    public void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl) => control.ActivateLease(proposal, ttl);
    public void RenewLease(SessionLeaseProtocolLab proposal, ulong ttl) => control.RenewLease(proposal, ttl);
    public void RevokeLease(SessionLeaseProtocolLab proposal) => control.RevokeLease(proposal);
    internal DriverFrameEndpointLab OpenDataEndpoint(DriverIdentityLab identity, FrameBridgeBinding binding) =>
        control.OpenDataEndpoint(identity, binding);
    public void Dispose() => control.Dispose();
}

internal enum SessionResultLab { DriverDataUnavailable }

// This checks that the negotiated kernel contract exists; it does not attest
// that either pump is running or authorize a link transition.
internal interface IKernelReadinessGateLab
{
    void RequireAvailable(FrameBridgeBinding binding);
}

internal sealed class UnavailableKernelReadinessGateLab : IKernelReadinessGateLab
{
    public void RequireAvailable(FrameBridgeBinding binding) =>
        throw new NotSupportedException("Contrat noyau d'admission et de disponibilité TX/RX absent");
}

// LAB_ONLY: the SCM path attempts frames only after identity and QUIC admission.
// The current kernel denies TX/RX, so no connected VPN is ever reported.
// DeviceIoControl calls are synchronous; cancellation is checked immediately
// before and after them, not while a driver call is blocked.
internal static class SessionOrchestratorLab
{
    internal static Task<SessionResultLab> RunAsync(AuthorizedSessionProfileLab profile,
        QuicTransportOptionsLab options, CancellationToken token, Action<string>? report = null) =>
        RunCoreAsync(profile, options, () => new SessionControlLab(DriverControlLab.Open()),
            async (config, cancellation) => await QuicTransportLab.ConnectV3Async(config, cancellation).ConfigureAwait(false),
            token, runFrames: (control, identity, binding, transport, lease, cancellation) =>
                RunRealFramesAsync(control, identity, binding, transport, lease, cancellation, report), verifyAdmission: VerifyRealAdmission,
            kernelReadiness: new UnavailableKernelReadinessGateLab());

    private static FrameBridgeBinding VerifyRealAdmission(IAsyncDisposable transport,
        AuthorizedSessionProfileLab profile, DriverIdentityLab identity, FrameBridgeBinding requested)
    {
        if (transport is not QuicTransportLab quic || quic.AdmissionV3 is not { } admission ||
            !admission.Matches(profile, identity) || quic.Binding.Instance != requested.Instance ||
            quic.Binding.Organization != requested.Organization || quic.Binding.Hub != requested.Hub ||
            quic.Binding.Generation != requested.Generation)
            throw new AuthenticationException("Liaison QUIC/politique et identité PnP incohérentes");
        return quic.Binding;
    }

    private static async Task RunRealFramesAsync(ISessionControlLab control, DriverIdentityLab identity,
        FrameBridgeBinding binding, IAsyncDisposable transport, SessionLeaseProtocolLab lease,
        CancellationToken token, Action<string>? report)
    {
        if (control is not SessionControlLab local || transport is not ILabFrameEndpoint quic)
            throw new InvalidOperationException("Endpoints de données LAB_ONLY incompatibles");
        await using var adapter = local.OpenDataEndpoint(identity, binding);
        if (transport is not QuicTransportLab { AdmissionV3: { } admission })
            throw new AuthenticationException("Admission KVP3 absente");
        await RunFramesWithRenewalAsync(control, lease, binding, adapter, quic, token,
            leaseTtl: () => admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl), report: report).ConfigureAwait(false);
    }

    internal static async Task RunFramesWithRenewalAsync(ISessionControlLab control, SessionLeaseProtocolLab lease,
        FrameBridgeBinding binding, ILabFrameEndpoint adapter, ILabFrameEndpoint transport,
        CancellationToken token, TimeSpan? renewalInterval = null, Func<ulong>? leaseTtl = null, Action<string>? report = null,
        TimeSpan? revokeObservationTimeout = null)
    {
        var observationTimeout = revokeObservationTimeout ?? TimeSpan.FromSeconds(2);
        if (observationTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(revokeObservationTimeout));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var directionStopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var cancellation = token.Register(() => directionStopped.TrySetResult());
        long txPull = 0, quicWrite = 0, quicRead = 0, rxPush = 0;
        void Observe(string name)
        {
            switch (name)
            {
                case "tx_pull": Interlocked.Increment(ref txPull); break;
                case "quic_write": Interlocked.Increment(ref quicWrite); break;
                case "quic_read": Interlocked.Increment(ref quicRead); break;
                case "rx_push": Interlocked.Increment(ref rxPush); break;
            }
        }
        var bridge = FrameBridgeLab.RunAsync(binding, adapter, transport, stop.Token,
            () => directionStopped.TrySetResult(), Observe);
        var renew = RenewUntilStoppedAsync(control, lease, renewalInterval ?? TimeSpan.FromSeconds(10), stop.Token, leaseTtl);
        // A policy can expire between renewals. Recheck while frames flow so
        // the local endpoint closes promptly even when no KVR1 is due.
        Task? expiry = leaseTtl is null ? null : WatchAdmissionAsync(leaseTtl, stop.Token);
        Task[] runners = expiry is null ? [bridge, renew] : [bridge, renew, expiry];
        try
        {
            var first = await Task.WhenAny(runners.Append(directionStopped.Task)).ConfigureAwait(false);
            // Cancel the other direction and stop renewal before attempting KVX1.
            // A synchronous IOCTL may still be in flight; KVX1 can return busy.
            stop.Cancel();
            var revoke = Task.Run(() => control.RevokeLease(lease));
            if (await Task.WhenAny(revoke, Task.Delay(observationTimeout)).ConfigureAwait(false) != revoke)
                report?.Invoke("early_revoke_pending_timeout");
            // A timeout is not completion. Keep owning the handle, lease and
            // pumps until the IOCTL returns; the supervisor may fail meanwhile.
            try { await revoke.ConfigureAwait(false); report?.Invoke("early_revoke_acknowledged"); }
            catch { report?.Invoke("early_revoke_unconfirmed"); }
            if (first == directionStopped.Task)
            {
                token.ThrowIfCancellationRequested();
                await bridge.ConfigureAwait(false);
                throw new IOException("Direction LAB_ONLY arrêtée");
            }
            await first.ConfigureAwait(false);
            throw new IOException("Pompe de données LAB_ONLY arrêtée sans annulation");
        }
        finally
        {
            stop.Cancel();
            try { await Task.WhenAll(runners).ConfigureAwait(false); }
            catch { /* The first task's result above remains authoritative. */ }
            report?.Invoke($"frames session={binding.Session} generation={binding.Generation} tx_pull={Interlocked.Read(ref txPull)} quic_write={Interlocked.Read(ref quicWrite)} quic_read={Interlocked.Read(ref quicRead)} rx_push={Interlocked.Read(ref rxPush)}");
        }
    }

    private static async Task WatchAdmissionAsync(Func<ulong> leaseTtl, CancellationToken token)
    {
        while (true)
        {
            await Task.Delay(TimeSpan.FromSeconds(1), token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            _ = leaseTtl();
        }
    }

    private static async Task RenewUntilStoppedAsync(ISessionControlLab control, SessionLeaseProtocolLab lease,
        TimeSpan interval, CancellationToken token, Func<ulong>? leaseTtl)
    {
        if (interval <= TimeSpan.Zero || interval >= TimeSpan.FromSeconds(30))
            throw new ArgumentOutOfRangeException(nameof(interval));
        while (true)
        {
            await Task.Delay(interval, token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            ulong requestedTtl = leaseTtl?.Invoke() ?? SessionLeaseProtocolLab.MaximumTtl;
            // A capped TTL targets the same absolute policy boundary as the
            // previous capped lease; KVR1 requires a strictly later deadline.
            // Let the existing bounded lease expire instead of issuing a
            // renewal that cannot reliably extend it.
            if (leaseTtl is not null && requestedTtl < SessionLeaseProtocolLab.MaximumTtl)
                continue;
            control.RenewLease(lease, requestedTtl);
            // A synchronous IOCTL can return after the signed admission expires.
            // Force teardown instead of continuing after such a delayed reply.
            _ = leaseTtl?.Invoke();
        }
    }

    internal static async Task<SessionResultLab> RunCoreAsync(AuthorizedSessionProfileLab profile,
        QuicTransportOptionsLab options, Func<ISessionControlLab> openControl,
        Func<QuicTransportOptionsLab, CancellationToken, Task<IAsyncDisposable>> connect,
        CancellationToken token, Action<SessionLeaseProtocolLab>? observePreparedLease = null,
        Func<ISessionControlLab, DriverIdentityLab, FrameBridgeBinding, IAsyncDisposable,
            SessionLeaseProtocolLab, CancellationToken, Task>? runFrames = null,
        Func<IAsyncDisposable, AuthorizedSessionProfileLab, DriverIdentityLab,
            FrameBridgeBinding, FrameBridgeBinding>? verifyAdmission = null,
        IKernelReadinessGateLab? kernelReadiness = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(openControl);
        ArgumentNullException.ThrowIfNull(connect);
        if (options.Binding is null || options.Binding.Organization != profile.Organization || options.Binding.Hub != profile.Hub)
            throw new InvalidDataException("Périmètre du profil incohérent");
        token.ThrowIfCancellationRequested();
        ISessionControlLab? control = null;
        IAsyncDisposable? transport = null;
        SessionLeaseProtocolLab? proposal = null;
        var activated = false;
        try
        {
            control = openControl() ?? throw new InvalidOperationException("Contrôle pilote absent");
            token.ThrowIfCancellationRequested();
            control.VerifyCapabilities();
            token.ThrowIfCancellationRequested();
            var before = control.QueryIdentity(profile.Luid);
            token.ThrowIfCancellationRequested();
            if (!profile.Matches(before)) throw new InvalidDataException("Identité PnP ou MAC non autorisée");
            var bound = control.BindIdentity(profile.Luid);
            token.ThrowIfCancellationRequested();
            if (!profile.Matches(bound) || before.Generation != bound.Generation ||
                !before.InstanceId.Span.SequenceEqual(bound.InstanceId.Span) || !before.Mac.Span.SequenceEqual(bound.Mac.Span))
                throw new InvalidDataException("Instance modifiée pendant la réservation");
            var binding = new FrameBridgeBinding(Convert.ToHexString(bound.InstanceId.Span), profile.Organization,
                profile.Hub, Guid.NewGuid().ToString("N"), bound.Generation);
            transport = await connect(options with { Binding = binding }, token).ConfigureAwait(false)
                ?? throw new InvalidOperationException("Transport admis absent");
            token.ThrowIfCancellationRequested();
            if (verifyAdmission is not null)
                binding = verifyAdmission(transport, profile, bound, binding);
            if (!binding.Valid || binding.Instance != Convert.ToHexString(bound.InstanceId.Span) ||
                binding.Organization != profile.Organization || binding.Hub != profile.Hub ||
                binding.Generation != bound.Generation)
                throw new AuthenticationException("Liaison de session après admission invalide");
            kernelReadiness?.RequireAvailable(binding);
            token.ThrowIfCancellationRequested();
            // Create the local lease proposal only after double QUIC admission.
            proposal = SessionLeaseProtocolLab.PrepareAfterAdmission(profile, bound);
            observePreparedLease?.Invoke(proposal);
            token.ThrowIfCancellationRequested();
            ulong requestedTtl = runFrames is null ? SessionLeaseProtocolLab.MinimumTtl : SessionLeaseProtocolLab.MaximumTtl;
            if (transport is QuicTransportLab { AdmissionV3: { } admission })
                requestedTtl = admission.LeaseTtlNow(requestedTtl);
            control.ActivateLease(proposal, requestedTtl);
            activated = true;
            if (transport is QuicTransportLab { AdmissionV3: { } afterAdmission })
                _ = afterAdmission.LeaseTtlNow(SessionLeaseProtocolLab.MinimumTtl);
            token.ThrowIfCancellationRequested();
            if (runFrames is not null)
                await runFrames(control, bound, binding, transport, proposal, token).ConfigureAwait(false);
            return SessionResultLab.DriverDataUnavailable;
        }
        finally
        {
            // A successful lease is explicitly revoked; on an ambiguous or
            // failed IOCTL, closing the file is the kernel's fallback cleanup.
            // A data runner must have drained both frame directions before this.
            try { if (activated && proposal is not null) control?.RevokeLease(proposal); }
            finally
            {
                proposal?.Dispose();
                try { control?.Dispose(); }
                finally { if (transport is not null) await transport.DisposeAsync().ConfigureAwait(false); }
            }
        }
    }
}
