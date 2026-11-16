using System.Diagnostics;
using System.IO;
using System.ComponentModel;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Runtime.ExceptionServices;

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
    internal uint Port { get; }
    internal ushort Vlan { get; }
    internal ReadOnlySpan<byte> InstanceId => instanceId;
    internal ReadOnlySpan<byte> Mac => mac;

    internal AuthorizedSessionProfileLab(ulong luid, byte[] instanceId, byte[] mac, string organization, string hub,
        uint port = 0, ushort vlan = 0)
    {
        ArgumentNullException.ThrowIfNull(instanceId);
        ArgumentNullException.ThrowIfNull(mac);
        if (luid == 0 || instanceId.Length != 16 || instanceId.All(b => b == 0) ||
            mac.Length != 6 || (mac[0] & 1) != 0 || mac.All(b => b == 0)) throw new ArgumentException("Identité du profil invalide");
        _ = QuicAdmissionLab.Request(organization, hub);
        // Zero/zero is retained for old codec/model callers only. It cannot
        // match a real admission; SCM provisioning requires explicit values.
        if ((port == 0) != (vlan == 0) || vlan > 4094) throw new ArgumentException("Port ou VLAN du profil invalide");
        Luid = luid; this.instanceId = (byte[])instanceId.Clone(); this.mac = (byte[])mac.Clone();
        Organization = organization; Hub = hub;
        Port = port; Vlan = vlan;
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
    void RequireReadinessCapability() => throw new NotSupportedException("Capacité KVL0 non disponible");
    DriverIdentityLab QueryIdentity(ulong luid);
    DriverIdentityLab BindIdentity(ulong luid);
    DriverIdentityLab RecoverBindIdentity(DriverIdentityLab expected) =>
        throw new NotSupportedException("Bind noyau de récupération indisponible");
    void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl);
    void RenewLease(SessionLeaseProtocolLab proposal, ulong ttl);
    void RevokeLease(SessionLeaseProtocolLab proposal);
}

internal interface IReadinessSessionControlLab
{
    DriverIoMetricsSnapshot? CaptureIoMetrics() => null;
    ulong[]? CaptureKernelCounters() => null;
    CandidateEpochLab QueryCandidate(SessionLeaseProtocolLab lease, DriverIdentityLab identity);
    void RegisterPump(SessionLeaseProtocolLab lease, DriverIdentityLab identity, CandidateEpochLab candidate, bool tx);
    void ReportPumpPresence(SessionLeaseProtocolLab lease, DriverIdentityLab identity, CandidateEpochLab candidate, bool tx);
    void CancelPumps(ReadOnlySpan<byte> leaseNonce);
    ReadinessAckLab Admit(SessionLeaseProtocolLab lease, DriverIdentityLab identity, FrameBridgeBinding binding, CandidateEpochLab candidate);
    DriverFrameEndpointLab OpenDataEndpoint(DriverIdentityLab identity, FrameBridgeBinding binding);
    bool OwnsDataEndpoint(DriverFrameEndpointLab endpoint);
}

internal sealed class SessionControlLab(DriverControlLab control) : ISessionControlLab, IReadinessSessionControlLab
{
    public DriverIoMetricsSnapshot? CaptureIoMetrics() => control.CaptureIoMetrics();
    public ulong[]? CaptureKernelCounters() => control.CaptureKernelCounters();
    public void VerifyCapabilities() => control.VerifyCapabilities();
    public void RequireReadinessCapability() => control.RequireReadinessCapability();
    public DriverIdentityLab QueryIdentity(ulong luid) => control.QueryIdentity(luid);
    public DriverIdentityLab BindIdentity(ulong luid) => control.BindIdentity(luid);
    public DriverIdentityLab RecoverBindIdentity(DriverIdentityLab expected) => control.RecoverBindIdentity(expected);
    public void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl) => control.ActivateLease(proposal, ttl);
    public void RenewLease(SessionLeaseProtocolLab proposal, ulong ttl) => control.RenewLease(proposal, ttl);
    public void RevokeLease(SessionLeaseProtocolLab proposal) => control.RevokeLease(proposal);
    public CandidateEpochLab QueryCandidate(SessionLeaseProtocolLab lease, DriverIdentityLab identity) => control.QueryReadinessCandidate(lease, identity);
    public void RegisterPump(SessionLeaseProtocolLab lease, DriverIdentityLab identity, CandidateEpochLab candidate, bool tx) =>
        control.RegisterPump(lease, identity, candidate, tx);
    public void ReportPumpPresence(SessionLeaseProtocolLab lease, DriverIdentityLab identity, CandidateEpochLab candidate, bool tx) =>
        control.ReportPumpPresence(lease, identity, candidate, tx);
    public void CancelPumps(ReadOnlySpan<byte> leaseNonce) => control.CancelPumps(leaseNonce);
    public ReadinessAckLab Admit(SessionLeaseProtocolLab lease, DriverIdentityLab identity, FrameBridgeBinding binding, CandidateEpochLab candidate) => control.SubmitReadiness(lease, identity, binding, candidate);
    public bool OwnsDataEndpoint(DriverFrameEndpointLab endpoint) => control.OwnsDataEndpoint(endpoint);
    public DriverFrameEndpointLab OpenDataEndpoint(DriverIdentityLab identity, FrameBridgeBinding binding) =>
        control.OpenDataEndpoint(identity, binding);
    public void Dispose() => control.Dispose();
}

internal enum SessionResultLab { DriverDataUnavailable }

internal interface IBoundTlsAdmission : ILabFrameEndpoint, IAsyncDisposable
{
    QuicAdmissionV3Lab Admission { get; }
}

// This checks that the negotiated kernel contract exists; it does not attest
// that either pump is running or authorize a link transition.
internal interface IKernelReadinessGateLab
{
    void RequireCapability();
    void RequireAvailable(FrameBridgeBinding binding);
}

internal sealed class UnavailableKernelReadinessGateLab : IKernelReadinessGateLab
{
    public void RequireCapability() =>
        throw new NotSupportedException("Capacité noyau de disponibilité TX/RX absente");
    public void RequireAvailable(FrameBridgeBinding binding) =>
        throw new NotSupportedException("Contrat noyau d'admission et de disponibilité TX/RX absent");
}

// Allows only the explicitly opted-in LAB_ONLY presence probe to reach KVB2,
// KPR1 and KPH1. This is not a readiness capability or a data admission.
internal sealed class PresenceProbeOnlyGateLab : IKernelReadinessGateLab
{
    public void RequireCapability() { }
    public void RequireAvailable(FrameBridgeBinding binding)
    {
        if (!binding.Valid || binding.Session == "pending")
            throw new InvalidDataException("Liaison de sonde LAB_ONLY invalide");
    }
}
internal sealed class ActiveTrialReadinessGateLab : IKernelReadinessGateLab
{
    public void RequireCapability() { } // DriverControlLab verifies the exact KVC1 bit before KVL1.
    public void RequireAvailable(FrameBridgeBinding binding)
    {
        if (!binding.Valid || binding.Session == "pending")
            throw new InvalidDataException("Liaison active LAB_ONLY invalide");
    }
}

// No existing KVI2/KVE0 response proves that an old owner, indications and
// data effects are all drained. SCM must fail closed after every process start.
internal interface IKernelRecoveryFenceLab
{
    // Implementation/profile availability only, not a claim of native recovery.
    // Must be checked by the service before it opens any control handle.
    void RequireProtocol();
    DriverIdentityLab ReconcileAndBind(ISessionControlLab control, DriverIdentityLab identity);
}
internal sealed class UnavailableKernelRecoveryFenceLab : IKernelRecoveryFenceLab
{
    public void RequireProtocol() =>
        throw new NotSupportedException("Protocole noyau de recovery fence absent ; reprise du service refusée");
    public DriverIdentityLab ReconcileAndBind(ISessionControlLab control, DriverIdentityLab identity) =>
        throw new NotSupportedException("Réconciliation noyau après redémarrage indisponible");
}
internal sealed class KernelRecoveryFenceTrialLab : IKernelRecoveryFenceLab
{
    public void RequireProtocol() { } // KVB2 refusal remains authoritative on old drivers.
    public DriverIdentityLab ReconcileAndBind(ISessionControlLab control, DriverIdentityLab identity) =>
        control.RecoverBindIdentity(identity);
}

internal sealed class SessionOwnershipGuardLab
{
    private readonly object sync = new();
    private bool active, quarantined;
    internal void Enter()
    {
        lock (sync)
        {
            if (quarantined) throw new InvalidOperationException("Session LAB_ONLY en quarantaine");
            if (active) throw new InvalidOperationException("Session précédente non drainée");
            active = true;
        }
    }
    internal void Exit(bool quarantine)
    {
        lock (sync)
        {
            if (!active) throw new InvalidOperationException("Propriété de session absente");
            quarantined |= quarantine;
            active = false;
        }
    }
}

internal sealed class ReadinessDrainPendingException(Task completion) : IOException("Drainage LAB_ONLY non confirmé")
{
    internal Task Completion { get; private set; } = completion;
    // Called by RunCore's finally before the exception reaches its caller.
    internal void RetainUntil(Task cleanup) => Completion = cleanup;
}

// LAB_ONLY: the explicitly enabled trial path attempts frames only after
// identity, QUIC admission, KVB2 recovery and a verified KVL0 ACK.
// DeviceIoControl calls are synchronous; cancellation is checked immediately
// before and after them, not while a driver call is blocked.
internal static class SessionOrchestratorLab
{
    private static readonly SessionOwnershipGuardLab SessionOwnership = new();
    internal static Task<SessionResultLab> RunAsync(AuthorizedSessionProfileLab profile,
        QuicTransportOptionsLab options, CancellationToken token, Action<string>? report = null) =>
        RunServiceCoreAsync(profile, options, () => new SessionControlLab(DriverControlLab.Open(options.DriverIdentity)),
            async (config, cancellation) => await QuicTransportLab.ConnectV3Async(config, cancellation).ConfigureAwait(false),
            token, new UnavailableKernelReadinessGateLab(), new UnavailableKernelRecoveryFenceLab(), report);

    internal static Task<SessionResultLab> RunPresenceProbeAsync(AuthorizedSessionProfileLab profile,
        QuicTransportOptionsLab options, CancellationToken token, Action<string>? report = null) =>
        RunServiceCoreAsync(profile, options, () => new SessionControlLab(DriverControlLab.Open(options.DriverIdentity)),
            async (config, cancellation) => await QuicTransportLab.ConnectV3Async(config, cancellation).ConfigureAwait(false),
            token, new PresenceProbeOnlyGateLab(), new KernelRecoveryFenceTrialLab(), report,
            _ => throw new NotSupportedException("Sonde de présence LAB_ONLY : ACK et Connected interdits"));

    internal static Task<SessionResultLab> RunActiveTrialAsync(AuthorizedSessionProfileLab profile,
        QuicTransportOptionsLab options, CancellationToken token, Action<string>? report = null, Action<AcceptedSessionLab>? accepted = null) =>
        RunServiceCoreAsync(profile, options, () => new SessionControlLab(DriverControlLab.Open(options.DriverIdentity)),
            async (config, cancellation) => await QuicTransportLab.ConnectV3Async(config, cancellation).ConfigureAwait(false),
            token, new ActiveTrialReadinessGateLab(), new KernelRecoveryFenceTrialLab(), report, accepted: accepted);

    // Service-only facade: no optional recovery fence. A future readiness ACK
    // implementation cannot accidentally enable startup without recovery support.
    // RunCore remains the lower-level model/interop harness; it is not SCM startup.
    internal static async Task<SessionResultLab> RunServiceCoreAsync(AuthorizedSessionProfileLab profile,
        QuicTransportOptionsLab options, Func<ISessionControlLab> openControl,
        Func<QuicTransportOptionsLab, CancellationToken, Task<IAsyncDisposable>> connect, CancellationToken token,
        IKernelReadinessGateLab kernelReadiness, IKernelRecoveryFenceLab recoveryFence, Action<string>? report = null,
        Action<ReadinessAckLab>? beforeAcceptAck = null, Action<AcceptedSessionLab>? accepted = null)
    {
        ArgumentNullException.ThrowIfNull(kernelReadiness);
        ArgumentNullException.ThrowIfNull(recoveryFence);
        token.ThrowIfCancellationRequested();
        try { recoveryFence.RequireProtocol(); }
        catch
        {
            // An unavailable profile is not an observation of a clean kernel.
            // Diagnostics must never replace the refusal or trigger cleanup IOCTLs.
            try { report?.Invoke("service_startup_blocked reason=recovery_protocol_unconfirmed"); } catch { }
            throw;
        }
        return await RunCoreAsync(profile, options, openControl, connect, token,
            runFrames: (control, identity, binding, transport, lease, cancellation) =>
                RunRealFramesAsync(control, identity, binding, transport, lease, cancellation, report, beforeAcceptAck, accepted),
            verifyAdmission: VerifyRealAdmission, kernelReadiness: kernelReadiness, report: report,
            recoveryFence: recoveryFence, requireReadinessCapability: kernelReadiness is ActiveTrialReadinessGateLab).ConfigureAwait(false);
    }

    internal static FrameBridgeBinding VerifyRealAdmission(IAsyncDisposable transport,
        AuthorizedSessionProfileLab profile, DriverIdentityLab identity, FrameBridgeBinding requested)
    {
        if (transport is not QuicTransportLab quic || quic.AdmissionV3 is not { } admission ||
            !admission.Matches(profile, identity) || quic.Binding.Instance != requested.Instance ||
            quic.Binding.Organization != requested.Organization || quic.Binding.Hub != requested.Hub ||
            quic.Binding.Generation != requested.Generation ||
            quic.Binding.Session != Convert.ToHexString(admission.SessionId.Span))
            throw new AuthenticationException("Liaison QUIC/politique et identité PnP incohérentes");
        return quic.Binding;
    }

    internal static async Task RunRealFramesAsync(ISessionControlLab control, DriverIdentityLab identity,
        FrameBridgeBinding binding, IAsyncDisposable transport, SessionLeaseProtocolLab lease,
        CancellationToken token, Action<string>? report, Action<ReadinessAckLab>? beforeAcceptAck = null, Action<AcceptedSessionLab>? accepted = null)
    {
        if (control is not IReadinessSessionControlLab local || transport is not ILabFrameEndpoint quic)
            throw new InvalidOperationException("Endpoints de données LAB_ONLY incompatibles");
        if (transport is not QuicTransportLab { AdmissionV3: { } admission })
            throw new AuthenticationException("Admission KVP3 absente");
        if (quic.Binding != binding || binding.Session != Convert.ToHexString(admission.SessionId.Span) ||
            !identity.Mac.Span.SequenceEqual(admission.Mac.Span))
            throw new AuthenticationException("Session KVP3 modifiée avant les pompes");
        await RunReadinessFramesAsync(control, local, identity, binding, lease, quic, token,
            () => admission.LeaseTtlNow(SessionLeaseProtocolLab.MaximumTtl), report, beforeAcceptAck,
            value => accepted?.Invoke(new AcceptedSessionLab(value, admission.Revision, admission.ExpiresAtUnixSeconds))).ConfigureAwait(false);
    }

    // The real caller supplies the authenticated stream and the bound device.
    // A single read is started before KVE1 so transport loss is observed while
    // synchronous IOCTLs run. Early data is rejected rather than buffered.
    internal static async Task RunReadinessFramesAsync(ISessionControlLab control, IReadinessSessionControlLab readiness,
        DriverIdentityLab identity, FrameBridgeBinding binding, SessionLeaseProtocolLab lease,
        ILabFrameEndpoint quic, CancellationToken token, Func<ulong> leaseTtl, Action<string>? report = null,
        Action<ReadinessAckLab>? beforeAcceptAck = null, Action<FrameBridgeBinding>? accepted = null)
    {
        if (!binding.Valid || quic.Binding != binding) throw new InvalidDataException("Liaison QUIC incohérente");
        var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        // A synchronous endpoint exception is represented as a task too, so
        // the same revocation/drain path owns every failed read.
        async Task<byte[]?> ReadFirst() => await quic.ReadAsync(stop.Token).ConfigureAwait(false);
        Task<byte[]?> preRead = ReadFirst();
        Task expiry = WatchAdmissionAsync(leaseTtl, stop.Token);
        Task<CandidateEpochLab>? query = null;
        Task<ReadinessAckLab>? admit = null;
        ReadinessAckLab? acceptedAck = null;
        ulong traceEpoch = 0;
        int ackAccepted = 0;
        Task? renewal = null;
        Task? performance = null;
        PreparedFramePumpsLab? pumps = null;
        DriverFrameEndpointLab? adapter = null;
        byte[]? pumpNonce = null; // retained until every KPR1/KPC1 call drains
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        long txPull = 0, quicWrite = 0, quicRead = 0, rxPush = 0;
        long txErrors = 0, rxErrors = 0, txRejected = 0, rxRejected = 0, txIncomplete = 0, rxIncomplete = 0;
        long pathErrors = 0;
        long frameTraceEvents = 0;
        void Report(string value) { try { report?.Invoke(value); } catch { /* Diagnostics must not interrupt rundown. */ } }
        void Observe(string value)
        {
            switch (value)
            {
                case "tx_pull": Interlocked.Increment(ref txPull); break;
                case "quic_write": Interlocked.Increment(ref quicWrite); break;
                case "quic_read": Interlocked.Increment(ref quicRead); break;
                case "rx_push": Interlocked.Increment(ref rxPush); break;
                case "tx_incomplete": Interlocked.Increment(ref txIncomplete); break;
                case "rx_incomplete": Interlocked.Increment(ref rxIncomplete); break;
                default:
                    if (value.EndsWith("_error", StringComparison.Ordinal))
                    {
                        if (value.StartsWith("tx_", StringComparison.Ordinal)) Interlocked.Increment(ref txErrors);
                        else Interlocked.Increment(ref rxErrors);
                        if (value == "tx_validation_error") Interlocked.Increment(ref txRejected);
                        if (value == "rx_validation_error") Interlocked.Increment(ref rxRejected);
                        Report($"frame_fault event={value} session={binding.Session} generation={binding.Generation}");
                    }
                    break;
            }
        }
        void TraceFrame(string stage, ReadOnlyMemory<byte> frame)
        {
            // Bound Application event volume during the LAB_ONLY capture.
            var eventNumber = Interlocked.Increment(ref frameTraceEvents);
            if (eventNumber > 256)
            {
                if (eventNumber == 257) Report("frame_trace_limit_reached count=256");
                return;
            }
            // Same digest on both clients identifies a frame without recording
            // its payload. These are local stage observations, not delivery ACKs.
            var digest = SHA256.HashData(frame.Span);
            Report($"frame stage={stage} session={binding.Session} generation={binding.Generation} " +
                $"epoch={traceEpoch} admission={acceptedAck?.AdmissionNumber ?? 0} " +
                $"bytes={frame.Length} sha256={Convert.ToHexString(digest)} semantics=local_stage_completion");
        }
        void ValidateCandidate(CandidateEpochLab candidate, bool presence = false)
        {
            var snapshot = lease.ReadinessSnapshot(identity, presence);
            try
            {
                if (candidate.Epoch == 0 || candidate.Generation != identity.Generation ||
                    (Volatile.Read(ref ackAccepted) == 0 ? candidate.Deadline != snapshot.Deadline : snapshot.Deadline < candidate.Deadline) ||
                    binding.Instance != Convert.ToHexString(identity.InstanceId.Span) || binding.Generation != identity.Generation)
                    throw new InvalidDataException("Epoch, génération ou bail de readiness incohérents");
                lease.VerifyReadinessSnapshot(identity, snapshot.Nonce, snapshot.Deadline, presence);
                if (Volatile.Read(ref ackAccepted) != 0 && acceptedAck is not null)
                {
                    if (presence) lease.VerifyReadinessPresence(identity,binding,candidate,acceptedAck);
                    else lease.VerifyReadinessAdmission(identity,binding,candidate,acceptedAck);
                }
            }
            finally { CryptographicOperations.ZeroMemory(snapshot.Nonce); }
        }
        async Task EarlyReadWatch()
        {
            var cancelled = Task.Delay(Timeout.Infinite, stop.Token);
            var first = await Task.WhenAny(preRead, release.Task, cancelled).ConfigureAwait(false);
            if (first == cancelled) stop.Token.ThrowIfCancellationRequested();
            if (first == preRead && !release.Task.IsCompleted)
            {
                _ = await preRead.ConfigureAwait(false);
                throw new IOException("Transport fermé ou trame reçue avant admission noyau");
            }
            await Task.Delay(Timeout.Infinite, stop.Token).ConfigureAwait(false);
        }
        var early = EarlyReadWatch();
        try
        {
            _ = leaseTtl();
            query = Task.Run(() => { stop.Token.ThrowIfCancellationRequested(); return readiness.QueryCandidate(lease, identity); });
            if (await Task.WhenAny(query, early, expiry).ConfigureAwait(false) != query)
                throw new IOException("Transport ou admission indisponible pendant KVE1");
            var candidate = await query.ConfigureAwait(false);
            traceEpoch = candidate.Epoch;
            token.ThrowIfCancellationRequested(); _ = leaseTtl();
            ValidateCandidate(candidate);
            var pumpSnapshot = lease.ReadinessSnapshot(identity);
            pumpNonce = pumpSnapshot.Nonce;
            Report($"readiness stage=candidate session={binding.Session} generation={binding.Generation} epoch={candidate.Epoch}");
            if (preRead.IsCompleted || early.IsCompleted) throw new IOException("Transport arrêté avant préparation des pompes");
            adapter = readiness.OpenDataEndpoint(identity, binding);
            if (adapter.Binding != binding || !readiness.OwnsDataEndpoint(adapter))
                throw new InvalidDataException("Endpoint pilote d'une autre session ou FILE_OBJECT");
            Report($"l2_perf generation={identity.Generation} mode={(adapter.BatchEnabled ? adapter.BatchFrameLimit == 1 ? "events" : "batch" : "legacy")} limit={adapter.BatchFrameLimit}");
            ValueTask VerifyDataAdmission(CancellationToken cancellation)
            {
                if (acceptedAck is null) throw new InvalidOperationException("ACK absent avant les données");
                return lease.VerifyReadinessAdmissionWhenReadyAsync(identity, binding, candidate, acceptedAck,
                    cancellation);
            }
            void RegisterDirection(bool tx)
            {
                stop.Token.ThrowIfCancellationRequested(); _ = leaseTtl();
                ValidateCandidate(candidate);
                if (preRead.IsCompleted || !adapter.DirectionResponsive(tx) ||
                    adapter.Binding != binding || quic.Binding != binding ||
                    !readiness.OwnsDataEndpoint(adapter))
                    throw new IOException("Endpoint ou transport indisponible avant réservation");
                readiness.RegisterPump(lease, identity, candidate, tx);
                stop.Token.ThrowIfCancellationRequested();
            }
            void ObserveDirection(bool tx)
            {
                stop.Token.ThrowIfCancellationRequested(); _ = leaseTtl();
                ValidateCandidate(candidate, presence: true);
                if ((Volatile.Read(ref ackAccepted) == 0 && preRead.IsCompleted) || !adapter.DirectionResponsive(tx) ||
                    adapter.Binding != binding || quic.Binding != binding ||
                    !readiness.OwnsDataEndpoint(adapter))
                    throw new IOException("Direction ou transport perdu avant KPH1");
                readiness.ReportPumpPresence(lease, identity, candidate, tx);
                stop.Token.ThrowIfCancellationRequested();
            }
            void CancelReservations()
            {
                try { readiness.CancelPumps(pumpNonce); Report("readiness stage=pumps_cancelled"); }
                catch { Report("readiness stage=pump_cancel_unconfirmed"); }
            }
            pumps = new PreparedFramePumpsLab(
                cancellation => PumpReadinessDirectionAsync(binding, adapter, quic, identity.Mac, true,
                    cancellation, leaseTtl, Observe, verifyReadiness: VerifyDataAdmission, traceFrame: TraceFrame),
                cancellation => PumpReadinessDirectionAsync(binding, quic, adapter, identity.Mac, false,
                    cancellation, leaseTtl, Observe, preRead, VerifyDataAdmission, TraceFrame), early, stop.Token,
                RegisterDirection, CancelReservations, ObserveDirection);
            await pumps.Reserved.WaitAsync(stop.Token).ConfigureAwait(false);
            Report($"readiness stage=pumps_reserved session={binding.Session} generation={binding.Generation} epoch={candidate.Epoch}");
            if (preRead.IsCompleted || !pumps.DirectionsPresent) throw new IOException("Transport ou direction arrêté avant KVL1");
            admit = Task.Run(() => {
                stop.Token.ThrowIfCancellationRequested(); _ = leaseTtl();
                if (preRead.IsCompleted || !pumps.DirectionsPresent) throw new IOException("Transport ou direction arrêté avant KVL1");
                ValidateCandidate(candidate);
                if (!readiness.OwnsDataEndpoint(adapter)) throw new IOException("FILE_OBJECT modifié avant KVL1");
                return readiness.Admit(lease, identity, binding, candidate);
            });
            if (await Task.WhenAny(admit, pumps.Stopped, expiry).ConfigureAwait(false) != admit)
                throw new IOException("Transport ou admission indisponible pendant KVL1");
            acceptedAck = await admit.ConfigureAwait(false) ?? throw new InvalidDataException("ACK KVL0 absent");
            token.ThrowIfCancellationRequested(); _ = leaseTtl();
            ValidateCandidate(candidate);
            if (preRead.IsCompleted || !pumps.DirectionsPresent) throw new IOException("Transport ou direction arrêté avant accusé KVL1");
            if (!readiness.OwnsDataEndpoint(adapter))
                throw new IOException("Pompes ou FILE_OBJECT modifiés pendant KVL1");
            beforeAcceptAck?.Invoke(acceptedAck);
            lease.AcceptReadinessAck(identity, binding, candidate, acceptedAck);
            Volatile.Write(ref ackAccepted, 1);
            accepted?.Invoke(binding);
            token.ThrowIfCancellationRequested();
            Report($"readiness stage=acknowledged session={binding.Session} generation={binding.Generation} admission={acceptedAck.AdmissionNumber}");
            release.TrySetResult();
            pumps.ReleaseAfterAck();
            renewal = RenewUntilStoppedAsync(control, lease, TimeSpan.FromSeconds(10), stop.Token, leaseTtl, Report);
            performance = ReportIoMetricsAsync(readiness, identity.Generation, Report, stop.Token);
            var completed = await Task.WhenAny(pumps.Stopped, renewal, expiry, performance).ConfigureAwait(false);
            if (completed == renewal || completed == expiry || completed == performance) await completed.ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            if (pumps.Failure is { } failure) ExceptionDispatchInfo.Capture(failure).Throw();
            throw new IOException("Direction de données LAB_ONLY arrêtée");
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            Interlocked.Increment(ref pathErrors);
            // Exception messages can contain addresses or peer-supplied text.
            Report($"session_path_failed error_type={error.GetType().Name} session={binding.Session} generation={binding.Generation}");
            throw;
        }
        finally
        {
            stop.Cancel();
            Task? revokeTask = null, pumpTask = null;
            async Task Drain()
            {
                try
                {
                    revokeTask = Task.Run(() => control.RevokeLease(lease));
                    pumpTask = pumps?.DisposeAsync().AsTask();
                    try { await revokeTask.ConfigureAwait(false); Report("early_revoke_acknowledged"); }
                    catch (Exception error) { Report("early_revoke_unconfirmed"); Report("early_revoke_failure " + RevokeFailureDiagnostic(error)); }
                    if (query is not null) { try { await query.ConfigureAwait(false); } catch { } }
                    if (admit is not null) { try { await admit.ConfigureAwait(false); } catch { } }
                    if (pumpTask is not null) { try { await pumpTask.ConfigureAwait(false); } catch { } }
                    try { await early.ConfigureAwait(false); } catch { }
                    try { await preRead.ConfigureAwait(false); } catch { }
                    try { await expiry.ConfigureAwait(false); } catch { }
                    if (renewal is not null) { try { await renewal.ConfigureAwait(false); } catch { } }
                    if (performance is not null) { try { await performance.ConfigureAwait(false); } catch { } }
                    if (adapter is not null) await adapter.DisposeAsync().ConfigureAwait(false);
                }
                finally
                {
                    if (admit is { IsCompletedSuccessfully: true }) admit.Result?.Dispose();
                    Report($"frames session={binding.Session} generation={binding.Generation} tx_pull={Interlocked.Read(ref txPull)} quic_write={Interlocked.Read(ref quicWrite)} quic_read={Interlocked.Read(ref quicRead)} rx_push={Interlocked.Read(ref rxPush)} " +
                        $"tx_errors={Interlocked.Read(ref txErrors)} rx_errors={Interlocked.Read(ref rxErrors)} tx_rejected={Interlocked.Read(ref txRejected)} rx_rejected={Interlocked.Read(ref rxRejected)} " +
                        $"tx_incomplete_local={Interlocked.Read(ref txIncomplete)} rx_incomplete_local={Interlocked.Read(ref rxIncomplete)} path_errors={Interlocked.Read(ref pathErrors)} " +
                        "loss_remote=not_measured delivery_remote=not_measured rx_delivery_windows=not_measured semantics=local_stage_completion");
                    if (pumpNonce is not null) CryptographicOperations.ZeroMemory(pumpNonce);
                    stop.Dispose();
                }
            }
            var drain = Drain();
            if (await Task.WhenAny(drain, Task.Delay(TimeSpan.FromSeconds(2))).ConfigureAwait(false) != drain)
            {
                Report("early_revoke_pending_timeout");
                var outstanding = new List<string>();
                if (revokeTask is { IsCompleted: false }) outstanding.Add("KVX1");
                if (query is { IsCompleted: false }) outstanding.Add("KVE1");
                if (admit is { IsCompleted: false }) outstanding.Add("KVL1");
                if (pumpTask is { IsCompleted: false }) outstanding.Add("pompes");
                if (!preRead.IsCompleted) outstanding.Add("lecture_QUIC");
                if (renewal is { IsCompleted: false }) outstanding.Add("renouvellement");
                Report("drain_unconfirmed retained=control,lease,transport pending=" + string.Join(",", outstanding));
                throw new ReadinessDrainPendingException(drain);
            }
            await drain.ConfigureAwait(false);
        }
    }

    // Never log exception messages: a provider may include secrets or peer input.
    // A Win32 code describes the failed call, not the state of the kernel.
    internal static string RevokeFailureDiagnostic(Exception error)
    {
        if (error is IOException { InnerException: Win32Exception native })
            return $"error_kind=win32 native_code={native.NativeErrorCode}";
        return error is IOException ? "error_kind=io native_code=unavailable" :
            "error_kind=other native_code=unavailable";
    }

    // KVX1 is idempotent for this nonce on this FILE_OBJECT. The driver may
    // return STATUS_DEVICE_BUSY while a previously initiated revoke drains.
    // Retry only the explicit Win32 mapping, sequentially and with a bound;
    // other or ambiguous failures still quarantine the session immediately.
    internal static async Task RevokeAfterDrainAsync(ISessionControlLab control, SessionLeaseProtocolLab proposal,
        Action<string>? report = null)
    {
        const int maxAttempts = 6;
        for (int attempt = 1; ; attempt++)
        {
            try { await Task.Run(() => control.RevokeLease(proposal)).ConfigureAwait(false); return; }
            catch (IOException error) when (attempt < maxAttempts &&
                error.InnerException is Win32Exception { NativeErrorCode: 170 })
            {
                try { report?.Invoke($"final_revoke_busy attempt={attempt}"); } catch { }
                await Task.Delay(TimeSpan.FromMilliseconds(50)).ConfigureAwait(false);
            }
        }
    }

    // Only the prepared workers call this in the service, after a kernel ACK.
    // The loop is separately testable without inventing an ACK or opening SCM.
    // Seuls les codes de disponibilité explicites peuvent être transitoires.
    // Un STATUS_ACCESS_DENIED noyau reste toujours un refus de sécurité.
    private static async Task ReportIoMetricsAsync(IReadinessSessionControlLab control, ulong generation,
        Action<string> report, CancellationToken token)
    {
        var previous = control.CaptureIoMetrics()?.Operations.ToDictionary(op => op.Operation, StringComparer.Ordinal)
            ?? new Dictionary<string, DriverIoOperationSnapshot>(StringComparer.Ordinal);
        long stamp = Stopwatch.GetTimestamp();
        while (true)
        {
            await Task.Delay(TimeSpan.FromSeconds(2), token).ConfigureAwait(false);
            var now = Stopwatch.GetTimestamp();
            var metrics = control.CaptureIoMetrics();
            long elapsedMs = Math.Max(1, (long)Stopwatch.GetElapsedTime(stamp, now).TotalMilliseconds);
            stamp = now;
            if (metrics is null) continue;
            foreach (var op in metrics.Operations)
            {
                previous.TryGetValue(op.Operation, out var old);
                previous[op.Operation] = op;
                long calls = op.Calls - (old?.Calls ?? 0);
                if (calls <= 0) continue;
                long ioUs = (long)((op.ElapsedTicks - (old?.ElapsedTicks ?? 0)) * 1_000_000.0 / metrics.Frequency);
                report($"l2_perf generation={generation} op={op.Operation} ms={elapsedMs} calls={calls} " +
                    $"frames={op.ReportedFrames - (old?.ReportedFrames ?? 0)} " +
                    $"in={op.InputBytes - (old?.InputBytes ?? 0)} out={op.OutputBytes - (old?.OutputBytes ?? 0)} " +
                    $"io_us={ioUs} errors={op.Failures - (old?.Failures ?? 0)}");
            }
            var kernel = control.CaptureKernelCounters();
            if (kernel is not null)
                for (int start = 0; start < kernel.Length; start += 6)
                    report($"l2_perf generation={generation} kernel=1 part={start / 6} " +
                        string.Join(" ", Enumerable.Range(start, Math.Min(6, kernel.Length - start))
                            .Select(index => $"c{index}={kernel[index]}")));
        }
    }

    private const int ErrorNotReady = 21, ErrorBusy = 170;
    internal static bool IsRetryableDriverRefusal(Exception error) =>
        error is IOException { InnerException: System.ComponentModel.Win32Exception inner } &&
        inner.NativeErrorCode is ErrorNotReady or ErrorBusy;

    internal static async Task PumpReadinessDirectionAsync(FrameBridgeBinding binding,
        ILabFrameEndpoint source, ILabFrameEndpoint destination, ReadOnlyMemory<byte> mac, bool outgoing,
        CancellationToken token, Func<ulong> leaseTtl, Action<string>? observe = null, Task<byte[]?>? initial = null,
        Func<CancellationToken, ValueTask>? verifyReadiness = null,
        Action<string, ReadOnlyMemory<byte>>? traceFrame = null,
        int maximumConsecutiveRefusals = 16, TimeSpan? refusalWindow = null)
    {
        if (mac.Length != 6 || (mac.Span[0] & 1) != 0 || mac.Span.ToArray().All(b => b == 0)) throw new InvalidDataException("MAC de pompe invalide");
        if (source is ILabBatchFrameEndpoint batchSource && destination is ILabBatchFrameEndpoint batchDestination &&
            source is not DriverFrameEndpointLab { BatchEnabled: false } && destination is not DriverFrameEndpointLab { BatchEnabled: false })
        {
            await PumpReadinessBatchDirectionAsync(binding, batchSource, batchDestination, mac, outgoing,
                token, leaseTtl, observe, initial, verifyReadiness, traceFrame).ConfigureAwait(false);
            return;
        }
        if (maximumConsecutiveRefusals < 1) throw new ArgumentOutOfRangeException(nameof(maximumConsecutiveRefusals));
        var window = refusalWindow ?? TimeSpan.FromSeconds(2);
        if (window <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(refusalWindow));
        var direction = outgoing ? "tx" : "rx";
        string stage = "admission";
        bool incomplete = false;
        int refusals = 0;
        long refusalsSince = 0;
        try
        {
            while (true)
            {
                stage = "admission";
                token.ThrowIfCancellationRequested(); _ = leaseTtl();
                if (verifyReadiness is not null) await verifyReadiness(token).ConfigureAwait(false);
                stage = "validation";
                if (source.Binding != binding || destination.Binding != binding)
                    throw new InvalidDataException("Génération ou session de pompe modifiée");
                stage = "read";
                var frame = initial is null ? await source.ReadAsync(token).ConfigureAwait(false) :
                    await initial.WaitAsync(token).ConfigureAwait(false);
                initial = null;
                if (frame is null) throw new IOException("Endpoint LAB_ONLY fermé");
                incomplete = true;
                observe?.Invoke(outgoing ? "tx_pull" : "quic_read");
                stage = "admission";
                token.ThrowIfCancellationRequested(); _ = leaseTtl();
                if (verifyReadiness is not null) await verifyReadiness(token).ConfigureAwait(false);
                stage = "validation";
                if (!DriverProtocolLab.IsUntaggedAccessFrame(frame) ||
                    (outgoing && !frame.AsSpan(6, 6).SequenceEqual(mac.Span)) ||
                    (!outgoing && (frame[0] & 1) == 0 && !frame.AsSpan(0, 6).SequenceEqual(mac.Span)))
                    throw new InvalidDataException("Trame access ou identité MAC non autorisée");
                if (source.Binding != binding || destination.Binding != binding)
                    throw new InvalidDataException("Liaison modifiée pendant la lecture");
                traceFrame?.Invoke(outgoing ? "tx_pull_local" : "quic_read_local", frame);
                stage = "admission";
                token.ThrowIfCancellationRequested(); _ = leaseTtl();
                if (verifyReadiness is not null) await verifyReadiness(token).ConfigureAwait(false);
                stage = "write";
                // Seuls NOT_READY et BUSY peuvent perdre une trame RX dans une
                // fenêtre bornée. ACCESS_DENIED reste terminal dès le premier
                // refus : un contrôle local ne remplace pas l'autorité noyau.
                // La continuité pendant KVR1 est assurée par l'identité du bail
                // dans le pilote, jamais par la tolérance d'un refus de sécurité.
                if (!outgoing)
                {
                    try
                    {
                        await destination.WriteAsync(frame, token).ConfigureAwait(false);
                    }
                    catch (Exception error) when (!token.IsCancellationRequested && IsRetryableDriverRefusal(error))
                    {
                        var now = Stopwatch.GetTimestamp();
                        if (refusals == 0) refusalsSince = now;
                        refusals++;
                        observe?.Invoke("rx_push_refused");
                        if (refusals >= maximumConsecutiveRefusals ||
                            Stopwatch.GetElapsedTime(refusalsSince, now) >= window)
                        {
                            observe?.Invoke("rx_push_refused_persistant");
                            throw;
                        }
                        incomplete = false;
                        continue;
                    }
                    refusals = 0;
                }
                else await destination.WriteAsync(frame, token).ConfigureAwait(false);
                incomplete = false;
                observe?.Invoke(outgoing ? "quic_write" : "rx_push");
                traceFrame?.Invoke(outgoing ? "quic_write_local" : "rx_push_local", frame);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch { observe?.Invoke(direction + "_" + stage + "_error"); throw; }
        // An interrupted write can already have enqueued or sent its bytes.
        // This counts missing local completion, never an asserted remote loss.
        finally { if (incomplete) observe?.Invoke(direction + "_incomplete"); }
    }

    private static async Task PumpReadinessBatchDirectionAsync(FrameBridgeBinding binding,
        ILabBatchFrameEndpoint source, ILabBatchFrameEndpoint destination, ReadOnlyMemory<byte> mac, bool outgoing,
        CancellationToken token, Func<ulong> leaseTtl, Action<string>? observe, Task<byte[]?>? initial,
        Func<CancellationToken, ValueTask>? verifyReadiness, Action<string, ReadOnlyMemory<byte>>? traceFrame)
    {
        string direction = outgoing ? "tx" : "rx", stage = "admission";
        int incomplete = 0;
        int limit = Math.Min(source is DriverFrameEndpointLab from ? from.BatchFrameLimit : LabFrameBatch.MaximumFrames,
            destination is DriverFrameEndpointLab to ? to.BatchFrameLimit : LabFrameBatch.MaximumFrames);
        async ValueTask CheckAdmission()
        {
            token.ThrowIfCancellationRequested(); _ = leaseTtl();
            if (verifyReadiness is not null) await verifyReadiness(token).ConfigureAwait(false);
            if (source.Binding != binding || destination.Binding != binding)
                throw new InvalidDataException("Liaison de lot modifiée");
        }
        try
        {
            while (true)
            {
                stage = "admission"; await CheckAdmission().ConfigureAwait(false);
                stage = "read";
                LabFrameBatch batch;
                if (initial is not null)
                {
                    var frame = await initial.WaitAsync(token).ConfigureAwait(false);
                    initial = null;
                    batch = LabFrameBatch.Single(frame ?? throw new IOException("Endpoint LAB_ONLY fermé"));
                }
                else batch = await source.ReadBatchAsync(limit, token).ConfigureAwait(false);
                using (batch)
                {
                    incomplete = batch.Count;
                    foreach (var frame in batch.Frames) observe?.Invoke(outgoing ? "tx_pull" : "quic_read");
                    // Validate the entire bounded batch before any write. Identity,
                    // lease and readiness remain checked across every renewal wait.
                    foreach (var frame in batch.Frames)
                    {
                        stage = "admission"; await CheckAdmission().ConfigureAwait(false);
                        stage = "validation";
                        if (!DriverProtocolLab.IsUntaggedAccessFrame(frame.Span) ||
                            (outgoing && !frame.Span.Slice(6, 6).SequenceEqual(mac.Span)) ||
                            (!outgoing && (frame.Span[0] & 1) == 0 && !frame.Span[..6].SequenceEqual(mac.Span)))
                            throw new InvalidDataException("Trame de lot ou identité MAC non autorisée");
                        traceFrame?.Invoke(outgoing ? "tx_pull_local" : "quic_read_local", frame);
                    }
                    stage = "admission"; await CheckAdmission().ConfigureAwait(false);
                    stage = "write";
                    // The endpoint retries only an unaccepted, whole RX batch on
                    // explicit saturation. ACCESS_DENIED is never retried here.
                    await destination.WriteBatchAsync(batch.Frames, token).ConfigureAwait(false);
                    incomplete = 0;
                    foreach (var frame in batch.Frames)
                    {
                        observe?.Invoke(outgoing ? "quic_write" : "rx_push");
                        traceFrame?.Invoke(outgoing ? "quic_write_local" : "rx_push_local", frame);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch { observe?.Invoke(direction + "_" + stage + "_error"); throw; }
        finally { for (int i = 0; i < incomplete; ++i) observe?.Invoke(direction + "_incomplete"); }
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
        var renew = RenewUntilStoppedAsync(control, lease, renewalInterval ?? TimeSpan.FromSeconds(10), stop.Token, leaseTtl, report);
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
            catch (Exception error) { report?.Invoke("early_revoke_unconfirmed"); report?.Invoke("early_revoke_failure " + RevokeFailureDiagnostic(error)); }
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

    // Marge appliquee au gain projete d'un renouvellement. Le noyau exige une
    // echeance strictement posterieure et traite tout refus comme terminal ;
    // l'erreur d'estimation du client se reduit a l'ecart de latence entre deux
    // IOCTL, de l'ordre de la milliseconde. Unites de 100 ns, soit 10 ms.
    internal const long RenewalGainMarginTicks = 100_000;

    // Journal du cycle de bail. Toutes les durees sont relatives et exprimees
    // en millisecondes ; le nonce du bail, seul secret de KVR1/KVX1, n'est
    // jamais consigne, et aucune echeance noyau absolue ne l'est non plus.
    internal static async Task RenewUntilStoppedAsync(ISessionControlLab control, SessionLeaseProtocolLab lease,
        TimeSpan interval, CancellationToken token, Func<ulong>? leaseTtl, Action<string>? report = null)
    {
        if (interval <= TimeSpan.Zero || interval >= TimeSpan.FromSeconds(30))
            throw new ArgumentOutOfRangeException(nameof(interval));
        long attempt = 0;
        while (true)
        {
            await Task.Delay(interval, token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            ulong requestedTtl = leaseTtl?.Invoke() ?? SessionLeaseProtocolLab.MaximumTtl;
            var granted = lease.GrantedLease;
            ++attempt;
            // Gain projete sur l'echeance noyau :
            //   maintenant + ttl - echeance = ecoule + ttl - ttl_precedent.
            // Le reste estime du bail minore toujours le reste reel, l'instant
            // de reference ayant ete preleve avant l'IOCTL precedent.
            long elapsed = granted.Stamp == 0 ? 0 : Stopwatch.GetElapsedTime(granted.Stamp).Ticks;
            long remaining = (long)granted.Ttl - elapsed;
            long gain = elapsed + (long)requestedTtl - (long)granted.Ttl;
            string measured = $"requested_ttl_ms={requestedTtl / 10_000} " +
                $"lease_remaining_ms={remaining / TimeSpan.TicksPerMillisecond} " +
                $"projected_gain_ms={gain / TimeSpan.TicksPerMillisecond}";
            if (granted.Stamp != 0 && remaining <= 0)
            {
                // Le plan de donnees rendrait desormais « acces refuse » sur une
                // session encore annoncee connectee : fermer explicitement.
                report?.Invoke($"lease_expired_locally n={attempt} {measured}");
                throw new IOException("Bail noyau echu avant renouvellement");
            }
            // Le TTL demande reste borne par l'admission signee : il se reduit a
            // mesure que celle-ci approche de son terme. Quand il ne permet plus
            // d'allonger l'echeance, le bail expirera avant l'admission ; on
            // ferme la session a ce terme au lieu de boucler a vide jusqu'au
            // refus opaque du premier IOCTL de donnees qui suivrait l'echeance.
            if (granted.Stamp != 0 && gain < RenewalGainMarginTicks)
            {
                report?.Invoke($"lease_renew_skipped n={attempt} reason=no_extension {measured}");
                var grace = TimeSpan.FromTicks(Math.Max(0, remaining - RenewalGainMarginTicks));
                if (grace > TimeSpan.Zero) await Task.Delay(grace, token).ConfigureAwait(false);
                token.ThrowIfCancellationRequested();
                report?.Invoke($"lease_not_extendable n={attempt} requested_ttl_ms={requestedTtl / 10_000}");
                throw new IOException("Bail noyau non prolongeable avant l'expiration de l'admission");
            }
            report?.Invoke($"lease_renew_attempt n={attempt} {measured}");
            ulong previousDeadline = granted.Deadline;
            try { control.RenewLease(lease, requestedTtl); }
            catch (Exception error)
            {
                report?.Invoke($"lease_renew_failed n={attempt} {measured} " + RevokeFailureDiagnostic(error));
                throw;
            }
            // Seule la difference de deux echeances noyau est consignee : un
            // gain nul ou tres inferieur au gain projete signale un noyau qui
            // n'a pas prolonge ce que le client croit tenir.
            report?.Invoke($"lease_renew_ok n={attempt} requested_ttl_ms={requestedTtl / 10_000} " +
                $"granted_gain_ms={(lease.GrantedLease.Deadline - previousDeadline) / 10_000}");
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
        IKernelReadinessGateLab? kernelReadiness = null, Action<string>? report = null,
        SessionOwnershipGuardLab? ownership = null, IKernelRecoveryFenceLab? recoveryFence = null,
        bool requireReadinessCapability = false)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(openControl);
        ArgumentNullException.ThrowIfNull(connect);
        if (options.Binding is null || options.Binding.Organization != profile.Organization || options.Binding.Hub != profile.Hub)
            throw new InvalidDataException("Périmètre du profil incohérent");
        token.ThrowIfCancellationRequested();
        var owner = ownership ?? SessionOwnership;
        owner.Enter();
        ISessionControlLab? control = null;
        IAsyncDisposable? transport = null;
        SessionLeaseProtocolLab? proposal = null;
        var activated = false;
        var activationAttempted = false;
        Task? pendingDrain = null;
        ReadinessDrainPendingException? pendingError = null;
        try
        {
            control = openControl() ?? throw new InvalidOperationException("Contrôle pilote absent");
            token.ThrowIfCancellationRequested();
            control.VerifyCapabilities();
            if (requireReadinessCapability) control.RequireReadinessCapability();
            token.ThrowIfCancellationRequested();
            kernelReadiness?.RequireCapability();
            token.ThrowIfCancellationRequested();
            var before = control.QueryIdentity(profile.Luid);
            token.ThrowIfCancellationRequested();
            if (!profile.Matches(before)) throw new InvalidDataException("Identité PnP ou MAC non autorisée");
            var bound = recoveryFence is null
                ? control.BindIdentity(profile.Luid) : recoveryFence.ReconcileAndBind(control, before);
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
            if (transport is QuicTransportLab selectedTransport)
                report?.Invoke("transport_admitted=" + selectedTransport.Kind);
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
            ulong admissionExpiresAt = 0;
            if (transport is QuicTransportLab { AdmissionV3: { } admission })
            {
                requestedTtl = admission.LeaseTtlNow(requestedTtl);
                admissionExpiresAt = admission.ExpiresAtUnixSeconds;
            }
            else if (transport is IBoundTlsAdmission tlsAdmission)
            {
                requestedTtl = tlsAdmission.Admission.LeaseTtlNow(requestedTtl);
                admissionExpiresAt = tlsAdmission.Admission.ExpiresAtUnixSeconds;
            }
            activationAttempted = true;
            // TTL initial reellement demande au noyau et terme de l'admission
            // signee : les deux bornes dont depend toute la suite du bail.
            // L'expiration est celle de la politique signee, pas un secret.
            try
            {
                report?.Invoke($"lease_activate ttl_ms={requestedTtl / 10_000} " +
                    $"admission_expires_at={admissionExpiresAt} capped={(requestedTtl < SessionLeaseProtocolLab.MaximumTtl ? 1 : 0)}");
            }
            catch { /* Diagnostics must not interrupt activation. */ }
            control.ActivateLease(proposal, requestedTtl);
            activated = true;
            if (transport is QuicTransportLab { AdmissionV3: { } afterAdmission })
                _ = afterAdmission.LeaseTtlNow(SessionLeaseProtocolLab.MinimumTtl);
            else if (transport is IBoundTlsAdmission afterTlsAdmission)
                _ = afterTlsAdmission.Admission.LeaseTtlNow(SessionLeaseProtocolLab.MinimumTtl);
            token.ThrowIfCancellationRequested();
            if (runFrames is not null)
                await runFrames(control, bound, binding, transport, proposal, token).ConfigureAwait(false);
            return SessionResultLab.DriverDataUnavailable;
        }
        catch (ReadinessDrainPendingException error)
        {
            pendingDrain = error.Completion;
            pendingError = error;
            throw;
        }
        finally
        {
            async Task Cleanup()
            {
                bool quarantine = activationAttempted && !activated;
                string reason = quarantine ? "KVA1_ambiguous" : "";
                try
                {
                    if (pendingDrain is not null)
                    {
                        try { await pendingDrain.ConfigureAwait(false); }
                        catch { quarantine = true; reason = "drain_failed"; }
                    }
                    try
                    {
                        if (activated && proposal is not null && control is not null)
                        {
                            try
                            {
                                await RevokeAfterDrainAsync(control, proposal, report).ConfigureAwait(false);
                                try { report?.Invoke("final_revoke_acknowledged"); } catch { }
                            }
                            catch (Exception error)
                            {
                                quarantine = true; reason = "KVX1_unconfirmed";
                                try { report?.Invoke("final_revoke_unconfirmed " + RevokeFailureDiagnostic(error)); } catch { }
                                throw;
                            }
                        }
                    }
                    finally
                    {
                        proposal?.Dispose();
                        try { control?.Dispose(); }
                        finally { if (transport is not null) await transport.DisposeAsync().ConfigureAwait(false); }
                    }
                    if (!activationAttempted && !quarantine)
                    {
                        try { report?.Invoke("session_cleanup_no_lease"); } catch { }
                    }
                }
                catch
                {
                    if (activationAttempted) { quarantine = true; if (reason.Length == 0) reason = "cleanup_failed"; }
                    throw;
                }
                finally
                {
                    owner.Exit(quarantine);
                    if (quarantine) { try { report?.Invoke("session_quarantined reason=" + reason); } catch { } }
                }
            }
            var cleanup = Cleanup();
            pendingError?.RetainUntil(cleanup);
            if (pendingDrain is not null || await Task.WhenAny(cleanup, Task.Delay(TimeSpan.FromSeconds(2))).ConfigureAwait(false) != cleanup)
            {
                // Never mask the typed exception: it transfers certificate
                // ownership to the still-running cleanup in LabServiceSession.
                try { report?.Invoke("session_cleanup_unconfirmed_resources_retained"); } catch { }
                _ = cleanup.ContinueWith(t => _ = t.Exception, CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                if (pendingDrain is null) throw new ReadinessDrainPendingException(cleanup);
            }
            else await cleanup.ConfigureAwait(false);
        }
    }
}
