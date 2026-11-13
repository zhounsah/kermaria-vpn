using System.IO;
using System.Net;
using Kermaria.Agent;

internal static class ServiceRecoveryFenceLabTests
{
    private static readonly byte[] Id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
    private static readonly AuthorizedSessionProfileLab Profile = new(42, Id, [2, 0, 0, 0, 0, 1], "org-a", "hub-a", 1, 10);
    private static readonly QuicTransportOptionsLab Options = new(new(IPAddress.Loopback, 0), new(IPAddress.Loopback, 4433),
        "lab.invalid", null!, null!, new("pending", "org-a", "hub-a", "pending", 1));
    private static void Check(bool value, string reason) { if (!value) throw new Exception(reason); }
    private static async Task<T> Failure<T>(Task task) where T : Exception
    {
        try { await task.WaitAsync(TimeSpan.FromSeconds(3)); }
        catch (T error) { return error; }
        throw new Exception("Expected " + typeof(T).Name);
    }
    private sealed class AvailableReadiness : IKernelReadinessGateLab
    {
        internal int Checks;
        public void RequireCapability() => ++Checks;
        public void RequireAvailable(FrameBridgeBinding binding) => ++Checks;
    }
    // External state deliberately survives each simulated service startup.
    // Closing a query handle or changing its PnP generation is not a drain ACK.
    private sealed class KernelState
    { internal bool OldAdmissionActive = true; internal int Opens, Queries, Binds, Recoveries, Activations, Revokes, Closes, Connections; }
    private sealed class Control(KernelState kernel, ulong generation) : ISessionControlLab
    {
        public void VerifyCapabilities() { }
        public DriverIdentityLab QueryIdentity(ulong luid)
        { ++kernel.Queries; return new(luid, generation, Id, [2, 0, 0, 0, 0, 1]); }
        public DriverIdentityLab BindIdentity(ulong luid)
        { ++kernel.Binds; throw new Exception("binding without recovery proof"); }
        public DriverIdentityLab RecoverBindIdentity(DriverIdentityLab expected)
        {
            ++kernel.Recoveries;
            if (kernel.OldAdmissionActive) throw new IOException("old kernel owner has not drained");
            return new(expected.Luid, expected.Generation, expected.InstanceId.ToArray(), expected.Mac.ToArray());
        }
        public void ActivateLease(SessionLeaseProtocolLab lease, ulong ttl)
        { ++kernel.Activations; throw new Exception("activation without recovery proof"); }
        public void RenewLease(SessionLeaseProtocolLab lease, ulong ttl) => throw new Exception("renewed");
        public void RevokeLease(SessionLeaseProtocolLab lease)
        { ++kernel.Revokes; throw new Exception("new process attempted KVX1 for an unknown old owner"); }
        public void Dispose() => ++kernel.Closes;
    }
    private sealed class ProfileOnlyRecovery : IKernelRecoveryFenceLab
    {
        internal int Protocols, Reconciliations;
        public void RequireProtocol() => ++Protocols;
        public DriverIdentityLab ReconcileAndBind(ISessionControlLab control, DriverIdentityLab identity)
        { ++Reconciliations; throw new NotSupportedException("A profile and identity do not prove old-owner drain"); }
    }
    internal static async Task RunAsync()
    {
        // Exercise the actual service facade with readiness deliberately present.
        // Only the missing recovery protocol blocks it, before even openControl.
        var kernel = new KernelState(); var readiness = new AvailableReadiness();
        foreach (bool loggingFails in new[] { false, true })
        {
            string? report = null;
            var failure = await Failure<NotSupportedException>(SessionOrchestratorLab.RunServiceCoreAsync(Profile, Options,
                () => { ++kernel.Opens; return new Control(kernel, 5); },
                (_, _) => { ++kernel.Connections; throw new Exception("network before recovery"); },
                CancellationToken.None, readiness, new UnavailableKernelRecoveryFenceLab(), result =>
                { report = result; if (loggingFails) throw new IOException("audit unavailable"); }));
            Check(failure.Message.Contains("recovery fence") && report == "service_startup_blocked reason=recovery_protocol_unconfirmed",
                "startup refusal was masked or unobservable");
            Check(kernel.OldAdmissionActive && kernel.Opens == 0 && kernel.Queries == 0 && readiness.Checks == 0,
                "missing recovery protocol touched native state");
        }
        Check(kernel.Connections == 0 && kernel.Binds == 0 && kernel.Activations == 0 && kernel.Revokes == 0 && kernel.Closes == 0,
            "unavailable recovery caused an effect");
        // Implementing only protocol syntax cannot open the service either.
        // Same and changed PnP generations both fail the required reconciliation.
        foreach (ulong generation in new[] { 5UL, 6UL })
        {
            var recovered = new ProfileOnlyRecovery(); var state = new KernelState();
            await Failure<NotSupportedException>(SessionOrchestratorLab.RunServiceCoreAsync(Profile, Options,
                () => { ++state.Opens; return new Control(state, generation); },
                (_, _) => { ++state.Connections; throw new Exception("reconnected"); },
                CancellationToken.None, new AvailableReadiness(), recovered));
            Check(recovered.Protocols == 1 && recovered.Reconciliations == 1 && state.Opens == 1 && state.Queries == 1 && state.Closes == 1,
                "per-instance fence was skipped");
            Check(state.OldAdmissionActive && state.Binds == 0 && state.Activations == 0 && state.Revokes == 0 && state.Connections == 0,
                "query/close/generation was interpreted as recovery proof");
        }
        var atomic = new KernelState();
        await Failure<IOException>(SessionOrchestratorLab.RunServiceCoreAsync(Profile, Options,
            () => { ++atomic.Opens; return new Control(atomic, 5); },
            (_, _) => { ++atomic.Connections; throw new Exception("network before drain"); },
            CancellationToken.None, new PresenceProbeOnlyGateLab(), new KernelRecoveryFenceTrialLab()));
        Check(atomic.Recoveries == 1 && atomic.Binds == 0 && atomic.Connections == 0,
            "old owner bypassed atomic recovery bind");
        atomic.OldAdmissionActive = false;
        await Failure<InvalidOperationException>(SessionOrchestratorLab.RunServiceCoreAsync(Profile, Options,
            () => { ++atomic.Opens; return new Control(atomic, 5); },
            (_, _) => { ++atomic.Connections; throw new InvalidOperationException("transport deliberately absent"); },
            CancellationToken.None, new PresenceProbeOnlyGateLab(), new KernelRecoveryFenceTrialLab()));
        Check(atomic.Recoveries == 2 && atomic.Binds == 0 && atomic.Connections == 1 && atomic.Activations == 0,
            "recovery bind did not precede transport and KVA1");
        await Failure<ArgumentNullException>(SessionOrchestratorLab.RunServiceCoreAsync(Profile, Options,
            () => throw new Exception("opened"), (_, _) => throw new Exception("connected"),
            CancellationToken.None, readiness, null!));
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        var unused = new ProfileOnlyRecovery();
        await Failure<OperationCanceledException>(SessionOrchestratorLab.RunServiceCoreAsync(Profile, Options,
            () => throw new Exception("opened"), (_, _) => throw new Exception("connected"), cancelled.Token, readiness, unused));
        Check(unused.Protocols == 0, "cancelled startup probed recovery");
        // RunAsync is the concrete SCM session entry, but this call stops at its
        // protocol guard: no Windows SCM, certificate store, device or network.
        await Failure<NotSupportedException>(SessionOrchestratorLab.RunAsync(Profile, Options, CancellationToken.None));
        Console.WriteLine("OK: entrée service refuse recovery absente avant contrôle/réseau, readiness disponible sans effet, admission ancienne conservée dans le modèle, réconciliation obligatoire même après changement PnP (doubles ; aucun crash SCM/noyau réel)");
    }
}
