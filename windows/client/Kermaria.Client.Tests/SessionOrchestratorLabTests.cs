using System.IO;
using System.ComponentModel;
using System.Net;
using System.Buffers.Binary;
using System.Security.Authentication;
using System.Threading.Channels;
using Kermaria.Agent;

internal static class SessionOrchestratorLabTests
{
    private static readonly byte[] Id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
    private static readonly byte[] Mac = [2, 0, 0, 0, 0, 1];
    private sealed class Control(List<string> events) : ISessionControlLab
    {
        internal DriverIdentityLab Before = Identity(5), Bound = Identity(5);
        internal Action? OnQuery, OnBind;
        internal bool FailBind, FailRenew, FailFirstRevoke;
        internal ManualResetEventSlim? RevokeBlocked;
        private int revokeCalls;
        internal ulong LastRenewTtl;
        private ulong deadline = 500;
        internal readonly TaskCompletionSource Renewed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Revoked = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void VerifyCapabilities() => events.Add("caps");
        public DriverIdentityLab QueryIdentity(ulong luid) { events.Add("query"); OnQuery?.Invoke(); return Before; }
        public DriverIdentityLab BindIdentity(ulong luid)
        { events.Add("bind"); OnBind?.Invoke(); if (FailBind) throw new IOException("bind refused"); return Bound; }
        public void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl)
        {
            events.Add("activate");
            var request = proposal.BeginActivate(ttl);
            Check(request.AsSpan(0, 4).SequenceEqual("KVA1"u8), "activation request");
            var response = new byte[16]; "KVR0\u0001\0\0\0"u8.CopyTo(response);
            BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8), deadline);
            proposal.AcceptResponse(response);
        }
        public void RenewLease(SessionLeaseProtocolLab proposal, ulong ttl)
        {
            events.Add("renew"); LastRenewTtl = ttl;
            if (FailRenew) throw new IOException("renew refused");
            Check(proposal.BeginRenew(ttl).AsSpan(0, 4).SequenceEqual("KVR1"u8), "renewal request");
            var response = new byte[16]; "KVR0\u0001\0\0\0"u8.CopyTo(response);
            BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8), ++deadline);
            proposal.AcceptResponse(response);
            Renewed.TrySetResult();
        }
        public void RevokeLease(SessionLeaseProtocolLab proposal)
        {
            events.Add("revoke"); Check(proposal.Revoke().AsSpan(0, 4).SequenceEqual("KVX1"u8), "revoke request");
            Revoked.TrySetResult();
            RevokeBlocked?.Wait();
            if (FailFirstRevoke && Interlocked.Increment(ref revokeCalls) == 1) throw new IOException("busy");
        }
        public void Dispose() => events.Add("control-close");
    }
    private sealed class Transport(List<string> events, bool failClose = false) : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
        { events.Add("transport-close"); if (failClose) throw new IOException("close failed"); return ValueTask.CompletedTask; }
    }
    private sealed class SlowTransport : IAsyncDisposable
    {
        internal readonly TaskCompletionSource Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Finish = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async ValueTask DisposeAsync() { Started.SetResult(); await Finish.Task; }
    }
    private sealed class FrameEndpoint(FrameBridgeBinding binding, byte[] initial) : ILabFrameEndpoint
    {
        private readonly Channel<byte[]> incoming = Channel.CreateUnbounded<byte[]>();
        internal readonly TaskCompletionSource<byte[]> Written = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public FrameBridgeBinding Binding => binding;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token) =>
            await incoming.Reader.ReadAsync(token);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Written.TrySetResult(frame.ToArray());
            return ValueTask.CompletedTask;
        }
        internal void Seed() => Check(incoming.Writer.TryWrite(initial), "frame seed refused");
    }
    private sealed class DeniedDataIo : IDriverControlIoLab
    {
        public uint Call(uint code, byte[] input, byte[]? output) => throw new IOException("kernel data denied");
        public void Dispose() { }
    }
    private sealed class BlockedEndpoint(FrameBridgeBinding binding) : ILabFrameEndpoint
    {
        internal readonly TaskCompletionSource Entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public FrameBridgeBinding Binding => binding;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
        { Entered.TrySetResult(); await Release.Task; return null; }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) => ValueTask.CompletedTask;
    }
    private sealed class ClosedEndpoint(FrameBridgeBinding binding, Task waitForPeer) : ILabFrameEndpoint
    {
        public FrameBridgeBinding Binding => binding;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token) { await waitForPeer; return null; }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) => ValueTask.CompletedTask;
    }
    private static DriverIdentityLab Identity(ulong generation, byte[]? id = null, byte[]? mac = null) =>
        new(42, generation, id ?? Id, mac ?? Mac);
    private static AuthorizedSessionProfileLab Profile() => new(42, Id, Mac, "org-a", "hub-a");
    // Fake connector never uses the certificates or network; this is not TLS or driver validation.
    private static QuicTransportOptionsLab Options() => new(new(IPAddress.Loopback, 0), new(IPAddress.Loopback, 443),
        "localhost", null!, null!, new("untrusted-instance", "org-a", "hub-a", "untrusted-session", 1));
    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
    private static async Task Reject<T>(Task task) where T : Exception
    { try { await task; } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }

    internal static void TestRevokeDiagnostics()
    {
        var busy = new IOException("secret", new Win32Exception(170, "secret"));
        Check(SessionOrchestratorLab.RevokeFailureDiagnostic(busy) == "error_kind=win32 native_code=170", "native error not retained");
        Check(SessionOrchestratorLab.RevokeFailureDiagnostic(new IOException("secret")) == "error_kind=io native_code=unavailable", "ambiguous IO error misclassified");
        Check(SessionOrchestratorLab.RevokeFailureDiagnostic(new InvalidOperationException("secret")) == "error_kind=other native_code=unavailable", "other error misclassified");
        Console.WriteLine("PASS revoke diagnostics: native code, ambiguous errors, no exception messages");
    }

    internal static async Task TestEarlyRevokeAsync()
    {
        var events = new List<string>();
        var reports = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var control = new Control(events) { FailFirstRevoke = true };
        BlockedEndpoint? blocked = null;
        var run = SessionOrchestratorLab.RunCoreAsync(Profile(), Options(), () => control,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(events)), CancellationToken.None,
            report: reports.Enqueue,
            runFrames: (admitted, _, binding, _, lease, cancellation) =>
            {
                blocked = new BlockedEndpoint(binding);
                return SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                    blocked, new ClosedEndpoint(binding, blocked.Entered.Task), cancellation, report: reports.Enqueue);
            });
        await control.Revoked.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Check(!run.IsCompleted && blocked is not null && !events.Contains("control-close"), "resources released before blocked I/O drained");
        blocked!.Release.TrySetResult();
        await Reject<IOException>(run.WaitAsync(TimeSpan.FromSeconds(3)));
        Check(events.Count(e => e == "revoke") == 2 &&
            reports.Contains("early_revoke_unconfirmed") &&
            reports.Contains("early_revoke_failure error_kind=io native_code=unavailable") &&
            reports.Contains("final_revoke_acknowledged") &&
            !reports.Any(e => e.StartsWith("session_quarantined")), "early failure/final success misreported");
        Console.WriteLine("PASS early revoke failure: drain retained; final retry acknowledged");
    }

    internal static async Task RunAsync()
    {
        TestRevokeDiagnostics();
        Check(Convert.ToHexString(OrganizationTagLab.ForId("org-a")) == "2BFE08CD6E81F22940B1E39F8707FA5F", "organization tag vector");
        Check(!OrganizationTagLab.ForId("org-a").SequenceEqual(OrganizationTagLab.ForId("ORG-A")), "organization case collision");
        var list = new List<string>(); var control = new Control(list); var profile = Profile();
        var mismatchedOptions = Options() with { Binding = Options().Binding with { Organization = "org-b" } };
        await Reject<InvalidDataException>(SessionOrchestratorLab.RunCoreAsync(profile, mismatchedOptions,
            () => throw new Exception("driver opened for wrong organization"),
            (_, _) => throw new Exception("wrong organization connected"), CancellationToken.None));
        var mutableId = (byte[])Id.Clone(); var mutableMac = (byte[])Mac.Clone();
        var immutableProfile = new AuthorizedSessionProfileLab(42, mutableId, mutableMac, "org-a", "hub-a");
        mutableId[0] = 0; mutableMac[5] = 9;
        Check(immutableProfile.Matches(Identity(5)), "profile input arrays not copied");
        var result = await SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => { list.Add("open"); return control; },
            (options, _) => {
                list.Add("admit");
                Check(options.Binding.Instance == Convert.ToHexString(Id) && options.Binding.Generation == 5 &&
                    options.Binding.Organization == "org-a" && options.Binding.Hub == "hub-a" &&
                    options.Binding.Session != "untrusted-session", "trusted binding construction");
                return Task.FromResult<IAsyncDisposable>(new Transport(list));
            }, CancellationToken.None, proposal => {
                list.Add("proposal");
                Check(proposal is not null, "lease proposal missing");
            });
        Check(result == SessionResultLab.DriverDataUnavailable && list.SequenceEqual(["open", "caps", "query", "bind", "admit", "proposal", "activate", "revoke", "control-close", "transport-close"]), "order and closure");

        list = []; control = new Control(list);
        await Reject<AuthenticationException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => { list.Add("admit"); return Task.FromResult<IAsyncDisposable>(new Transport(list)); },
            CancellationToken.None, verifyAdmission: (_, _, _, _) =>
                throw new AuthenticationException("server policy MAC differs")));
        Check(list.SequenceEqual(["caps", "query", "bind", "admit", "control-close", "transport-close"]),
            "policy mismatch activated or leaked resources");

        list = []; control = new Control(list);
        await Reject<NotSupportedException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => { list.Add("admit"); return Task.FromResult<IAsyncDisposable>(new Transport(list)); },
            CancellationToken.None, observePreparedLease: _ => throw new Exception("lease prepared without readiness contract"),
            kernelReadiness: new UnavailableKernelReadinessGateLab()));
        Check(list.SequenceEqual(["caps", "control-close"]),
            "missing readiness contract did not fail closed");

        foreach (var wrong in new[] { Identity(5, Enumerable.Repeat((byte)7, 16).ToArray()), Identity(5, mac: [2, 0, 0, 0, 0, 2]) })
        {
            list = []; control = new Control(list) { Before = wrong };
            await Reject<InvalidDataException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
                (_, _) => throw new Exception("unapproved identity connected"), CancellationToken.None));
            Check(list.SequenceEqual(["caps", "query", "control-close"]), "unapproved identity held or bound");
        }
        list = []; control = new Control(list) { Bound = Identity(6) };
        await Reject<InvalidDataException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => throw new Exception("stale identity connected"), CancellationToken.None));
        Check(list.SequenceEqual(["caps", "query", "bind", "control-close"]), "stale generation not closed");
        list = []; control = new Control(list) { FailBind = true };
        await Reject<IOException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => throw new Exception("failed bind connected"), CancellationToken.None));
        Check(list[^1] == "control-close", "bind failure leaked control");
        list = []; control = new Control(list);
        await Reject<IOException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => Task.FromException<IAsyncDisposable>(new IOException("admission rejected")), CancellationToken.None,
            _ => throw new Exception("proposal before admission")));
        Check(list[^1] == "control-close", "admission failure leaked control");
        list = []; control = new Control(list);
        await Reject<IOException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list, true)), CancellationToken.None,
            ownership: new SessionOwnershipGuardLab()));
        Check(list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "control leaked when transport close fails");
        list = []; control = new Control(list); var slow = new SlowTransport();
        var slowRun = SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => Task.FromResult<IAsyncDisposable>(slow), CancellationToken.None);
        await slow.Started.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Check(list[^1] == "control-close" && !slowRun.IsCompleted, "control waits for QUIC shutdown");
        slow.Finish.SetResult(); await slowRun;
        // If logging throws at the cleanup deadline, callers must still receive
        // the typed drain exception and retain credentials until transport close.
        {
            var retained = new SlowTransport(); var guard = new SessionOwnershipGuardLab();
            var pendingRun = SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => new Control([]),
                (_, _) => Task.FromResult<IAsyncDisposable>(retained), CancellationToken.None,
                ownership: guard, report: _ => throw new IOException("audit unavailable"));
            ReadinessDrainPendingException? pending = null;
            try
            {
                await retained.Started.Task.WaitAsync(TimeSpan.FromSeconds(3));
                try { await pendingRun.WaitAsync(TimeSpan.FromSeconds(3)); }
                catch (ReadinessDrainPendingException error) { pending = error; }
                Check(pending is not null && !pending.Completion.IsCompleted, "diagnostic failure masked pending drain");
                await Reject<InvalidOperationException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(),
                    () => throw new Exception("reopened during cleanup"), (_, _) => throw new Exception("reconnected"),
                    CancellationToken.None, ownership: guard));
            }
            finally { retained.Finish.TrySetResult(); }
            await pending!.Completion.WaitAsync(TimeSpan.FromSeconds(3));
        }
        using var stop = new CancellationTokenSource();
        list = []; control = new Control(list) { OnQuery = stop.Cancel };
        await Reject<OperationCanceledException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => throw new Exception("cancelled request connected"), stop.Token));
        Check(list.SequenceEqual(["caps", "query", "control-close"]), "cancellation not closed");
        using var stopDuringBind = new CancellationTokenSource();
        list = []; control = new Control(list) { OnBind = stopDuringBind.Cancel };
        await Reject<OperationCanceledException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => throw new Exception("cancelled bind connected"), stopDuringBind.Token));
        Check(list.SequenceEqual(["caps", "query", "bind", "control-close"]), "cancelled bind not released");
        using var stopAfterAdmission = new CancellationTokenSource();
        list = []; control = new Control(list);
        await Reject<OperationCanceledException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => { stopAfterAdmission.Cancel(); return Task.FromResult<IAsyncDisposable>(new Transport(list)); }, stopAfterAdmission.Token));
        Check(list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "cancel after admission leaked resources");
        using var stopDuringProposal = new CancellationTokenSource();
        list = []; control = new Control(list);
        await Reject<OperationCanceledException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => control,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), stopDuringProposal.Token,
            _ => stopDuringProposal.Cancel()));
        Check(list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "cancel during proposal leaked resources");
        // The same admitted control and QUIC lifetime must enclose both frame
        // directions and renewals. No real IOCTL or network is used here.
        using var stopFrames = new CancellationTokenSource();
        list = []; control = new Control(list);
        var activeControl = control;
        var tx = Enumerable.Repeat((byte)0xA1, 60).ToArray();
        var rx = Enumerable.Repeat((byte)0xB2, 60).ToArray();
        TaskCompletionSource<byte[]>? toQuic = null, toDriver = null;
        var frameReports = new List<string>();
        var flow = SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => activeControl,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), stopFrames.Token,
            runFrames: async (admitted, identity, binding, _, lease, cancellation) =>
            {
                Check(identity.Generation == 5 && binding.Instance == Convert.ToHexString(Id), "data binding changed");
                var driver = new FrameEndpoint(binding, tx);
                var quic = new FrameEndpoint(binding, rx);
                toQuic = quic.Written; toDriver = driver.Written;
                driver.Seed(); quic.Seed();
                await SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                    driver, quic, cancellation, TimeSpan.FromMilliseconds(20),
                    leaseTtl: () => SessionLeaseProtocolLab.MaximumTtl, report: frameReports.Add);
            });
        await Task.WhenAll(toQuic?.Task ?? Task.FromException<byte[]>(new Exception("No data runner")),
            toDriver?.Task ?? Task.FromException<byte[]>(new Exception("No data runner"))).WaitAsync(TimeSpan.FromSeconds(3));
        Check(toQuic!.Task.Result.SequenceEqual(tx) && toDriver!.Task.Result.SequenceEqual(rx), "bidirectional frame copy");
        await activeControl.Renewed.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Check(activeControl.LastRenewTtl == SessionLeaseProtocolLab.MaximumTtl, "renewal ignored policy expiry limit");
        stopFrames.Cancel();
        await Reject<OperationCanceledException>(flow);
        Check(list.IndexOf("activate") < list.IndexOf("renew") && list.IndexOf("renew") < list.IndexOf("revoke") &&
              list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "data lifecycle order");
        Check(frameReports.Any(s => s.Contains("tx_pull=1 quic_write=1 quic_read=1 rx_push=1")) &&
              frameReports.Contains("early_revoke_acknowledged"), "honest counters or early revoke event missing");
        list = []; control = new Control(list) { FailFirstRevoke = true };
        var earlyControl = control;
        var earlyReports = new List<string>();
        BlockedEndpoint? blocked = null;
        var early = SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => earlyControl,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), CancellationToken.None,
            runFrames: (admitted, _, binding, _, lease, cancellation) =>
            {
                blocked = new BlockedEndpoint(binding);
                return SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                    blocked, new ClosedEndpoint(binding, blocked.Entered.Task), cancellation, report: earlyReports.Add);
            });
        await earlyControl.Revoked.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Check(!early.IsCompleted && blocked is not null && !list.Contains("control-close"),
            "QUIC failure must attempt revocation before blocked IO drains");
        blocked!.Release.TrySetResult();
        await Reject<IOException>(early.WaitAsync(TimeSpan.FromSeconds(3)));
        Check(list.Count(e => e == "revoke") == 2 && list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]),
            "final revoke retry or cleanup missing after early revocation");
        Check(earlyReports.Contains("early_revoke_unconfirmed"), "busy early revoke was reported as successful");
        using (var releaseRevoke = new ManualResetEventSlim())
        {
            list = []; control = new Control(list) { RevokeBlocked = releaseRevoke };
            var stuckControl = control;
            var timedOut = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var stuck = SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => stuckControl,
                (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), CancellationToken.None,
                runFrames: (admitted, _, binding, _, lease, cancellation) =>
                    SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                        new FrameEndpoint(binding, tx), new ClosedEndpoint(binding, Task.CompletedTask), cancellation,
                        report: result => { if (result == "early_revoke_pending_timeout") timedOut.TrySetResult(); },
                        revokeObservationTimeout: TimeSpan.FromMilliseconds(100)));
            try
            {
                await timedOut.Task.WaitAsync(TimeSpan.FromSeconds(3));
                Check(!stuck.IsCompleted && !list.Contains("control-close") && !list.Contains("transport-close"),
                    "timed out IOCTL released session resources");
            }
            finally { releaseRevoke.Set(); }
            await Reject<IOException>(stuck.WaitAsync(TimeSpan.FromSeconds(3)));
            Check(list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "late IOCTL did not release resources");
        }
        using (var releaseRevoke = new ManualResetEventSlim())
        using (var serviceStop = new CancellationTokenSource())
        {
            list = []; control = new Control(list) { RevokeBlocked = releaseRevoke };
            var heldControl = control;
            var timedOut = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var finished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var serviceSettings = new LabServiceSettings(profile, Options().LocalEndPoint, Options().RemoteEndPoint,
                "localhost", new byte[32], new byte[32]);
            async Task Session(LabServiceSettings _, CancellationToken cancellation)
            {
                try
                {
                    await SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => heldControl,
                        (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), cancellation,
                        runFrames: (admitted, _, binding, _, lease, token) =>
                            SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                                new FrameEndpoint(binding, tx), new ClosedEndpoint(binding, Task.CompletedTask), token,
                                report: result => { if (result == "early_revoke_pending_timeout") timedOut.TrySetResult(); },
                                revokeObservationTimeout: TimeSpan.FromMilliseconds(100)));
                }
                finally { finished.TrySetResult(); }
            }
            var host = LabServiceSupervisor.RunAsync(serviceSettings, t => Task.Delay(Timeout.Infinite, t),
                Session, serviceStop.Token, timedOut.Task, TimeSpan.FromMilliseconds(100));
            try
            {
                await Reject<IOException>(host.WaitAsync(TimeSpan.FromSeconds(3)));
                Check(!finished.Task.IsCompleted && !list.Contains("control-close"), "supervisor released active control");
            }
            finally { releaseRevoke.Set(); }
            await finished.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Check(list.Contains("control-close"), "control not released after IOCTL returned");
        }
        list = []; control = new Control(list);
        var expiredControl = control;
        await Reject<AuthenticationException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => expiredControl,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), CancellationToken.None,
            runFrames: (admitted, _, binding, _, lease, cancellation) =>
                SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                    new FrameEndpoint(binding, tx), new FrameEndpoint(binding, rx), cancellation,
                    TimeSpan.FromMilliseconds(20), leaseTtl: () => throw new AuthenticationException("policy expired"))));
        Check(!list.Contains("renew") && list.IndexOf("activate") < list.IndexOf("revoke") &&
              list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "expired policy renewed or leaked session");
        list = []; control = new Control(list);
        var lateControl = control; int ttlChecks = 0;
        await Reject<AuthenticationException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => lateControl,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), CancellationToken.None,
            runFrames: (admitted, _, binding, _, lease, cancellation) =>
                SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                    new FrameEndpoint(binding, tx), new FrameEndpoint(binding, rx), cancellation,
                    TimeSpan.FromMilliseconds(20), leaseTtl: () => ++ttlChecks == 1
                        ? SessionLeaseProtocolLab.MaximumTtl : throw new AuthenticationException("policy expired during IOCTL"))));
        Check(list.IndexOf("renew") < list.IndexOf("revoke") && ttlChecks == 2 &&
              list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "late renewal reply did not close session");
        list = []; control = new Control(list);
        var boundedControl = control; int boundedChecks = 0;
        await Reject<AuthenticationException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => boundedControl,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), CancellationToken.None,
            runFrames: (admitted, _, binding, _, lease, cancellation) =>
                SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                    new FrameEndpoint(binding, tx), new FrameEndpoint(binding, rx), cancellation,
                    TimeSpan.FromMilliseconds(20), leaseTtl: () => ++boundedChecks == 1
                        ? 2 * SessionLeaseProtocolLab.MinimumTtl : throw new AuthenticationException("policy expired"))));
        Check(!list.Contains("renew") && boundedChecks == 2 && list.Contains("revoke") &&
              list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "capped lease was renewed or leaked");
        list = []; control = new Control(list);
        var betweenRenewalsControl = control; int expiryChecks = 0;
        await Reject<AuthenticationException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(),
            () => betweenRenewalsControl,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), CancellationToken.None,
            runFrames: (admitted, _, binding, _, lease, cancellation) =>
                SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                    new FrameEndpoint(binding, tx), new FrameEndpoint(binding, rx), cancellation,
                    TimeSpan.FromSeconds(10), leaseTtl: () =>
                    {
                        ++expiryChecks;
                        throw new AuthenticationException("policy expired between renewals");
                    })));
        Check(expiryChecks == 1 && !list.Contains("renew") && list.Contains("revoke") &&
              list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]),
              "policy expiration between renewals did not close the data pump");
        list = []; control = new Control(list) { FailRenew = true };
        var failingControl = control;
        await Reject<IOException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => failingControl,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), CancellationToken.None,
            runFrames: (admitted, _, binding, _, lease, cancellation) =>
                SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                    new FrameEndpoint(binding, tx), new FrameEndpoint(binding, rx), cancellation,
                    TimeSpan.FromMilliseconds(20))));
        Check(list.IndexOf("renew") < list.IndexOf("revoke") &&
              list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "renewal failure leaked session");
        list = []; control = new Control(list);
        var deniedControl = control;
        await Reject<IOException>(SessionOrchestratorLab.RunCoreAsync(profile, Options(), () => deniedControl,
            (_, _) => Task.FromResult<IAsyncDisposable>(new Transport(list)), CancellationToken.None,
            runFrames: async (admitted, identity, binding, _, lease, cancellation) =>
            {
                await using var driver = new DriverFrameEndpointLab(new DeniedDataIo(), identity,
                    binding.Organization, binding.Hub, binding.Session);
                var quic = new FrameEndpoint(binding, rx);
                quic.Seed();
                await SessionOrchestratorLab.RunFramesWithRenewalAsync(admitted, lease, binding,
                    driver, quic, cancellation, TimeSpan.FromMilliseconds(20));
            }));
        Check(list.IndexOf("activate") < list.IndexOf("revoke") &&
              list.TakeLast(2).SequenceEqual(["control-close", "transport-close"]), "denied data leaked session");
        Console.WriteLine("OK: LAB_ONLY admission, bidirectional frames, renewal and cleanup (mock control and endpoints; no driver)");
    }
}
