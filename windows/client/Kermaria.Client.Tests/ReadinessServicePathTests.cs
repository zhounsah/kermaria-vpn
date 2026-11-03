using System.Buffers.Binary;
using System.IO;
using System.Net;
using Kermaria.Agent;

internal static class ReadinessServicePathTests
{
    private sealed class Io : IDriverControlIoLab
    {
        internal byte[]? Nonce;
        internal int Queries, Admits, Revokes, DataCalls, Reservations, Cancellations, PresenceMask;
        internal bool SucceedWithoutAck, Stale;
        internal bool FailTxReservation;
        internal bool FailTxPresence;
        internal int FailRevokeAt;
        internal ManualResetEventSlim? BlockAdmit;
        internal ManualResetEventSlim? BlockRevoke;
        internal ManualResetEventSlim? BlockQuery;
        internal ManualResetEventSlim? BlockReserve;
        internal ManualResetEventSlim? BlockPresence;
        internal readonly TaskCompletionSource QueryEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource ReserveEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource PresenceEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Revoked = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            if (code == DriverControlLab.CapsCode)
            { "KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8.CopyTo(output!); output![8]=1; return 16; }
            if (code == DriverControlLab.IdentityCode)
            {
                "KVO2\u0002\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8),42);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16),5);
                Enumerable.Range(1,16).Select(i => (byte)i).ToArray().CopyTo(output!,24);
                new byte[] { 2,0,0,0,0,1 }.CopyTo(output!,40);
                return 48;
            }
            if (code == DriverControlLab.BindCode) return 0;
            if (code == DriverControlLab.ActivateCode)
            {
                Nonce = input.AsSpan(64,16).ToArray();
                "KVR0\u0001\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), 500);
                return 16;
            }
            if (code == ReadinessContractLab.QueryIoctl)
            {
                ++Queries; Check(input.AsSpan(8).SequenceEqual(Nonce), "KVE1 nonce");
                QueryEntered.TrySetResult(); BlockQuery?.Wait();
                "KVE0\u0001\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), 9);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), Stale ? 6UL : 5UL);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(24), 500);
                return 32;
            }
            if (code == DriverControlLab.PumpReserveCode)
            {
                ReserveEntered.TrySetResult(); BlockReserve?.Wait();
                if (FailTxReservation && input[8] == 1) throw new IOException("KPR1 TX denied");
                Check(input.Length == 56 && input.AsSpan(40).SequenceEqual(Nonce) &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(24)) == 5 &&
                    BinaryPrimitives.ReadUInt64LittleEndian(input.AsSpan(32)) == 9, "KPR1 tuple");
                Interlocked.Or(ref Reservations, input[8]); return 0;
            }
            if (code == DriverControlLab.PumpPresenceCode)
            { PresenceEntered.TrySetResult(); BlockPresence?.Wait();
              if (FailTxPresence && input[8] == 1) throw new IOException("KPH1 TX denied");
              Check(input.Length == 56 && input.AsSpan(40).SequenceEqual(Nonce) &&
                (Reservations & input[8]) != 0, "KPH1 without KPR1");
              Interlocked.Or(ref PresenceMask, input[8]); return 0; }
            if (code == DriverControlLab.PumpCancelCode)
            { Check(input.Length == 24 && input.AsSpan(8).SequenceEqual(Nonce), "KPC1 nonce"); ++Cancellations; return 0; }
            if (code == ReadinessContractLab.Ioctl)
            {
                Check(Reservations == 3 && PresenceMask == 3, "KVL1 before both live observations");
                ++Admits; var request = ReadinessContractLab.Parse(input);
                Check(request.Luid == 42 && request.Generation == 5 && request.Epoch == 9 &&
                    request.LeaseNonce.SequenceEqual(Nonce!) && request.SessionId.SequenceEqual(Enumerable.Range(17,16).Select(i => (byte)i)), "KVL1 binding");
                Entered.TrySetResult(); BlockAdmit?.Wait();
                if (SucceedWithoutAck) return 0;
                throw new IOException("KVL1 denied");
            }
            if (code == DriverControlLab.RevokeCode)
            { ++Revokes; Revoked.TrySetResult(); BlockRevoke?.Wait(); if (Revokes == FailRevokeAt) throw new IOException("KVX1 refused"); return 0; }
            if (code == DriverFrameEndpointLab.TxPullCode || code == DriverFrameEndpointLab.RxPushCode)
            { ++DataCalls; throw new Exception("data IOCTL before ACK"); }
            throw new Exception("unexpected IOCTL");
        }
        public void Dispose() => Disposed.TrySetResult();
    }
    private sealed class Quic(FrameBridgeBinding binding) : ILabFrameEndpoint, IAsyncDisposable
    {
        internal readonly TaskCompletionSource<byte[]?> Closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource DisposeEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Task? DisposeGate;
        internal bool IgnoreCancellation;
        public FrameBridgeBinding Binding => binding;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token) =>
            IgnoreCancellation ? await Closed.Task : await Closed.Task.WaitAsync(token);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) => throw new Exception("unexpected write");
        public async ValueTask DisposeAsync()
        { DisposeEntered.TrySetResult(); if (DisposeGate is not null) await DisposeGate; }
    }
    private sealed class TestGate : IKernelReadinessGateLab
    {
        internal int Capabilities, Bindings;
        public void RequireCapability() => ++Capabilities;
        public void RequireAvailable(FrameBridgeBinding binding)
        {
            ++Bindings;
            Check(binding.Session.Length == 32 && binding.Session.All(Uri.IsHexDigit) && binding.Session != "pending",
                "synthetic pending binding passed as authenticated");
        }
    }
    private sealed class CertificateLifetime : IDisposable
    {
        internal readonly TaskCompletionSource Disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Dispose() => Disposed.TrySetResult();
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Reject<T>(Task task) where T : Exception
    { try { await task.WaitAsync(TimeSpan.FromSeconds(5)); } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
    private static async Task<T> Capture<T>(Task task) where T : Exception
    { try { await task.WaitAsync(TimeSpan.FromSeconds(5)); } catch (T error) { return error; } throw new Exception("Expected " + typeof(T).Name); }
    internal static async Task RunAsync()
    {
        var id = Enumerable.Range(1,16).Select(i => (byte)i).ToArray();
        var identity = new DriverIdentityLab(42,5,id,[2,0,0,0,0,1]);
        var profile = new AuthorizedSessionProfileLab(42,id,[2,0,0,0,0,1],"org-a","hub-a");
        var binding = new FrameBridgeBinding(Convert.ToHexString(id),"org-a","hub-a",
            Convert.ToHexString(Enumerable.Range(17,16).Select(i => (byte)i).ToArray()),5);
        {
            var io = new Io(); var local = new SessionControlLab(new DriverControlLab(io));
            var options = new QuicTransportOptionsLab(new(IPAddress.Loopback,0), new(IPAddress.Loopback,443),
                "localhost",null!,null!,new("pending","org-a","hub-a","pending",1));
            bool connected = false; var gate = new TestGate();
            var task = SessionOrchestratorLab.RunCoreAsync(profile, options, () => local,
                (config, _) => { connected = true; return Task.FromResult<IAsyncDisposable>(new Quic(config.Binding with { Session = binding.Session })); },
                CancellationToken.None,
                verifyAdmission: (transport, _, _, _) => ((Quic)transport).Binding,
                kernelReadiness: gate,
                runFrames: (control, actualIdentity, actualBinding, transport, lease, token) =>
                    SessionOrchestratorLab.RunReadinessFramesAsync(control, local, actualIdentity, actualBinding, lease,
                        (Quic)transport, token, () => SessionLeaseProtocolLab.MaximumTtl));
            await Reject<IOException>(task);
            Check(connected && gate.Capabilities == 1 && gate.Bindings == 1 && io.Queries == 1 && io.Admits == 1 && io.DataCalls == 0 && io.Revokes >= 1,
                "orchestrator did not reach KVE/KVL through mocked boundaries");
        }
        foreach (var mode in new[] { 0, 1, 2, 3, 4 })
        {
            var io = new Io { SucceedWithoutAck = mode == 1, Stale = mode == 2,
                FailTxReservation = mode == 3, FailTxPresence = mode == 4 };
            using var local = new SessionControlLab(new DriverControlLab(io));
            local.VerifyCapabilities();
            using var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(profile,identity);
            local.ActivateLease(lease, SessionLeaseProtocolLab.MinimumTtl);
            var run = SessionOrchestratorLab.RunReadinessFramesAsync(local, local, identity, binding, lease,
                new Quic(binding), CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl);
            if (mode == 0) await Reject<IOException>(run);
            if (mode == 1) await Reject<InvalidDataException>(run);
            if (mode == 2) await Reject<InvalidDataException>(run);
            if (mode == 3) await Reject<IOException>(run);
            if (mode == 4) await Reject<IOException>(run);
            Check(io.Queries == 1 && io.Admits == (mode >= 2 ? 0 : 1) && io.Revokes == 1 && io.DataCalls == 0 &&
                io.Cancellations == (mode == 2 ? 0 : 1),
                "KVE/KVL/cleanup sequence");
        }
        using (var unblock = new ManualResetEventSlim())
        {
            var io = new Io { BlockPresence = unblock };
            using var local = new SessionControlLab(new DriverControlLab(io));
            using var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(profile, identity);
            local.ActivateLease(lease, SessionLeaseProtocolLab.MaximumTtl);
            var run = SessionOrchestratorLab.RunReadinessFramesAsync(local, local, identity, binding, lease,
                new Quic(binding), CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl);
            try
            {
                await io.PresenceEntered.Task.WaitAsync(TimeSpan.FromSeconds(3));
                _ = lease.BeginRenew(SessionLeaseProtocolLab.MaximumTtl);
            }
            finally { unblock.Set(); }
            await Reject<InvalidOperationException>(run);
            Check(io.Admits == 0 && io.DataCalls == 0 && io.Cancellations == 1 && io.Revokes == 1,
                "renouvellement concurrent KPH1 admis ou ressources non révoquées");
        }
        using (var unblock = new ManualResetEventSlim())
        {
            var io = new Io { BlockReserve = unblock };
            var local = new SessionControlLab(new DriverControlLab(io));
            var options = new QuicTransportOptionsLab(new(IPAddress.Loopback,0), new(IPAddress.Loopback,443),
                "localhost",null!,null!,new("pending","org-a","hub-a","pending",1));
            Quic? quic = null; string? outstanding = null;
            void Report(string result) { if (result.StartsWith("drain_unconfirmed ", StringComparison.Ordinal)) outstanding = result; }
            var run = SessionOrchestratorLab.RunCoreAsync(profile, options, () => local,
                (config, _) => { quic = new Quic(config.Binding with { Session = binding.Session }); return Task.FromResult<IAsyncDisposable>(quic); },
                CancellationToken.None, verifyAdmission: (transport, _, _, _) => ((Quic)transport).Binding,
                kernelReadiness: new TestGate(), report: Report,
                runFrames: (control, actualIdentity, actualBinding, transport, lease, token) =>
                    SessionOrchestratorLab.RunReadinessFramesAsync(control, local, actualIdentity, actualBinding, lease,
                        (Quic)transport, token, () => SessionLeaseProtocolLab.MaximumTtl, Report));
            ReadinessDrainPendingException? pending = null;
            try
            {
                await io.ReserveEntered.Task.WaitAsync(TimeSpan.FromSeconds(3));
                quic!.Closed.TrySetResult(null);
                await io.Revoked.Task.WaitAsync(TimeSpan.FromSeconds(3));
                pending = await Capture<ReadinessDrainPendingException>(run);
                Check(!io.Disposed.Task.IsCompleted && io.Admits == 0 && io.DataCalls == 0 &&
                    outstanding is not null && outstanding.Contains("pompes"),
                    "KPR1 bloqué libéré ou admission tentée avant drainage");
            }
            finally { unblock.Set(); }
            await pending!.Completion.WaitAsync(TimeSpan.FromSeconds(3));
            Check(io.Disposed.Task.IsCompleted && io.Cancellations == 1,
                "KPC1 ou handle non drainé après KPR1 bloqué");
        }
        using (var unblock = new ManualResetEventSlim())
        {
            var io = new Io { BlockAdmit = unblock };
            var local = new SessionControlLab(new DriverControlLab(io));
            var options = new QuicTransportOptionsLab(new(IPAddress.Loopback,0), new(IPAddress.Loopback,443),
                "localhost",null!,null!,new("pending","org-a","hub-a","pending",1));
            Quic? quic = null;
            var releaseTransport = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var timeout = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            string? outstanding = null;
            void Report(string result)
            {
                if (result.StartsWith("drain_unconfirmed ", StringComparison.Ordinal)) outstanding = result;
                if (result == "early_revoke_pending_timeout") timeout.TrySetResult();
            }
            var run = SessionOrchestratorLab.RunCoreAsync(profile, options, () => local,
                (config, _) => { quic = new Quic(config.Binding with { Session = binding.Session }) { DisposeGate = releaseTransport.Task }; return Task.FromResult<IAsyncDisposable>(quic); },
                CancellationToken.None, verifyAdmission: (transport, _, _, _) => ((Quic)transport).Binding,
                kernelReadiness: new TestGate(), report: Report,
                runFrames: (control, actualIdentity, actualBinding, transport, lease, token) =>
                    SessionOrchestratorLab.RunReadinessFramesAsync(control, local, actualIdentity, actualBinding, lease,
                        (Quic)transport, token, () => SessionLeaseProtocolLab.MaximumTtl, Report));
            var certificates = new CertificateLifetime();
            var session = LabServiceSession.WithRetainedResourceAsync(certificates, () => run, Report);
            ReadinessDrainPendingException? pending = null;
            try
            {
                await io.Entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
                quic!.Closed.TrySetResult(null);
                await io.Revoked.Task.WaitAsync(TimeSpan.FromSeconds(3));
                await timeout.Task.WaitAsync(TimeSpan.FromSeconds(4));
                try { await session.WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("missing drain exception"); }
                catch (ReadinessDrainPendingException error) { pending = error; }
                Check(!io.Disposed.Task.IsCompleted && !certificates.Disposed.Task.IsCompleted && io.DataCalls == 0,
                    "handle or certificates released before blocked KVL1 drained");
                Check(outstanding is not null && outstanding.Contains("KVL1"), "blocked KVL1 not reported");
                bool reopened = false;
                await Reject<InvalidOperationException>(SessionOrchestratorLab.RunCoreAsync(profile, options,
                    () => { reopened = true; throw new Exception("parallel session opened"); },
                    (_, _) => throw new Exception("parallel transport"), CancellationToken.None));
                Check(!reopened, "new session opened before drainage");
            }
            finally { unblock.Set(); }
            await io.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(3));
            try
            {
                await quic!.DisposeEntered.Task.WaitAsync(TimeSpan.FromSeconds(3));
                Check(pending is not null && !pending.Completion.IsCompleted && !certificates.Disposed.Task.IsCompleted,
                    "drain completion or certificates ignored live QUIC cleanup");
            }
            finally { releaseTransport.TrySetResult(); }
            await pending!.Completion.WaitAsync(TimeSpan.FromSeconds(3));
            await certificates.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(3));
        }
        using (var unblock = new ManualResetEventSlim())
        {
            var io = new Io { BlockRevoke = unblock };
            var local = new SessionControlLab(new DriverControlLab(io));
            var options = new QuicTransportOptionsLab(new(IPAddress.Loopback,0), new(IPAddress.Loopback,443),
                "localhost",null!,null!,new("pending","org-a","hub-a","pending",1));
            string? outstanding = null;
            void Report(string result) { if (result.StartsWith("drain_unconfirmed ", StringComparison.Ordinal)) outstanding = result; }
            var run = SessionOrchestratorLab.RunCoreAsync(profile, options, () => local,
                (config, _) => Task.FromResult<IAsyncDisposable>(new Quic(config.Binding with { Session = binding.Session })),
                CancellationToken.None, verifyAdmission: (transport, _, _, _) => ((Quic)transport).Binding,
                kernelReadiness: new TestGate(), report: Report,
                runFrames: (control, actualIdentity, actualBinding, transport, lease, token) =>
                    SessionOrchestratorLab.RunReadinessFramesAsync(control, local, actualIdentity, actualBinding, lease,
                        (Quic)transport, token, () => SessionLeaseProtocolLab.MaximumTtl, Report));
            ReadinessDrainPendingException? pending = null;
            try
            {
                await io.Revoked.Task.WaitAsync(TimeSpan.FromSeconds(3));
                pending = await Capture<ReadinessDrainPendingException>(run);
                Check(outstanding is not null && outstanding.Contains("KVX1") && !io.Disposed.Task.IsCompleted,
                    "blocked KVX1 not reported or handle released");
            }
            finally { unblock.Set(); }
            await io.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(3));
            await pending!.Completion.WaitAsync(TimeSpan.FromSeconds(3));
        }
        using (var unblock = new ManualResetEventSlim())
        {
            var io = new Io { BlockQuery = unblock };
            var local = new SessionControlLab(new DriverControlLab(io));
            var options = new QuicTransportOptionsLab(new(IPAddress.Loopback,0), new(IPAddress.Loopback,443),
                "localhost",null!,null!,new("pending","org-a","hub-a","pending",1));
            Quic? quic = null; string? outstanding = null;
            void Report(string result) { if (result.StartsWith("drain_unconfirmed ", StringComparison.Ordinal)) outstanding = result; }
            var run = SessionOrchestratorLab.RunCoreAsync(profile, options, () => local,
                (config, _) => { quic = new Quic(config.Binding with { Session = binding.Session }); return Task.FromResult<IAsyncDisposable>(quic); },
                CancellationToken.None, verifyAdmission: (transport, _, _, _) => ((Quic)transport).Binding,
                kernelReadiness: new TestGate(), report: Report,
                runFrames: (control, actualIdentity, actualBinding, transport, lease, token) =>
                    SessionOrchestratorLab.RunReadinessFramesAsync(control, local, actualIdentity, actualBinding, lease,
                        (Quic)transport, token, () => SessionLeaseProtocolLab.MaximumTtl, Report));
            ReadinessDrainPendingException? pending = null;
            try
            {
                await io.QueryEntered.Task.WaitAsync(TimeSpan.FromSeconds(3)); quic!.Closed.TrySetResult(null);
                await io.Revoked.Task.WaitAsync(TimeSpan.FromSeconds(3)); pending = await Capture<ReadinessDrainPendingException>(run);
                Check(outstanding is not null && outstanding.Contains("KVE1") && io.Admits == 0 && !io.Disposed.Task.IsCompleted,
                    "blocked KVE1 not reported or handle released");
            }
            finally { unblock.Set(); }
            await io.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(3));
            await pending!.Completion.WaitAsync(TimeSpan.FromSeconds(3));
        }
        {
            var io = new Io(); var local = new SessionControlLab(new DriverControlLab(io));
            var options = new QuicTransportOptionsLab(new(IPAddress.Loopback,0), new(IPAddress.Loopback,443),
                "localhost",null!,null!,new("pending","org-a","hub-a","pending",1));
            Quic? quic = null; string? outstanding = null;
            void Report(string result) { if (result.StartsWith("drain_unconfirmed ", StringComparison.Ordinal)) outstanding = result; }
            var run = SessionOrchestratorLab.RunCoreAsync(profile, options, () => local,
                (config, _) => { quic = new Quic(config.Binding with { Session = binding.Session }) { IgnoreCancellation = true }; return Task.FromResult<IAsyncDisposable>(quic); },
                CancellationToken.None, verifyAdmission: (transport, _, _, _) => ((Quic)transport).Binding,
                kernelReadiness: new TestGate(), report: Report,
                runFrames: (control, actualIdentity, actualBinding, transport, lease, token) =>
                    SessionOrchestratorLab.RunReadinessFramesAsync(control, local, actualIdentity, actualBinding, lease,
                        (Quic)transport, token, () => SessionLeaseProtocolLab.MaximumTtl, Report));
            ReadinessDrainPendingException? pending = null;
            try
            {
                await io.Revoked.Task.WaitAsync(TimeSpan.FromSeconds(3)); pending = await Capture<ReadinessDrainPendingException>(run);
                Check(outstanding is not null && outstanding.Contains("lecture_QUIC") && !io.Disposed.Task.IsCompleted,
                    "blocked QUIC read not reported or handle released");
            }
            finally { quic!.Closed.TrySetResult(null); }
            await io.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(3));
            await pending!.Completion.WaitAsync(TimeSpan.FromSeconds(3));
        }
        using (var unblock = new ManualResetEventSlim())
        {
            var io = new Io { BlockAdmit = unblock, FailRevokeAt = 2 };
            var local = new SessionControlLab(new DriverControlLab(io));
            var owner = new SessionOwnershipGuardLab();
            var options = new QuicTransportOptionsLab(new(IPAddress.Loopback,0), new(IPAddress.Loopback,443),
                "localhost",null!,null!,new("pending","org-a","hub-a","pending",1));
            Quic? quic = null; string? quarantine = null;
            void Report(string result) { if (result.StartsWith("session_quarantined ", StringComparison.Ordinal)) quarantine = result; }
            var run = SessionOrchestratorLab.RunCoreAsync(profile, options, () => local,
                (config, _) => { quic = new Quic(config.Binding with { Session = binding.Session }); return Task.FromResult<IAsyncDisposable>(quic); },
                CancellationToken.None, verifyAdmission: (transport, _, _, _) => ((Quic)transport).Binding,
                kernelReadiness: new TestGate(), ownership: owner, report: Report,
                runFrames: (control, actualIdentity, actualBinding, transport, lease, token) =>
                    SessionOrchestratorLab.RunReadinessFramesAsync(control, local, actualIdentity, actualBinding, lease,
                        (Quic)transport, token, () => SessionLeaseProtocolLab.MaximumTtl, Report));
            ReadinessDrainPendingException? pending = null;
            try
            {
                await io.Entered.Task.WaitAsync(TimeSpan.FromSeconds(3)); quic!.Closed.TrySetResult(null);
                await io.Revoked.Task.WaitAsync(TimeSpan.FromSeconds(3));
                pending = await Capture<ReadinessDrainPendingException>(run);
            }
            finally { unblock.Set(); }
            await Reject<IOException>(pending!.Completion);
            Check(io.Disposed.Task.IsCompleted && io.Revokes == 2 && quarantine == "session_quarantined reason=KVX1_unconfirmed",
                "final KVX1 failure after deferred drain did not quarantine");
            bool reopened = false;
            await Reject<InvalidOperationException>(SessionOrchestratorLab.RunCoreAsync(profile, options,
                () => { reopened = true; throw new Exception("unexpected reopen"); },
                (_, _) => throw new Exception("unexpected connection"), CancellationToken.None, ownership: owner));
            Check(!reopened, "quarantine ended when deferred tasks completed");
        }
        Console.WriteLine("OK: SCM LAB_ONLY KVA/KVE/KVL refus et révocation sur perte QUIC simulée aux frontières IOCTL");
    }
}
