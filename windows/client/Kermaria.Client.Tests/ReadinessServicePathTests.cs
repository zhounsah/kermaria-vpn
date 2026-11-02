using System.Buffers.Binary;
using System.IO;
using System.Net;
using Kermaria.Agent;

internal static class ReadinessServicePathTests
{
    private sealed class Io : IDriverControlIoLab
    {
        internal byte[]? Nonce;
        internal int Queries, Admits, Revokes, DataCalls;
        internal bool SucceedWithoutAck, Stale;
        internal ManualResetEventSlim? BlockAdmit;
        internal ManualResetEventSlim? BlockRevoke;
        internal readonly TaskCompletionSource Entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Revoked = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public uint Call(uint code, byte[] input, byte[]? output)
        {
            if (code == DriverControlLab.CapsCode)
            { "KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8.CopyTo(output!); return 16; }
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
                "KVE0\u0001\0\0\0"u8.CopyTo(output!);
                BinaryPrimitives.WriteUInt64LittleEndian(output!.AsSpan(8), 9);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(16), Stale ? 6UL : 5UL);
                BinaryPrimitives.WriteUInt64LittleEndian(output.AsSpan(24), 500);
                return 32;
            }
            if (code == ReadinessContractLab.Ioctl)
            {
                ++Admits; var request = ReadinessContractLab.Parse(input);
                Check(request.Luid == 42 && request.Generation == 5 && request.Epoch == 9 &&
                    request.LeaseNonce.SequenceEqual(Nonce!) && request.SessionId.SequenceEqual(Enumerable.Range(17,16).Select(i => (byte)i)), "KVL1 binding");
                Entered.TrySetResult(); BlockAdmit?.Wait();
                if (SucceedWithoutAck) return 0;
                throw new IOException("KVL1 denied");
            }
            if (code == DriverControlLab.RevokeCode)
            { ++Revokes; Revoked.TrySetResult(); BlockRevoke?.Wait(); return 0; }
            if (code == DriverFrameEndpointLab.TxPullCode || code == DriverFrameEndpointLab.RxPushCode)
            { ++DataCalls; throw new Exception("data IOCTL before ACK"); }
            throw new Exception("unexpected IOCTL");
        }
        public void Dispose() => Disposed.TrySetResult();
    }
    private sealed class Quic(FrameBridgeBinding binding) : ILabFrameEndpoint, IAsyncDisposable
    {
        internal readonly TaskCompletionSource<byte[]?> Closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public FrameBridgeBinding Binding => binding;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken token) => await Closed.Task.WaitAsync(token);
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) => throw new Exception("unexpected write");
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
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
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Reject<T>(Task task) where T : Exception
    { try { await task.WaitAsync(TimeSpan.FromSeconds(5)); } catch (T) { return; } throw new Exception("Expected " + typeof(T).Name); }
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
        foreach (var mode in new[] { 0, 1, 2 })
        {
            var io = new Io { SucceedWithoutAck = mode == 1, Stale = mode == 2 };
            using var local = new SessionControlLab(new DriverControlLab(io));
            using var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(profile,identity);
            local.ActivateLease(lease, SessionLeaseProtocolLab.MinimumTtl);
            var run = SessionOrchestratorLab.RunReadinessFramesAsync(local, local, identity, binding, lease,
                new Quic(binding), CancellationToken.None, () => SessionLeaseProtocolLab.MaximumTtl);
            if (mode == 0) await Reject<IOException>(run);
            if (mode == 1) await Reject<NotSupportedException>(run);
            if (mode == 2) await Reject<InvalidDataException>(run);
            Check(io.Queries == 1 && io.Admits == (mode == 2 ? 0 : 1) && io.Revokes == 1 && io.DataCalls == 0,
                "KVE/KVL/cleanup sequence");
        }
        using (var unblock = new ManualResetEventSlim())
        {
            var io = new Io { BlockAdmit = unblock };
            var local = new SessionControlLab(new DriverControlLab(io));
            var options = new QuicTransportOptionsLab(new(IPAddress.Loopback,0), new(IPAddress.Loopback,443),
                "localhost",null!,null!,new("pending","org-a","hub-a","pending",1));
            Quic? quic = null;
            var timeout = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            string? outstanding = null;
            void Report(string result)
            {
                if (result.StartsWith("drain_unconfirmed ", StringComparison.Ordinal)) outstanding = result;
                if (result == "early_revoke_pending_timeout") timeout.TrySetResult();
            }
            var run = SessionOrchestratorLab.RunCoreAsync(profile, options, () => local,
                (config, _) => { quic = new Quic(config.Binding with { Session = binding.Session }); return Task.FromResult<IAsyncDisposable>(quic); },
                CancellationToken.None, verifyAdmission: (transport, _, _, _) => ((Quic)transport).Binding,
                kernelReadiness: new TestGate(), report: Report,
                runFrames: (control, actualIdentity, actualBinding, transport, lease, token) =>
                    SessionOrchestratorLab.RunReadinessFramesAsync(control, local, actualIdentity, actualBinding, lease,
                        (Quic)transport, token, () => SessionLeaseProtocolLab.MaximumTtl, Report));
            try
            {
                await io.Entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
                quic!.Closed.TrySetResult(null);
                await io.Revoked.Task.WaitAsync(TimeSpan.FromSeconds(3));
                await timeout.Task.WaitAsync(TimeSpan.FromSeconds(4));
                await Reject<ReadinessDrainPendingException>(run);
                Check(!io.Disposed.Task.IsCompleted && io.DataCalls == 0, "handle released before blocked KVL1 drained");
                Check(outstanding is not null && outstanding.Contains("KVL1"), "blocked KVL1 not reported");
                bool reopened = false;
                await Reject<InvalidOperationException>(SessionOrchestratorLab.RunCoreAsync(profile, options,
                    () => { reopened = true; throw new Exception("parallel session opened"); },
                    (_, _) => throw new Exception("parallel transport"), CancellationToken.None));
                Check(!reopened, "new session opened before drainage");
            }
            finally { unblock.Set(); }
            await io.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(3));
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
            try
            {
                await io.Revoked.Task.WaitAsync(TimeSpan.FromSeconds(3));
                await Reject<ReadinessDrainPendingException>(run);
                Check(outstanding is not null && outstanding.Contains("KVX1") && !io.Disposed.Task.IsCompleted,
                    "blocked KVX1 not reported or handle released");
            }
            finally { unblock.Set(); }
            await io.Disposed.Task.WaitAsync(TimeSpan.FromSeconds(3));
        }
        Console.WriteLine("OK: SCM LAB_ONLY KVA/KVE/KVL refus et révocation sur perte QUIC simulée aux frontières IOCTL");
    }
}
