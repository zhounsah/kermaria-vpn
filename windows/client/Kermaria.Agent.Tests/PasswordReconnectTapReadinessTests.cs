using System.Security.Authentication;
using System.Threading.Channels;
using Kermaria.Agent;

internal static class PasswordReconnectTapReadinessTests
{
    private sealed class Journal : ITapDhcpJournal
    {
        internal TapDhcpJournal? Value;
        public TapDhcpJournal? Read() => Value;
        public void Save(TapDhcpJournal value) => Value = value;
        public void Clear() => Value = null;
        public void Dispose() { }
    }
    private sealed class Backend(TapDhcpSnapshot current) : ITapDhcpBackend
    {
        internal TapDhcpSnapshot Current = current;
        public TapDhcpSnapshot Capture(TapWindows6Binding binding, int index) => Current;
        public uint Release(TapWindows6Binding binding, int index, TapDhcpSnapshot expected, CancellationToken stop) => throw new NotSupportedException();
    }
    private sealed class IdleTap : Stream
    {
        internal readonly Channel<byte[]> Input = Channel.CreateUnbounded<byte[]>();
        public override bool CanRead => true; public override bool CanWrite => true; public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken stop = default)
        { var frame = await Input.Reader.ReadAsync(stop); frame.CopyTo(buffer); return frame.Length; }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken stop = default) => ValueTask.CompletedTask;
    }
    private sealed class IdleTransport(FrameBridgeBinding binding) : ILabFrameEndpoint
    {
        internal readonly Channel<byte[]> Output = Channel.CreateUnbounded<byte[]>();
        public FrameBridgeBinding Binding => binding;
        public async ValueTask<byte[]?> ReadAsync(CancellationToken stop) { await Task.Delay(Timeout.Infinite, stop); return null; }
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop) => Output.Writer.WriteAsync(frame.ToArray(), stop);
    }

    internal static async Task Run()
    {
        var binding = new TapWindows6Binding(Guid.NewGuid(), @"ROOT\TAP0901\0001", "020000000001");
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var baseline = new TapDhcpSnapshot(binding.InterfaceId, binding.MacHex, 7, true, false,
            "", 0, "", "0.0.0.0", "", 0, 0, [], []);
        var lease = baseline with { MediaUp = true, Address = "192.0.2.10", Prefix = 24, Origin = "Dhcp",
            RegistryAddress = "192.0.2.10", Server = "192.0.2.1", Obtained = now, Expires = now + 3600,
            Dns = ["192.0.2.1"], Routes = [new("192.0.2.0", "255.255.255.0", "0.0.0.0", 2),
                new("192.0.2.10", "255.255.255.255", "0.0.0.0", 2), new("192.0.2.255", "255.255.255.255", "0.0.0.0", 2)] };
        using var stop = new CancellationTokenSource();
        // The real bridge runs with inert endpoints and the real attribution
        // wait runs against a fake OS backend and in-memory journal.
        var backend = new Backend(baseline); var journal = new Journal();
        using var dhcp = new TapDhcpLeaseLifecycle(backend, journal);
        await dhcp.BeginAsync(binding, 7, Enumerable.Repeat((byte)1, 16).ToArray(), DateTimeOffset.FromUnixTimeSeconds(now), stop.Token);
        var frameBinding = new FrameBridgeBinding("adapter", "org", "hub", "session", 1);
        bool authorized = true, ready = false;
        using var tap = new IdleTap();
        var transport = new IdleTransport(frameBinding);
        Task frames = TapWindows6QuicBridgeLab.RunBoundAsync(frameBinding, tap, new byte[] { 2, 0, 0, 0, 0, 1 },
            transport, () => authorized, stop.Token);
        var watch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var trigger = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var monitorStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task Monitor()
        {
            monitorStarted.TrySetResult();
            await trigger.Task.WaitAsync(stop.Token);
            backend.Current = lease;
            await dhcp.ObserveAsync(DateTimeOffset.FromUnixTimeSeconds(now), stop.Token);
            await Task.Delay(Timeout.Infinite, stop.Token);
        }
        Task monitor = Monitor(); await monitorStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Task readiness = ActiveEthernetSession.AwaitTapReadinessAsync(frames, watch.Task, monitor,
            dhcp.WaitForLeaseAttributionAsync, () => dhcp.IsLeaseAttributed,
            () => { if (!authorized) throw new AuthenticationException("revoked"); }, () => { ready = true; return Task.CompletedTask; }, stop.Token);
        if (ready || readiness.IsCompleted || frames.IsCompleted || journal.Value?.Phase != "prepared")
            throw new InvalidOperationException("DHCP readiness preceded durable ownership");
        byte[] frame = new byte[60]; Array.Fill(frame, (byte)0xff, 0, 6);
        new byte[] { 2, 0, 0, 0, 0, 1 }.CopyTo(frame, 6); frame[12] = 0x08; frame[13] = 0x00;
        await tap.Input.Writer.WriteAsync(frame, stop.Token);
        byte[] forwarded = await transport.Output.Reader.ReadAsync(stop.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        if (!forwarded.SequenceEqual(frame) || ready) throw new InvalidOperationException("bridge did not run while DHCP was pending");
        trigger.TrySetResult(); await readiness.WaitAsync(TimeSpan.FromSeconds(5));
        if (!ready || !dhcp.IsLeaseAttributed || journal.Value?.Phase != "owned")
            throw new InvalidOperationException("DHCP readiness did not follow attribution");
        var status = new ActiveSessionStatus("fixture", "kermaria", "org", "hub", null);
        if (status.Read("Connected").State != "Unverified") throw new InvalidOperationException("DHCP attribution manufactured traffic evidence");
        stop.Cancel(); try { await Task.WhenAll(frames, monitor); } catch (OperationCanceledException) { }

        async Task Exercise(string kind)
        {
            using var cancel = new CancellationTokenSource();
            var frame = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var auth = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var observer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var attributed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            bool published = false;
            Task attempt = ActiveEthernetSession.AwaitTapReadinessAsync(frame.Task, auth.Task, observer.Task,
                token => attributed.Task.WaitAsync(token), () => kind != "lost-attribution", () => { }, () => { published = true; return Task.CompletedTask; }, cancel.Token);
            if (kind == "no-lease") observer.TrySetException(new TimeoutException("fixture acquisition timeout"));
            else if (kind == "monitor-error") observer.TrySetException(new InvalidDataException("fixture journal error"));
            else if (kind == "frame-error") frame.TrySetException(new IOException("fixture frame error"));
            else if (kind == "revoked") auth.TrySetException(new AuthenticationException("fixture revocation"));
            else if (kind == "cancelled") cancel.Cancel();
            else if (kind == "lost-attribution") attributed.TrySetResult();
            else if (kind == "simultaneous") { auth.TrySetException(new AuthenticationException("fixture revocation")); attributed.TrySetResult(); }
            Exception? failure = null;
            try { await attempt.WaitAsync(TimeSpan.FromSeconds(5)); }
            catch (Exception error) { failure = error; }
            bool expected = kind switch
            {
                "no-lease" => failure is TimeoutException { Message: "fixture acquisition timeout" },
                "monitor-error" or "lost-attribution" => failure is InvalidDataException,
                "frame-error" => failure is IOException,
                "revoked" or "simultaneous" => failure is AuthenticationException,
                "cancelled" => failure is OperationCanceledException,
                _ => false
            };
            if (!expected) throw new InvalidOperationException("Wrong or missing prerequisite failure: " + kind, failure);
            if (published) throw new InvalidOperationException("readiness published after failure or revocation");
        }
        foreach (string kind in new[] { "no-lease", "monitor-error", "frame-error", "revoked", "cancelled", "lost-attribution", "simultaneous" })
            await Exercise(kind);
        using (var gate = new SemaphoreSlim(0, 1))
        {
            var liveWatch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            bool stillAttributed = true, published = false;
            var liveFrames = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var liveMonitor = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task delayed = ActiveEthernetSession.PublishTapReadinessAsync(gate, true, liveWatch.Task, liveFrames.Task, liveMonitor.Task, () => stillAttributed,
                () => { }, () => { }, () => published = true, CancellationToken.None);
            stillAttributed = false; gate.Release();
            try { await delayed.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("lost lease published readiness"); }
            catch (InvalidDataException error) when (error.Message == "tap_dhcp_attribution_unavailable") { }
            if (published) throw new InvalidOperationException("stale attribution published readiness");
        }
        using (var gate = new SemaphoreSlim(0, 1))
        {
            var revokedWatch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            bool published = false;
            var liveFrames = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var liveMonitor = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task delayed = ActiveEthernetSession.PublishTapReadinessAsync(gate, true, revokedWatch.Task, liveFrames.Task, liveMonitor.Task, () => true,
                () => { }, () => { }, () => published = true, CancellationToken.None);
            revokedWatch.TrySetException(new AuthenticationException("fixture revoked at publication")); gate.Release();
            try { await delayed.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("revoked session published readiness"); }
            catch (AuthenticationException) { }
            if (published) throw new InvalidOperationException("revoked session published readiness");
        }
        foreach (bool frameFailure in new[] { true, false })
        {
            using var gate = new SemaphoreSlim(0, 1);
            var liveWatch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var liveFrames = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var liveMonitor = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            bool published = false;
            Task delayed = ActiveEthernetSession.PublishTapReadinessAsync(gate, true, liveWatch.Task, liveFrames.Task, liveMonitor.Task,
                () => true, () => { }, () => { }, () => published = true, CancellationToken.None);
            if (frameFailure) liveFrames.TrySetException(new IOException("fixture frame stopped"));
            else liveMonitor.TrySetException(new InvalidDataException("fixture monitor stopped"));
            gate.Release();
            try { await delayed.WaitAsync(TimeSpan.FromSeconds(5)); throw new InvalidOperationException("failed task published readiness"); }
            catch (Exception error) when (frameFailure && error is IOException || !frameFailure && error is InvalidDataException) { }
            if (published) throw new InvalidOperationException("failed prerequisite published readiness");
        }
        using var staticStop = new CancellationTokenSource();
        var staticFrame = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var staticWatch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool staticReady = false;
        await ActiveEthernetSession.AwaitTapReadinessAsync(staticFrame.Task, staticWatch.Task, null, null, null,
            () => { }, () => { staticReady = true; return Task.CompletedTask; }, staticStop.Token);
        if (!staticReady) throw new InvalidOperationException("static L2 waited for DHCP");
        Console.WriteLine("PASS real in-memory TAP bridge with delayed DHCP attribution; static, timeout, failure, cancellation and revocation readiness gates");
    }
}
