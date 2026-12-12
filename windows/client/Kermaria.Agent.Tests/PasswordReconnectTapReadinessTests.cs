using System.Net;
using System.Net.NetworkInformation;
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
        internal readonly Channel<byte[]> Output = Channel.CreateUnbounded<byte[]>();
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken stop = default) =>
            Output.Writer.WriteAsync(buffer.ToArray(), stop);
    }
    private sealed class IdleTransport(FrameBridgeBinding binding) : ILabFrameEndpoint, IActiveTransport
    {
        internal readonly Channel<byte[]> Output = Channel.CreateUnbounded<byte[]>();
        public FrameBridgeBinding Binding => binding;
        internal readonly Channel<byte[]> Input = Channel.CreateUnbounded<byte[]>();
        public string Kind => "tls_tcp";
        public QuicAdmissionV3Lab Admission { get; init; } = QuicAdmissionV3Lab.FromV4([2, 0, 0, 0, 0, 1],
            Enumerable.Repeat((byte)1, 16).ToArray(), 7, 1, 3, (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 60, "org", "hub");
        public void CheckRevocation() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken stop) => throw new NotSupportedException();
        public async ValueTask<byte[]?> ReadAsync(CancellationToken stop) => await Input.Reader.ReadAsync(stop);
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
        var tapBinding = frameBinding with { Instance = binding.InterfaceId.ToString("N") };
        var counted = new ActiveEthernetSession.BoundTransport(transport, tapBinding);
        Task frames = TapWindows6QuicBridgeLab.RunBoundAsync(counted.Binding, tap, new byte[] { 2, 0, 0, 0, 0, 1 },
            counted, () => authorized, stop.Token);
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
        if (counted.ObserveDhcp(dhcp, "fixture") is not null) throw new Exception("One-way session reported both directions");
        var inbound = new byte[128];
        frame.CopyTo(inbound, 0);
        inbound[11] = 2;
        await transport.Input.Writer.WriteAsync(inbound, stop.Token);
        var delivered = await tap.Output.Reader.ReadAsync(stop.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        if (!delivered.SequenceEqual(inbound)) throw new Exception("Incoming TAP frame changed");
        status.Observe(counted.ObserveDhcp(dhcp, "fixture") ?? throw new Exception("Missing bound DHCP session"));
        if (counted.ObserveStatic(binding, "fixture", _ => null) is not null)
            throw new Exception("Unavailable static interface produced evidence");
        try
        {
            _ = counted.ObserveStatic(binding with { InterfaceId = Guid.NewGuid() }, "fixture", _ => null);
            throw new Exception("Another static adapter was accepted");
        }
        catch (AuthenticationException) { }
        var ipv4 = IPAddress.Parse("192.0.2.10");
        if (ActiveEthernetSession.StaticTapAddress([(ipv4, PrefixOrigin.Manual), (IPAddress.IPv6Loopback, PrefixOrigin.Other)]) != ipv4.ToString() ||
            ActiveEthernetSession.StaticTapAddress([(ipv4, PrefixOrigin.Manual), (IPAddress.Parse("192.0.2.11"), PrefixOrigin.Manual)]) is not null ||
            ActiveEthernetSession.StaticTapAddress([(ipv4, PrefixOrigin.Dhcp)]) is not null ||
            ActiveEthernetSession.StaticTapAddress([(IPAddress.Parse("169.254.2.2"), PrefixOrigin.Manual)]) is not null)
            throw new Exception("Static TAP attribution did not require a unique manual IPv4 address");
        var sample = status.Read("Connected");
        if (sample.Observation is not { TxBytes: 60, RxBytes: 128, InterfaceIndex: 7, PolicyRevision: 3 } observed ||
            observed.LocalAddress != lease.Address || observed.InterfaceId != binding.InterfaceId.ToString() ||
            observed.AuthorizationExpiresAt?.ToUnixTimeSeconds() != (long)transport.Admission.ExpiresAtUnixSeconds ||
            !observed.DnsServers.SequenceEqual(lease.Dns) || observed.Routes[0].Prefix != "192.0.2.0/24" ||
            observed.AuthorizedPrefixes.Length != 0 || observed.AuthorizedDnsServers is not null)
            throw new Exception("Session observation differs from the admission, lease or transport");
        observed.DnsServers[0] = "192.0.2.99";
        if (counted.ObserveDhcp(dhcp, "fixture")!.DnsServers[0] != lease.Dns[0]) throw new Exception("Published mutable lease");
        try { _ = dhcp.ReadAttributedLease(new byte[16]); throw new Exception("Another session read the lease"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_session_changed") { }
        status.End(null, true);
        if (status.Read("Connected").Observation is not null) throw new Exception("Session evidence survived OFF");
        backend.Current = lease with { Expires = lease.Expires - 1 };
        try { await dhcp.ObserveAsync(DateTimeOffset.UtcNow, stop.Token); throw new Exception("Changed lease accepted"); }
        catch (InvalidDataException error) when (error.Message == "tap_dhcp_lease_changed") { }
        if (counted.ObserveDhcp(dhcp, "fixture") is not null) throw new Exception("Changed lease reported as current");
        Console.WriteLine("PASS TLS frame counters and TAP DHCP status require matching admission, owned lease and both directions (in-memory fixture)");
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
        foreach (string failureKind in new[] { "frames", "monitor", "watch", "cancel" })
        {
            using var gate = new SemaphoreSlim(0, 1);
            using var cancellation = new CancellationTokenSource();
            var liveWatch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var liveFrames = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var liveMonitor = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            bool published = false, transportPublished = false;
            Task delayed = ActiveEthernetSession.PublishTapReadinessAsync(gate, true, liveWatch.Task, liveFrames.Task, liveMonitor.Task,
                () => true, () => { }, () => transportPublished = true, () => published = true, cancellation.Token);
            switch (failureKind)
            {
                case "frames": liveFrames.SetException(new IOException("frame failure")); break;
                case "monitor": liveMonitor.SetException(new InvalidDataException("monitor failure")); break;
                case "watch": liveWatch.SetException(new AuthenticationException("revoked")); break;
                case "cancel": cancellation.Cancel(); break;
            }
            Exception? failure = null;
            try { await delayed.WaitAsync(TimeSpan.FromSeconds(2)); }
            catch (Exception error) { failure = error; }
            bool expected = failureKind switch
            {
                "frames" => failure is IOException,
                "monitor" => failure is InvalidDataException,
                "watch" => failure is AuthenticationException,
                "cancel" => failure is OperationCanceledException,
                _ => false
            };
            if (!expected) throw new InvalidOperationException("gate wait did not promptly propagate " + failureKind, failure);
            if (published || transportPublished || gate.CurrentCount != 0)
                throw new InvalidOperationException("failed gate wait published or released another owner's gate");
            gate.Release();
            if (!await gate.WaitAsync(TimeSpan.FromSeconds(2)))
                throw new InvalidOperationException("abandoned waiter consumed late gate release");
            gate.Release();
        }
        for (int i = 0; i < 50; i++)
        {
            using var gate = new SemaphoreSlim(0, 1);
            var liveWatch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var failedFrames = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var liveMonitor = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            bool published = false;
            Task attempt = ActiveEthernetSession.PublishTapReadinessAsync(gate, true, liveWatch.Task, failedFrames.Task, liveMonitor.Task,
                () => true, () => { }, () => { }, () => published = true, CancellationToken.None);
            failedFrames.SetException(new IOException("simultaneous frame failure"));
            gate.Release();
            try { await attempt.WaitAsync(TimeSpan.FromSeconds(2)); throw new InvalidOperationException("failed frames published readiness"); }
            catch (IOException) { }
            if (published || gate.CurrentCount != 1) throw new InvalidOperationException("gate acquisition race lost permit or published readiness");
        }
        using (var gate = new SemaphoreSlim(0, 1))
        using (var revokedStop = new CancellationTokenSource())
        using (var revokedTap = new IdleTap())
        {
            bool allowed = true, published = false;
            var revokedTransport = new IdleTransport(frameBinding);
            var revokedWatch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task cancellationWatch = ActiveEthernetSession.CancelOnWatchTermination(revokedWatch.Task, revokedStop);
            Task bridge = TapWindows6QuicBridgeLab.RunBoundAsync(frameBinding, revokedTap, new byte[] { 2, 0, 0, 0, 0, 1 },
                revokedTransport, () => allowed, revokedStop.Token);
            var observer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task attempt = ActiveEthernetSession.PublishTapReadinessAsync(gate, true, revokedWatch.Task, bridge, observer.Task,
                () => true, () => { if (!allowed) throw new AuthenticationException("revoked"); }, () => { }, () => published = true, revokedStop.Token);
            allowed = false;
            revokedWatch.SetException(new AuthenticationException("revoked"));
            await revokedTap.Input.Writer.WriteAsync(frame);
            try { await attempt.WaitAsync(TimeSpan.FromSeconds(2)); throw new InvalidOperationException("revoked session ready"); }
            catch (Exception error) when (error is AuthenticationException or OperationCanceledException) { }
            try { await bridge.WaitAsync(TimeSpan.FromSeconds(2)); }
            catch (Exception error) when (error is AuthenticationException or OperationCanceledException or AggregateException) { }
            await cancellationWatch.WaitAsync(TimeSpan.FromSeconds(2));
            if (published || revokedTransport.Output.Reader.TryRead(out _))
                throw new InvalidOperationException("readiness or frame published after revocation");
            gate.Release();
            if (!await gate.WaitAsync(TimeSpan.FromSeconds(2))) throw new InvalidOperationException("revoked gate waiter leaked");
            gate.Release();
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
