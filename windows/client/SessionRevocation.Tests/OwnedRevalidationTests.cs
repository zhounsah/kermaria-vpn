using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Kermaria.Agent;

internal static class OwnedRevalidationTests
{
    internal static async Task Run()
    {
        await ActualCrl();
        await TimeoutKeepsOnlySnapshot(false);
        await TimeoutKeepsOnlySnapshot(true);
        await CapacityStaysHeld();
        await DispatchAndClose();
        Console.WriteLine("PASS owned session revalidation suite; local HTTP/TCP and non-cooperative doubles, no VPN admission");
    }

    static async Task ActualCrl()
    {
        await using var f = new Fixture();
        await SessionCertificateRevalidation.CheckAsync(f.Client, f.Server, f.Ca, f.Check, default);
        if (f.Count < 2) throw new Exception("fresh CRL must be fetched for both certificates");
        f.Body = f.Crl(2, f.Server);
        try { await SessionCertificateRevalidation.CheckAsync(f.Client, f.Server, f.Ca, f.Check, default); }
        catch (CryptographicException) { Console.WriteLine("PASS real online-chain plus fresh HTTP CRL, later revocation fails closed"); return; }
        throw new Exception("revocation accepted");
    }

    static async Task TimeoutKeepsOnlySnapshot(bool cancel)
    {
        await using var f = new Fixture();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource<SessionCertificateSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stop = new CancellationTokenSource();
        var timer = Stopwatch.StartNew();
        var running = SessionCertificateRevalidation.RunOwnedAsync(f.Client, f.Server, f.Ca,
            async (snapshot, _) => { entered.SetResult(snapshot); await release.Task; throw new IOException("late fixture fault"); },
            stop.Token, cancel ? TimeSpan.FromSeconds(3) : TimeSpan.FromMilliseconds(150));
        SessionCertificateSnapshot? owned = null;
        try
        {
            owned = await entered.Task.WaitAsync(TimeSpan.FromSeconds(2));
            if (cancel) stop.Cancel();
            try { await running.WaitAsync(TimeSpan.FromSeconds(2)); throw new Exception("check accepted"); }
            catch (OperationCanceledException) when (cancel) { }
            catch (TimeoutException) when (!cancel) { }
            if (timer.Elapsed > TimeSpan.FromSeconds(2)) throw new Exception("caller failed to return promptly");
            // Caller resources can now be released; the worker still sees its own
            // exact public copies without private keys or disposed native handles.
            var expected = f.Client.RawData;
            f.Client.Dispose(); f.Server.Dispose(); f.Ca.Dispose();
            if (!owned.Client.RawData.AsSpan().SequenceEqual(expected) || owned.Client.HasPrivateKey || owned.Issuer.HasPrivateKey)
                throw new Exception("worker certificate ownership invalid");
        }
        finally { release.TrySetResult(); try { await running; } catch { } }
        await WaitDisposed(owned!);
        Console.WriteLine("PASS " + (cancel ? "cancellation" : "timeout") + ": caller leaves, original certificates disposable, owned public handles retained then disposed");
    }

    static async Task WaitDisposed(SessionCertificateSnapshot owned)
    {
        var until = Stopwatch.StartNew();
        while (until.Elapsed < TimeSpan.FromSeconds(3))
        {
            try { _ = owned.Client.RawData; }
            catch (Exception e) when (e is CryptographicException or ObjectDisposedException) { return; }
            await Task.Delay(10);
        }
        throw new Exception("owned certificate handles not released after worker returned");
    }

    static async Task CapacityStaysHeld()
    {
        await using var f = new Fixture();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entries = Enumerable.Range(0, 4).Select(_ => new TaskCompletionSource<SessionCertificateSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously)).ToArray();
        var tasks = entries.Select(entry => SessionCertificateRevalidation.RunOwnedAsync(f.Client, f.Server, f.Ca,
            async (snapshot, _) => { entry.SetResult(snapshot); await release.Task; }, default, TimeSpan.FromMilliseconds(300))).ToArray();
        int unexpected = 0;
        try
        {
            await Task.WhenAll(entries.Select(entry => entry.Task)).WaitAsync(TimeSpan.FromSeconds(3));
            foreach (var task in tasks) try { await task; throw new Exception("timeout accepted"); } catch (TimeoutException) { }
            try
            {
                await SessionCertificateRevalidation.RunOwnedAsync(f.Client, f.Server, f.Ca,
                    (_, _) => { Interlocked.Increment(ref unexpected); return Task.CompletedTask; }, default, TimeSpan.FromMilliseconds(100));
                throw new Exception("capacity released while checks still pending");
            }
            catch (TimeoutException) { }
            if (unexpected != 0) throw new Exception("fifth worker started while capacity exhausted");
        }
        finally { release.TrySetResult(); foreach (var task in tasks) try { await task; } catch { } }
        foreach (var entry in entries) await WaitDisposed(await entry.Task);
        await SessionCertificateRevalidation.RunOwnedAsync(f.Client, f.Server, f.Ca, (_, _) => Task.CompletedTask, default);
        Console.WriteLine("PASS four retained worker slots, fifth refused within budget, capacity restored only after drain");
    }

    static async Task DispatchAndClose()
    {
        await using var f = new Fixture();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var pair = new TcpListener(IPAddress.Loopback, 0); pair.Start();
        using var peer = new TcpClient(); var connect = peer.ConnectAsync((IPEndPoint)pair.LocalEndpoint);
        using var local = await pair.AcceptTcpClientAsync(); await connect;
        using var linked = new CancellationTokenSource();
        var transport = new ProbeTransport(f, release);
        bool stopped = false;
        async Task Pump()
        {
            try { _ = await local.GetStream().ReadAsync(new byte[1], linked.Token); }
            finally { local.Dispose(); }
        }
        try
        {
            var timer = Stopwatch.StartNew();
            var pump = Pump();
            var watch = L3ActiveSession.RevalidateTransportAsync(transport, f.Check, linked.Token);
            try { await L3ActiveSession.SuperviseAsync([pump, watch], linked, () => { }, () => stopped = true); throw new Exception("timeout accepted"); }
            catch (TimeoutException) { }
            if (!stopped || !linked.IsCancellationRequested || transport.LegacyCalled || timer.Elapsed > TimeSpan.FromSeconds(2))
                throw new Exception("async dispatch/stop failed");
            if (await peer.GetStream().ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(2)) != 0)
                throw new Exception("peer flow not closed");
            if (release.Task.IsCompleted) throw new Exception("worker was released before flow closure");
            Console.WriteLine("PASS production dispatcher and supervisor close existing TCP flow while validation remains non-cooperative");
        }
        finally { release.TrySetResult(); }
        if (transport.Snapshot is not null) await WaitDisposed(transport.Snapshot);
    }

    sealed class ProbeTransport(Fixture fixture, TaskCompletionSource release) : IActiveTransport, IPeriodicRevocationTransport
    {
        public bool LegacyCalled;
        public SessionCertificateSnapshot? Snapshot;
        public string Kind => "wss_data";
        public QuicAdmissionV3Lab Admission => throw new NotSupportedException("no admission fixture");
        public void CheckRevocation() { LegacyCalled = true; throw new Exception("legacy path used"); }
        public Task RevalidateAsync(CancellationToken stop) => SessionCertificateRevalidation.RunOwnedAsync(fixture.Client, fixture.Server, fixture.Ca,
            async (snapshot, _) => { Snapshot = snapshot; await release.Task; }, stop, TimeSpan.FromMilliseconds(150));
        public ValueTask<byte[]?> ReadAsync(CancellationToken stop) => throw new NotSupportedException();
        public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop) => throw new NotSupportedException();
        public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken stop) => throw new NotSupportedException();
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
