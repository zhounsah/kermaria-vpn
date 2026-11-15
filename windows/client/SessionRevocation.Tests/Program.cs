using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Kermaria.Agent;

if (args.Length == 1 && args[0] == "--bounded-red") {
    await using var f = new Fixture();
    using var entered = new ManualResetEventSlim(); using var release = new ManualResetEventSlim();
    var check = f.Check.RunSessionCheckAsync(() => { entered.Set(); release.Wait(); }, CancellationToken.None, TimeSpan.FromMilliseconds(75));
    try {
        if (!entered.Wait(TimeSpan.FromSeconds(3))) throw new Exception("worker did not enter");
        if (await Task.WhenAny(check, Task.Delay(400)) != check)
            throw new Exception("RED: session timeout does not return while native-style check is non-cooperative");
    } finally { release.Set(); try { await check; } catch { } }
    return;
}
if (args.Length == 1 && args[0] == "--red") { await Red(); return; }
if (args.Length == 1 && args[0] == "--owned") { await OwnedRevalidationTests.Run(); return; }
if (args.Length != 0) throw new ArgumentException("usage: [--red]");
await Cases();

static async Task Red()
{
    await using var f = new Fixture();
    f.Block = true;
    using var stop = new CancellationTokenSource();
    var session = Task.Run(() => f.Check.CheckAsync(f.Client, f.Server, f.Ca, CancellationToken.None).GetAwaiter().GetResult());
    try {
        await f.Requested.Task.WaitAsync(TimeSpan.FromSeconds(10));
        stop.Cancel();
        if (await Task.WhenAny(session, Task.Delay(500)) != session)
            throw new Exception("RED: cancellation did not stop the synchronous session revocation check while HTTP was blocked");
        await session;
        throw new Exception("Unexpected successful check");
    } finally { f.Release.TrySetResult(); try { await session; } catch { } }
}

static async Task Cases()
{
    async Task Reject(Func<Task> action, string label) {
        try { await action(); } catch (Exception e) when (e is CryptographicException or HttpRequestException or IOException) { Console.WriteLine("PASS " + label + " (" + e.GetType().Name + ")"); return; }
        throw new Exception("Accepted invalid CRL: " + label);
    }
    await using (var f = new Fixture()) {
        await f.Verify();
        if (f.Count != 2) throw new Exception("Expected one HTTP fetch per leaf");
        Console.WriteLine("PASS clean client and server, two real HTTP fetches");
        f.Body = f.Crl(2, f.Client);
        await Reject(f.Verify, "client revoked");
        f.Body = f.Crl(3, f.Server);
        await Reject(f.Verify, "server revoked");
        f.Body = f.Crl(1);
        await Reject(f.Verify, "rollback after revoked CRL");
    }
    await using (var f = new Fixture()) {
        f.Body = f.Crl(2, expired: true);
        await Reject(f.Verify, "expired CRL");
        var badSignature = f.Crl(3); badSignature[^1] ^= 1; f.Body = badSignature;
        await Reject(f.Verify, "invalid CRL signature");
        f.Body = [1, 2, 3];
        await Reject(f.Verify, "malformed CRL");
    }
#if !BASELINE
    await using (var f = new Fixture()) {
        await f.Check.RunSessionCheckAsync(() => f.Verify().GetAwaiter().GetResult(), CancellationToken.None);
        Console.WriteLine("PASS session check with real HTTP");
        f.Block = true;
        f.Requested = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stop = new CancellationTokenSource();
        var running = f.Check.RunSessionCheckAsync(() => f.Verify().GetAwaiter().GetResult(), stop.Token);
        try {
            await f.Requested.Task.WaitAsync(TimeSpan.FromSeconds(10));
            stop.Cancel();
            try { await running.WaitAsync(TimeSpan.FromSeconds(2)); throw new Exception("Cancellation accepted as success"); }
            catch (OperationCanceledException) { Console.WriteLine("PASS blocked HTTP cancelled and check drained"); }
        } finally { f.Release.TrySetResult(); try { await running; } catch { } }
    }
    await using (var f = new Fixture()) {
        f.Body = f.Crl(1, f.Server);
        await Reject(() => f.Check.RunSessionCheckAsync(() => f.Verify().GetAwaiter().GetResult(), CancellationToken.None), "session propagates server revocation");
    }
    await using (var f = new Fixture()) {
        f.Status = 503;
        await Reject(() => f.Check.RunSessionCheckAsync(() => f.Verify().GetAwaiter().GetResult(), CancellationToken.None), "HTTP unavailable fails closed");
    }
    await using (var f = new Fixture()) {
        f.Block = true;
        var running = f.Check.RunSessionCheckAsync(() => f.Verify().GetAwaiter().GetResult(), CancellationToken.None, TimeSpan.FromMilliseconds(400));
        try {
            await f.Requested.Task.WaitAsync(TimeSpan.FromSeconds(5));
            try { await running.WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("Deadline accepted as success"); }
            catch (TimeoutException) { Console.WriteLine("PASS global deadline interrupts blocked HTTP"); }
        } finally { f.Release.TrySetResult(); try { await running; } catch { } }
    }
    await using (var f = new Fixture()) {
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var running = f.Check.RunSessionCheckAsync(() => { entered.Set(); release.Wait(); }, CancellationToken.None, TimeSpan.FromMilliseconds(200));
        try {
            if (!entered.Wait(TimeSpan.FromSeconds(5))) throw new Exception("Worker did not start");
            await Task.Delay(500);
            if (running.IsCompleted) throw new Exception("Worker escaped before cleanup after timeout");
            release.Set();
            try { await running.WaitAsync(TimeSpan.FromSeconds(3)); throw new Exception("Deadline accepted after worker returned"); }
            catch (TimeoutException) { Console.WriteLine("PASS timeout waits for non-cooperative worker to drain"); }
        } finally { release.Set(); try { await running; } catch { } }
    }
    async Task SupervisedFailure(string scenario) {
        await using var f = new Fixture();
        await f.Verify();
        if (scenario == "revoked") f.Body = f.Crl(2, f.Server);
        else if (scenario == "rollback") { f.Body = f.Crl(2); await f.Verify(); f.Body = f.Crl(1); }
        else if (scenario == "HTTP 503") f.Status = 503;
        else if (scenario == "timeout") f.Block = true;
        using var pair = new TcpListener(IPAddress.Loopback, 0); pair.Start();
        using var peer = new TcpClient();
        var connecting = peer.ConnectAsync((IPEndPoint)pair.LocalEndpoint);
        using var local = await pair.AcceptTcpClientAsync(); await connecting;
        using var linked = new CancellationTokenSource();
        bool ready = false, stopped = false, closed = false;
        async Task Pump() {
            try { _ = await local.GetStream().ReadAsync(new byte[1], linked.Token); }
            finally { local.Dispose(); closed = true; }
        }
        var pump = Pump();
        var watch = f.Check.RunSessionCheckAsync(() => f.Verify().GetAwaiter().GetResult(), linked.Token,
            scenario == "timeout" ? TimeSpan.FromMilliseconds(400) : null);
        try {
            await L3ActiveSession.SuperviseAsync([pump, watch], linked,
                () => ready = true,
                () => { if (linked.IsCancellationRequested) throw new Exception("stop callback after cancellation"); stopped = true; });
            throw new Exception("Failed check accepted: " + scenario);
        } catch (Exception e) when ((scenario == "revoked" || scenario == "rollback") && e is CryptographicException ||
                                   scenario == "HTTP 503" && e is HttpRequestException ||
                                   scenario == "timeout" && e is TimeoutException) { }
        finally { f.Release.TrySetResult(); }
        if (!ready || !stopped || !closed || !linked.IsCancellationRequested) throw new Exception("Supervision did not stop and drain the open flow: " + scenario);
        if (await peer.GetStream().ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(3)) != 0) throw new Exception("Peer did not observe flow closure: " + scenario);
        Console.WriteLine("PASS supervision closes open TCP flow: " + scenario);
    }
    foreach (string scenario in new[] { "revoked", "rollback", "HTTP 503", "timeout" }) await SupervisedFailure(scenario);
    await using (var first = new Fixture())
    await using (var second = new Fixture()) {
        first.Block = true; second.Block = true;
        using var cancelFirst = new CancellationTokenSource();
        var a = first.Check.RunSessionCheckAsync(() => first.Verify().GetAwaiter().GetResult(), cancelFirst.Token);
        var b = second.Check.RunSessionCheckAsync(() => second.Verify().GetAwaiter().GetResult(), CancellationToken.None);
        try {
            await Task.WhenAll(first.Requested.Task, second.Requested.Task).WaitAsync(TimeSpan.FromSeconds(10));
            cancelFirst.Cancel();
            try { await a.WaitAsync(TimeSpan.FromSeconds(2)); throw new Exception("First cancellation accepted as success"); }
            catch (OperationCanceledException) { }
            if (b.IsCompleted) throw new Exception("Cancellation leaked to another instance");
            second.Release.TrySetResult();
            await b.WaitAsync(TimeSpan.FromSeconds(5));
            Console.WriteLine("PASS cancellation isolated between instances");
        } finally {
            first.Release.TrySetResult(); second.Release.TrySetResult();
            try { await a; } catch { } try { await b; } catch { }
        }
    }
#endif
#if BASELINE
    Console.WriteLine("Baseline CRL checks passed (session API tests excluded).");
#else
    Console.WriteLine("Session revocation suite passed (synthetic PKI, real loopback HTTP; no VPN).");
#endif
}

sealed class Fixture : IAsyncDisposable
{
    readonly TcpListener listener = new(IPAddress.Loopback, 0);
    readonly CancellationTokenSource stop = new();
    readonly RSA caKey = RSA.Create(2048), leafKey = RSA.Create(2048);
    readonly Task server;
    readonly List<Task> clients = [];
    readonly string directory;
    int count;
    public int Count => Volatile.Read(ref count);
    public X509Certificate2 Ca { get; }
    public X509Certificate2 Client { get; }
    public X509Certificate2 Server { get; }
    public CandidateVpnRevocation Check { get; }
    public volatile bool Block;
    public volatile int Status = 200;
    public byte[] Body;
    public TaskCompletionSource Requested = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public Fixture() {
        listener.Start();
        string url = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/crl";
        var req = new CertificateRequest("CN=Ephemeral CA " + Guid.NewGuid(), caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        Ca = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        X509Certificate2 Leaf(string name) {
            var leaf = new CertificateRequest("CN=" + name, leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leaf.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([url]));
            return leaf.Create(Ca, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(16));
        }
        Client = Leaf("client"); Server = Leaf("server");
        directory = Path.Combine(AppContext.BaseDirectory, "checkpoint-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        Check = new(new("fixture", "fixture", Ca.GetCertHashString(HashAlgorithmName.SHA256), url, directory));
        Body = Crl(1);
        server = Serve();
    }
    public byte[] Crl(int number, X509Certificate2? revoked = null, bool expired = false) {
        var now = DateTimeOffset.UtcNow; var builder = new CertificateRevocationListBuilder();
        if (revoked is not null) builder.AddEntry(revoked, now.AddMinutes(-1));
        return builder.Build(Ca, new BigInteger(number), expired ? now.AddMinutes(-1) : now.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddHours(-1));
    }
    public Task Verify() => Check.CheckAsync(Client, Server, Ca, CancellationToken.None);
    async Task Serve() {
        try { while (!stop.IsCancellationRequested) {
            var socket = await listener.AcceptTcpClientAsync(stop.Token);
            lock (clients) clients.Add(Reply(socket));
        }} catch (OperationCanceledException) { } catch (ObjectDisposedException) { }
    }
    async Task Reply(TcpClient socket) {
        using (socket) { try {
            using var stream = socket.GetStream(); byte[] b = new byte[2048];
            if (await stream.ReadAsync(b, stop.Token) == 0) return;
            Interlocked.Increment(ref count); Requested.TrySetResult();
            if (Block) await Release.Task.WaitAsync(stop.Token);
            if (Status != 200) { await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {Status} Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), stop.Token); return; }
            byte[] body = Body;
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"), stop.Token);
            await stream.WriteAsync(body, stop.Token);
        } catch (Exception e) when (e is OperationCanceledException or IOException or SocketException or ObjectDisposedException) { } }
    }
    public async ValueTask DisposeAsync() {
        Release.TrySetResult(); stop.Cancel(); listener.Stop(); await server;
        Task[] pending; lock (clients) pending = clients.ToArray(); await Task.WhenAll(pending);
        Client.Dispose(); Server.Dispose(); Ca.Dispose(); leafKey.Dispose(); caKey.Dispose(); stop.Dispose();
        Directory.Delete(directory, true);
    }
}
