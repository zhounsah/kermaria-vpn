using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.ManagedAdapters;

await SupervisorTests.RunAsync();

var directory = Path.Combine(AppContext.BaseDirectory, "fixture-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(directory);
try
{
    var scope = new MachineScope("org-lab", "poste-lab", Guid.NewGuid());
    using var journal = new ManagedMachineJournal(directory, scope, _ => { }, _ => { }, initialize: true);
    var executor = new FixtureExecutor();
    var worker = new ManagedChannelWorker(journal, executor, TimeProvider.System);
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
    var stop = deadline.Token;

    // An actual TCP loopback connection which never completes TLS, with no trust-store changes.
    using (var listener = new TcpListener(IPAddress.Loopback, 0))
    using (var key = RSA.Create(2048))
    using (var certificate = new CertificateRequest("CN=fixture", key, HashAlgorithmName.SHA256,
        RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5)))
    {
        listener.Start();
        var endpoint = new Uri($"wss://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}{ManagementChannel.Path}");
        var client = new ManagedChannelClient(worker);
        var watch = Stopwatch.StartNew();
        var connecting = client.ConnectAsync(endpoint, certificate, new byte[32], stop);
        using var inbound = await listener.AcceptTcpClientAsync(stop);
        try { await connecting; throw new Exception("Handshake stall was accepted."); }
        catch (TimeoutException) when (!stop.IsCancellationRequested) { }
        Check(watch.Elapsed >= TimeSpan.FromSeconds(18) && watch.Elapsed < TimeSpan.FromSeconds(28), "Handshake timeout");

        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        var cancelled = client.ConnectAsync(endpoint, certificate, new byte[32], cancel.Token);
        using var second = await listener.AcceptTcpClientAsync(stop);
        try { await cancelled; throw new Exception("Cancellation ignored."); }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
    }

    var desired = new DesiredConfiguration(1, scope, 1, [], [], null, new(false, false, false, false, false), null);
    var operation = new ManagedOperation(1, scope, Guid.NewGuid(), 1, OperationKind.ApplyConfiguration,
        null, null, false, DateTimeOffset.UtcNow.AddMinutes(1));
    using var listener2 = new TcpListener(IPAddress.Loopback, 0);
    listener2.Start();
    async Task<(TcpClient Client, TcpClient Server, WebSocket Agent, WebSocket ServerSocket)> Pair()
    {
        var client = new TcpClient();
        await client.ConnectAsync((IPEndPoint)listener2.LocalEndpoint, stop);
        var server = await listener2.AcceptTcpClientAsync(stop);
        return (client, server,
            WebSocket.CreateFromStream(client.GetStream(), false, ManagementChannel.Subprotocol, Timeout.InfiniteTimeSpan),
            WebSocket.CreateFromStream(server.GetStream(), true, ManagementChannel.Subprotocol, Timeout.InfiniteTimeSpan));
    }

    var first = await Pair();
    using (first.Client) using (first.Server) using (first.Agent) using (first.ServerSocket)
    {
        var processing = worker.RunAsync(first.Agent, stop);
        var peer = new ManagedChannelPeer(first.ServerSocket, scope);
        Check((await peer.SendConfigurationAsync(desired, stop)).Decision == RevisionDecision.NewRevision, "Initial configuration");
        // Send the operation but deliberately discard the reply after the journal has committed it.
        await ManagementChannel.SendRequestAsync(first.ServerSocket,
            new(1, ManagementRequestKind.Operation, null, operation), stop);
        while (journal.Read().Applied?.Revision != 1) await Task.Delay(10, stop);
        first.ServerSocket.Abort();
        try { await processing; }
        catch (Exception e) when (e is WebSocketException or IOException) { }
    }
    var next = await Pair();
    using (next.Client) using (next.Server) using (next.Agent) using (next.ServerSocket)
    {
        var processing = worker.RunAsync(next.Agent, stop);
        var peer = new ManagedChannelPeer(next.ServerSocket, scope);
        Check((await peer.SendConfigurationAsync(desired, stop)).Decision == RevisionDecision.Duplicate, "Configuration replay");
        Check((await peer.SendOperationAsync(operation, stop)).Status == OperationStatus.Applied, "Operation replay");
        Check(executor.Executions == 1, "Operation executed twice");
        await peer.PingAsync(stop);
        await next.ServerSocket.CloseAsync(WebSocketCloseStatus.NormalClosure, "", stop);
        await processing;
    }
    Console.WriteLine("PASS: stalled TLS timeout, caller cancellation, interrupted channel and journaled replay (loopback fixtures).");
}
finally { Directory.Delete(directory, recursive: true); }

static void Check(bool value, string message)
{
    if (!value) throw new InvalidOperationException(message);
}

sealed class FixtureExecutor : IManagedOperationExecutor
{
    public int Executions { get; private set; }
    public Task<OperationResult> ExecuteAsync(JournaledOperation entry, CancellationToken stop)
    {
        Executions++;
        return Task.FromResult(entry.Result with { Status = OperationStatus.Applied });
    }
    public Task<OperationResult?> RecoverAsync(JournaledOperation entry, CancellationToken stop) =>
        throw new InvalidOperationException("Unexpected operation recovery");
}
