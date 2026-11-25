using System.Net;
using System.Net.Sockets;
using System.Text;
using Kermaria.TcpIngress;

if (args.Length != 0)
{
    if (args is ["--ha-heartbeat"])
    {
        using var heartbeatDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        await RemoteObservationTransportTests.TestAsync(heartbeatDeadline.Token, heartbeatOnly: true);
        return;
    }
    if (args is ["--ha-role-evidence", var authorityFixture])
    {
        using var authorityDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        await RemoteObservationTransportTests.TestAsync(authorityDeadline.Token, authorityFixture);
        if (OperatingSystem.IsWindows()) await VipIngressSupervisorTests.RunAsync(authorityFixture, authorityDeadline.Token);
        return;
    }
    if (args[0] != "--verify-rust-observation") throw new ArgumentException("Unknown test command.");
    await LocalAdmissionProbeTests.VerifyRustAsync(args);
    return;
}

using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(40));
var ct = deadline.Token;
await IngressAdmissionGuardTests.RunAsync(ct);
using var preferred = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
using var fallback = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
preferred.Bind(new IPEndPoint(IPAddress.Loopback, 0));
fallback.Bind(new IPEndPoint(IPAddress.Loopback, 0));
var preferredAddress = (IPEndPoint)preferred.LocalEndPoint!;
var fallbackAddress = (IPEndPoint)fallback.LocalEndPoint!;
// Keep preferred port bound but not listening to exercise connection refusal without a race.
fallback.Listen(16);
var fallbackServer = Serve(fallback, (byte)'B', ct);
var now = DateTimeOffset.UtcNow;
SelectionSnapshot current = new("primary", [new("primary", true, now), new("backup", true, now)]);
var ingress = new Ingress(new(new(IPAddress.Loopback, 0),
    [new("primary", preferredAddress), new("backup", fallbackAddress)], 8,
    TimeSpan.FromSeconds(1), Timeout.InfiniteTimeSpan, TimeSpan.FromSeconds(5)),
    () => Volatile.Read(ref current));
var listening = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
using var stop = new CancellationTokenSource();
var run = ingress.RunAsync(ep => listening.SetResult(ep), stop.Token);
var address = await listening.Task.WaitAsync(ct);

using var old = await Connect(address, ct);
await Exchange(old, "one", "Bone", ct);
Console.WriteLine("PASS refused preferred -> ready backup, bytes both ways");

preferred.Listen(16);
var preferredServer = Serve(preferred, (byte)'A', ct);
using var fresh = await Connect(address, ct);
await Exchange(fresh, "two", "Atwo", ct);
await Exchange(old, "still", "Bstill", ct);
Console.WriteLine("PASS preferred return; existing backup session remains active");

now = DateTimeOffset.UtcNow;
Volatile.Write(ref current, new("primary", [new("primary", true, now.AddSeconds(-30)), new("backup", true, now)]));
using var stale = await Connect(address, ct);
await Exchange(stale, "stale", "Bstale", ct);
Console.WriteLine("PASS stale preferred readiness excluded");

// A client write-half-close must leave the reverse path open for the server's final byte.
stale.Shutdown(SocketShutdown.Send);
var last = new byte[1];
await ReceiveExactly(stale, last, ct);
Check(last[0] == (byte)'!', "half-close final response");
Check(await stale.ReceiveAsync(last, SocketFlags.None, ct) == 0, "half-close EOF");
Console.WriteLine("PASS half-close and reverse-path drain");

Volatile.Write(ref current, new("primary", [new("primary", true, now.AddSeconds(-30)), new("backup", true, now.AddSeconds(-30))]));
using var rejected = await Connect(address, ct);
Check(await rejected.ReceiveAsync(new byte[1], SocketFlags.None, ct) == 0, "all stale must reject");
Console.WriteLine("PASS no fresh readiness rejects session");

stop.Cancel();
await run.WaitAsync(ct);
Check(await old.ReceiveAsync(new byte[1], SocketFlags.None, ct) == 0, "shutdown closes active session");
Console.WriteLine("PASS cancellation closes active sessions and returns");
await TlsPassthroughTests.RunAsync(ct);
await ProxyProtocolV2Tests.RunAsync(ct);
await ProxyProtocolRelayTests.RunAsync(ct);
await LocalAdmissionProbeTests.RunAsync(ct);
await RemoteObservationTransportTests.TestAsync(ct);
deadline.Cancel();
await Task.WhenAll(preferredServer, fallbackServer);

static async Task<Socket> Connect(IPEndPoint ep, CancellationToken ct)
{
    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
    await socket.ConnectAsync(ep, ct);
    return socket;
}

static async Task Exchange(Socket socket, string message, string expected, CancellationToken ct)
{
    var bytes = new byte[] { checked((byte)message.Length) }.Concat(Encoding.ASCII.GetBytes(message)).ToArray();
    for (var offset = 0; offset < bytes.Length;)
        offset += await socket.SendAsync(bytes.AsMemory(offset), SocketFlags.None, ct);
    var reply = new byte[expected.Length];
    await ReceiveExactly(socket, reply, ct);
    Check(Encoding.ASCII.GetString(reply) == expected, "wrong backend or payload");
}

static async Task ReceiveExactly(Socket socket, byte[] bytes, CancellationToken ct)
{
    for (var offset = 0; offset < bytes.Length;)
    {
        int n = await socket.ReceiveAsync(bytes.AsMemory(offset), SocketFlags.None, ct);
        if (n == 0) throw new Exception("Unexpected EOF");
        offset += n;
    }
}

static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }

static async Task Serve(Socket listener, byte id, CancellationToken ct)
{
    var sessions = new List<Task>();
    try
    {
        while (true)
        {
            var socket = await listener.AcceptAsync(ct);
            sessions.Add(Echo(socket, id, ct));
        }
    }
    catch (OperationCanceledException) { }
    await Task.WhenAll(sessions);
}

static async Task Echo(Socket socket, byte id, CancellationToken ct)
{
    using (socket)
    {
        try
        {
            var header = new byte[1];
            while (true)
            {
                int n = await socket.ReceiveAsync(header, SocketFlags.None, ct);
                if (n == 0)
                {
                    await SendAll(socket, new byte[] { (byte)'!' }, ct);
                    socket.Shutdown(SocketShutdown.Send);
                    return;
                }
                var message = new byte[header[0]];
                await ReceiveExactly(socket, message, ct);
                await SendAll(socket, new byte[] { id }, ct);
                await SendAll(socket, message, ct);
            }
        }
        catch (OperationCanceledException) { }
        catch (SocketException) { }
    }
}

static async Task SendAll(Socket socket, ReadOnlyMemory<byte> data, CancellationToken ct)
{
    while (!data.IsEmpty)
    {
        int n = await socket.SendAsync(data, SocketFlags.None, ct);
        if (n == 0) throw new Exception("Send returned zero");
        data = data[n..];
    }
}
