using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;

const int port = 18888;
if (args.Length != 3 || args[0] is not ("serve" or "probe")) throw new ArgumentException("serve local-ip seconds | probe peer-ip expected-source-ip");
var ip = IPAddress.Parse(args[1]);
if (ip.ToString() is not ("10.254.88.1" or "10.254.88.2")) throw new ArgumentException("Paire Speed8 requise");
if (args[0] == "serve")
{
    if (!int.TryParse(args[2], out int seconds) || seconds is < 1 or > 3600) throw new ArgumentException("Durée 1..3600");
    using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
    var listener = new TcpListener(ip, port); listener.Start(2);
    using var udp = new UdpClient(new IPEndPoint(ip, port));
    Log("listening", new { address = ip.ToString(), port, seconds });
    async Task Tcp()
    {
        while (true)
        {
            using var client = await listener.AcceptTcpClientAsync(stop.Token);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token); timeout.CancelAfter(TimeSpan.FromSeconds(8));
            if (((IPEndPoint)client.Client.RemoteEndPoint!).Address.ToString() is not ("10.254.88.1" or "10.254.88.2")) continue;
            using var stream = client.GetStream(); byte[] bytes = new byte[32768];
            await stream.ReadExactlyAsync(bytes, timeout.Token); await stream.WriteAsync(bytes, timeout.Token);
            Log("tcp_echo", new { remote = client.Client.RemoteEndPoint!.ToString(), bytes = bytes.Length });
        }
    }
    async Task Udp()
    {
        while (true)
        {
            var packet = await udp.ReceiveAsync(stop.Token);
            if (packet.RemoteEndPoint.Address.ToString() is not ("10.254.88.1" or "10.254.88.2") || packet.Buffer.Length != 512) continue;
            await udp.SendAsync(packet.Buffer, packet.RemoteEndPoint, stop.Token);
        }
    }
    var tasks = new[] { Tcp(), Udp() };
    try { await Task.WhenAll(tasks); } catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    finally { listener.Stop(); }
}
else
{
    var source = IPAddress.Parse(args[2]); if (source.Equals(ip) || source.ToString() is not ("10.254.88.1" or "10.254.88.2")) throw new ArgumentException("Source Speed8 requise");
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
    using var tcp = new TcpClient(AddressFamily.InterNetwork);
    await tcp.ConnectAsync(ip, port, deadline.Token);
    var local = (IPEndPoint)tcp.Client.LocalEndPoint!;
    if (!local.Address.Equals(source)) throw new InvalidOperationException("Le routage automatique ne sélectionne pas le tunnel");
    byte[] nonce = RandomNumberGenerator.GetBytes(32768), reply = new byte[32768];
    var timer = Stopwatch.StartNew();
    using var stream = tcp.GetStream(); await stream.WriteAsync(nonce, deadline.Token); await stream.ReadExactlyAsync(reply, deadline.Token);
    if (!CryptographicOperations.FixedTimeEquals(nonce, reply)) throw new InvalidDataException("TCP écho altéré");
    Log("tcp_pass", new { local = local.ToString(), remote = tcp.Client.RemoteEndPoint!.ToString(), bytesEachWay = nonce.Length, elapsedMs = timer.Elapsed.TotalMilliseconds, sha256 = Convert.ToHexString(SHA256.HashData(reply)) });
    using var udp = new UdpClient(AddressFamily.InterNetwork); udp.Connect(ip, port);
    double[] rtts = new double[8]; int received = 0;
    for (int n = 0; n < rtts.Length; n++)
    {
        byte[] message = RandomNumberGenerator.GetBytes(512); var start = Stopwatch.GetTimestamp(); await udp.SendAsync(message, deadline.Token);
        try
        {
            using var packetDeadline = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token); packetDeadline.CancelAfter(TimeSpan.FromSeconds(1));
            var echo = await udp.ReceiveAsync(packetDeadline.Token);
            if (!CryptographicOperations.FixedTimeEquals(message, echo.Buffer)) throw new InvalidDataException("UDP écho altéré");
            rtts[received++] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        }
        catch (OperationCanceledException) when (!deadline.IsCancellationRequested) { }
        await Task.Delay(100, deadline.Token);
    }
    if (!((IPEndPoint)udp.Client.LocalEndPoint!).Address.Equals(source)) throw new InvalidOperationException("UDP hors tunnel");
    Log("udp_functional", new { sent = rtts.Length, received, lossPercent = 100.0 * (rtts.Length - received) / rtts.Length, rttMs = rtts.Take(received).ToArray() });
    if (received != rtts.Length) Environment.ExitCode = 2;
}
static void Log(string name, object value) => Console.WriteLine(JsonSerializer.Serialize(new { mode = "LAB_ONLY_FUNCTIONAL_NOT_BENCHMARK", utc = DateTimeOffset.UtcNow, @event = name, data = value }));
