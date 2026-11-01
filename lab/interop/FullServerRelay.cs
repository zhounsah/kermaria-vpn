using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

// LAB_ONLY relay: Windows and WSL endpoints are loopback; the WSL localhost
// transport may use the host's WSL virtual infrastructure internally.
sealed class FullServerRelay : IAsyncDisposable
{
    private readonly UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
    private TcpClient tcp = new();
    private readonly CancellationTokenSource stop = new();
    private Task? sender, receiver;
    private IPEndPoint? client;
    internal int Port => ((IPEndPoint)udp.Client.LocalEndPoint!).Port;

    internal async Task StartAsync(int port, CancellationToken token)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        while (true)
        {
            try { await tcp.ConnectAsync(IPAddress.Loopback, port, timeout.Token); break; }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
            {
                tcp.Dispose(); tcp = new TcpClient();
                await Task.Delay(200, timeout.Token);
            }
        }
        sender = SendAsync(); receiver = ReceiveAsync();
    }
    private async Task SendAsync()
    {
        var stream = tcp.GetStream();
        while (!stop.IsCancellationRequested)
        {
            var item = await udp.ReceiveAsync(stop.Token);
            if (!IPAddress.IsLoopback(item.RemoteEndPoint.Address) || item.Buffer.Length == 0 || item.Buffer.Length > ushort.MaxValue)
                continue;
            Volatile.Write(ref client, item.RemoteEndPoint);
            var packet = new byte[item.Buffer.Length + 2];
            BinaryPrimitives.WriteUInt16BigEndian(packet, (ushort)item.Buffer.Length);
            item.Buffer.CopyTo(packet, 2);
            await stream.WriteAsync(packet, stop.Token);
        }
    }
    private async Task ReceiveAsync()
    {
        var stream = tcp.GetStream();
        var header = new byte[2];
        while (!stop.IsCancellationRequested)
        {
            await stream.ReadExactlyAsync(header, stop.Token);
            int length = BinaryPrimitives.ReadUInt16BigEndian(header);
            if (length == 0) throw new InvalidDataException("Datagramme relais vide");
            var packet = new byte[length];
            await stream.ReadExactlyAsync(packet, stop.Token);
            var target = Volatile.Read(ref client);
            if (target is not null) await udp.SendAsync(packet, target, stop.Token);
        }
    }
    public async ValueTask DisposeAsync()
    {
        stop.Cancel(); tcp.Dispose(); udp.Dispose();
        foreach (var task in new[] { sender, receiver })
        {
            if (task is null) continue;
            try { await task; }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (IOException) when (stop.IsCancellationRequested) { }
            catch (SocketException) when (stop.IsCancellationRequested) { }
        }
        stop.Dispose();
    }
}
