using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using Kermaria.Agent;

// Plain WS on loopback only: no TLS, CA, admission or VPN is claimed.
static class Program
{
    static async Task Main()
    {
        await WssProfileTests.Run();
        await WssPhysicalTests.Run();
        ValidateWssEndpoint();
        ValidateTlsEvidence();
        await FragmentedBinary();
        await CodecOverRealWebSocket();
        await LargeWrite();
        await RejectText();
        await RejectOversize();
        await BoundaryAndMessages();
        await CancelRead();
        Console.WriteLine("PASS: real loopback WebSocket binary stream, fragmentation, bounds, text refusal, cancellation, cleanup (WS only)");
    }

    static void ValidateWssEndpoint()
    {
        WssDataTransport.ValidateUri(new Uri("wss://vpn.example/kermaria/data/v1"), "vpn.example");
        foreach (var value in new[] { "ws://vpn.example/kermaria/data/v1", "wss://vpn.example/management",
            "wss://vpn.example/kermaria/data/v1?x=1", "wss://user@vpn.example/kermaria/data/v1",
            "wss://vpn.example/kermaria/data/v1#fragment", "wss://other.example/kermaria/data/v1" })
        {
            try { WssDataTransport.ValidateUri(new Uri(value), "vpn.example"); throw new Exception("URI WSS invalide acceptée"); }
            catch (InvalidDataException) { }
        }
    }

    static void ValidateTlsEvidence()
    {
        // Synthetic byte arrays exercise only the decision helper, not TLS or X.509.
        byte[] local = [1, 2, 3], remote = [4, 5, 6];
        string pin = Convert.ToHexString(SHA256.HashData(local));
        void Check(bool observable, System.Security.Authentication.SslProtocols protocol, bool authenticated, bool mutual,
            byte[]? client, byte[]? server, byte[]? validated, string expected) =>
            WssDataTransport.RequireTlsEvidence(observable, protocol, authenticated, mutual, client, server, validated, expected);
        void Reject(Action action)
        {
            try { action(); throw new Exception("preuve TLS invalide acceptée"); }
            catch (System.Security.Authentication.AuthenticationException) { }
        }
        var tls13 = System.Security.Authentication.SslProtocols.Tls13;
        Check(true, tls13, true, true, local, remote, remote, pin);
        WssDataTransport.RequireTlsEvidence(true, tls13, true, false, null, remote, remote, "", passwordOnly: true);
        Reject(() => WssDataTransport.RequireTlsEvidence(true, tls13, true, false, null, remote, [7], "", passwordOnly: true));
        Reject(() => WssDataTransport.RequireTlsEvidence(true, tls13, true, true, local, remote, remote, pin, passwordOnly: true));
        Reject(() => WssDataTransport.RequireTlsEvidence(true, tls13, true, false, null, remote, remote, pin, passwordOnly: true));
        Reject(() => Check(true, tls13, true, false, null, remote, remote, ""));
        Reject(() => Check(false, tls13, true, true, local, remote, remote, pin));
        Reject(() => Check(true, System.Security.Authentication.SslProtocols.Tls12, true, true, local, remote, remote, pin));
        Reject(() => Check(true, tls13, false, true, local, remote, remote, pin));
        Reject(() => Check(true, tls13, true, false, local, remote, remote, pin));
        Reject(() => Check(true, tls13, true, true, null, remote, remote, pin));
        Reject(() => Check(true, tls13, true, true, [], remote, remote, pin));
        Reject(() => Check(true, tls13, true, true, local, null, remote, pin));
        Reject(() => Check(true, tls13, true, true, local, remote, null, pin));
        Reject(() => Check(true, tls13, true, true, local, remote, [7], pin));
        Reject(() => Check(true, tls13, true, true, local, remote, remote, new string('0', 64)));
        Reject(() => Check(true, tls13, true, true, local, remote, remote, "invalid"));
    }

    static async Task<(TcpListener listener, TcpClient peer, WebSocket server, ClientWebSocket client)> Pair()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var client = new ClientWebSocket();
        var connecting = client.ConnectAsync(new Uri($"ws://127.0.0.1:{port}/kvp-data"), CancellationToken.None);
        var peer = await listener.AcceptTcpClientAsync();
        var network = peer.GetStream();
        var input = new List<byte>(); var one = new byte[1];
        while (input.Count < 8192)
        {
            if (await network.ReadAsync(one) != 1) throw new IOException("handshake EOF");
            input.Add(one[0]);
            if (input.Count >= 4 && input.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray())) break;
        }
        var headers = Encoding.ASCII.GetString(input.ToArray()).Split("\r\n");
        string key = headers.Single(x => x.StartsWith("Sec-WebSocket-Key:", StringComparison.OrdinalIgnoreCase)).Split(':', 2)[1].Trim();
        string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        await network.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"));
        var server = WebSocket.CreateFromStream(network, true, null, TimeSpan.FromSeconds(30));
        await connecting;
        return (listener, peer, server, client);
    }

    static async Task FragmentedBinary()
    {
        var (listener, peer, server, client) = await Pair();
        using (listener) using (peer) using (server) using (client)
        await using (var stream = new WebSocketDataStream(client, 16))
        {
            await server.SendAsync("abc"u8.ToArray(), WebSocketMessageType.Binary, false, CancellationToken.None);
            await server.SendAsync("def"u8.ToArray(), WebSocketMessageType.Binary, true, CancellationToken.None);
            var b = new byte[6]; await stream.ReadExactlyAsync(b);
            if (!b.AsSpan().SequenceEqual("abcdef"u8)) throw new Exception("fragmentation");
            await stream.WriteAsync("reply"u8.ToArray());
            var result = await server.ReceiveAsync(b, CancellationToken.None);
            if (result.MessageType != WebSocketMessageType.Binary || !result.EndOfMessage || result.Count != 5 || !b.AsSpan(0,5).SequenceEqual("reply"u8)) throw new Exception("écriture");
            await stream.WriteAsync(Enumerable.Range(0, 35).Select(i => (byte)i).ToArray());
            var collected = new List<byte>();
            while (collected.Count < 35)
            {
                var chunk = new byte[16];
                var part = await server.ReceiveAsync(chunk, CancellationToken.None);
                if (part.MessageType != WebSocketMessageType.Binary || !part.EndOfMessage) throw new Exception("segmentation");
                collected.AddRange(chunk.Take(part.Count));
            }
            if (!collected.SequenceEqual(Enumerable.Range(0, 35).Select(i => (byte)i))) throw new Exception("ordre ou perte");
        }
    }
    static async Task CodecOverRealWebSocket()
    {
        var (listener, peer, server, client) = await Pair();
        using (listener) using (peer) using (server) using (client)
        await using (var clientStream = new WebSocketDataStream(client))
        await using (var serverStream = new WebSocketDataStream(server))
        {
            using var sender = new QuicFrameCodecLab(clientStream, ownsStream: false);
            using var receiver = new QuicFrameCodecLab(serverStream, ownsStream: false);
            var frame = Enumerable.Range(0, 64).Select(i => (byte)i).ToArray();
            await sender.WriteAsync(frame, CancellationToken.None);
            if (!(await receiver.ReadAsync(CancellationToken.None)).SequenceEqual(frame)) throw new Exception("codec VPN sur flux WS");
            await receiver.WriteAsync(frame, CancellationToken.None);
            if (!(await sender.ReadAsync(CancellationToken.None)).SequenceEqual(frame)) throw new Exception("codec VPN retour");
        }
    }
    static async Task LargeWrite()
    {
        var (listener, peer, server, client) = await Pair();
        using (listener) using (peer) using (server) using (client)
        await using (var output = new WebSocketDataStream(client))
        await using (var input = new WebSocketDataStream(server))
        {
            byte[] sent = Enumerable.Range(0, 65536 + 137).Select(i => (byte)(i % 251)).ToArray();
            var received = new byte[sent.Length];
            var write = output.WriteAsync(sent).AsTask();
            await input.ReadExactlyAsync(received);
            await write;
            if (!received.SequenceEqual(sent)) throw new Exception("écriture >64K perdue");
        }
    }
    static async Task RejectText()
    {
        var (listener, peer, server, client) = await Pair();
        using (listener) using (peer) using (server) using (client)
        await using (var stream = new WebSocketDataStream(client, 16))
        {
            await server.SendAsync("text"u8.ToArray(), WebSocketMessageType.Text, true, CancellationToken.None);
            try { _ = await stream.ReadAsync(new byte[16]); throw new Exception("texte accepté"); } catch (InvalidDataException) { }
            if (stream.CanRead) throw new Exception("flux non fermé");
        }
    }
    static async Task RejectOversize()
    {
        var (listener, peer, server, client) = await Pair();
        using (listener) using (peer) using (server) using (client)
        await using (var stream = new WebSocketDataStream(client, 16))
        {
            await server.SendAsync(new byte[10], WebSocketMessageType.Binary, false, CancellationToken.None);
            await server.SendAsync(new byte[7], WebSocketMessageType.Binary, true, CancellationToken.None);
            var b = new byte[10];
            try { _ = await stream.ReadAsync(b); throw new Exception("message trop long accepté"); } catch (InvalidDataException) { }
            if (stream.CanRead) throw new Exception("flux non fermé");
        }
    }
    static async Task BoundaryAndMessages()
    {
        var (listener, peer, server, client) = await Pair();
        using (listener) using (peer) using (server) using (client)
        await using (var stream = new WebSocketDataStream(client, 16))
        {
            await server.SendAsync(new byte[16], WebSocketMessageType.Binary, true, CancellationToken.None);
            await server.SendAsync(new byte[] { 42 }, WebSocketMessageType.Binary, true, CancellationToken.None);
            var data = new byte[17]; await stream.ReadExactlyAsync(data);
            if (data[16] != 42) throw new Exception("limite ou concaténation");
        }
    }
    static async Task CancelRead()
    {
        var (listener, peer, server, client) = await Pair();
        using (listener) using (peer) using (server) using (client)
        await using (var stream = new WebSocketDataStream(client))
        using (var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(150)))
        {
            try { _ = await stream.ReadAsync(new byte[16], timeout.Token); throw new Exception("annulation ignorée"); } catch (OperationCanceledException) { }
            if (stream.CanRead) throw new Exception("flux annulé non fermé");
        }
    }
}
