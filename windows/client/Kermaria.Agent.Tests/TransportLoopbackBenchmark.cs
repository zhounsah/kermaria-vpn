using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Agent;

// Transport primitives only: no active profile, admission, tunnel, routes or VPN.
// The active endpoint guard rejects loopback; this fixture does not change it.
internal static class TransportLoopbackBenchmark
{
    private const int FrameSize = 1400, Frames = 8192, BatchSize = 32, WindowSeconds = 3;
    private const string Host = "localhost";

    internal static async Task RunAsync()
    {
        using var overall = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        using var crlListener = new TcpListener(IPAddress.Loopback, 0);
        crlListener.Start();
        string crlUrl = $"http://127.0.0.1:{((IPEndPoint)crlListener.LocalEndpoint).Port}/fixture.crl";
        using var caKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=Loopback fixture CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
        using var ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(2));
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
        var names = new SubjectAlternativeNameBuilder(); names.AddDnsName(Host); request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([crlUrl]));
        using var publicLeaf = request.Create(ca, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(16));
        using var server = publicLeaf.CopyWithPrivateKey(key);
        byte[] crl = new CertificateRevocationListBuilder().Build(ca, 1, DateTimeOffset.UtcNow.AddHours(1),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, DateTimeOffset.UtcNow.AddMinutes(-1));
        var crlTask = ServeCrlAsync(crlListener, crl, overall.Token);
        string rootPin = ca.GetCertHashString(HashAlgorithmName.SHA256);
        string serverPin = server.GetCertHashString(HashAlgorithmName.SHA256);
        byte[] payload = new byte[FrameSize]; RandomNumberGenerator.Fill(payload);
        try
        {
            Console.WriteLine(JsonSerializer.Serialize(new { kind = "configuration", frameSize = FrameSize, frames = Frames,
                payloadBytes = FrameSize * Frames, batchSize = BatchSize, windowSeconds = WindowSeconds, warmups = 1,
                repetitions = 4, address = "127.0.0.1", tls = "TLS1.3", admission = false }));
            string[] modes = ["tls", "wss", "tls-connect", "wss-connect"];
            for (int round = -1; round < 4; round++)
                for (int index = 0; index < modes.Length; index++)
                    await RunCaseAsync(modes[(index + Math.Max(0, round)) % modes.Length], round,
                        ca, server, rootPin, serverPin, payload, overall.Token);
        }
        finally
        {
            overall.Cancel(); crlListener.Stop();
            try { await crlTask; } catch (OperationCanceledException) { } catch (SocketException) when (overall.IsCancellationRequested) { }
        }
    }

    private static async Task RunCaseAsync(string mode, int round, X509Certificate2 ca, X509Certificate2 server,
        string rootPin, string serverPin, byte[] payload, CancellationToken outer)
    {
        bool wss = mode.StartsWith("wss", StringComparison.Ordinal), proxy = mode.EndsWith("connect", StringComparison.Ordinal);
        using var caseStop = CancellationTokenSource.CreateLinkedTokenSource(outer);
        caseStop.CancelAfter(TimeSpan.FromSeconds(30));
        var token = caseStop.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        var target = (IPEndPoint)listener.LocalEndpoint;
        using var proxyListener = proxy ? new TcpListener(IPAddress.Loopback, 0) : null;
        proxyListener?.Start();
        HttpConnectProxy? hop = proxy ? new HttpConnectProxy((IPEndPoint)proxyListener!.LocalEndpoint) : null;
        var peerReady = new TaskCompletionSource<Stream>(TaskCreationOptions.RunContinuationsAsynchronously);
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverTask = ServePeerAsync(listener, server, wss, peerReady, done.Task, token);
        var proxyTask = proxy ? RelayAsync(proxyListener!, target, token) : Task.CompletedTask;
        WssDataSocket? opened = null; Socket? tcp = null; SslStream? tls = null;
        try
        {
            var timer = Stopwatch.StartNew();
            Stream client;
            if (wss)
            {
                var uri = new Uri($"wss://{Host}:{target.Port}{WssDataTransport.DataPath}");
                // OpenSocketAsync requires a verifier for Password, but this primitive does not execute admission/CRL freshness.
                var fresh = new CandidateVpnRevocation(new("fixture", "fixture", rootPin, "http://127.0.0.1/unused", "unused"));
                opened = await WssDataTransport.OpenSocketAsync(uri, new IPEndPoint(IPAddress.Loopback, 0), target,
                    hop, Host, ca, rootPin, null, "", token, fresh, serverPin, passwordOnly: true);
                client = opened.Stream;
            }
            else
            {
                tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                tcp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                await tcp.ConnectAsync(hop?.Endpoint ?? target, token);
                var network = new NetworkStream(tcp, ownsSocket: false);
                if (hop is not null) await HttpConnectTunnel.EstablishAsync(network, target, TimeSpan.FromSeconds(5), token);
                tls = new SslStream(network, leaveInnerStreamOpen: false);
                var alpn = new SslApplicationProtocol("kermaria/4");
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = Host, EnabledSslProtocols = SslProtocols.Tls13, AllowTlsResume = false,
                    ApplicationProtocols = [alpn], CertificateChainPolicy = TlsTransportActive.ServerChainPolicy(ca),
                    RemoteCertificateValidationCallback = (_, cert, _, errors) => TlsTransportActive.AcceptServerCertificate(cert, ca, errors, serverPin)
                }, token);
                if (tls.SslProtocol != SslProtocols.Tls13 || tls.NegotiatedApplicationProtocol != alpn)
                    throw new AuthenticationException("TLS/ALPN fixture incorrect");
                client = tls;
            }
            Stream peer = await peerReady.Task.WaitAsync(token);
            timer.Stop(); double openMs = timer.Elapsed.TotalMilliseconds;
            using var clientCodec = new QuicFrameCodecLab(client, ownsStream: false);
            using var peerCodec = new QuicFrameCodecLab(peer, ownsStream: false);
            var upload = await TransferAsync(clientCodec, peerCodec, payload, token);
            var download = await TransferAsync(peerCodec, clientCodec, payload, token);
            Console.WriteLine(JsonSerializer.Serialize(new { kind = "result", mode, warmup = round < 0, repetition = round + 1,
                openMs, uploadSeconds = upload.seconds, uploadMbps = upload.mbps, uploadWindowSeconds = upload.window,
                downloadSeconds = download.seconds, downloadMbps = download.mbps, downloadWindowSeconds = download.window,
                receivedBytesEachDirection = FrameSize * Frames }));
        }
        finally
        {
            done.TrySetResult();
            if (opened is not null) await opened.DisposeAsync();
            if (tls is not null) await tls.DisposeAsync();
            tcp?.Dispose();
            caseStop.Cancel(); listener.Stop(); proxyListener?.Stop();
            try { await serverTask; } catch (OperationCanceledException) when (caseStop.IsCancellationRequested) { }
            try { await proxyTask; } catch (OperationCanceledException) when (caseStop.IsCancellationRequested) { }
            catch (IOException) when (caseStop.IsCancellationRequested) { }
            catch (SocketException) when (caseStop.IsCancellationRequested) { }
        }
    }

    private static async Task<(double seconds, double mbps, double window)> TransferAsync(
        QuicFrameCodecLab writer, QuicFrameCodecLab reader, byte[] payload, CancellationToken token)
    {
        var batch = Enumerable.Repeat<ReadOnlyMemory<byte>>(payload, BatchSize).ToArray();
        async Task Receive()
        {
            int count = 0;
            while (count < Frames)
            {
                using var got = await reader.ReadBatchAsync(Math.Min(BatchSize, Frames - count), token);
                foreach (var frame in got.Frames)
                    if (!frame.Span.SequenceEqual(payload)) throw new InvalidDataException("Trame fixture altérée");
                count += got.Count;
            }
        }
        async Task Send()
        {
            for (int i = 0; i < Frames; i += BatchSize) await writer.WriteBatchAsync(batch, token);
        }
        var watch = Stopwatch.StartNew();
        await Task.WhenAll(Receive(), Send());
        double seconds = watch.Elapsed.TotalSeconds;
        if (seconds >= WindowSeconds) throw new TimeoutException("Transfert supérieur à la fenêtre comparable");
        await Task.Delay(TimeSpan.FromSeconds(WindowSeconds) - watch.Elapsed, token);
        double window = watch.Elapsed.TotalSeconds;
        return (seconds, (double)FrameSize * Frames * 8 / seconds / 1_000_000, window);
    }

    private static async Task ServePeerAsync(TcpListener listener, X509Certificate2 certificate, bool wss,
        TaskCompletionSource<Stream> ready, Task done, CancellationToken token)
    {
        try
        {
            using var peer = await listener.AcceptTcpClientAsync(token); peer.NoDelay = true;
            await using var tls = new SslStream(peer.GetStream(), leaveInnerStreamOpen: false);
            var alpn = wss ? SslApplicationProtocol.Http11 : new SslApplicationProtocol("kermaria/4");
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate,
                EnabledSslProtocols = SslProtocols.Tls13, ApplicationProtocols = [alpn] }, token);
            if (tls.SslProtocol != SslProtocols.Tls13 || tls.NegotiatedApplicationProtocol != alpn)
                throw new AuthenticationException("TLS serveur incorrect");
            if (wss)
            {
                string header = await ReadHeaderAsync(tls, token);
                string[] lines = header.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
                if (!lines[0].StartsWith("GET " + WssDataTransport.DataPath + " ", StringComparison.Ordinal) ||
                    !lines.Any(x => x.Equals("Sec-WebSocket-Protocol: " + WssDataTransport.DataSubprotocol, StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidDataException("Upgrade WSS fixture incorrect");
                string key = lines.Single(x => x.StartsWith("Sec-WebSocket-Key:", StringComparison.OrdinalIgnoreCase)).Split(':', 2)[1].Trim();
                string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
                await tls.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\nSec-WebSocket-Protocol: " + WssDataTransport.DataSubprotocol + "\r\n\r\n"), token);
                using var socket = WebSocket.CreateFromStream(tls, isServer: true, subProtocol: WssDataTransport.DataSubprotocol, keepAliveInterval: Timeout.InfiniteTimeSpan);
                await using var stream = new WebSocketDataStream(socket);
                ready.TrySetResult(stream); await done.WaitAsync(token);
            }
            else { ready.TrySetResult(tls); await done.WaitAsync(token); }
        }
        catch (Exception error) { ready.TrySetException(error); throw; }
    }

    private static async Task RelayAsync(TcpListener listener, IPEndPoint target, CancellationToken token)
    {
        using var incoming = await listener.AcceptTcpClientAsync(token); incoming.NoDelay = true;
        using var stream = incoming.GetStream();
        string header = await ReadHeaderAsync(stream, token);
        if (!header.StartsWith($"CONNECT 127.0.0.1:{target.Port} HTTP/1.1\r\n", StringComparison.Ordinal))
            throw new InvalidDataException("Cible CONNECT fixture incorrecte");
        using var upstream = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        await upstream.ConnectAsync(target, token);
        await stream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), token);
        using var destination = upstream.GetStream();
        await Task.WhenAll(stream.CopyToAsync(destination, token), destination.CopyToAsync(stream, token));
    }

    private static async Task<string> ReadHeaderAsync(Stream stream, CancellationToken token)
    {
        var bytes = new List<byte>(); byte[] one = new byte[1];
        while (bytes.Count < 8192)
        {
            await stream.ReadExactlyAsync(one, token); bytes.Add(one[0]);
            int n = bytes.Count;
            if (n >= 4 && bytes[n-4] == 13 && bytes[n-3] == 10 && bytes[n-2] == 13 && bytes[n-1] == 10)
                return Encoding.ASCII.GetString(bytes.ToArray());
        }
        throw new InvalidDataException("En-tête fixture trop long");
    }

    private static async Task ServeCrlAsync(TcpListener listener, byte[] crl, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            using var client = await listener.AcceptTcpClientAsync(token);
            using var stream = client.GetStream();
            string header = await ReadHeaderAsync(stream, token);
            if (!header.StartsWith("GET /fixture.crl ", StringComparison.Ordinal)) throw new InvalidDataException("Requête CRL inattendue");
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {crl.Length}\r\nConnection: close\r\n\r\n"), token);
            await stream.WriteAsync(crl, token);
        }
    }
}
