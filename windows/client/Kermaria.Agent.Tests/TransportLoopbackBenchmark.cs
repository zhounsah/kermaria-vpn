using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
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
            var failed = new HashSet<string>();
            for (int round = -1; round < 4; round++)
                for (int index = 0; index < modes.Length; index++)
                {
                    string mode = modes[(index + Math.Max(0, round)) % modes.Length];
                    if (failed.Contains(mode)) continue;
                    try { await RunCaseAsync(mode, round, ca, server, key, rootPin, serverPin, payload, overall.Token); }
                    catch (Exception error) when (!overall.IsCancellationRequested)
                    {
                        failed.Add(mode);
                        Console.WriteLine(JsonSerializer.Serialize(new { kind = "error", mode, warmup = round < 0,
                            repetition = round + 1, error = error.GetType().Name, detail = error.Message }));
                    }
                }
        }
        finally
        {
            overall.Cancel(); crlListener.Stop();
            try { await crlTask; } catch (OperationCanceledException) { } catch (SocketException) when (overall.IsCancellationRequested) { }
        }
    }

    private static async Task RunCaseAsync(string mode, int round, X509Certificate2 ca, X509Certificate2 server, RSA key,
        string rootPin, string serverPin, byte[] payload, CancellationToken outer)
    {
        bool wss = mode.StartsWith("wss", StringComparison.Ordinal), proxy = mode.EndsWith("connect", StringComparison.Ordinal);
        using var caseStop = CancellationTokenSource.CreateLinkedTokenSource(outer);
        caseStop.CancelAfter(TimeSpan.FromSeconds(30));
        var token = caseStop.Token;
        var preparation = Stopwatch.StartNew();
        await using var peer = await NodePeer.StartAsync(server, key, payload, wss, token);
        var target = new IPEndPoint(IPAddress.Loopback, peer.Port);
        using var proxyListener = proxy ? new TcpListener(IPAddress.Loopback, 0) : null;
        proxyListener?.Start();
        HttpConnectProxy? hop = proxy ? new HttpConnectProxy((IPEndPoint)proxyListener!.LocalEndpoint) : null;
        var proxyTask = proxy ? RelayAsync(proxyListener!, target, token) : Task.CompletedTask;
        preparation.Stop();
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
            timer.Stop(); double openMs = timer.Elapsed.TotalMilliseconds;
            using var clientCodec = new QuicFrameCodecLab(client, ownsStream: false);
            var upload = await TransferAsync(clientCodec, peer, payload, true, token);
            var download = await TransferAsync(clientCodec, peer, payload, false, token);
            Console.WriteLine(JsonSerializer.Serialize(new { kind = "result", mode, warmup = round < 0, repetition = round + 1,
                preparationMs = preparation.Elapsed.TotalMilliseconds, openMs, uploadSeconds = upload.seconds, uploadMbps = upload.mbps, uploadWindowSeconds = upload.window,
                downloadSeconds = download.seconds, downloadMbps = download.mbps, downloadWindowSeconds = download.window,
                receivedBytesEachDirection = FrameSize * Frames }));
        }
        finally
        {
            if (opened is not null) await opened.DisposeAsync();
            if (tls is not null) await tls.DisposeAsync();
            tcp?.Dispose();
            caseStop.Cancel(); proxyListener?.Stop();
            try { await proxyTask; } catch (OperationCanceledException) when (caseStop.IsCancellationRequested) { }
            catch (IOException) when (caseStop.IsCancellationRequested) { }
            catch (SocketException) when (caseStop.IsCancellationRequested) { }
        }
    }

    private static async Task<(double seconds, double mbps, double window)> TransferAsync(
        QuicFrameCodecLab codec, NodePeer peer, byte[] payload, bool upload, CancellationToken token)
    {
        var batch = Enumerable.Repeat<ReadOnlyMemory<byte>>(payload, BatchSize).ToArray();
        async Task Receive()
        {
            int count = 0;
            while (count < Frames)
            {
                using var got = await codec.ReadBatchAsync(Math.Min(BatchSize, Frames - count), token);
                foreach (var frame in got.Frames)
                    if (!frame.Span.SequenceEqual(payload)) throw new InvalidDataException("Trame fixture altérée");
                count += got.Count;
            }
        }
        async Task Send()
        {
            for (int i = 0; i < Frames; i += BatchSize) await codec.WriteBatchAsync(batch, token);
        }
        var watch = Stopwatch.StartNew();
        if (upload)
        {
            await Send();
            await peer.ExpectAsync("received:" + Frames, token);
        }
        else
        {
            await peer.CommandAsync("download", token);
            await Receive();
        }
        double seconds = watch.Elapsed.TotalSeconds;
        if (!upload) await peer.ExpectAsync("sent:" + Frames, token);
        if (seconds >= WindowSeconds) throw new TimeoutException("Transfert supérieur à la fenêtre comparable");
        var remaining = TimeSpan.FromSeconds(WindowSeconds) - watch.Elapsed;
        if (remaining > TimeSpan.Zero) await Task.Delay(remaining, token);
        double window = watch.Elapsed.TotalSeconds;
        return (seconds, (double)FrameSize * Frames * 8 / seconds / 1_000_000, window);
    }

    private sealed class NodePeer(Process process, Task<string> errors, int port) : IAsyncDisposable
    {
        internal int Port { get; } = port;
        internal static async Task<NodePeer> StartAsync(X509Certificate2 cert, RSA key, byte[] payload, bool wss, CancellationToken token)
        {
            string script = Path.GetFullPath(Path.Combine(Environment.CurrentDirectory, "windows", "client", "Kermaria.Agent.Tests", "TransportLoopbackPeer.js"));
            var start = new ProcessStartInfo("node") { RedirectStandardInput = true, RedirectStandardOutput = true,
                RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
            start.ArgumentList.Add(script);
            var process = Process.Start(start) ?? throw new InvalidOperationException("Node indisponible");
            var errors = process.StandardError.ReadToEndAsync();
            try
            {
                await process.StandardInput.WriteLineAsync(JsonSerializer.Serialize(new { key = key.ExportPkcs8PrivateKeyPem(),
                    cert = cert.ExportCertificatePem(), payload = Convert.ToBase64String(payload), frames = Frames, batchSize = BatchSize, wss }).AsMemory(), token);
                await process.StandardInput.FlushAsync(token);
                string? line = await process.StandardOutput.ReadLineAsync(token);
                if (line is null || !line.StartsWith("port:", StringComparison.Ordinal) || !int.TryParse(line.AsSpan(5), out int port) || port is < 1 or > 65535)
                    throw new InvalidOperationException("Serveur Node non démarré : " + (process.HasExited ? await errors : line));
                return new NodePeer(process, errors, port);
            }
            catch { if (!process.HasExited) process.Kill(entireProcessTree: true); process.Dispose(); throw; }
        }
        internal async Task CommandAsync(string command, CancellationToken token)
        {
            await process.StandardInput.WriteLineAsync(command.AsMemory(), token);
            await process.StandardInput.FlushAsync(token);
        }
        internal async Task ExpectAsync(string expected, CancellationToken token)
        {
            string? line = await process.StandardOutput.ReadLineAsync(token);
            if (line != expected) throw new InvalidDataException("Réponse du pair inattendue : " + (line ?? await errors));
        }
        public async ValueTask DisposeAsync()
        {
            try
            {
                if (!process.HasExited)
                {
                    try { await process.StandardInput.WriteLineAsync("stop"); await process.StandardInput.FlushAsync(); }
                    catch (IOException) { }
                    try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2)); }
                    catch (TimeoutException) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); }
                }
            }
            finally { process.Dispose(); }
        }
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
