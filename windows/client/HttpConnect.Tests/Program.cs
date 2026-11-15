using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Diagnostics;
using Kermaria.Agent;

static class Program
{
    static async Task Main()
    {
        await SuccessTls();
        await Reject("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"lab\"\r\n\r\n", typeof(AuthenticationException), "407");
        await Reject("HTTP/1.1 403 Forbidden\r\n\r\n", typeof(AuthenticationException), "403");
        await RejectFolded();
        await Reject("HTTP/1.1 200 OK\r\nX: " + new string('a', 8192) + "\r\n\r\n", typeof(InvalidDataException), "limit");
        await Reject("HTTP/1.1 200 OK\r\nX: y", typeof(IOException), "EOF");
        await Deadline();
        Console.WriteLine("PASS: loopback CONNECT; TLS 1.3 synthétique, cible, refus, limites, délai et annulation");
    }

    static TcpListener Listen() { var l = new TcpListener(IPAddress.Loopback, 0); l.Start(); return l; }
    static async Task<string> Request(NetworkStream stream)
    {
        var bytes = new List<byte>(); var one = new byte[1];
        while (bytes.Count < 1024 && await stream.ReadAsync(one) == 1)
        {
            bytes.Add(one[0]);
            if (bytes.Count >= 4 && bytes.TakeLast(4).SequenceEqual("\r\n\r\n"u8.ToArray())) return Encoding.ASCII.GetString(bytes.ToArray());
        }
        throw new Exception("requête incomplète");
    }
    static async Task SuccessTls()
    {
        using RSA rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=proxy-test.invalid", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("proxy-test.invalid"); req.CertificateExtensions.Add(san.Build());
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(10));
        // Node/OpenSSL accepts the generated key in memory; Schannel refuses ephemeral server keys.
        var start = new ProcessStartInfo("node") { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        start.ArgumentList.Add("-e");
        start.ArgumentList.Add("let d='';process.stdin.on('data',x=>d+=x);process.stdin.on('end',()=>{const c=JSON.parse(d);require('tls').createServer({key:c.key,cert:c.cert,minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},s=>s.once('data',b=>{if(b[0]!==42)process.exit(2);s.end(Buffer.from([43]))})).listen(0,'127.0.0.1',function(){console.log(this.address().port)})})");
        using var tlsServer = Process.Start(start) ?? throw new Exception("Node absent");
        await tlsServer.StandardInput.WriteAsync(JsonSerializer.Serialize(new { key = rsa.ExportPkcs8PrivateKeyPem(), cert = cert.ExportCertificatePem() }));
        tlsServer.StandardInput.Close();
        string? port = await tlsServer.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5));
        var target = new IPEndPoint(IPAddress.Loopback, int.Parse(port ?? throw new Exception("serveur TLS absent")));
        var listener = Listen();
        var server = Task.Run(async () => {
            using var peer = await listener.AcceptTcpClientAsync(); using var stream = peer.GetStream();
            var request = await Request(stream);
            if (request != $"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n") throw new Exception("cible ou en-têtes incorrects");
            using var upstream = new TcpClient(); await upstream.ConnectAsync(target); using var upstreamStream = upstream.GetStream();
            await stream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray());
            var outbound = stream.CopyToAsync(upstreamStream); var inbound = upstreamStream.CopyToAsync(stream);
            await Task.WhenAny(outbound, inbound);
        });
        using var client = new TcpClient(); await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint); using var net = client.GetStream();
        await HttpConnectTunnel.EstablishAsync(net, target, TimeSpan.FromSeconds(3), CancellationToken.None);
        using var ssl = new SslStream(net, false, (_, remote, _, errors) => remote is not null && errors == SslPolicyErrors.RemoteCertificateChainErrors && remote.GetRawCertData().AsSpan().SequenceEqual(cert.RawData));
        try { await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "proxy-test.invalid", EnabledSslProtocols = SslProtocols.Tls13 }); }
        catch { await server; throw; }
        await ssl.WriteAsync(new byte[] { 42 }); var response = new byte[1]; if (await ssl.ReadAsync(response) != 1 || response[0] != 43 || ssl.SslProtocol != SslProtocols.Tls13) throw new Exception("TLS écho");
        await server; listener.Stop(); tlsServer.Kill(); await tlsServer.WaitForExitAsync();
    }
    static async Task Reject(string reply, Type expected, string label)
    {
        var listener = Listen(); var server = Task.Run(async () => { using var peer = await listener.AcceptTcpClientAsync(); using var s = peer.GetStream(); var request = await Request(s); if (request.Contains("Authorization", StringComparison.OrdinalIgnoreCase)) throw new Exception("credential envoyé"); try { await s.WriteAsync(Encoding.ASCII.GetBytes(reply)); } catch (IOException) { } });
        using var client = new TcpClient(); await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
        try { await HttpConnectTunnel.EstablishAsync(client.GetStream(), new IPEndPoint(IPAddress.Parse("192.0.2.42"), 443), TimeSpan.FromSeconds(3), CancellationToken.None); throw new Exception(label + " accepté"); }
        catch (Exception e) when (e.GetType() == expected) { if (label == "407" && !e.Message.Contains("407")) throw; }
        await server; listener.Stop();
    }
    static async Task RejectFolded()
    {
        using var stream = new ResponseStream("HTTP/1.1 200 OK\r\n folded: x\r\n\r\n");
        try { await HttpConnectTunnel.EstablishAsync(stream, new IPEndPoint(IPAddress.Parse("192.0.2.42"), 443), TimeSpan.FromSeconds(1), CancellationToken.None); throw new Exception("en-tête replié accepté"); } catch (InvalidDataException) { }
    }
    sealed class ResponseStream(string response) : Stream
    {
        readonly MemoryStream input = new(Encoding.ASCII.GetBytes(response));
        public override bool CanRead => true; public override bool CanWrite => true; public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException(); public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { } public override int Read(byte[] b, int o, int c) => input.Read(b, o, c);
        public override ValueTask<int> ReadAsync(Memory<byte> b, CancellationToken t = default) => input.ReadAsync(b, t);
        public override void Write(byte[] b, int o, int c) { }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> b, CancellationToken t = default) => ValueTask.CompletedTask;
        public override long Seek(long o, SeekOrigin so) => throw new NotSupportedException(); public override void SetLength(long l) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) input.Dispose(); base.Dispose(disposing); }
    }
    static async Task Deadline()
    {
        var listener = Listen(); var server = Task.Run(async () => { using var peer = await listener.AcceptTcpClientAsync(); using var s = peer.GetStream(); await Request(s); await Task.Delay(700); });
        using var client = new TcpClient(); await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
        try { await HttpConnectTunnel.EstablishAsync(client.GetStream(), new IPEndPoint(IPAddress.Parse("192.0.2.42"),443), TimeSpan.FromMilliseconds(100), CancellationToken.None); throw new Exception("délai ignoré"); } catch (TimeoutException) { }
        await server; listener.Stop();
        using var cts = new CancellationTokenSource(); cts.Cancel();
        try { await HttpConnectTunnel.EstablishAsync(Stream.Null, new IPEndPoint(IPAddress.Parse("192.0.2.42"),443), TimeSpan.FromSeconds(1), cts.Token); throw new Exception("annulation ignorée"); } catch (OperationCanceledException) { }
    }
}
