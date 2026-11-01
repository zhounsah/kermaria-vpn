using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Kermaria.Agent;

// LAB_ONLY: ephemeral keys and CA, loopback QUIC and HTTP CRL only.
if (args.Length != 1 || !Path.IsPathFullyQualified(args[0]) || !File.Exists(args[0]))
    throw new ArgumentException("Usage : Interop.exe <chemin absolu interop_server.exe>");
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
await RunScenario(args[0], revoked: false, deadline.Token);
await RunScenario(args[0], revoked: true, deadline.Token);

static async Task RunScenario(string executable, bool revoked, CancellationToken token)
{
    var temp = Directory.CreateTempSubdirectory("kvp-interop-lab-");
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int crlPort = ((IPEndPoint)listener.LocalEndpoint).Port;
    var crlPath = "/" + Guid.NewGuid().ToString("N") + ".crl";
    using var caKey = RSA.Create(2048);
    var caRequest = new CertificateRequest("CN=KVP Interop " + Guid.NewGuid().ToString("N"), caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
    caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
    var now = DateTimeOffset.UtcNow;
    using var ca = caRequest.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));
    using var serverKey = RSA.Create(2048);
    var serverRequest = new CertificateRequest("CN=localhost", serverKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    serverRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    serverRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    serverRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
    var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("localhost");
    serverRequest.CertificateExtensions.Add(san.Build());
    serverRequest.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([$"http://127.0.0.1:{crlPort}{crlPath}"]));
    using var server = serverRequest.Create(ca, now.AddMinutes(-1), now.AddMinutes(30), RandomNumberGenerator.GetBytes(16));
    // MsQuic/Schannel requires a named Windows key. It is unique to this
    // run, lives in the current user's CNG profile and is deleted on exit.
    using var clientKeyOwner = new TemporaryCngKey();
    using var clientKey = new RSACng(clientKeyOwner.Key);
    var clientRequest = new CertificateRequest("CN=KVP client", clientKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    clientRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    clientRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    clientRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, false));
    using var clientPublic = clientRequest.Create(ca, now.AddMinutes(-1), now.AddMinutes(30), RandomNumberGenerator.GetBytes(16));
    using var client = clientPublic.CopyWithPrivateKey(clientKey);
    var crlBuilder = new CertificateRevocationListBuilder();
    if (revoked) crlBuilder.AddEntry(server, now.AddSeconds(-10));
    var crl = crlBuilder.Build(ca, 1, now.AddMinutes(30), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-1));
    using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
    int crlRequests = 0;
    var serveCrl = Task.Run(async () =>
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                using var socket = await listener.AcceptTcpClientAsync(stop.Token);
                using var stream = socket.GetStream();
                var input = new byte[4096];
                var length = await stream.ReadAsync(input, stop.Token);
                var requestLine = Encoding.ASCII.GetString(input, 0, length);
                if (!requestLine.StartsWith("GET " + crlPath + " ", StringComparison.Ordinal)) continue;
                Interlocked.Increment(ref crlRequests);
                var headers = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {crl.Length}\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(headers, stop.Token);
                await stream.WriteAsync(crl, stop.Token);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (SocketException) when (stop.IsCancellationRequested) { }
    }, stop.Token);
    Process? process = null;
    try
    {
        // Verify the exact leaf against Windows' real chain engine as well as
        // checking TLS: a generic TLS failure alone does not prove revocation.
        using (var verify = new X509Chain())
        {
            verify.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            verify.ChainPolicy.CustomTrustStore.Add(ca);
            verify.ChainPolicy.RevocationMode = X509RevocationMode.Online;
            verify.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            verify.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            verify.ChainPolicy.DisableCertificateDownloads = true;
            verify.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(3);
            var valid = verify.Build(server);
            if (revoked ? valid || !verify.ChainStatus.Any(s => (s.Status & X509ChainStatusFlags.Revoked) != 0) : !valid)
                throw new AuthenticationException("Validation Windows de la CRL inattendue : " + string.Join(",", verify.ChainStatus.Select(s => s.Status)));
            if (Volatile.Read(ref crlRequests) == 0) throw new AuthenticationException("CRL locale non consultée");
        }
        string caPath = Path.Combine(temp.FullName, "ca.der"), serverPath = Path.Combine(temp.FullName, "server.der");
        string keyPath = Path.Combine(temp.FullName, "server-key.der"), clientPath = Path.Combine(temp.FullName, "client.der");
        await File.WriteAllBytesAsync(caPath, ca.RawData, token);
        await File.WriteAllBytesAsync(serverPath, server.RawData, token);
        await File.WriteAllBytesAsync(keyPath, serverKey.ExportPkcs8PrivateKey(), token);
        await File.WriteAllBytesAsync(clientPath, client.RawData, token);
        var start = new ProcessStartInfo(executable) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (var path in new[] { caPath, serverPath, keyPath, clientPath }) start.ArgumentList.Add(path);
        process = Process.Start(start) ?? throw new InvalidOperationException("Démarrage serveur impossible");
        var line = await process.StandardOutput.ReadLineAsync(token);
        if (line is null || !line.StartsWith("READY ", StringComparison.Ordinal) || !int.TryParse(line.AsSpan(6), out var port))
            throw new InvalidOperationException("Serveur non prêt : " + line);
        var options = new QuicTransportOptionsLab(new(IPAddress.Loopback, 0), new(IPAddress.Loopback, port), "localhost", ca, client,
            new FrameBridgeBinding("interop-instance", "lab-org", "lab", "interop-session", 1));
        if (revoked)
        {
            try { await using var bad = await QuicTransportLab.ConnectAsync(options, token); throw new InvalidOperationException("Certificat révoqué accepté"); }
            catch (AuthenticationException) { }
            catch (System.Net.Quic.QuicException) { }
            if (Volatile.Read(ref crlRequests) == 0) throw new InvalidOperationException("CRL révoquée non consultée");
            Console.WriteLine("OK LAB_ONLY : certificat serveur révoqué refusé après consultation CRL locale");
        }
        else
        {
            await using var session = await QuicTransportLab.ConnectAsync(options, token);
            if (Volatile.Read(ref crlRequests) == 0) throw new InvalidOperationException("CRL valide non consultée");
            await session.WriteAsync(Enumerable.Repeat((byte)0x42, 64).ToArray(), token);
            var frame = await session.ReadAsync(token);
            if (frame is null || !frame.SequenceEqual(Enumerable.Repeat((byte)0x43, 64))) throw new InvalidDataException("Réponse Ethernet incorrecte");
            await session.WriteAsync(Enumerable.Repeat((byte)0x44, 64).ToArray(), token);
            var result = await process.StandardOutput.ReadLineAsync(token);
            if (result is null || !result.StartsWith("OK KVP2", StringComparison.Ordinal)) throw new InvalidDataException("Preuve serveur absente : " + result);
            await process.WaitForExitAsync(token);
            if (process.ExitCode != 0) throw new InvalidOperationException("Échec serveur : " + await process.StandardError.ReadToEndAsync(token));
            Console.WriteLine("OK LAB_ONLY : .NET Windows ↔ Rust, TLS 1.3/mTLS, ALPN, CRL, deux admissions et trames bidirectionnelles");
        }
    }
    finally
    {
        if (process is not null)
        {
            if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); }
            process.Dispose();
        }
        stop.Cancel(); listener.Stop();
        try { await serveCrl; } catch (OperationCanceledException) { }
        Directory.Delete(temp.FullName, recursive: true);
    }
}

sealed class TemporaryCngKey : IDisposable
{
    internal CngKey Key { get; }
    public TemporaryCngKey()
    {
        var parameters = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            ExportPolicy = CngExportPolicies.AllowExport,
        };
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
        Key = CngKey.Create(CngAlgorithm.Rsa, "KVP-Interop-LAB-" + Guid.NewGuid().ToString("N"), parameters);
    }
    public void Dispose()
    {
        try { Key.Delete(); }
        finally { Key.Dispose(); }
    }
}
