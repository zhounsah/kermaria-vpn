using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Kermaria.Agent;

internal static class TlsEndpointPinSetTests
{
    internal static async Task Run()
    {
        const string name = "shared-ingress.example.test";
        var now = DateTimeOffset.UtcNow;
        using var crlListener = new TcpListener(IPAddress.Loopback, 0);
        crlListener.Start();
        var crlPath = $"/{Guid.NewGuid():N}.crl";
        var crlUrl = $"http://127.0.0.1:{((IPEndPoint)crlListener.LocalEndpoint).Port}{crlPath}";
        using var key = RSA.Create(2048);
        var request = Request("TLS ingress fixture CA", key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var root = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using var primary = Leaf(root, name, crlUrl, now, server: true);
        using var alternate = Leaf(root, name, crlUrl, now, server: true);
        using var unlisted = Leaf(root, name, crlUrl, now, server: true);
        using var revoked = Leaf(root, name, crlUrl, now, server: true);
        using var wrongName = Leaf(root, "other-ingress.example.test", crlUrl, now, server: true);
        using var client = Leaf(root, "fixture client", crlUrl, now, server: false);
        var list = new CertificateRevocationListBuilder();
        list.AddEntry(revoked, now.AddMinutes(-1));
        var crl = list.Build(root, 1, now.AddHours(1), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-1));
        using var crlStop = new CancellationTokenSource();
        var crlServer = ServeCrlAsync(crlListener, crlPath, crl, crlStop.Token);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        string pin = Pin(primary);
        string[] approved = [Pin(alternate), Pin(revoked), Pin(wrongName)];
        try
        {
            await ObserveAsync(primary, approved, SslPolicyErrors.None, expectedPass: true);
            await ObserveAsync(alternate, approved, SslPolicyErrors.None, expectedPass: true);
            await ObserveAsync(alternate, null, SslPolicyErrors.None, expectedPass: false);
            await ObserveAsync(unlisted, approved, SslPolicyErrors.None, expectedPass: false);
            await ObserveAsync(wrongName, approved, SslPolicyErrors.RemoteCertificateNameMismatch, expectedPass: false);
            await ObserveAsync(revoked, approved, SslPolicyErrors.RemoteCertificateChainErrors, expectedPass: false, expectedRevoked: true);
            Console.WriteLine("PASS mTLS 1.3 loopback: either approved leaf, isolated pins, unlisted leaf, wrong name and revoked pinned leaf rejected");
        }
        finally { crlStop.Cancel(); await crlServer; }

        async Task ObserveAsync(X509Certificate2 leaf, string[]? extras, SslPolicyErrors expectedErrors, bool expectedPass, bool expectedRevoked = false)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            var stop = deadline.Token;
            using var socket = new TcpClient(AddressFamily.InterNetwork);
            await socket.ConnectAsync((IPEndPoint)listener.LocalEndpoint, stop);
            using var peer = await listener.AcceptTcpClientAsync(stop);
            using var local = new SslStream(socket.GetStream());
            using var remote = new SslStream(peer.GetStream());
            var clientTrust = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.Online,
                RevocationFlag = X509RevocationFlag.ExcludeRoot, UrlRetrievalTimeout = TimeSpan.FromSeconds(2),
                DisableCertificateDownloads = true
            };
            clientTrust.CustomTrustStore.Add(root);
            clientTrust.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
            var protocol = new SslApplicationProtocol("kermaria/5");
            var server = remote.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = leaf, ClientCertificateRequired = true, EnabledSslProtocols = SslProtocols.Tls13,
                AllowTlsResume = false, ApplicationProtocols = [protocol], CertificateChainPolicy = clientTrust
            }, stop);
            SslPolicyErrors? observed = null;
            bool revokedInChain = false;
            try
            {
                await local.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = name, ClientCertificates = [client], EnabledSslProtocols = SslProtocols.Tls13,
                    AllowTlsResume = false, ApplicationProtocols = [protocol], CertificateChainPolicy = TlsTransportActive.ServerChainPolicy(root),
                    RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                    {
                        observed = errors;
                        revokedInChain = chain?.ChainStatus.Any(status => status.Status.HasFlag(X509ChainStatusFlags.Revoked)) == true;
                        return TlsTransportActive.AcceptServerCertificate(certificate, root, errors, pin, extras);
                    }
                }, stop);
                if (!expectedPass) throw new Exception("TLS accepted an unapproved fixture identity");
                await server;
                if (local.SslProtocol != SslProtocols.Tls13 || local.NegotiatedApplicationProtocol != protocol ||
                    remote.RemoteCertificate?.GetCertHashString(HashAlgorithmName.SHA256) != Pin(client) || observed != expectedErrors)
                    throw new Exception("Incorrect mutually authenticated TLS negotiation");
                await local.WriteAsync(new byte[] { 0x25 }, stop);
                var payload = new byte[1];
                await remote.ReadExactlyAsync(payload, stop);
                if (payload[0] != 0x25) throw new Exception("TLS payload did not arrive");
            }
            catch (AuthenticationException) when (!expectedPass && observed == expectedErrors && revokedInChain == expectedRevoked) { }
            finally
            {
                socket.Dispose();
                try { await server; }
                catch (Exception error) when (!expectedPass && error is AuthenticationException or IOException or SocketException) { }
            }
        }
    }

    private static CertificateRequest Request(string name, RSA key) =>
        new($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

    private static string Pin(X509Certificate2 certificate) => certificate.GetCertHashString(HashAlgorithmName.SHA256);

    private static X509Certificate2 Leaf(X509Certificate2 authority, string name, string crlUrl, DateTimeOffset now, bool server)
    {
        using var key = RSA.Create(2048);
        var request = Request(name, key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2") }, true));
        request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([crlUrl]));
        if (server)
        {
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(name);
            request.CertificateExtensions.Add(san.Build());
        }
        using var leaf = request.Create(authority, now.AddMinutes(-1), now.AddHours(1), RandomNumberGenerator.GetBytes(16));
        using var keyed = leaf.CopyWithPrivateKey(key);
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var pfx = keyed.Export(X509ContentType.Pkcs12, password);
        try { return X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.UserKeySet); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }

    private static async Task ServeCrlAsync(TcpListener listener, string path, byte[] crl, CancellationToken stop)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                using var client = await listener.AcceptTcpClientAsync(stop);
                await using var stream = client.GetStream();
                using var input = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                string? request = await input.ReadLineAsync(stop);
                while (await input.ReadLineAsync(stop) is { Length: > 0 }) { }
                if (request != $"GET {path} HTTP/1.1" && request != $"GET {path} HTTP/1.0")
                {
                    await stream.WriteAsync("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray(), stop);
                    continue;
                }
                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {crl.Length}\r\nConnection: close\r\n\r\n"), stop);
                await stream.WriteAsync(crl, stop);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (IOException) when (stop.IsCancellationRequested) { }
    }
}
