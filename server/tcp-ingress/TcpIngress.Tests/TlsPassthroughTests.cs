using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.TcpIngress;

internal static class TlsPassthroughTests
{
    public static async Task RunAsync(CancellationToken cancellation)
    {
        const string serviceName = "ingress.example.test";
        var now = DateTimeOffset.UtcNow;
        using var authorityKey = RSA.Create(2048);
        var authorityRequest = new CertificateRequest("CN=TCP ingress test CA", authorityKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        authorityRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        authorityRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var authority = authorityRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using var serverIdentity = Issue(authority, serviceName, server: true, now);
        using var clientIdentity = Issue(authority, "test client", server: false, now);

        using var unused = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        unused.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        var ingress = new Ingress(new(new(IPAddress.Loopback, 0),
            [new("primary", (IPEndPoint)unused.LocalEndPoint!),
                new("backup", (IPEndPoint)backend.LocalEndpoint, SendProxyProtocolV2: true)],
            2, TimeSpan.FromSeconds(2), Timeout.InfiniteTimeSpan, TimeSpan.FromSeconds(10)),
            () => new("primary", [new("backup", true, DateTimeOffset.UtcNow)]));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        var listening = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var run = ingress.RunAsync(endpoint => listening.SetResult(endpoint), stop.Token);
        try
        {
            var endpoint = await listening.Task.WaitAsync(cancellation);
            using var client = new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(endpoint, cancellation);
            using var peer = await backend.AcceptTcpClientAsync(cancellation);
            var metadata = await ProxyProtocolV2.ReadAsync(peer.GetStream(), cancellation);
            if (!metadata.Source.Equals(client.Client.LocalEndPoint) || !metadata.Destination.Equals(endpoint))
                throw new InvalidOperationException("The PROXY metadata did not match the client socket.");
            using var clientTls = new SslStream(client.GetStream());
            using var serverTls = new SslStream(peer.GetStream());
            await Task.WhenAll(
                clientTls.AuthenticateAsClientAsync(new()
                {
                    TargetHost = serviceName,
                    EnabledSslProtocols = SslProtocols.Tls13,
                    AllowTlsResume = false,
                    ClientCertificates = [clientIdentity],
                    CertificateChainPolicy = TestTrust(authority, server: true)
                }, cancellation),
                serverTls.AuthenticateAsServerAsync(new()
                {
                    ServerCertificate = serverIdentity,
                    ClientCertificateRequired = true,
                    EnabledSslProtocols = SslProtocols.Tls13,
                    AllowTlsResume = false,
                    CertificateChainPolicy = TestTrust(authority, server: false)
                }, cancellation));
            if (clientTls.SslProtocol != SslProtocols.Tls13 || serverTls.SslProtocol != SslProtocols.Tls13 ||
                clientTls.RemoteCertificate is null || !clientTls.RemoteCertificate.GetRawCertData().SequenceEqual(serverIdentity.RawData) ||
                serverTls.RemoteCertificate is null || !serverTls.RemoteCertificate.GetRawCertData().SequenceEqual(clientIdentity.RawData))
                throw new InvalidOperationException("The relay did not preserve the mutually authenticated TLS endpoints.");

            await clientTls.WriteAsync("through the relay"u8.ToArray(), cancellation);
            var payload = new byte["through the relay"u8.Length];
            await serverTls.ReadExactlyAsync(payload, cancellation);
            if (!payload.AsSpan().SequenceEqual("through the relay"u8))
                throw new InvalidOperationException("TLS payload changed.");
            Console.WriteLine("PASS PROXY v2 followed by mutual TLS 1.3 and authenticated application bytes (ephemeral PKI)");
        }
        finally
        {
            stop.Cancel();
            await run.WaitAsync(cancellation);
        }
    }

    private static X509Certificate2 Issue(X509Certificate2 authority, string name, bool server, DateTimeOffset now)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(Usage(server)) }, true));
        if (server)
        {
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName(name);
            request.CertificateExtensions.Add(names.Build());
        }
        using var leaf = request.Create(authority, now.AddMinutes(-1), now.AddHours(1), RandomNumberGenerator.GetBytes(16));
        if (!OperatingSystem.IsWindows()) return leaf.CopyWithPrivateKey(key);

        // Schannel needs a non-ephemeral key handle. Import only this
        // fixture's key into a temporary user key container, without
        // PersistKeySet, and dispose the returned certificate after TLS.
        using var withKey = leaf.CopyWithPrivateKey(key);
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var pfx = withKey.Export(X509ContentType.Pkcs12, password);
        try
        {
            return X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.UserKeySet);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }
    }

    private static X509ChainPolicy TestTrust(X509Certificate2 authority, bool server)
    {
        // The local test CA has no CRL distribution point. This test covers
        // relay transparency; the VPN suites exercise revocation separately.
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true
        };
        policy.CustomTrustStore.Add(authority);
        policy.ApplicationPolicy.Add(new Oid(Usage(server)));
        return policy;
    }

    private static string Usage(bool server) => server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2";
}
