using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Kermaria.Agent;

internal static class SeparateClientRevocationTests
{
    internal static async Task RunAsync(string scratch)
    {
        string workspace = Path.Combine(scratch, "kvp-split-revocation-" + Guid.NewGuid().ToString("N"));
        string clientJournal = Path.Combine(workspace, "client"), serverJournal = Path.Combine(workspace, "server");
        Directory.CreateDirectory(clientJournal);
        Directory.CreateDirectory(serverJournal);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        string endpoint = "http://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port;
        string clientUrl = endpoint + "/client.crl", serverUrl = endpoint + "/server.crl";
        using var serverKey = RSA.Create(2048);
        using var clientKey = RSA.Create(2048);
        using var serverIssuer = Authority(serverKey, "Fixture server CA");
        using var clientIssuer = Authority(clientKey, "Fixture client CA");
        using var server = Leaf(serverIssuer, "Fixture VPN server", serverUrl, "1.3.6.1.5.5.7.3.1");
        using var client = Leaf(clientIssuer, "Fixture VPN client", clientUrl, "1.3.6.1.5.5.7.3.2");
        string serverPin = serverIssuer.GetCertHashString(HashAlgorithmName.SHA256);
        string clientPin = clientIssuer.GetCertHashString(HashAlgorithmName.SHA256);
        var clientAuthority = new ProfileClientAuthority(clientPin, Convert.ToBase64String(clientIssuer.RawData), clientUrl);
        var clientTrust = new ClientCertificateRevocation(clientPin, clientUrl, clientJournal);
        var trust = new CandidateVpnTrust("kermaria-candidate-trust-v1", "fixture-org", serverPin, serverUrl, serverJournal,
            ClientRevocation: clientTrust);
        var verifier = new CandidateVpnRevocation(trust, clientAuthority);
        byte[] serverCrl = Crl(serverIssuer, 1);
        byte[] originalClientCrl = Crl(clientIssuer, 1);
        byte[] revokedClientCrl = Crl(clientIssuer, 2, client);
        byte[] servedClientCrl = originalClientCrl;
        var service = Serve();
        try
        {
            CandidateVpnRevocation.ValidateClientCertificate(client, serverIssuer, verifier);
            await verifier.CheckAsync(client, server, serverIssuer, timeout.Token);
            string serverState = Path.Combine(serverJournal, "vpn-crl.v1.json"), clientState = Path.Combine(clientJournal, "vpn-crl.v1.json");
            if (!File.Exists(serverState) || !File.Exists(clientState))
                throw new InvalidOperationException("Both issuers must have their own CRL checkpoints");
            byte[] preservedServerState = File.ReadAllBytes(serverState);
            Volatile.Write(ref servedClientCrl, revokedClientCrl);
            await RejectAsync("Certificat révoqué.");
            Volatile.Write(ref servedClientCrl, originalClientCrl);
            await RejectAsync("CRL antérieure ou incohérente.");
            if (!preservedServerState.SequenceEqual(File.ReadAllBytes(serverState)))
                throw new InvalidOperationException("The client change altered the server checkpoint");
            Console.WriteLine("PASS distinct TLS certificate issuers, two signed HTTP CRLs, client revocation and replay refusal");
        }
        finally
        {
            timeout.Cancel();
            try { await service; }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested) { }
            finally { Directory.Delete(workspace, recursive: true); }
        }

        async Task RejectAsync(string expected)
        {
            try { await verifier.CheckAsync(client, server, serverIssuer, timeout.Token); }
            catch (CryptographicException error) when (error.Message == expected) { return; }
            throw new InvalidOperationException("Expected CRL refusal: " + expected);
        }

        async Task Serve()
        {
            while (!timeout.IsCancellationRequested)
            {
                using var socket = await listener.AcceptTcpClientAsync(timeout.Token);
                using var stream = socket.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                string? request = await reader.ReadLineAsync(timeout.Token);
                byte[] response = request?.StartsWith("GET /client.crl ", StringComparison.Ordinal) == true
                    ? Volatile.Read(ref servedClientCrl)
                    : request?.StartsWith("GET /server.crl ", StringComparison.Ordinal) == true
                        ? serverCrl : throw new InvalidOperationException("Unexpected fixture CRL request");
                while (await reader.ReadLineAsync(timeout.Token) is { Length: > 0 }) { }
                await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {response.Length}\r\nConnection: close\r\n\r\n"), timeout.Token);
                await stream.WriteAsync(response, timeout.Token);
            }
        }
    }

    private static X509Certificate2 Authority(RSA key, string name)
    {
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static X509Certificate2 Leaf(X509Certificate2 issuer, string name, string url, string purpose)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(purpose) }, true));
        request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([url]));
        return request.Create(issuer, DateTimeOffset.UtcNow.AddHours(-2), DateTimeOffset.UtcNow.AddHours(2),
            RandomNumberGenerator.GetBytes(16));
    }

    private static byte[] Crl(X509Certificate2 issuer, int number, X509Certificate2? revoked = null)
    {
        var builder = new CertificateRevocationListBuilder();
        if (revoked is not null) builder.AddEntry(revoked, DateTimeOffset.UtcNow.AddMinutes(-3));
        return builder.Build(issuer, new System.Numerics.BigInteger(number), DateTimeOffset.UtcNow.AddHours(1),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, DateTimeOffset.UtcNow.AddMinutes(-2));
    }
}
