using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kermaria.Agent;

if (args.Length is < 3 or > 4 || (args.Length == 4 && args[3] is not ("A" or "B")))
    throw new ArgumentException("Dossier fixture, ports QUIC et rôle facultatif requis");
var dir = args[0];
using var root = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "ca.der"));
async Task Check(string role, string localIp, string serverIp, int port)
{
    using var rsa = RSA.Create();
    rsa.ImportPkcs8PrivateKey(File.ReadAllBytes(Path.Combine(dir, "client" + role + ".key.der")), out _);
    using var publicCert = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir, "client" + role + ".der"));
    using var temporary = publicCert.CopyWithPrivateKey(rsa);
    byte[] pfx = temporary.Export(X509ContentType.Pkcs12);
    using var client = X509CertificateLoader.LoadPkcs12(pfx, null,
        X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet);
    CryptographicOperations.ZeroMemory(pfx);
    try
    {
    byte[] expected = SHA256.HashData(File.ReadAllBytes(Path.Combine(dir, "server-" + role.ToLowerInvariant() + ".der")));
    var chain = new X509ChainPolicy {
        TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.Online,
        RevocationFlag = X509RevocationFlag.ExcludeRoot, VerificationFlags = X509VerificationFlags.NoFlag,
        DisableCertificateDownloads = true, UrlRetrievalTimeout = TimeSpan.FromSeconds(3)
    };
    chain.CustomTrustStore.Add(root);
    chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
    var options = new QuicClientConnectionOptions {
        LocalEndPoint = new IPEndPoint(IPAddress.Parse(localIp), 0),
        RemoteEndPoint = new IPEndPoint(IPAddress.Parse(serverIp), port),
        DefaultCloseErrorCode = 1, DefaultStreamErrorCode = 1,
        HandshakeTimeout = TimeSpan.FromSeconds(5), IdleTimeout = TimeSpan.FromSeconds(30),
        ClientAuthenticationOptions = new SslClientAuthenticationOptions {
            TargetHost = "kvp-p10-server.lab.invalid", EnabledSslProtocols = SslProtocols.Tls13,
            ApplicationProtocols = [new SslApplicationProtocol("kermaria-lab/3")],
            ClientCertificates = new X509CertificateCollection { client }, CertificateChainPolicy = chain,
            AllowTlsResume = false,
            RemoteCertificateValidationCallback = (_, cert, _, errors) => errors == SslPolicyErrors.None && cert is not null &&
                CryptographicOperations.FixedTimeEquals(SHA256.HashData(cert.GetRawCertData()), expected)
        }
    };
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    var handshakeTime = System.Diagnostics.Stopwatch.StartNew();
    await using var connection = await QuicConnection.ConnectAsync(options, timeout.Token);
    handshakeTime.Stop();
    if (connection.SslProtocol != SslProtocols.Tls13) throw new Exception("TLS 1.3 requis");
    await using var stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, timeout.Token);
    var admission = await QuicAdmissionV3Lab.AdmitAsync(stream, "lab-org", "lab", publicCert.RawData, timeout.Token);
    if (admission.Port != (role == "A" ? 1u : 2u) || admission.Vlan != 10) throw new Exception("Port KVP3 incorrect");
    Console.WriteLine($"PASS TLS mTLS et admission KVP3 {role} certificat attendu, révocation Online, handshake_ms={handshakeTime.ElapsedMilliseconds}");
    }
    finally
    {
        using var key = client.GetRSAPrivateKey();
        if (key is RSACng cng) cng.Key.Delete();
        else throw new InvalidOperationException("Nettoyage clé CNG impossible");
    }
}
if (args.Length == 3 || args[3] == "A") await Check("A", "127.0.0.1", "127.0.0.1", int.Parse(args[1]));
if (args.Length == 3 || args[3] == "B") await Check("B", "127.0.0.2", "127.0.0.2", int.Parse(args[2]));
