using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Agent;

try
{
    if (args.Length == 1 && args[0] == "--self-test") { await LocalTests.RunAsync(); return 0; }
    if (!OperatingSystem.IsWindows() || !QuicConnection.IsSupported)
        throw new PlatformNotSupportedException("Windows et QUIC sont requis");
    if (args.Length != 9 || args[0] != "LAB_ONLY")
        throw new ArgumentException("Voir README.md : LAB_ONLY local remote nom-serveur empreinte-racine empreinte-client MAC-B VLAN trame-hex");
    var local = IPAddress.Parse(args[1]);
    var remote = IPAddress.Parse(args[2]);
    static bool Lab(IPAddress ip) { var b = ip.GetAddressBytes(); return b.Length == 4 && b[0] == 198 && (b[1] == 18 || b[1] == 19); }
    if (!Lab(local) || !Lab(remote) || local.Equals(remote)) throw new ArgumentException("Adresses IPv4 LAB_ONLY 198.18.0.0/15 requises");
    var mac = Convert.FromHexString(args[6].Replace(":", "").Replace("-", ""));
    if (mac.Length != 6 || mac.All(x => x == 0) || (mac[0] & 1) != 0) throw new ArgumentException("MAC-B invalide");
    var vlan = ushort.Parse(args[7]);
    if (vlan is < 1 or > 4094) throw new ArgumentException("VLAN invalide");
    var frame = Convert.FromHexString(args[8]);
    if (frame.Length is < 14 or > 1514 || !frame.AsSpan(6, 6).SequenceEqual(mac) ||
        (frame[12] == 0x81 && frame[13] == 0x00) || (frame[12] == 0x88 && frame[13] == 0xa8))
        throw new ArgumentException("Trame non étiquetée attendue, MAC source égale à MAC-B, longueur 14–1514");
    using var roots = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
    using var clients = new X509Store(StoreName.My, StoreLocation.LocalMachine);
    roots.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
    clients.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
    static X509Certificate2 Find(X509Store store, string thumbprint)
    {
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
        return found.Count == 1 ? found[0] : throw new AuthenticationException("Certificat introuvable ou ambigu");
    }
    using var root = Find(roots, args[4]);
    using var client = Find(clients, args[5]);
    if (!client.HasPrivateKey || !root.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority))
        throw new AuthenticationException("Certificat client ou racine invalide");
    var chain = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust,
        RevocationMode = X509RevocationMode.Online, RevocationFlag = X509RevocationFlag.ExcludeRoot,
        VerificationFlags = X509VerificationFlags.NoFlag, DisableCertificateDownloads = true,
        UrlRetrievalTimeout = TimeSpan.FromSeconds(3) };
    chain.CustomTrustStore.Add(root);
    chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
    var alpn = new SslApplicationProtocol("kermaria-lab/3");
    var config = new QuicClientConnectionOptions {
        LocalEndPoint = new IPEndPoint(local, 0), RemoteEndPoint = new IPEndPoint(remote, 4433),
        DefaultCloseErrorCode = 1, DefaultStreamErrorCode = 1, HandshakeTimeout = TimeSpan.FromSeconds(5),
        IdleTimeout = TimeSpan.FromSeconds(30), KeepAliveInterval = TimeSpan.FromSeconds(5),
        MaxInboundBidirectionalStreams = 0, MaxInboundUnidirectionalStreams = 0,
        ClientAuthenticationOptions = new SslClientAuthenticationOptions {
            TargetHost = args[3], EnabledSslProtocols = SslProtocols.Tls13, ApplicationProtocols = [alpn],
            ClientCertificates = new X509CertificateCollection { client }, CertificateChainPolicy = chain,
            RemoteCertificateValidationCallback = (_, cert, _, errors) => errors == SslPolicyErrors.None && cert is not null &&
                !cert.GetRawCertData().AsSpan().SequenceEqual(root.RawData), AllowTlsResume = false
        }
    };
    using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(30));
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; cancellation.Cancel(); };
    await using var connection = await QuicConnection.ConnectAsync(config, cancellation.Token);
    if (connection.SslProtocol != SslProtocols.Tls13 || connection.NegotiatedApplicationProtocol != alpn)
        throw new AuthenticationException("TLS ou ALPN invalide");
    await using var stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, cancellation.Token);
    var admission = await QuicAdmissionV3Lab.AdmitAsync(stream, "lab-org", "lab", client.RawData, cancellation.Token);
    if (admission.Port != 2 || admission.Vlan != vlan || !admission.Mac.Span.SequenceEqual(mac))
        throw new AuthenticationException("Liaison port 2 / VLAN / MAC incohérente");
    var remaining = (long)admission.ExpiresAtUnixSeconds - DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 1;
    if (remaining < 1) throw new AuthenticationException("Admission trop proche de son expiration");
    cancellation.CancelAfter(TimeSpan.FromSeconds(Math.Min(remaining, 25)));
    Log("admitted", new { port = admission.Port, vlan = admission.Vlan, session = Convert.ToHexString(admission.SessionId.Span), revision = admission.Revision, expires = admission.ExpiresAtUnixSeconds });
    using var codec = new QuicFrameCodecLab(stream, ownsStream: false);
    await codec.WriteAsync(frame, cancellation.Token);
    Log("sent", new { length = frame.Length, sha256 = Convert.ToHexString(SHA256.HashData(frame)) });
    while (true)
    {
        try {
            var received = await codec.ReadAsync(cancellation.Token);
            Log("received", new { length = received.Length, sha256 = Convert.ToHexString(SHA256.HashData(received)), hex = Convert.ToHexString(received) });
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { break; }
    }
    Log("finished", new { });
    return 0;
}
catch (Exception e)
{
    Console.Error.WriteLine(JsonSerializer.Serialize(new { utc = DateTimeOffset.UtcNow, @event = "error", type = e.GetType().Name, message = e.Message }));
    return 1;
}

static void Log(string name, object detail) => Console.WriteLine(JsonSerializer.Serialize(new { utc = DateTimeOffset.UtcNow, @event = name, detail }));
