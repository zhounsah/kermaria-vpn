using System.Net;
using System.Net.Quic;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

internal sealed class QuicTransportActive : IActiveTransport
{
    private readonly QuicFrameLifetimeLab lifetime;
    private readonly X509Certificate2 server;
    private readonly X509Certificate2 root;
    private readonly X509Certificate2 client;
    private readonly CandidateVpnRevocation? fresh;
    internal QuicAdmissionV3Lab Admission { get; }
    QuicAdmissionV3Lab IActiveTransport.Admission => Admission;
    public string Kind => "quic_udp";
    private QuicTransportActive(QuicConnection connection, QuicStream stream, X509Certificate2 server,
        X509Certificate2 root, X509Certificate2 client, QuicAdmissionV3Lab admission, CandidateVpnRevocation? fresh)
    { lifetime = new(stream, connection.DisposeAsync, stream.DisposeAsync); this.server = server; this.root = root; this.client = client; Admission = admission; this.fresh=fresh; }
    internal static void ValidateCertificate(X509Certificate2 cert, X509Certificate2 root, string usage)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(2);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(usage));
        if (cert.RawData.AsSpan().SequenceEqual(root.RawData) || !chain.Build(cert)) throw new AuthenticationException("Certificat invalide ou révocation non vérifiable");
    }
    internal void CheckRevocation() { ValidateCertificate(client, root, "1.3.6.1.5.5.7.3.2"); ValidateCertificate(server, root, "1.3.6.1.5.5.7.3.1"); fresh?.CheckAsync(client,server,root,CancellationToken.None).GetAwaiter().GetResult(); }
    internal static void ValidateEndpoint(IPEndPoint local, IPEndPoint remote, string name, bool allowHostGateway = false, bool allowBenchmarkTransport = false)
    {
        bool ValidAddress(IPAddress address)
        {
            var b = address.GetAddressBytes();
            return b.Length == 4 && b[0] != 0 && b[0] != 127 && b[0] < 224 &&
                !(b[0] == 169 && b[1] == 254) && (allowBenchmarkTransport || !(b[0] == 198 && b[1] is 18 or 19)) &&
                !(b[0] == 255) && !address.Equals(IPAddress.Broadcast);
        }
        if (local is null || remote is null || local.Port != 0 || remote.Port is < 1 or > 65535 ||
            !ValidAddress(local.Address) || !ValidAddress(remote.Address) || (!allowHostGateway && local.Address.Equals(remote.Address)) ||
            string.IsNullOrWhiteSpace(name) || name.Length > 253 || name != name.Trim() || Uri.CheckHostName(name) != UriHostNameType.Dns)
            throw new ArgumentException("Paramètres de transport actif invalides");
    }
    internal static async Task<QuicTransportActive> ConnectAsync(IPEndPoint local, IPEndPoint remote, string name,
        X509Certificate2 root, X509Certificate2 client, string org, string hub, CancellationToken stop, CandidateVpnRevocation? fresh = null, bool allowHostGateway = false, bool allowBenchmarkTransport = false)
    {
        ValidateEndpoint(local, remote, name, allowHostGateway, allowBenchmarkTransport);
        if (allowHostGateway)
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Passerelle Windows requise");
            int matches = NetworkInterface.GetAllNetworkInterfaces().Count(n =>
                n.OperationalStatus == OperationalStatus.Up &&
                n.GetIPProperties().UnicastAddresses.Any(a => a.Address.Equals(local.Address)));
            if (matches != 1) throw new ArgumentException("Adresse locale de passerelle absente ou ambiguë");
        }
        ValidateCertificate(client, root, "1.3.6.1.5.5.7.3.2");
        X509Certificate2? server = null;
        int trustFailed = 0;
        var alpn = new SslApplicationProtocol("kermaria/3");
        var chain = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.Online, RevocationFlag = X509RevocationFlag.ExcludeRoot, VerificationFlags = X509VerificationFlags.NoFlag, DisableCertificateDownloads = true, UrlRetrievalTimeout = TimeSpan.FromSeconds(2) };
        chain.CustomTrustStore.Add(root); chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        var options = new QuicClientConnectionOptions { LocalEndPoint = local, RemoteEndPoint = remote, DefaultCloseErrorCode = 1, DefaultStreamErrorCode = 1, HandshakeTimeout = TimeSpan.FromSeconds(5), IdleTimeout = TimeSpan.FromSeconds(30), KeepAliveInterval = TimeSpan.FromSeconds(5), MaxInboundBidirectionalStreams = 0, MaxInboundUnidirectionalStreams = 0,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions { TargetHost = name, EnabledSslProtocols = SslProtocols.Tls13, ApplicationProtocols = [alpn], ClientCertificates = new X509CertificateCollection { client }, CertificateChainPolicy = chain, AllowTlsResume = false,
                RemoteCertificateValidationCallback = (_, certificate, _, errors) => {
                    try {
                        if (errors != SslPolicyErrors.None || certificate is null || certificate.GetRawCertData().AsSpan().SequenceEqual(root.RawData)) { Interlocked.Exchange(ref trustFailed, 1); return false; }
                        server?.Dispose(); server = new X509Certificate2(certificate); return true;
                    } catch { Interlocked.Exchange(ref trustFailed, 1); return false; }
                } } };
        QuicConnection? conn = null; QuicStream? stream = null;
        try
        {
            try { conn = await QuicConnection.ConnectAsync(options, stop).ConfigureAwait(false); }
            catch (Exception error) when (!stop.IsCancellationRequested)
            {
                if (Volatile.Read(ref trustFailed) != 0) throw new AuthenticationException("Certificat serveur QUIC refusé", error);
                if (server is null && (error is QuicException { QuicError: QuicError.ConnectionTimeout or QuicError.ConnectionRefused } ||
                    error is SocketException { SocketErrorCode: SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.ConnectionRefused or SocketError.TimedOut }))
                    throw new ActiveConnectivityException("Connectivité QUIC indisponible", error);
                // An ambiguous TLS/QUIC handshake error must never authorize fallback or retries.
                throw new AuthenticationException("Négociation QUIC non fiable ou non compatible", error);
            }
            if (Volatile.Read(ref trustFailed) != 0 || conn.SslProtocol != SslProtocols.Tls13 || conn.NegotiatedApplicationProtocol != alpn || server is null) throw new AuthenticationException("TLS, certificat ou ALPN invalide");
            if(fresh is not null) await fresh.CheckAsync(client,server,root,stop).ConfigureAwait(false);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop); deadline.CancelAfter(TimeSpan.FromSeconds(5));
            stream = await conn.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, deadline.Token).ConfigureAwait(false);
            QuicAdmissionV3Lab admission;
            try { admission = await QuicAdmissionV3Lab.AdmitAsync(stream, org, hub, client.RawData, deadline.Token).ConfigureAwait(false); }
            catch (Exception e) when (!stop.IsCancellationRequested) { throw new AuthenticationException("Admission KVP3 refusée ou indéterminée", e); }
            return new(conn, stream, server, root, client, admission, fresh);
        }
        catch (Exception original)
        {
            try { if (stream is not null) await stream.DisposeAsync(); if (conn is not null) await conn.DisposeAsync(); server?.Dispose(); }
            catch (Exception cleanup) { throw new AuthenticationException("Fermeture QUIC non confirmée", new AggregateException(original, cleanup)); }
            throw;
        }
    }
    public async ValueTask<byte[]?> ReadAsync(CancellationToken stop) => await lifetime.ReadAsync(stop);
    public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop) => lifetime.WriteAsync(frame, stop);
    public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken stop) => lifetime.WriteBatchAsync(frames, stop);
    void IActiveTransport.CheckRevocation() => CheckRevocation();
    public async ValueTask DisposeAsync() { try { await lifetime.DisposeAsync(); } finally { server.Dispose(); } }
}
