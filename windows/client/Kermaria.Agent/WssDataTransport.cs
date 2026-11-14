using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

// Data only; never used by the management WebSocket. Construction succeeds only
// after authenticated TLS, fresh revocation checks and KVP3 admission.
internal sealed class WssDataTransport : IActiveTransport
{
    internal const string DataPath = "/kermaria/data/v1";
    internal const string DataSubprotocol = "kermaria-data-v1";
    private readonly QuicFrameLifetimeLab lifetime;
    private readonly X509Certificate2 server, root, client;
    private readonly CandidateVpnRevocation fresh;
    public string Kind => "wss_data";
    public QuicAdmissionV3Lab Admission { get; }

    private WssDataTransport(WebSocketDataStream stream, HttpMessageInvoker http, X509Certificate2 server,
        X509Certificate2 root, X509Certificate2 client, CandidateVpnRevocation fresh, QuicAdmissionV3Lab admission)
    {
        lifetime = new(stream, () => { http.Dispose(); return ValueTask.CompletedTask; }, stream.DisposeAsync);
        this.server = server; this.root = root; this.client = client; this.fresh = fresh; Admission = admission;
    }

    internal static void ValidateUri(Uri uri, string serverName)
    {
        ArgumentNullException.ThrowIfNull(uri);
        if (!uri.IsAbsoluteUri || uri.Scheme != "wss" || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0 ||
            uri.Query.Length != 0 || uri.AbsolutePath != DataPath || uri.Port is < 1 or > 65535 ||
            string.IsNullOrWhiteSpace(serverName) || serverName != serverName.Trim() ||
            Uri.CheckHostName(serverName) != UriHostNameType.Dns ||
            !string.Equals(uri.IdnHost, serverName, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Endpoint WSS de données invalide");
    }

    private static void RequirePin(X509Certificate2 certificate, string expected)
    {
        if (expected is null || expected.Length != 64 || !expected.All(Uri.IsHexDigit) ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.RawData), Convert.FromHexString(expected)))
            throw new AuthenticationException("Empreinte de certificat incorrecte");
    }

    // Pure decision helper; the production caller supplies only observations
    // taken from the SslStream in the HTTP plaintext filter.
    internal static void RequireTlsEvidence(bool observable, SslProtocols protocol, bool authenticated,
        bool mutual, byte[]? localDer, byte[]? remoteDer, byte[]? validatedRemoteDer, string clientSha256)
    {
        if (!observable || protocol != SslProtocols.Tls13 || !authenticated || !mutual ||
            localDer is null || localDer.Length == 0 || remoteDer is null || validatedRemoteDer is null || remoteDer.Length == 0 ||
            !CryptographicOperations.FixedTimeEquals(remoteDer, validatedRemoteDer) ||
            clientSha256 is null || clientSha256.Length != 64 || !clientSha256.All(Uri.IsHexDigit) ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(localDer), Convert.FromHexString(clientSha256)))
            throw new AuthenticationException("TLS WSS mutuel non établi ou non observable");
    }

    internal static async Task<WssDataTransport> ConnectAsync(Uri uri, string serverName,
        X509Certificate2 root, string rootSha256, X509Certificate2 client, string clientSha256,
        string organization, string hub, CandidateVpnRevocation fresh, CancellationToken stop)
    {
        ValidateUri(uri, serverName);
        ArgumentNullException.ThrowIfNull(root); ArgumentNullException.ThrowIfNull(client); ArgumentNullException.ThrowIfNull(fresh);
        RequirePin(root, rootSha256); RequirePin(client, clientSha256);
        if (!client.HasPrivateKey) throw new AuthenticationException("Clé client absente");
        QuicTransportActive.ValidateCertificate(client, root, "1.3.6.1.5.5.7.3.2");
        X509Certificate2? server = null;
        int tlsVerified = 0;
        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online, RevocationFlag = X509RevocationFlag.ExcludeRoot,
            VerificationFlags = X509VerificationFlags.NoFlag, DisableCertificateDownloads = true,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(2) };
        policy.CustomTrustStore.Add(root); policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls13,
                ClientCertificates = new X509CertificateCollection { client }, CertificateChainPolicy = policy,
                AllowTlsResume = false,
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                {
                    if (errors != SslPolicyErrors.None || cert is null || cert.GetRawCertData().AsSpan().SequenceEqual(root.RawData)) return false;
                    server?.Dispose(); server = new X509Certificate2(cert); return true;
                } } };
        handler.PlaintextStreamFilter = (context, cancellation) =>
        {
            cancellation.ThrowIfCancellationRequested();
            if (context.PlaintextStream is not SslStream tls)
                throw new AuthenticationException("Flux TLS WSS non observable");
            RequireTlsEvidence(true, tls.SslProtocol, tls.IsAuthenticated && !tls.IsServer && tls.IsEncrypted,
                tls.IsMutuallyAuthenticated, tls.LocalCertificate?.GetRawCertData(), tls.RemoteCertificate?.GetRawCertData(),
                server?.RawData, clientSha256);
            Volatile.Write(ref tlsVerified, 1);
            return ValueTask.FromResult(context.PlaintextStream);
        };
        var http = new HttpMessageInvoker(handler, disposeHandler: true);
        var socket = new ClientWebSocket();
        WebSocketDataStream? stream = null;
        try
        {
            socket.Options.AddSubProtocol(DataSubprotocol);
            socket.Options.HttpVersion = HttpVersion.Version11;
            socket.Options.HttpVersionPolicy = HttpVersionPolicy.RequestVersionExact;
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(TimeSpan.FromSeconds(5));
            await socket.ConnectAsync(uri, http, deadline.Token).ConfigureAwait(false);
            if (Volatile.Read(ref tlsVerified) != 1 || socket.SubProtocol != DataSubprotocol || server is null) throw new AuthenticationException("Sous-protocole WSS ou certificat absent");
            await fresh.CheckAsync(client, server, root, deadline.Token).ConfigureAwait(false);
            stream = new WebSocketDataStream(socket);
            var admission = await QuicAdmissionV3Lab.AdmitAsync(stream, organization, hub, client.RawData, deadline.Token).ConfigureAwait(false);
            return new WssDataTransport(stream, http, server, root, client, fresh, admission);
        }
        catch
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false); else { socket.Abort(); socket.Dispose(); }
            http.Dispose(); server?.Dispose(); throw;
        }
    }

    public void CheckRevocation()
    {
        QuicTransportActive.ValidateCertificate(client, root, "1.3.6.1.5.5.7.3.2");
        QuicTransportActive.ValidateCertificate(server, root, "1.3.6.1.5.5.7.3.1");
        fresh.CheckAsync(client, server, root, CancellationToken.None).GetAwaiter().GetResult();
    }
    public async ValueTask<byte[]?> ReadAsync(CancellationToken stop) => await lifetime.ReadAsync(stop);
    public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop) => lifetime.WriteAsync(frame, stop);
    public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken stop) => lifetime.WriteBatchAsync(frames, stop);
    public async ValueTask DisposeAsync() { try { await lifetime.DisposeAsync(); } finally { server.Dispose(); } }
}
