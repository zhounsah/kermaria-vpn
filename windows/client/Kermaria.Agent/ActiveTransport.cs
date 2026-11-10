using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

internal interface IActiveTransport : IAsyncDisposable
{
    string Kind { get; }
    QuicAdmissionV3Lab Admission { get; }
    void CheckRevocation();
    ValueTask<byte[]?> ReadAsync(CancellationToken stop);
    ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop);
    ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken stop);
}

internal sealed record ActiveTlsEndpoint(string Address, ushort Port);

internal sealed class TlsTransportActive : IActiveTransport
{
    private readonly QuicFrameLifetimeLab lifetime;
    private readonly X509Certificate2 server, root, client;
    private readonly CandidateVpnRevocation? fresh;
    public string Kind => "tls_tcp";
    public QuicAdmissionV3Lab Admission { get; }

    private TlsTransportActive(Socket socket, SslStream stream, X509Certificate2 server,
        X509Certificate2 root, X509Certificate2 client, QuicAdmissionV3Lab admission, CandidateVpnRevocation? fresh)
    {
        lifetime = new(stream, () => { socket.Dispose(); return ValueTask.CompletedTask; }, stream.DisposeAsync);
        this.server = server; this.root = root; this.client = client; Admission = admission; this.fresh = fresh;
    }

    internal static async Task<TlsTransportActive> ConnectAsync(IPEndPoint local, IPEndPoint remote, string name,
        X509Certificate2 root, X509Certificate2 client, string org, string hub, CandidateVpnRevocation? fresh, CancellationToken stop)
    {
        QuicTransportActive.ValidateEndpoint(local, remote, name);
        QuicTransportActive.ValidateCertificate(client, root, "1.3.6.1.5.5.7.3.2");
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        SslStream? tls = null;
        X509Certificate2? server = null;
        try
        {
            socket.Bind(local);
            using (var connectDeadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                connectDeadline.CancelAfter(TimeSpan.FromSeconds(5));
                try { await socket.ConnectAsync(remote, connectDeadline.Token).ConfigureAwait(false); }
                catch (OperationCanceledException e) when (!stop.IsCancellationRequested) { throw new ActiveConnectivityException("Délai TCP dépassé", e); }
                catch (SocketException e) when (e.SocketErrorCode is SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.ConnectionRefused or SocketError.TimedOut)
                { throw new ActiveConnectivityException("Connectivité TCP indisponible", e); }
            }
            tls = new SslStream(new NetworkStream(socket, ownsSocket: false), leaveInnerStreamOpen: false);
            var chain = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.Online,
                RevocationFlag = X509RevocationFlag.ExcludeRoot, VerificationFlags = X509VerificationFlags.NoFlag,
                DisableCertificateDownloads = true, UrlRetrievalTimeout = TimeSpan.FromSeconds(2) };
            chain.CustomTrustStore.Add(root); chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            var alpn = new SslApplicationProtocol("kermaria/3");
            var options = new SslClientAuthenticationOptions { TargetHost = name, EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [alpn], ClientCertificates = new X509CertificateCollection { client },
                CertificateChainPolicy = chain, AllowTlsResume = false,
                RemoteCertificateValidationCallback = (_, certificate, _, errors) => {
                    if (errors != SslPolicyErrors.None || certificate is null || certificate.GetRawCertData().AsSpan().SequenceEqual(root.RawData)) return false;
                    server?.Dispose(); server = new X509Certificate2(certificate); return true;
                } };
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
            deadline.CancelAfter(TimeSpan.FromSeconds(5));
            try { await tls.AuthenticateAsClientAsync(options, deadline.Token).ConfigureAwait(false); }
            catch (Exception e) when (!stop.IsCancellationRequested) { throw new AuthenticationException("Négociation TLS/TCP refusée ou indéterminée", e); }
            if (tls.SslProtocol != SslProtocols.Tls13 || tls.NegotiatedApplicationProtocol != alpn || server is null)
                throw new AuthenticationException("TLS ou ALPN invalide");
            if (fresh is not null) await fresh.CheckAsync(client, server, root, stop).ConfigureAwait(false);
            QuicAdmissionV3Lab admission;
            try { admission = await QuicAdmissionV3Lab.AdmitAsync(tls, org, hub, client.RawData, deadline.Token).ConfigureAwait(false); }
            catch (Exception e) when (!stop.IsCancellationRequested) { throw new AuthenticationException("Admission KVP3 refusée ou indéterminée", e); }
            return new(socket, tls, server, root, client, admission, fresh);
        }
        catch (Exception original)
        {
            try { if (tls is not null) await tls.DisposeAsync().ConfigureAwait(false); socket.Dispose(); server?.Dispose(); }
            catch (Exception cleanup) { socket.Dispose(); server?.Dispose(); throw new AuthenticationException("Fermeture TLS non confirmée", new AggregateException(original, cleanup)); }
            throw;
        }
    }

    public void CheckRevocation()
    {
        QuicTransportActive.ValidateCertificate(client, root, "1.3.6.1.5.5.7.3.2");
        QuicTransportActive.ValidateCertificate(server, root, "1.3.6.1.5.5.7.3.1");
        fresh?.CheckAsync(client, server, root, CancellationToken.None).GetAwaiter().GetResult();
    }
    public async ValueTask<byte[]?> ReadAsync(CancellationToken stop) => await lifetime.ReadAsync(stop);
    public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop) => lifetime.WriteAsync(frame, stop);
    public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken stop) => lifetime.WriteBatchAsync(frames, stop);
    public async ValueTask DisposeAsync() { try { await lifetime.DisposeAsync(); } finally { server.Dispose(); } }
}
