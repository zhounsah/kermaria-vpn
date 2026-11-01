using System.IO;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Kermaria.Agent;

// LAB_ONLY: local loopback or an explicitly named 198.18.0.0/15 pair.
// The address restriction does not establish that the OS network is isolated.
internal sealed record QuicTransportOptionsLab(
    IPEndPoint LocalEndPoint, IPEndPoint RemoteEndPoint, string ServerName,
    X509Certificate2 ServerRoot, X509Certificate2 ClientCertificate,
    FrameBridgeBinding Binding);

internal static class QuicAdmissionLab
{
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);
    private static bool ValidId(string? value) => value is { Length: > 0 and <= 64 } &&
        value.All(c => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_');

    internal static byte[] Request(string organization, string hub)
    {
        if (!ValidId(organization) || !ValidId(hub)) throw new ArgumentException("Identifiant LAB_ONLY invalide");
        var header = new byte[8 + organization.Length + hub.Length];
        "KVP2"u8.CopyTo(header); header[5] = 2;
        header[6] = (byte)organization.Length; header[7] = (byte)hub.Length;
        Encoding.ASCII.GetBytes(organization, header.AsSpan(8));
        Encoding.ASCII.GetBytes(hub, header.AsSpan(8 + organization.Length));
        return header;
    }

    internal static async Task AdmitAsync(Stream stream, string organization, string hub, CancellationToken token)
    {
        var request = Request(organization, hub);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(Deadline);
        await stream.WriteAsync(request, timeout.Token).ConfigureAwait(false);
        var response = new byte[1];
        for (var stage = 0; stage < 2; ++stage)
        {
            await stream.ReadExactlyAsync(response, timeout.Token).ConfigureAwait(false);
            if (response[0] != 1) throw new AuthenticationException("Admission KVP2 refusée");
        }
    }
}

internal sealed class QuicTransportLab : ILabFrameEndpoint, IAsyncDisposable
{
    private static readonly SslApplicationProtocol Alpn = new("kermaria-lab/2");
    private readonly QuicConnection connection;
    private readonly QuicStream stream;
    private readonly QuicFrameCodecLab codec;
    private int closing;
    public FrameBridgeBinding Binding { get; }

    private QuicTransportLab(QuicConnection connection, QuicStream stream, FrameBridgeBinding binding)
    {
        this.connection = connection;
        this.stream = stream;
        codec = new QuicFrameCodecLab(stream, ownsStream: false);
        Binding = binding;
    }

    internal static bool IsLabPair(IPEndPoint local, IPEndPoint remote)
    {
        static bool Bench(IPAddress address)
        {
            var b = address.GetAddressBytes();
            return b.Length == 4 && b[0] == 198 && (b[1] == 18 || b[1] == 19);
        }
        return local is not null && remote is not null && remote.Port != 0 &&
            ((IPAddress.IsLoopback(local.Address) && IPAddress.IsLoopback(remote.Address) &&
              local.AddressFamily == remote.AddressFamily) || (Bench(local.Address) && Bench(remote.Address)));
    }

    internal static QuicClientConnectionOptions CreateOptions(QuicTransportOptionsLab options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!IsLabPair(options.LocalEndPoint, options.RemoteEndPoint))
            throw new ArgumentException("Adresses LAB_ONLY refusées");
        if (string.IsNullOrWhiteSpace(options.ServerName) || options.ServerName.Length > 253 ||
            options.ServerRoot is null || options.ClientCertificate is null || options.Binding is null ||
            !options.ClientCertificate.HasPrivateKey || !options.Binding.Valid ||
            !options.ServerRoot.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority))
            throw new ArgumentException("Identité ou certificat LAB_ONLY invalide");
        _ = QuicAdmissionLab.Request(options.Binding.Organization, options.Binding.Hub);
        var chain = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online,
            RevocationFlag = X509RevocationFlag.ExcludeRoot,
            VerificationFlags = X509VerificationFlags.NoFlag,
            DisableCertificateDownloads = true,
            UrlRetrievalTimeout = TimeSpan.FromSeconds(3),
        };
        chain.CustomTrustStore.Add(options.ServerRoot);
        chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1")); // TLS server authentication
        var rootDer = options.ServerRoot.RawData;
        return new QuicClientConnectionOptions
        {
            LocalEndPoint = options.LocalEndPoint,
            RemoteEndPoint = options.RemoteEndPoint,
            DefaultCloseErrorCode = 1,
            DefaultStreamErrorCode = 1,
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            IdleTimeout = TimeSpan.FromSeconds(30),
            KeepAliveInterval = TimeSpan.FromSeconds(5),
            MaxInboundBidirectionalStreams = 0,
            MaxInboundUnidirectionalStreams = 0,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = options.ServerName,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [Alpn],
                ClientCertificates = new X509CertificateCollection { options.ClientCertificate },
                CertificateChainPolicy = chain,
                // Never relax platform validation. A root presented as the
                // server leaf has no revocation check under ExcludeRoot.
                RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                    errors == SslPolicyErrors.None && certificate is not null &&
                    !certificate.GetRawCertData().AsSpan().SequenceEqual(rootDer),
                AllowTlsResume = false,
            }
        };
    }

    internal static async Task<QuicTransportLab> ConnectAsync(QuicTransportOptionsLab options, CancellationToken token)
    {
        var config = CreateOptions(options);
        if (!QuicConnection.IsSupported) throw new PlatformNotSupportedException("QUIC indisponible");
        QuicConnection? connection = null;
        QuicStream? stream = null;
        try
        {
            connection = await QuicConnection.ConnectAsync(config, token).ConfigureAwait(false);
            if (connection.SslProtocol != SslProtocols.Tls13 || connection.NegotiatedApplicationProtocol != Alpn)
                throw new AuthenticationException("Négociation TLS ou ALPN invalide");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, timeout.Token).ConfigureAwait(false);
            await QuicAdmissionLab.AdmitAsync(stream, options.Binding.Organization, options.Binding.Hub, timeout.Token).ConfigureAwait(false);
            return new QuicTransportLab(connection, stream, options.Binding);
        }
        catch
        {
            if (connection is not null) await connection.DisposeAsync().ConfigureAwait(false);
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
    {
        try { return await codec.ReadAsync(token).ConfigureAwait(false); }
        catch { await DisposeAsync().ConfigureAwait(false); throw; }
    }
    public async ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
    {
        try { await codec.WriteAsync(frame, token).ConfigureAwait(false); }
        catch { await DisposeAsync().ConfigureAwait(false); throw; }
    }
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref closing, 1) != 0) return;
        codec.Dispose();
        try { await connection.DisposeAsync().ConfigureAwait(false); }
        finally { await stream.DisposeAsync().ConfigureAwait(false); }
    }
}
