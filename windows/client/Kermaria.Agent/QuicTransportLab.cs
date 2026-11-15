using System.IO;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Kermaria.Agent;

// Created only for positively classified connectivity failures; never trust or admission errors.
internal sealed class ActiveConnectivityException(string message, Exception inner) : IOException(message, inner);

// Deployment scope of the Ethernet transport. LAB_ONLY keeps the historical
// bench restriction; PRODUCTION allows a routable pair, which is only ever
// supplied by a signed profile manifest. Neither value proves isolation.
internal static class TransportScopeLab
{
    internal const string Lab = "LAB_ONLY";
    internal const string Production = "PRODUCTION";
    internal static bool Valid(string? scope) => scope is Lab or Production;
}

// LAB_ONLY: local loopback or an explicitly named 198.18.0.0/15 pair.
// PRODUCTION: any routable pair, reserved and unusable ranges excluded.
// The address restriction does not establish that the OS network is isolated.
internal sealed record QuicTransportOptionsLab(
    IPEndPoint LocalEndPoint, IPEndPoint RemoteEndPoint, string ServerName,
    X509Certificate2 ServerRoot, X509Certificate2 ClientCertificate,
    FrameBridgeBinding Binding, IReadOnlyList<IPEndPoint>? TlsEndpoints = null,
    string Scope = TransportScopeLab.Lab, string DriverIdentity = TransportScopeLab.Lab);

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

internal sealed class QuicTransportLab : ILabBatchFrameEndpoint, IAsyncDisposable
{
    private static readonly SslApplicationProtocol AlpnV2 = new("kermaria-lab/2");
    private static readonly SslApplicationProtocol AlpnV3 = new("kermaria-lab/3");
    private readonly QuicFrameLifetimeLab lifetime;
    public FrameBridgeBinding Binding { get; }
    internal QuicAdmissionV3Lab? AdmissionV3 { get; }
    internal string Kind { get; } = "quic_udp";

    private QuicTransportLab(QuicConnection connection, QuicStream stream, FrameBridgeBinding binding,
        QuicAdmissionV3Lab? admissionV3)
    {
        lifetime = new QuicFrameLifetimeLab(stream, connection.DisposeAsync, stream.DisposeAsync);
        AdmissionV3 = admissionV3;
        Binding = admissionV3 is null ? binding :
            binding with { Session = Convert.ToHexString(admissionV3.SessionId.Span) };
    }

    private QuicTransportLab(Socket socket, SslStream stream, FrameBridgeBinding binding, QuicAdmissionV3Lab admission)
    {
        lifetime = new QuicFrameLifetimeLab(stream, () => { socket.Dispose(); return ValueTask.CompletedTask; }, stream.DisposeAsync);
        AdmissionV3 = admission;
        Binding = binding with { Session = Convert.ToHexString(admission.SessionId.Span) };
        Kind = "tls_tcp";
    }

    internal static bool IsLabPair(IPEndPoint local, IPEndPoint remote) =>
        IsAllowedPair(local, remote, TransportScopeLab.Lab);

    // The scope comes from the signed profile manifest, never from the peer.
    internal static bool IsAllowedPair(IPEndPoint local, IPEndPoint remote, string scope)
    {
        if (local is null || remote is null || remote.Port == 0 ||
            local.AddressFamily != remote.AddressFamily)
            return false;
        return scope switch
        {
            TransportScopeLab.Lab => LabAddress(local.Address) && LabAddress(remote.Address) &&
                IPAddress.IsLoopback(local.Address) == IPAddress.IsLoopback(remote.Address),
            TransportScopeLab.Production => RoutableAddress(local.Address) && RoutableAddress(remote.Address),
            _ => false
        };
    }

    private static bool BenchAddress(IPAddress address)
    {
        var b = address.GetAddressBytes();
        return b.Length == 4 && b[0] == 198 && (b[1] == 18 || b[1] == 19);
    }

    private static bool LabAddress(IPAddress address) =>
        IPAddress.IsLoopback(address) || BenchAddress(address);

    // Address plans are administrator-selected, including isolated benchmark ranges.
    // Unusable endpoints and loopback remain refused for a production tunnel.
    // CGNAT 100.64/10 stays ALLOWED: it carries Tailscale and every client an
    // operator places behind carrier-grade NAT. Only ranges that can never
    // terminate a tunnel are refused, so the scope narrows the transport
    // without excluding a usable one.
    // IPv6 ULA fc00::/7 stays allowed for the same reason (Tailscale uses
    // fd7a:115c:a1e0::/48); IsIPv6SiteLocal only covers the deprecated fec0::/10.
    private static bool RoutableAddress(IPAddress address)
    {
        if (IPAddress.IsLoopback(address) ||
            address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
            address.IsIPv4MappedToIPv6)
            return false;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return !address.IsIPv6Multicast && !address.IsIPv6LinkLocal && !address.IsIPv6SiteLocal;
        if (address.AddressFamily != AddressFamily.InterNetwork)
            return false;
        var b = address.GetAddressBytes();
        return b[0] != 0 && b[0] < 224 &&                           // this-network, multicast, reserved
            !(b[0] == 169 && b[1] == 254) &&                        // link-local APIPA
            !(b[0] == 192 && b[1] == 0 && b[2] == 2) &&             // TEST-NET-1
            !(b[0] == 198 && b[1] == 51 && b[2] == 100) &&          // TEST-NET-2
            !(b[0] == 203 && b[1] == 0 && b[2] == 113);             // TEST-NET-3
    }

    internal static QuicClientConnectionOptions CreateOptions(QuicTransportOptionsLab options) =>
        CreateOptions(options, AlpnV2);

    private static QuicClientConnectionOptions CreateOptions(QuicTransportOptionsLab options,
        SslApplicationProtocol alpn)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!TransportScopeLab.Valid(options.Scope) ||
            !IsAllowedPair(options.LocalEndPoint, options.RemoteEndPoint, options.Scope))
            throw new ArgumentException("Adresses de transport refusées pour ce périmètre");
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
                ApplicationProtocols = [alpn],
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

    internal static Task<QuicTransportLab> ConnectAsync(QuicTransportOptionsLab options, CancellationToken token) =>
        ConnectCoreAsync(options, token, useV3: false);

    internal static Task<QuicTransportLab> ConnectQuicV3Async(QuicTransportOptionsLab options, CancellationToken token) =>
        ConnectCoreAsync(options, token, useV3: true);

    internal static async Task<QuicTransportLab> ConnectV3Async(QuicTransportOptionsLab options, CancellationToken token)
    {
        var endpoints = TlsEndpointsV3(options);
        return await ConnectTlsEndpointsV3Async(endpoints,
            (endpoint, cancellation) => ConnectTlsV3Async(options, endpoint, cancellation), token).ConfigureAwait(false);
    }

    internal static IReadOnlyList<IPEndPoint> TlsEndpointsV3(QuicTransportOptionsLab options)
    {
        var endpoints = options.TlsEndpoints is { Count: > 0 } configured ? configured :
            [new IPEndPoint(options.RemoteEndPoint.Address, 443)];
        if (endpoints.Count > 8 || endpoints.Any(e => e is null || !IsLabPair(options.LocalEndPoint, e)) || endpoints.Distinct().Count() != endpoints.Count)
            throw new InvalidDataException("Endpoints TLS LAB_ONLY invalides");
        return endpoints;
    }

    internal static async Task<T> ConnectTlsEndpointsV3Async<T>(IReadOnlyList<IPEndPoint> endpoints,
        Func<IPEndPoint, CancellationToken, Task<T>> connect, CancellationToken token)
    {
        for (int i = 0; i < endpoints.Count; i++)
        {
            try { return await connect(endpoints[i], token).ConfigureAwait(false); }
            catch (ActiveConnectivityException) when (i + 1 < endpoints.Count && !token.IsCancellationRequested) { }
        }
        throw new InvalidDataException("Aucun endpoint TLS LAB_ONLY");
    }

    private static async Task<QuicTransportLab> ConnectTlsV3Async(QuicTransportOptionsLab options, IPEndPoint remote, CancellationToken token)
    {
        var config = CreateOptions(options with { RemoteEndPoint = remote }, AlpnV3);
        var socket = new Socket(remote.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        SslStream? stream = null;
        try
        {
            socket.Bind(options.LocalEndPoint);
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                deadline.CancelAfter(TimeSpan.FromSeconds(5));
                try { await socket.ConnectAsync(remote, deadline.Token).ConfigureAwait(false); }
                catch (OperationCanceledException e) when (!token.IsCancellationRequested) { throw new ActiveConnectivityException("Délai TCP LAB_ONLY dépassé", e); }
                catch (SocketException e) when (e.SocketErrorCode is SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.ConnectionRefused or SocketError.TimedOut)
                { throw new ActiveConnectivityException("Connectivité TCP LAB_ONLY indisponible", e); }
            }
            stream = new SslStream(new NetworkStream(socket, ownsSocket: false), leaveInnerStreamOpen: false);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try { await stream.AuthenticateAsClientAsync(config.ClientAuthenticationOptions, timeout.Token).ConfigureAwait(false); }
            catch (Exception e) when (!token.IsCancellationRequested) { throw new AuthenticationException("Négociation TLS LAB_ONLY refusée ou indéterminée", e); }
            if (stream.SslProtocol != SslProtocols.Tls13 || stream.NegotiatedApplicationProtocol != AlpnV3)
                throw new AuthenticationException("TLS ou ALPN LAB_ONLY invalide");
            QuicAdmissionV3Lab admission;
            try { admission = await QuicAdmissionV3Lab.AdmitAsync(stream, options.Binding.Organization, options.Binding.Hub, options.ClientCertificate.RawData, timeout.Token).ConfigureAwait(false); }
            catch (Exception e) when (!token.IsCancellationRequested) { throw new AuthenticationException("Admission KVP3 LAB_ONLY refusée ou indéterminée", e); }
            return new QuicTransportLab(socket, stream, options.Binding, admission);
        }
        catch (Exception original)
        {
            try { if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false); socket.Dispose(); }
            catch (Exception cleanup) { socket.Dispose(); throw new AuthenticationException("Fermeture TLS LAB_ONLY non confirmée", new AggregateException(original, cleanup)); }
            throw;
        }
    }

    private static async Task<QuicTransportLab> ConnectCoreAsync(QuicTransportOptionsLab options,
        CancellationToken token, bool useV3)
    {
        var alpn = useV3 ? AlpnV3 : AlpnV2;
        var config = CreateOptions(options, alpn);
        int trustFailed = 0, certificateSeen = 0;
        if (useV3 && options.TlsEndpoints is { Count: > 0 })
        {
            var validate = config.ClientAuthenticationOptions.RemoteCertificateValidationCallback!;
            config.ClientAuthenticationOptions.RemoteCertificateValidationCallback = (sender, cert, chain, errors) => {
                Interlocked.Exchange(ref certificateSeen, 1);
                try { if (validate(sender, cert, chain, errors)) return true; }
                catch { }
                Interlocked.Exchange(ref trustFailed, 1); return false;
            };
        }
        if (!QuicConnection.IsSupported) throw new PlatformNotSupportedException("QUIC indisponible");
        QuicConnection? connection = null;
        QuicStream? stream = null;
        try
        {
            try { connection = await QuicConnection.ConnectAsync(config, token).ConfigureAwait(false); }
            catch (Exception e) when (useV3 && options.TlsEndpoints is { Count: > 0 } && !token.IsCancellationRequested)
            {
                if (Volatile.Read(ref trustFailed) != 0) throw new AuthenticationException("Certificat QUIC LAB_ONLY refusé", e);
                if (Volatile.Read(ref certificateSeen) == 0 && (e is QuicException { QuicError: QuicError.ConnectionTimeout or QuicError.ConnectionRefused } ||
                    e is SocketException { SocketErrorCode: SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.ConnectionRefused or SocketError.TimedOut }))
                    throw new ActiveConnectivityException("Connectivité QUIC LAB_ONLY indisponible", e);
                throw new AuthenticationException("Négociation QUIC LAB_ONLY refusée ou indéterminée", e);
            }
            if (Volatile.Read(ref trustFailed) != 0) throw new AuthenticationException("Certificat QUIC LAB_ONLY refusé");
            if (connection.SslProtocol != SslProtocols.Tls13 || connection.NegotiatedApplicationProtocol != alpn)
                throw new AuthenticationException("Négociation TLS ou ALPN invalide");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            stream = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, timeout.Token).ConfigureAwait(false);
            QuicAdmissionV3Lab? admissionV3 = null;
            if (useV3)
                admissionV3 = await QuicAdmissionV3Lab.AdmitAsync(stream, options.Binding.Organization,
                    options.Binding.Hub, options.ClientCertificate.RawData, timeout.Token).ConfigureAwait(false);
            else
                await QuicAdmissionLab.AdmitAsync(stream, options.Binding.Organization,
                    options.Binding.Hub, timeout.Token).ConfigureAwait(false);
            return new QuicTransportLab(connection, stream, options.Binding, admissionV3);
        }
        catch (Exception original)
        {
            try { try { if (connection is not null) await connection.DisposeAsync().ConfigureAwait(false); } finally { if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false); } }
            catch (Exception cleanup) { throw new AuthenticationException("Fermeture QUIC LAB_ONLY non confirmée", new AggregateException(original, cleanup)); }
            throw;
        }
    }

    public async ValueTask<byte[]?> ReadAsync(CancellationToken token) =>
        await lifetime.ReadAsync(token).ConfigureAwait(false);
    public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token) => lifetime.WriteAsync(frame, token);
    public ValueTask<LabFrameBatch> ReadBatchAsync(int maximumFrames, CancellationToken token) => lifetime.ReadBatchAsync(maximumFrames, token);
    public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken token) => lifetime.WriteBatchAsync(frames, token);
    public ValueTask DisposeAsync() => lifetime.DisposeAsync();
}

// One owner closes QUIC, and every caller awaits that same completion. A frame
// failure seals/cancels both directions immediately; it never waits for native
// disposal before the session can request KVX1. The session owns final disposal.
internal sealed class QuicFrameLifetimeLab : IAsyncDisposable
{
    private readonly object sync = new();
    private readonly QuicFrameCodecLab codec;
    private readonly Func<ValueTask> closeConnection, closeStream;
    private readonly CancellationTokenSource stop = new();
    private readonly TaskCompletionSource drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<Exception> closeErrors = [];
    private TaskCompletionSource? close;
    private bool sealedForFrames;
    private int operations;

    internal QuicFrameLifetimeLab(Stream stream, Func<ValueTask> closeConnection, Func<ValueTask> closeStream)
    {
        codec = new QuicFrameCodecLab(stream, ownsStream: false);
        this.closeConnection = closeConnection ?? throw new ArgumentNullException(nameof(closeConnection));
        this.closeStream = closeStream ?? throw new ArgumentNullException(nameof(closeStream));
    }
    private void Begin()
    {
        lock (sync)
        {
            if (sealedForFrames) throw new ObjectDisposedException(nameof(QuicFrameLifetimeLab));
            ++operations;
        }
    }
    private void End()
    {
        lock (sync)
        {
            --operations;
            if (close is not null && operations == 0) drained.TrySetResult();
        }
    }
    private void Seal()
    {
        lock (sync) sealedForFrames = true;
        codec.Dispose();
        try { stop.Cancel(); }
        catch (Exception error) { Record(error); }
    }
    private void Record(Exception error) { lock (sync) closeErrors.Add(error); }
    internal async ValueTask<byte[]> ReadAsync(CancellationToken token)
    {
        Begin();
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, stop.Token);
            try
            {
                var frame = await codec.ReadAsync(linked.Token).ConfigureAwait(false);
                linked.Token.ThrowIfCancellationRequested();
                return frame;
            }
            catch { Seal(); throw; }
        }
        finally { End(); }
    }
    internal async ValueTask<LabFrameBatch> ReadBatchAsync(int maximumFrames, CancellationToken token)
    {
        Begin();
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, stop.Token);
            try
            {
                var batch = await codec.ReadBatchAsync(maximumFrames, linked.Token).ConfigureAwait(false);
                if (linked.IsCancellationRequested)
                {
                    batch.Dispose();
                    linked.Token.ThrowIfCancellationRequested();
                }
                return batch;
            }
            catch { Seal(); throw; }
        }
        finally { End(); }
    }
    internal async ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
    {
        Begin();
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, stop.Token);
            try
            {
                await codec.WriteAsync(frame, linked.Token).ConfigureAwait(false);
                linked.Token.ThrowIfCancellationRequested();
            }
            catch { Seal(); throw; }
        }
        finally { End(); }
    }
    internal async ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken token)
    {
        Begin();
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, stop.Token);
            try
            {
                await codec.WriteBatchAsync(frames, linked.Token).ConfigureAwait(false);
                linked.Token.ThrowIfCancellationRequested();
            }
            catch { Seal(); throw; }
        }
        finally { End(); }
    }
    public ValueTask DisposeAsync()
    {
        TaskCompletionSource completion;
        lock (sync)
        {
            if (close is not null) return new ValueTask(close.Task);
            close = completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            sealedForFrames = true;
        }
        _ = CloseAsync(completion);
        return new ValueTask(completion.Task);
    }
    private async Task CloseAsync(TaskCompletionSource completion)
    {
        // Cancellation callbacks may run synchronously: publish the completion
        // before calling them, and never invoke native cleanup under sync.
        Seal();
        lock (sync) { if (operations == 0) drained.TrySetResult(); }
        try { await closeConnection().ConfigureAwait(false); }
        catch (Exception error) { Record(error); }
        try { await closeStream().ConfigureAwait(false); }
        catch (Exception error) { Record(error); }
        // Closing QUIC also interrupts native reads. Completion still waits
        // for all frame continuations to return, even after a disposal error.
        await drained.Task.ConfigureAwait(false);
        stop.Dispose();
        Exception[] errors;
        lock (sync) errors = closeErrors.ToArray();
        if (errors.Length == 0) completion.TrySetResult();
        else completion.TrySetException(new AggregateException("Fermeture QUIC non confirmée", errors));
    }
}
