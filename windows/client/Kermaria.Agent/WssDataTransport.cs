using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

// Data only; never used by the management WebSocket. Construction succeeds only
// after authenticated TLS, fresh revocation checks and KVP admission.
internal sealed class WssDataTransport : IActiveTransport, IPeriodicRevocationTransport
{
    internal const string DataPath = "/kermaria/data/v1";
    internal const string DataSubprotocol = "kermaria-data-v1";
    private readonly QuicFrameLifetimeLab lifetime;
    private readonly X509Certificate2 server, root;
    private readonly X509Certificate2? client;
    private readonly CandidateVpnRevocation fresh;
    public string Kind => "wss_data";
    public QuicAdmissionV3Lab Admission { get; }

    private WssDataTransport(WebSocketDataStream stream, HttpMessageInvoker http, X509Certificate2 server,
        X509Certificate2 root, X509Certificate2? client, CandidateVpnRevocation fresh, QuicAdmissionV3Lab admission)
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

    internal static Uri? ProfileEndpoint(L3ActiveProfile profile)
    {
        if (profile.WssEndpoint is not { } uri)
        {
            if (profile.Protocol == Kermaria.ServiceProtocol.VpnProtocols.Kermaria)
                _ = ActiveTlsSelection.ProfileEndpoints(profile);
            return null;
        }
        ValidateUri(uri, profile.ServerName);
        if (profile.Authentication is "DirectoryPassword" or "CommercialCertificate")
        {
            if (profile.Protocol != Kermaria.ServiceProtocol.VpnProtocols.Kermaria ||
                !CandidateVpnRevocation.ValidScope(profile.DeploymentScope) || profile.LabAuthorization is not null ||
                profile.TlsServerCertificateSha256 is null || profile.TransportRemotePort != uri.Port ||
                profile.WindowsAuthenticationEndpoint is not null || profile.NetworkAccessEndpoint is not null)
                throw new InvalidDataException("Profil WSS commercial incompatible avec la cible TLS ou son autorité");
            _ = ActiveTlsSelection.ProfileEndpoints(profile);
            return uri;
        }
        if (profile.TlsServerCertificateSha256 is not null)
            throw new InvalidDataException("Empreinte commerciale incompatible avec le profil WSS historique");
        if (profile.Protocol != Kermaria.ServiceProtocol.VpnProtocols.Kermaria || profile.TlsEndpoints is not { Length: > 0 })
            throw new InvalidDataException("WSS exige des cibles TLS explicites et le protocole Kermaria");
        var endpoints = ActiveTlsSelection.Endpoints(profile.TlsEndpoints, profile.TransportRemoteIp);
        if (endpoints.Any(endpoint => endpoint.HasEndpointPins))
            throw new InvalidDataException("Les empreintes par cible ne sont pas prises en charge par WSS");
        if (endpoints.Any(endpoint => endpoint.Port != uri.Port))
            throw new InvalidDataException("Port WSS différent des cibles TLS explicites");
        return uri;
    }

    internal static void RequireFresh(Uri? wss, CandidateVpnRevocation? fresh)
    {
        if (wss is not null && fresh is null) throw new AuthenticationException("WSS exige une révocation fraîche configurée");
    }

    internal static Task<T> SelectAsync<T>(L3ActiveProfile profile, CandidateVpnRevocation? fresh, HttpConnectProxy? proxy,
        Func<ActiveTlsPath, CancellationToken, Task<T>> tcp,
        Func<Uri, ActiveTlsPath, CancellationToken, Task<T>> wss, CancellationToken stop)
    {
        var uri = ProfileEndpoint(profile);
        RequireFresh(uri, fresh);
        var endpoints = ProfileTargets(profile, uri);
        return ActiveTlsSelection.ConnectViaAsync(endpoints, proxy, (path, cancellation) =>
        {
            if (uri is null) return tcp(path, cancellation);
            var targetUri = path.Target.Port == uri.Port ? uri : new UriBuilder(uri) { Port = path.Target.Port }.Uri;
            return wss(targetUri, path, cancellation);
        }, stop);
    }

    internal static ActiveTlsEndpoint[] ProfileTargets(L3ActiveProfile profile, Uri? uri) =>
        uri is null || profile.Authentication is "DirectoryPassword" or "CommercialCertificate"
            ? ActiveTlsSelection.ProfileEndpoints(profile)
            : ActiveTlsSelection.Endpoints(profile.TlsEndpoints, profile.TransportRemoteIp);

    // No DNS lookup: the handler supplies the logical HTTP authority, while
    // the profile supplies the exact socket endpoints. TLS still sees uri.Host.
    internal static Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>> PhysicalCallback(
        Uri uri, IPEndPoint local, IPEndPoint target, HttpConnectProxy? proxy, CancellationToken connectionStop = default) => async (context, handlerStop) =>
    {
        if (!string.Equals(context.DnsEndPoint.Host, uri.IdnHost, StringComparison.OrdinalIgnoreCase) ||
            context.DnsEndPoint.Port != uri.Port || target.Port != uri.Port)
            throw new AuthenticationException("Autorité HTTP différente de la cible WSS autorisée");
        // A cancelled request can leave a pool connection attempt pending. The
        // WSS operation also owns the physical socket and must stop it directly.
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(handlerStop, connectionStop);
        var stop = attempt.Token;
        stop.ThrowIfCancellationRequested();
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            socket.Bind(local);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try { await socket.ConnectAsync(proxy?.Endpoint ?? target, timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException error) when (!stop.IsCancellationRequested)
            { throw new ActiveConnectivityException("Délai TCP WSS dépassé", error); }
            catch (SocketException error) when (error.SocketErrorCode is SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.ConnectionRefused or SocketError.TimedOut)
            { throw new ActiveConnectivityException("Connectivité TCP WSS indisponible", error); }
            var stream = new NetworkStream(socket, ownsSocket: true);
            try
            {
                if (proxy is not null) await HttpConnectTunnel.EstablishAsync(stream, target, TimeSpan.FromSeconds(5), stop).ConfigureAwait(false);
                return stream;
            }
            catch { await stream.DisposeAsync().ConfigureAwait(false); throw; }
        }
        catch { socket.Dispose(); throw; }
    };

    internal static bool IsConnectivityFailure(Exception error)
    {
        // The only retryable source is our pre-TLS TCP connect. HTTP/WebSocket
        // wrappers must not turn certificate, proxy or admission errors into retries.
        for (int depth = 0; depth < 8; depth++)
        {
            if (error is ActiveConnectivityException) return true;
            if (error is not (WebSocketException or HttpRequestException or IOException) || error.InnerException is null) return false;
            error = error.InnerException;
        }
        return false;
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
        bool mutual, byte[]? localDer, byte[]? remoteDer, byte[]? validatedRemoteDer, string clientSha256,
        bool passwordOnly = false)
    {
        if (!observable || protocol != SslProtocols.Tls13 || !authenticated ||
            remoteDer is null || validatedRemoteDer is null || remoteDer.Length == 0 ||
            !CryptographicOperations.FixedTimeEquals(remoteDer, validatedRemoteDer))
            throw new AuthenticationException("Serveur TLS WSS non authentifié");
        if (passwordOnly)
        {
            if (mutual || localDer is not null || clientSha256 != "")
                throw new AuthenticationException("Certificat client inattendu sur le profil Password");
            return;
        }
        if (!mutual || localDer is null || localDer.Length == 0 ||
            clientSha256 is null || clientSha256.Length != 64 || !clientSha256.All(Uri.IsHexDigit) ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(localDer), Convert.FromHexString(clientSha256)))
            throw new AuthenticationException("TLS WSS mutuel non établi ou non observable");
    }

    internal static async Task<WssDataTransport> ConnectViaAsync(Uri uri, IPEndPoint local, ActiveTlsPath path,
        L3ActiveProfile profile, X509Certificate2 root, X509Certificate2? client, CandidateVpnRevocation fresh,
        DirectoryCredential? credentials, byte layer, VerifiedLabL3Authorization? labAuthorization, CancellationToken stop)
    {
        ValidateUri(uri, profile.ServerName);
        if (path.Target.Port != uri.Port || (credentials is not null) != (profile.Authentication == "DirectoryPassword") ||
            (client is null && credentials is null)) throw new AuthenticationException("Identité ou cible WSS incompatible");
        TlsTransportActive.ValidateEndpoint(local, path.Target, profile.ServerName, labAuthorization);
        if (path.Proxy is not null) TlsTransportActive.ValidateEndpoint(local, path.Proxy.Endpoint, profile.ServerName, labAuthorization);
        ArgumentNullException.ThrowIfNull(fresh);
        var opened = await OpenSocketAsync(uri, local, path.Target, path.Proxy, profile.ServerName, root, profile.RootSha256,
            client, profile.ClientSha256, stop, fresh, path.EffectiveServerPin(profile), path.AdditionalServerCertificateSha256,
            passwordOnly: credentials is not null && client is null).ConfigureAwait(false);
        return await AdmitSocketAsync(opened, profile, root, client, fresh, credentials, layer, stop).ConfigureAwait(false);
    }

    // The socket has already passed TLS, certificate pinning and WebSocket negotiation.
    // Own it from this point until admission transfers it to the active transport.
    internal static async Task<WssDataTransport> AdmitSocketAsync(WssDataSocket opened,
        L3ActiveProfile profile, X509Certificate2 root, X509Certificate2? client, CandidateVpnRevocation fresh,
        DirectoryCredential? credentials, byte layer, CancellationToken stop)
    {
        try
        {
            await fresh.CheckAsync(client, opened.Server, root, stop).ConfigureAwait(false);
            var admission = await TlsTransportActive.AdmitDataAsync(opened.Stream, profile.Organization, profile.Hub, layer,
                client, credentials, profile.Authentication == "CommercialCertificate", stop,
                layer == 3 && profile.PasswordNetworkGrantSigningSpki is not null ? profile : null).ConfigureAwait(false);
            // Ownership transfers only after all the admission checks succeed.
            return new WssDataTransport(opened.Stream, opened.Http, opened.Server, root, client, fresh, admission);
        }
        catch { await opened.DisposeAsync().ConfigureAwait(false); throw; }
    }

    // TLS/WebSocket component only: no profile authorization, KVP admission or
    // IActiveTransport is returned. The active caller validates physical endpoints
    // above, then requires fresh CRL and admission before creating a transport.
    internal static async Task<WssDataSocket> OpenSocketAsync(Uri uri, IPEndPoint local, IPEndPoint target,
        HttpConnectProxy? proxy, string serverName, X509Certificate2 root, string rootSha256,
        X509Certificate2? client, string clientSha256, CancellationToken stop, CandidateVpnRevocation? fresh = null,
        string? serverPin = null, string[]? additionalPins = null, bool passwordOnly = false)
    {
        ValidateUri(uri, serverName);
        if (target.Port != uri.Port) throw new InvalidDataException("Port de la cible différent de l'URI WSS");
        ArgumentNullException.ThrowIfNull(root);
        RequirePin(root, rootSha256);
        if (passwordOnly)
        {
            if (client is not null || clientSha256 != "" || serverPin is null || fresh is null)
                throw new AuthenticationException("Preuve serveur ou profil Password WSS manquant");
        }
        else
        {
            ArgumentNullException.ThrowIfNull(client);
            RequirePin(client, clientSha256);
            if (!client.HasPrivateKey) throw new AuthenticationException("Clé client absente");
            CandidateVpnRevocation.ValidateClientCertificate(client, root, fresh);
        }
        X509Certificate2? server = null;
        int tlsVerified = 0;
        var policy = TlsTransportActive.ServerChainPolicy(root);
        var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false,
            MaxResponseHeadersLength = 8, ConnectTimeout = TimeSpan.FromSeconds(5),
            SslOptions = new SslClientAuthenticationOptions { TargetHost = serverName,
                EnabledSslProtocols = SslProtocols.Tls13, ApplicationProtocols = [SslApplicationProtocol.Http11],
                ClientCertificates = client is null ? new X509CertificateCollection() : new X509CertificateCollection { client },
                CertificateChainPolicy = policy,
                AllowTlsResume = false,
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                {
                    if (cert is null || !TlsTransportActive.AcceptServerCertificate(cert, root, errors, serverPin, additionalPins)) return false;
                    server?.Dispose(); server = new X509Certificate2(cert); return true;
                } } };
        // SocketsHttpHandler clears ALPN for HTTP/1.1. Authenticate the exact
        // physical socket ourselves so the mandatory http/1.1 ALPN reaches Rust.
        // The handler recognizes the returned SslStream and does not wrap it again.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var connectPhysical = PhysicalCallback(uri, local, target, proxy, deadline.Token);
        handler.ConnectCallback = async (context, cancellation) =>
        {
            var network = await connectPhysical(context, cancellation).ConfigureAwait(false);
            var tls = new SslStream(network, leaveInnerStreamOpen: false);
            try
            {
                using var handshake = CancellationTokenSource.CreateLinkedTokenSource(cancellation, deadline.Token);
                await tls.AuthenticateAsClientAsync(handler.SslOptions, handshake.Token).ConfigureAwait(false);
                if (tls.NegotiatedApplicationProtocol != SslApplicationProtocol.Http11)
                    throw new AuthenticationException("ALPN WSS incorrect");
                return tls;
            }
            catch { await tls.DisposeAsync().ConfigureAwait(false); throw; }
        };
        handler.PlaintextStreamFilter = (context, cancellation) =>
        {
            cancellation.ThrowIfCancellationRequested();
            if (context.PlaintextStream is not SslStream tls)
                throw new AuthenticationException("Flux TLS WSS non observable");
            RequireTlsEvidence(true, tls.SslProtocol, tls.IsAuthenticated && !tls.IsServer && tls.IsEncrypted,
                tls.IsMutuallyAuthenticated, tls.LocalCertificate?.GetRawCertData(), tls.RemoteCertificate?.GetRawCertData(),
                server?.RawData, clientSha256, passwordOnly);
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
            try { await socket.ConnectAsync(uri, http, deadline.Token).ConfigureAwait(false); }
            catch (Exception error) when (!stop.IsCancellationRequested && IsConnectivityFailure(error))
            { throw new ActiveConnectivityException("Connectivité WSS indisponible avant TLS", error); }
            if (Volatile.Read(ref tlsVerified) != 1 || socket.SubProtocol != DataSubprotocol || server is null) throw new AuthenticationException("Sous-protocole WSS ou certificat absent");
            stream = new WebSocketDataStream(socket);
            return new WssDataSocket(stream, http, server);
        }
        catch
        {
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false); else { socket.Abort(); socket.Dispose(); }
            http.Dispose(); server?.Dispose(); throw;
        }
    }

    public void CheckRevocation()
    {
        if (client is not null) CandidateVpnRevocation.ValidateClientCertificate(client, root, fresh);
        QuicTransportActive.ValidateCertificate(server, root, "1.3.6.1.5.5.7.3.1");
        fresh.CheckAsync(client, server, root, CancellationToken.None).GetAwaiter().GetResult();
    }
    public Task RevalidateAsync(CancellationToken stop) => client is null
        ? TlsTransportActive.CheckServerAsync(server, root, fresh, stop)
        : SessionCertificateRevalidation.CheckAsync(client, server, root, fresh, stop);
    public async ValueTask<byte[]?> ReadAsync(CancellationToken stop) => await lifetime.ReadAsync(stop);
    public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop) => lifetime.WriteAsync(frame, stop);
    public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken stop) => lifetime.WriteBatchAsync(frames, stop);
    public async ValueTask DisposeAsync() { try { await lifetime.DisposeAsync(); } finally { server.Dispose(); } }
}

// An authenticated socket is deliberately not an admitted VPN transport.
internal sealed record WssDataSocket(WebSocketDataStream Stream, HttpMessageInvoker Http,
    X509Certificate2 Server) : IAsyncDisposable
{
    public async ValueTask DisposeAsync()
    {
        try { await Stream.DisposeAsync().ConfigureAwait(false); }
        finally { Http.Dispose(); Server.Dispose(); }
    }
}
