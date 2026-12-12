using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Serialization;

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

internal sealed record ActiveTlsEndpoint(string Address, ushort Port,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ServerCertificateSha256 = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string[]? AdditionalServerCertificateSha256 = null)
{
    internal bool HasEndpointPins => ServerCertificateSha256 is not null || AdditionalServerCertificateSha256 is not null;
}

internal sealed record ActiveTlsPath(IPEndPoint Target, HttpConnectProxy? Proxy, string? ServerCertificateSha256 = null,
    string[]? AdditionalServerCertificateSha256 = null)
{
    internal IPEndPoint Physical => Proxy?.Endpoint ?? Target;
    internal IPAddress RouteExclusion => Physical.Address;
    internal string? EffectiveServerPin(L3ActiveProfile profile) => ServerCertificateSha256 ?? profile.TlsServerCertificateSha256;
}

internal static class ActiveTlsSelection
{
    internal static ActiveTlsEndpoint[] Endpoints(ActiveTlsEndpoint[]? configured, string defaultAddress)
    {
        var endpoints = configured is { Length: > 0 } ? configured : [new ActiveTlsEndpoint(defaultAddress, 443)];
        if (endpoints.Length > 8 || endpoints.Any(e => e is null || e.Port == 0 ||
            (e.ServerCertificateSha256 is { } pin && !ValidPin(pin)) ||
            !AdditionalPinsWellFormed(e.AdditionalServerCertificateSha256) ||
            !IPAddress.TryParse(e.Address, out var address) || address.AddressFamily != AddressFamily.InterNetwork) ||
            endpoints.Select(e => (IPAddress.Parse(e.Address), e.Port)).Distinct().Count() != endpoints.Length)
            throw new InvalidDataException("Endpoints TLS invalides ou dupliqués");
        return endpoints;
    }

    // The first TCP endpoint is the profile's primary. Explicit fallback
    // endpoints can use other ports. LAB and WSS have separate contracts.
    internal static ActiveTlsEndpoint[] ProfileEndpoints(L3ActiveProfile profile)
    {
        if (profile.TlsServerCertificateSha256 is { } pin && !ValidPin(pin))
            throw new InvalidDataException("Empreinte du certificat serveur invalide");
        if (profile.LabAuthorization is not null)
        {
            var labEndpoints = Endpoints(profile.TlsEndpoints, profile.TransportRemoteIp);
            if (labEndpoints.Any(endpoint => endpoint.HasEndpointPins))
                throw new InvalidDataException("Empreintes par cible réservées aux profils TLS commerciaux");
            return labEndpoints;
        }
        if (profile.TransportRemotePort == 0 || !IPAddress.TryParse(profile.TransportRemoteIp, out var remote) || remote.AddressFamily != AddressFamily.InterNetwork)
            throw new InvalidDataException("Le profil TLS actif exige un port TCP explicite valide");
        var endpoints = Endpoints(profile.TlsEndpoints ?? [new(profile.TransportRemoteIp, profile.TransportRemotePort)], profile.TransportRemoteIp);
        if (profile.TlsEndpoints is { Length: 0 } || endpoints[0].Port != profile.TransportRemotePort ||
            !IPAddress.Parse(endpoints[0].Address).Equals(remote))
            throw new InvalidDataException("Cible TLS principale incohérente avec le profil");
        if (endpoints[0].ServerCertificateSha256 is not null ||
            (profile.TlsServerCertificateSha256 is null && endpoints.Any(endpoint => endpoint.HasEndpointPins)))
            throw new InvalidDataException("Les empreintes de secours exigent une empreinte principale au niveau du profil");
        if (endpoints.Any(endpoint => !ValidAdditionalPins(endpoint.AdditionalServerCertificateSha256,
            endpoint.ServerCertificateSha256 ?? profile.TlsServerCertificateSha256, profile.RootSha256, profile.ClientSha256)))
            throw new InvalidDataException("Empreintes serveur supplémentaires invalides pour cette cible TLS");
        return endpoints;
    }

    private static bool ValidPin(string? pin) => pin is { Length: 64 } && pin.All(Uri.IsHexDigit);

    private static bool AdditionalPinsWellFormed(string[]? pins) => pins is null ||
        (pins.Length is >= 1 and <= 3 && pins.All(ValidPin) &&
         pins.Distinct(StringComparer.OrdinalIgnoreCase).Count() == pins.Length);

    internal static bool ValidAdditionalPins(string[]? pins, string? basePin, string? root = null, string? client = null) =>
        pins is null || (ValidPin(basePin) && AdditionalPinsWellFormed(pins) &&
            pins.All(pin => !pin.Equals(basePin, StringComparison.OrdinalIgnoreCase) &&
                !pin.Equals(root, StringComparison.OrdinalIgnoreCase) && !pin.Equals(client, StringComparison.OrdinalIgnoreCase)));

    internal static Task<T> ConnectViaAsync<T>(IReadOnlyList<ActiveTlsEndpoint> endpoints, HttpConnectProxy? proxy,
        Func<ActiveTlsPath, CancellationToken, Task<T>> connect, CancellationToken stop) =>
        ConnectAsync(endpoints, (endpoint, cancellation) => connect(
            new ActiveTlsPath(new IPEndPoint(IPAddress.Parse(endpoint.Address), endpoint.Port), proxy,
                endpoint.ServerCertificateSha256, endpoint.AdditionalServerCertificateSha256), cancellation), stop);

    internal static async Task<T> ConnectAsync<T>(IReadOnlyList<ActiveTlsEndpoint> endpoints,
        Func<ActiveTlsEndpoint, CancellationToken, Task<T>> connect, CancellationToken stop)
    {
        for (int i = 0; i < endpoints.Count; i++)
        {
            try { return await connect(endpoints[i], stop).ConfigureAwait(false); }
            catch (ActiveConnectivityException) when (!stop.IsCancellationRequested && i + 1 < endpoints.Count) { }
        }
        throw new InvalidDataException("Aucun endpoint TLS");
    }
}

internal sealed class TlsTransportActive : IActiveTransport, IPeriodicRevocationTransport
{
    private readonly QuicFrameLifetimeLab lifetime;
    private readonly X509Certificate2 server, root;
    private readonly X509Certificate2? client;
    private readonly CandidateVpnRevocation? fresh;
    public string Kind => "tls_tcp";
    public QuicAdmissionV3Lab Admission { get; }

    private TlsTransportActive(Socket socket, SslStream stream, X509Certificate2 server,
        X509Certificate2 root, X509Certificate2? client, QuicAdmissionV3Lab admission, CandidateVpnRevocation? fresh)
    {
        lifetime = new(stream, () => { socket.Dispose(); return ValueTask.CompletedTask; }, stream.DisposeAsync);
        this.server = server; this.root = root; this.client = client; Admission = admission; this.fresh = fresh;
    }

    internal static void ValidateEndpoint(IPEndPoint local, IPEndPoint remote, string name, VerifiedLabL3Authorization? labAuthorization)
    {
        labAuthorization?.CheckTime(DateTimeOffset.UtcNow);
        QuicTransportActive.ValidateEndpoint(local, remote, name, allowBenchmarkTransport: labAuthorization is not null);
    }

    internal static async Task<TlsTransportActive> ConnectAsync(IPEndPoint local, IPEndPoint remote, string name,
        X509Certificate2 root, X509Certificate2? client, string org, string hub, CandidateVpnRevocation? fresh, CancellationToken stop,
        VerifiedLabL3Authorization? labAuthorization = null, HttpConnectProxy? proxy = null, string? serverCertificateSha256 = null,
        DirectoryCredential? directoryCredential = null, byte layer = 3, bool commercialCertificate = false,
        string[]? additionalServerCertificateSha256 = null, L3ActiveProfile? passwordGrantProfile = null)
    {
        ValidateEndpoint(local, remote, name, labAuthorization);
        if (proxy is not null) ValidateEndpoint(local, proxy.Endpoint, name, labAuthorization);
        if (client is null && directoryCredential is null || commercialCertificate && (client is null || directoryCredential is not null)) throw new AuthenticationException("Identité client absente ou incompatible");
        if (client is not null) CandidateVpnRevocation.ValidateClientCertificate(client, root, fresh);
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        SslStream? tls = null;
        X509Certificate2? server = null;
        try
        {
            socket.Bind(local);
            using (var connectDeadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                connectDeadline.CancelAfter(TimeSpan.FromSeconds(5));
                try { await socket.ConnectAsync(proxy?.Endpoint ?? remote, connectDeadline.Token).ConfigureAwait(false); }
                catch (OperationCanceledException e) when (!stop.IsCancellationRequested) { throw new ActiveConnectivityException("Délai TCP dépassé", e); }
                catch (SocketException e) when (e.SocketErrorCode is SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.ConnectionRefused or SocketError.TimedOut)
                { throw new ActiveConnectivityException("Connectivité TCP indisponible", e); }
            }
            var networkStream = new NetworkStream(socket, ownsSocket: false);
            if (proxy is not null)
                await HttpConnectTunnel.EstablishAsync(networkStream, remote, TimeSpan.FromSeconds(5), stop).ConfigureAwait(false);
            tls = new SslStream(networkStream, leaveInnerStreamOpen: false);
            var alpn = new SslApplicationProtocol(commercialCertificate ? "kermaria/5" : directoryCredential is null ? "kermaria/3" : "kermaria/4");
            var options = new SslClientAuthenticationOptions { TargetHost = name, EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [alpn], ClientCertificates = client is null ? new X509CertificateCollection() : new X509CertificateCollection { client },
                CertificateChainPolicy = ServerChainPolicy(root), AllowTlsResume = false,
                RemoteCertificateValidationCallback = (_, certificate, _, errors) => {
                    if (!AcceptServerCertificate(certificate, root, errors, serverCertificateSha256, additionalServerCertificateSha256)) return false;
                    server?.Dispose(); server = new X509Certificate2(certificate!); return true;
                } };
            using (var handshakeDeadline = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                handshakeDeadline.CancelAfter(TimeSpan.FromSeconds(5));
                try { await tls.AuthenticateAsClientAsync(options, handshakeDeadline.Token).ConfigureAwait(false); }
                catch (Exception e) when (!stop.IsCancellationRequested) { throw new AuthenticationException("Négociation TLS/TCP refusée ou indéterminée", e); }
            }
            if (tls.SslProtocol != SslProtocols.Tls13 || tls.NegotiatedApplicationProtocol != alpn || server is null)
                throw new AuthenticationException("TLS ou ALPN invalide");
            if (fresh is not null) await fresh.CheckAsync(client, server, root, stop).ConfigureAwait(false);
            var admission = await AdmitDataAsync(tls, org, hub, layer, client, directoryCredential, commercialCertificate, stop, passwordGrantProfile).ConfigureAwait(false);
            return new(socket, tls, server, root, client, admission, fresh);
        }
        catch (Exception original)
        {
            try { if (tls is not null) await tls.DisposeAsync().ConfigureAwait(false); socket.Dispose(); server?.Dispose(); }
            catch (Exception cleanup) { socket.Dispose(); server?.Dispose(); throw new AuthenticationException("Fermeture TLS non confirmée", new AggregateException(original, cleanup)); }
            throw;
        }
    }

    // The directory broker can take up to 20 seconds. Keep admission separate
    // from the TLS handshake, WebSocket upgrade and online CRL validation.
    internal static readonly TimeSpan PasswordAdmissionTimeout = TimeSpan.FromSeconds(25);

    internal static async Task<QuicAdmissionV3Lab> AdmitDataAsync(Stream stream, string org, string hub, byte layer,
        X509Certificate2? client, DirectoryCredential? credentials, bool commercialCertificate, CancellationToken stop,
        L3ActiveProfile? passwordGrantProfile = null)
    {
        if (client is null && credentials is null || commercialCertificate && (client is null || credentials is not null))
            throw new AuthenticationException("Identité client absente ou incompatible");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(credentials is null ? TimeSpan.FromSeconds(5) : PasswordAdmissionTimeout);
        try
        {
            if (credentials is not null)
                return await DirectoryAdmissionV4.AdmitAsync(stream, org, hub, layer, credentials, deadline.Token, passwordGrantProfile).ConfigureAwait(false);
            if (passwordGrantProfile is not null) throw new AuthenticationException("Droit Password sans identifiants");
            if (commercialCertificate)
                return await CertificateAdmissionV5.AdmitAsync(stream, org, hub, layer, client!.RawData, deadline.Token).ConfigureAwait(false);
            return await QuicAdmissionV3Lab.AdmitAsync(stream, org, hub, client!.RawData, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error) when (!stop.IsCancellationRequested && deadline.IsCancellationRequested)
        { throw new AuthenticationException("Délai de réponse à l’admission dépassé", error); }
        catch (Exception error) when (!stop.IsCancellationRequested)
        { throw new AuthenticationException("Admission refusée ou indéterminée", error); }
    }

    internal static X509ChainPolicy ServerChainPolicy(X509Certificate2 root)
    {
        var chain = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.Online,
            RevocationFlag = X509RevocationFlag.ExcludeRoot, VerificationFlags = X509VerificationFlags.NoFlag,
            DisableCertificateDownloads = true, UrlRetrievalTimeout = TimeSpan.FromSeconds(2) };
        chain.CustomTrustStore.Add(root);
        chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        return chain;
    }

    internal static bool AcceptServerCertificate(X509Certificate? certificate, X509Certificate2 root, SslPolicyErrors errors,
        string? pin, string[]? additionalPins = null)
    {
        if (errors != SslPolicyErrors.None || certificate is null) return false;
        byte[] der = certificate.GetRawCertData();
        if (der.AsSpan().SequenceEqual(root.RawData)) return false;
        if (additionalPins is not null &&
            !ActiveTlsSelection.ValidAdditionalPins(additionalPins, pin, root.GetCertHashString(HashAlgorithmName.SHA256)))
            return false;
        if (pin is null) return true;
        if (pin.Length != 64 || !pin.All(Uri.IsHexDigit)) return false;
        var digest = SHA256.HashData(der);
        return CryptographicOperations.FixedTimeEquals(digest, Convert.FromHexString(pin)) ||
            (additionalPins?.Any(extra => CryptographicOperations.FixedTimeEquals(digest, Convert.FromHexString(extra))) ?? false);
    }

    public void CheckRevocation()
    {
        if (client is not null) CandidateVpnRevocation.ValidateClientCertificate(client, root, fresh);
        QuicTransportActive.ValidateCertificate(server, root, "1.3.6.1.5.5.7.3.1");
        fresh?.CheckAsync(client, server, root, CancellationToken.None).GetAwaiter().GetResult();
    }
    public Task RevalidateAsync(CancellationToken stop) => client is not null
        ? SessionCertificateRevalidation.CheckAsync(client, server, root, fresh, stop)
        : CheckServerAsync(server, root, fresh, stop);
    internal static async Task CheckServerAsync(X509Certificate2 server, X509Certificate2 root,
        CandidateVpnRevocation? fresh, CancellationToken stop)
    {
        using var serverCopy = X509CertificateLoader.LoadCertificate(server.RawData);
        using var rootCopy = X509CertificateLoader.LoadCertificate(root.RawData);
        // Await the actual worker: certificate handles must outlive its native validation.
        await Task.Run(() => QuicTransportActive.ValidateCertificate(serverCopy, rootCopy, "1.3.6.1.5.5.7.3.1"), stop).ConfigureAwait(false);
        if (fresh is not null) await fresh.CheckAsync(null, serverCopy, rootCopy, stop).ConfigureAwait(false);
    }
    public async ValueTask<byte[]?> ReadAsync(CancellationToken stop) => await lifetime.ReadAsync(stop);
    public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken stop) => lifetime.WriteAsync(frame, stop);
    public ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken stop) => lifetime.WriteBatchAsync(frames, stop);
    public async ValueTask DisposeAsync() { try { await lifetime.DisposeAsync(); } finally { server.Dispose(); } }
}
