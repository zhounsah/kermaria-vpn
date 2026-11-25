using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.TcpIngress;

internal static class ObservationSecurity
{
    internal const int DefaultFrameBytes = 4096;
    internal const int MaxMutationRequestBytes = 2 * 1024 * 1024;
    internal const int MaxReplyBytes = 16 * 1024 * 1024 + 4100;
    internal const int PublisherReplyBudgetBytes = 64 * 1024 * 1024;
    internal static void ValidateMaxReplyBytes(int maxReplyBytes)
    {
        if (maxReplyBytes is < 1 or > MaxReplyBytes)
            throw new ArgumentOutOfRangeException(nameof(maxReplyBytes));
    }
    internal static readonly SslApplicationProtocol Protocol = new("kermaria-ingress-observation/1");
    internal static readonly byte[] Marker = "KVP-OBS1"u8.ToArray();
    internal const string ServerUsage = "1.3.6.1.5.5.7.3.1";
    internal const string ClientUsage = "1.3.6.1.5.5.7.3.2";

    private static bool HasUsage(X509Certificate2 cert, string usage) =>
        cert.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .Any(e => e.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == usage));

    internal static void Identity(X509Certificate2 cert, string usage)
    {
        ArgumentNullException.ThrowIfNull(cert);
        if (!cert.HasPrivateKey || !HasUsage(cert, usage))
            throw new ArgumentException("Identity requires a private key and explicit role EKU.");
    }
    internal static byte[] Pin(string value)
    {
        if (!AdmissionObservation.IsSha256(value))
            throw new ArgumentException("Expected a SHA-256 hex pin.", nameof(value));
        return Convert.FromHexString(value);
    }
    internal static bool Matches(X509Certificate? cert, IEnumerable<byte[]> pins, string usage)
    {
        if (cert is null) return false;
        byte[] raw = cert.GetRawCertData();
        byte[] hash = SHA256.HashData(raw);
        bool match = false;
        foreach (var pin in pins) match |= CryptographicOperations.FixedTimeEquals(hash, pin);
        if (!match) return false;
        if (cert is X509Certificate2 leaf) return HasUsage(leaf, usage);
        using var parsed = X509CertificateLoader.LoadCertificate(raw);
        return HasUsage(parsed, usage);
    }
    internal static void ValidateTimeout(TimeSpan timeout)
    {
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromSeconds(30))
            throw new ArgumentOutOfRangeException(nameof(timeout));
    }
    internal static void Explicit(IPEndPoint ep)
    {
        ArgumentNullException.ThrowIfNull(ep);
        if (ep.Address.Equals(IPAddress.Any) || ep.Address.Equals(IPAddress.IPv6Any) ||
            ep.Address.IsIPv6Multicast ||
            ep.AddressFamily == AddressFamily.InterNetwork && ep.Address.GetAddressBytes()[0] >= 224)
            throw new ArgumentException("An explicit address is required.", nameof(ep));
    }
}

internal sealed class RemoteTransportClient
{
    private readonly IPEndPoint endpoint;
    private readonly string name;
    private readonly byte[] pin;
    private readonly X509Certificate2 identity;
    private readonly TimeSpan timeout;
    private readonly X509ChainPolicy? testPolicy;
    private readonly SslApplicationProtocol protocol;
    private readonly byte[] marker;
    private readonly bool hasChallenge;

    internal RemoteTransportClient(IPEndPoint endpoint, string serverName, string serverSha256, X509Certificate2 clientIdentity, TimeSpan timeout, X509ChainPolicy? testPolicy, SslApplicationProtocol protocol, byte[] marker, bool hasChallenge)
    {
        ObservationSecurity.Explicit(endpoint);
        if (endpoint.Port == 0) throw new ArgumentException("A destination port is required.", nameof(endpoint));
        if (string.IsNullOrWhiteSpace(serverName) || Uri.CheckHostName(serverName) != UriHostNameType.Dns)
            throw new ArgumentException("A DNS name is required.", nameof(serverName));
        ObservationSecurity.Identity(clientIdentity, ObservationSecurity.ClientUsage);
        ObservationSecurity.ValidateTimeout(timeout);
        this.endpoint = new(endpoint.Address, endpoint.Port); name = serverName; pin = ObservationSecurity.Pin(serverSha256);
        identity = clientIdentity; this.timeout = timeout; this.testPolicy = testPolicy;
        this.protocol = protocol; this.marker = marker; this.hasChallenge = hasChallenge;
    }

    internal async Task<byte[]?> QueryAsync(byte[]? challenge, CancellationToken cancellationToken, int maxReplyBytes = ObservationSecurity.DefaultFrameBytes, byte[]? requestMarker = null, int maxRequestBytes = ObservationSecurity.DefaultFrameBytes)
    {
        ObservationSecurity.ValidateMaxReplyBytes(maxReplyBytes);
        if (hasChallenge && (challenge is null || challenge.Length < 1 || challenge.Length > maxRequestBytes))
            throw new ArgumentException($"Request length must be between 1 and {maxRequestBytes} bytes.", nameof(challenge));
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);
        var ct = deadline.Token;
        using var socket = new TcpClient(endpoint.AddressFamily);
        await socket.ConnectAsync(endpoint, ct);
        using var tls = new SslStream(socket.GetStream(), false,
            (_, cert, _, errors) => errors == SslPolicyErrors.None &&
                ObservationSecurity.Matches(cert, [pin], ObservationSecurity.ServerUsage));
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = name, ClientCertificates = [identity], EnabledSslProtocols = SslProtocols.Tls13,
            AllowTlsResume = false, AllowRenegotiation = false, ApplicationProtocols = [protocol],
            CertificateRevocationCheckMode = X509RevocationMode.Online,
            CertificateChainPolicy = testPolicy
        };
        await tls.AuthenticateAsClientAsync(options, ct);
        if (tls.NegotiatedApplicationProtocol != protocol) throw new AuthenticationException("Observation ALPN required.");
        await tls.WriteAsync(requestMarker ?? marker, ct);
        if (hasChallenge) await RemoteFraming.WriteAsync(tls, challenge, false, ct, maxRequestBytes);
        return await RemoteFraming.ReadAsync(tls, true, ct, maxReplyBytes);
    }
}

internal sealed class RemoteTransportPublisher
{
    private readonly IPEndPoint endpoint;
    private readonly X509Certificate2 identity;
    private readonly byte[][] pins;
    private readonly int maxClients;
    private readonly TimeSpan timeout;
    private readonly Func<byte[]?, CancellationToken, Task<byte[]?>> observe;
    private readonly SslApplicationProtocol protocol;
    private readonly byte[] marker;
    private readonly bool hasChallenge;
    private readonly X509ChainPolicy? testPolicy;
    private readonly int maxReplyBytes;
    private readonly Func<byte[], CancellationToken, Task<byte[]?>>? configurationMutation;

    internal RemoteTransportPublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, IReadOnlyList<string> allowedClientSha256, int maxConcurrentClients, TimeSpan timeout, Func<byte[]?, CancellationToken, Task<byte[]?>> observe, X509ChainPolicy? testPolicy, SslApplicationProtocol protocol, byte[] marker, bool hasChallenge, int maxReplyBytes = ObservationSecurity.DefaultFrameBytes, Func<byte[], CancellationToken, Task<byte[]?>>? configurationMutation = null)
    {
        ObservationSecurity.ValidateMaxReplyBytes(maxReplyBytes);
        ObservationSecurity.Explicit(listenAddress);
        ObservationSecurity.Identity(serverIdentity, ObservationSecurity.ServerUsage);
        ArgumentNullException.ThrowIfNull(allowedClientSha256);
        if (allowedClientSha256.Count is < 1 or > 32 ||
            allowedClientSha256.Distinct(StringComparer.OrdinalIgnoreCase).Count() != allowedClientSha256.Count)
            throw new ArgumentException("One to 32 distinct client pins are required.", nameof(allowedClientSha256));
        if (maxConcurrentClients is < 1 or > 256) throw new ArgumentOutOfRangeException(nameof(maxConcurrentClients));
        ObservationSecurity.ValidateTimeout(timeout);
        ArgumentNullException.ThrowIfNull(observe);
        endpoint = new(listenAddress.Address, listenAddress.Port); identity = serverIdentity;
        pins = allowedClientSha256.Select(ObservationSecurity.Pin).ToArray();
        // Mutation callbacks can retain both the request and the response until the write completes.
        int bytesPerClient = maxReplyBytes + (configurationMutation is null ? 0 : ObservationSecurity.MaxMutationRequestBytes);
        maxClients = bytesPerClient > ObservationSecurity.DefaultFrameBytes
            ? Math.Min(maxConcurrentClients, Math.Max(1, ObservationSecurity.PublisherReplyBudgetBytes / bytesPerClient))
            : maxConcurrentClients;
        this.timeout = timeout; this.observe = observe; this.testPolicy = testPolicy;
        this.protocol = protocol; this.marker = marker; this.hasChallenge = hasChallenge;
        this.maxReplyBytes = maxReplyBytes;
        this.configurationMutation = configurationMutation;
    }

    internal async Task RunAsync(Action<IPEndPoint> onListening, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onListening);
        using var listener = new TcpListener(endpoint);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        // Detached callbacks that are slow to honor cancellation keep their slot until completion.
        var slots = new SemaphoreSlim(maxClients, maxClients);
        var active = new HashSet<Task>();
        listener.Start(maxClients);
        try
        {
            onListening((IPEndPoint)listener.LocalEndpoint);
            while (!stop.IsCancellationRequested)
            {
                await slots.WaitAsync(stop.Token);
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(stop.Token); }
                catch { slots.Release(); throw; }
                active.RemoveWhere(t => t.IsCompletedSuccessfully);
                active.Add(HandleAsync(client, slots, stop));
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            stop.Cancel();
            listener.Stop();
            await Task.WhenAll(active);
        }
    }

    private async Task HandleAsync(TcpClient client, SemaphoreSlim slots, CancellationTokenSource stop)
    {
        try
        {
            using (client)
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token))
            {
                deadline.CancelAfter(timeout);
                var ct = deadline.Token;
                using var tls = new SslStream(client.GetStream(), false,
                    (_, cert, _, errors) => errors == SslPolicyErrors.None &&
                        ObservationSecurity.Matches(cert, pins, ObservationSecurity.ClientUsage));
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = identity, ClientCertificateRequired = true, EnabledSslProtocols = SslProtocols.Tls13,
                    AllowTlsResume = false, AllowRenegotiation = false, ApplicationProtocols = [protocol],
                    CertificateRevocationCheckMode = X509RevocationMode.Online, CertificateChainPolicy = testPolicy
                }, ct);
                if (tls.NegotiatedApplicationProtocol != protocol) throw new AuthenticationException("Observation ALPN required.");
                byte[] receivedMarker = new byte[marker.Length];
                await tls.ReadExactlyAsync(receivedMarker, ct);
                bool isMutation = configurationMutation is not null && receivedMarker.AsSpan().SequenceEqual(RoleEvidenceProtocol.MutationMarker);
                if (!isMutation && !receivedMarker.AsSpan().SequenceEqual(marker)) throw new InvalidDataException("Invalid request marker.");
                byte[]? challenge = hasChallenge ? await RemoteFraming.ReadAsync(tls, false, ct,
                    isMutation ? ObservationSecurity.MaxMutationRequestBytes : ObservationSecurity.DefaultFrameBytes) : null;
                // A callback that ignores cancellation retains its slot until it actually finishes.
                Task<byte[]?> pending = isMutation ? configurationMutation!(challenge!, ct) : observe(challenge, ct);
                byte[]? payload;
                try { payload = await pending.WaitAsync(ct); }
                catch (OperationCanceledException) when (!pending.IsCompleted)
                {
                    _ = pending.ContinueWith(t => { _ = t.Exception; slots.Release(); }, CancellationToken.None,
                        TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                    slots = null!;
                    throw;
                }
                await RemoteFraming.WriteAsync(tls, payload, true, ct, maxReplyBytes);
            }
        }
        catch (Exception e) when (e is AuthenticationException or IOException or SocketException or
            OperationCanceledException or CryptographicException or InvalidDataException) { }
        catch
        {
            stop.Cancel();
            throw;
        }
        finally { slots?.Release(); }
    }
}

internal static class RemoteFraming
{
    internal static async Task<byte[]?> ReadAsync(SslStream tls, bool allowUnknown, CancellationToken ct, int maxBytes = ObservationSecurity.DefaultFrameBytes)
    {
        byte[] header = new byte[4];
        await tls.ReadExactlyAsync(header, ct);
        uint length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length > maxBytes || (length == 0 && !allowUnknown)) throw new InvalidDataException("Invalid frame length.");
        if (length == 0) return null;
        byte[] payload = new byte[length];
        await tls.ReadExactlyAsync(payload, ct);
        return payload;
    }

    internal static async Task WriteAsync(SslStream tls, byte[]? payload, bool allowUnknown, CancellationToken ct, int maxBytes = ObservationSecurity.DefaultFrameBytes)
    {
        if (payload is { Length: 0 } || payload?.Length > maxBytes || (payload is null && !allowUnknown))
            throw new InvalidDataException("Invalid frame length.");
        byte[] header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)(payload?.Length ?? 0));
        await tls.WriteAsync(header, ct);
        if (payload is not null) await tls.WriteAsync(payload, ct);
    }
}

internal static class RoleEvidenceProtocol
{
    internal static readonly SslApplicationProtocol Protocol = new("kermaria-ha-role-evidence/1");
    internal static readonly byte[] Marker = "KHAPRF1!"u8.ToArray();
    internal static readonly byte[] MutationMarker = "KHAMUT1!"u8.ToArray();
}

public sealed class RemoteObservationClient
{
    private readonly RemoteTransportClient transport;
    public RemoteObservationClient(IPEndPoint endpoint, string serverName, string serverSha256, X509Certificate2 clientIdentity, TimeSpan timeout)
        : this(endpoint, serverName, serverSha256, clientIdentity, timeout, null) { }
    internal RemoteObservationClient(IPEndPoint endpoint, string serverName, string serverSha256, X509Certificate2 clientIdentity, TimeSpan timeout, X509ChainPolicy? testPolicy)
        => transport = new(endpoint, serverName, serverSha256, clientIdentity, timeout, testPolicy, ObservationSecurity.Protocol, ObservationSecurity.Marker, false);
    public Task<byte[]?> QueryAsync(CancellationToken cancellationToken) => transport.QueryAsync(null, cancellationToken);
}

public sealed class RemoteObservationPublisher
{
    private readonly RemoteTransportPublisher transport;
    public RemoteObservationPublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, IReadOnlyList<string> allowedClientSha256, int maxConcurrentClients, TimeSpan timeout, Func<CancellationToken, Task<byte[]?>> observe)
        : this(listenAddress, serverIdentity, allowedClientSha256, maxConcurrentClients, timeout, observe, null) { }
    internal RemoteObservationPublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, IReadOnlyList<string> allowedClientSha256, int maxConcurrentClients, TimeSpan timeout, Func<CancellationToken, Task<byte[]?>> observe, X509ChainPolicy? testPolicy)
    {
        ArgumentNullException.ThrowIfNull(observe);
        transport = new(listenAddress, serverIdentity, allowedClientSha256, maxConcurrentClients, timeout, (_, ct) => observe(ct), testPolicy, ObservationSecurity.Protocol, ObservationSecurity.Marker, false);
    }
    public Task RunAsync(Action<IPEndPoint> onListening, CancellationToken cancellationToken) => transport.RunAsync(onListening, cancellationToken);
}

public sealed class RemoteRoleEvidenceClient
{
    private readonly RemoteTransportClient transport;
    public RemoteRoleEvidenceClient(IPEndPoint endpoint, string serverName, string serverSha256, X509Certificate2 clientIdentity, TimeSpan timeout)
        : this(endpoint, serverName, serverSha256, clientIdentity, timeout, null) { }
    internal RemoteRoleEvidenceClient(IPEndPoint endpoint, string serverName, string serverSha256, X509Certificate2 clientIdentity, TimeSpan timeout, X509ChainPolicy? testPolicy)
        => transport = new(endpoint, serverName, serverSha256, clientIdentity, timeout, testPolicy, RoleEvidenceProtocol.Protocol, RoleEvidenceProtocol.Marker, true);
    public Task<byte[]?> QueryAsync(byte[] challenge, CancellationToken cancellationToken) => transport.QueryAsync(challenge, cancellationToken);
    public Task<byte[]?> QueryAsync(byte[] challenge, int maxReplyBytes, CancellationToken cancellationToken) => transport.QueryAsync(challenge, cancellationToken, maxReplyBytes);
    public Task<byte[]?> QueryConfigurationMutationAsync(byte[] request, CancellationToken cancellationToken) =>
        transport.QueryAsync(request, cancellationToken, ObservationSecurity.MaxReplyBytes, RoleEvidenceProtocol.MutationMarker, ObservationSecurity.MaxMutationRequestBytes);
}

public sealed class RemoteRoleEvidencePublisher
{
    private readonly RemoteTransportPublisher transport;
    public RemoteRoleEvidencePublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, string allowedPeerSha256, int maxConcurrentClients, TimeSpan timeout, Func<byte[], CancellationToken, Task<byte[]?>> produce)
        : this(listenAddress, serverIdentity, allowedPeerSha256, maxConcurrentClients, timeout, produce, null) { }
    internal RemoteRoleEvidencePublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, string allowedPeerSha256, int maxConcurrentClients, TimeSpan timeout, Func<byte[], CancellationToken, Task<byte[]?>> produce, X509ChainPolicy? testPolicy)
        : this(listenAddress, serverIdentity, allowedPeerSha256, maxConcurrentClients, timeout, produce, ObservationSecurity.DefaultFrameBytes, testPolicy) { }
    /// <summary>
    /// Creates a publisher with a bounded reply size. For limits above 4 KiB, concurrency is
    /// capped to bound buffers retained by concurrent requests and writes. Evidence requests remain
    /// limited to 4 KiB; opt-in configuration mutation requests are limited to 2 MiB.
    /// </summary>
    public RemoteRoleEvidencePublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, string allowedPeerSha256, int maxConcurrentClients, TimeSpan timeout, Func<byte[], CancellationToken, Task<byte[]?>> produce, int maxReplyBytes)
        : this(listenAddress, serverIdentity, allowedPeerSha256, maxConcurrentClients, timeout, produce, maxReplyBytes, null, null) { }
    public RemoteRoleEvidencePublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, string allowedPeerSha256, int maxConcurrentClients, TimeSpan timeout, Func<byte[], CancellationToken, Task<byte[]?>> produce, int maxReplyBytes, Func<byte[], CancellationToken, Task<byte[]?>>? configurationMutation)
        : this(listenAddress, serverIdentity, allowedPeerSha256, maxConcurrentClients, timeout, produce, maxReplyBytes, null, configurationMutation) { }
    internal RemoteRoleEvidencePublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, string allowedPeerSha256, int maxConcurrentClients, TimeSpan timeout, Func<byte[], CancellationToken, Task<byte[]?>> produce, int maxReplyBytes, X509ChainPolicy? testPolicy)
        : this(listenAddress, serverIdentity, allowedPeerSha256, maxConcurrentClients, timeout, produce, maxReplyBytes, testPolicy, null) { }
    internal RemoteRoleEvidencePublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, string allowedPeerSha256, int maxConcurrentClients, TimeSpan timeout, Func<byte[], CancellationToken, Task<byte[]?>> produce, int maxReplyBytes, X509ChainPolicy? testPolicy, Func<byte[], CancellationToken, Task<byte[]?>>? configurationMutation)
    {
        ArgumentNullException.ThrowIfNull(produce);
        transport = new(listenAddress, serverIdentity, [allowedPeerSha256], maxConcurrentClients, timeout, (challenge, ct) => produce(challenge!, ct), testPolicy, RoleEvidenceProtocol.Protocol, RoleEvidenceProtocol.Marker, true, maxReplyBytes, configurationMutation);
    }
    public Task RunAsync(Action<IPEndPoint> onListening, CancellationToken cancellationToken) => transport.RunAsync(onListening, cancellationToken);
}
