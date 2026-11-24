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

public sealed class RemoteObservationClient
{
    private readonly IPEndPoint endpoint;
    private readonly string name;
    private readonly byte[] pin;
    private readonly X509Certificate2 identity;
    private readonly TimeSpan timeout;
    private readonly X509ChainPolicy? testPolicy;

    public RemoteObservationClient(IPEndPoint endpoint, string serverName, string serverSha256, X509Certificate2 clientIdentity, TimeSpan timeout)
        : this(endpoint, serverName, serverSha256, clientIdentity, timeout, null) { }

    internal RemoteObservationClient(IPEndPoint endpoint, string serverName, string serverSha256, X509Certificate2 clientIdentity, TimeSpan timeout, X509ChainPolicy? testPolicy)
    {
        ObservationSecurity.Explicit(endpoint);
        if (endpoint.Port == 0) throw new ArgumentException("A destination port is required.", nameof(endpoint));
        if (string.IsNullOrWhiteSpace(serverName) || Uri.CheckHostName(serverName) != UriHostNameType.Dns)
            throw new ArgumentException("A DNS name is required.", nameof(serverName));
        ObservationSecurity.Identity(clientIdentity, ObservationSecurity.ClientUsage);
        ObservationSecurity.ValidateTimeout(timeout);
        this.endpoint = new(endpoint.Address, endpoint.Port); name = serverName; pin = ObservationSecurity.Pin(serverSha256);
        identity = clientIdentity; this.timeout = timeout; this.testPolicy = testPolicy;
    }

    public async Task<byte[]?> QueryAsync(CancellationToken cancellationToken)
    {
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
            AllowTlsResume = false, AllowRenegotiation = false, ApplicationProtocols = [ObservationSecurity.Protocol],
            CertificateRevocationCheckMode = X509RevocationMode.Online,
            CertificateChainPolicy = testPolicy
        };
        await tls.AuthenticateAsClientAsync(options, ct);
        if (tls.NegotiatedApplicationProtocol != ObservationSecurity.Protocol) throw new AuthenticationException("Observation ALPN required.");
        await tls.WriteAsync(ObservationSecurity.Marker, ct);
        byte[] header = new byte[4];
        await tls.ReadExactlyAsync(header, ct);
        uint length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length > 4096) throw new InvalidDataException("Observation is too large.");
        if (length == 0) return null;
        byte[] result = new byte[length];
        await tls.ReadExactlyAsync(result, ct);
        return result;
    }
}

public sealed class RemoteObservationPublisher
{
    private readonly IPEndPoint endpoint;
    private readonly X509Certificate2 identity;
    private readonly byte[][] pins;
    private readonly int maxClients;
    private readonly TimeSpan timeout;
    private readonly Func<CancellationToken, Task<byte[]?>> observe;
    private readonly X509ChainPolicy? testPolicy;

    public RemoteObservationPublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, IReadOnlyList<string> allowedClientSha256, int maxConcurrentClients, TimeSpan timeout, Func<CancellationToken, Task<byte[]?>> observe)
        : this(listenAddress, serverIdentity, allowedClientSha256, maxConcurrentClients, timeout, observe, null) { }

    internal RemoteObservationPublisher(IPEndPoint listenAddress, X509Certificate2 serverIdentity, IReadOnlyList<string> allowedClientSha256, int maxConcurrentClients, TimeSpan timeout, Func<CancellationToken, Task<byte[]?>> observe, X509ChainPolicy? testPolicy)
    {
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
        pins = allowedClientSha256.Select(ObservationSecurity.Pin).ToArray(); maxClients = maxConcurrentClients;
        this.timeout = timeout; this.observe = observe; this.testPolicy = testPolicy;
    }

    public async Task RunAsync(Action<IPEndPoint> onListening, CancellationToken cancellationToken)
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
                    AllowTlsResume = false, AllowRenegotiation = false, ApplicationProtocols = [ObservationSecurity.Protocol],
                    CertificateRevocationCheckMode = X509RevocationMode.Online, CertificateChainPolicy = testPolicy
                }, ct);
                if (tls.NegotiatedApplicationProtocol != ObservationSecurity.Protocol) throw new AuthenticationException("Observation ALPN required.");
                byte[] marker = new byte[8];
                await tls.ReadExactlyAsync(marker, ct);
                if (!marker.AsSpan().SequenceEqual(ObservationSecurity.Marker)) throw new InvalidDataException("Invalid observation request.");
                // A callback that ignores cancellation retains its slot until it actually finishes.
                Task<byte[]?> pending = observe(ct);
                byte[]? payload;
                try { payload = await pending.WaitAsync(ct); }
                catch (OperationCanceledException) when (!pending.IsCompleted)
                {
                    _ = pending.ContinueWith(t => { _ = t.Exception; slots.Release(); }, CancellationToken.None,
                        TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                    slots = null!;
                    throw;
                }
                if (payload is { Length: 0 or > 4096 }) throw new InvalidDataException("Invalid observation length.");
                byte[] header = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(header, (uint)(payload?.Length ?? 0));
                await tls.WriteAsync(header, ct);
                if (payload is not null) await tls.WriteAsync(payload, ct);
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
