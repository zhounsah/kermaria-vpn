using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.TcpIngress;

// Synthetic, per-run lab identities. This is not a product PKI or release qualification.
internal sealed class LabPki : IDisposable, IAsyncDisposable
{
    private const int MaxBundle = 64 * 1024;
    private const string ServerEku = "1.3.6.1.5.5.7.3.1";
    private const string ClientEku = "1.3.6.1.5.5.7.3.2";
    private static readonly TimeSpan TransportTimeout = TimeSpan.FromSeconds(10);
    private readonly string root, node, peerNode;
    private readonly Guid runId;
    private readonly X509Certificate2 ca, server, client;
    private readonly byte[] localCrl;
    private readonly CancellationTokenSource stop = new();
    private readonly SemaphoreSlim peerGate = new(1, 1);
    private X509Certificate2? peerCa;
    private Bundle? peer;
    private TcpListener? listener;
    private Task? service;
    private bool disposed;

    private sealed record Bundle(Guid RunId, string Node, string CaDer, string CrlDer,
        string ServerDer, string ServerPin, string ClientDer, string ClientPin);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 4
    };

    internal LabPki(string root, string node, Guid runId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        if (node is not ("a" or "b")) throw new ArgumentException("Node must be a or b.", nameof(node));
        if (runId == Guid.Empty) throw new ArgumentException("A nonempty run ID is required.", nameof(runId));
        this.root = Path.GetFullPath(root);
        this.node = node;
        peerNode = node == "a" ? "b" : "a";
        this.runId = runId;
        Directory.CreateDirectory(this.root);
        var now = DateTimeOffset.UtcNow;
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN=Lab CA {runId:N}-{node}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        ca = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(2));
        try
        {
            server = Issue(ca, node, true, now, CrlUrl(node));
            try { client = Issue(ca, node, false, now, CrlUrl(node)); }
            catch { server.Dispose(); throw; }
            try
            {
                localCrl = new CertificateRevocationListBuilder().Build(ca, 1, now.AddDays(1),
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, now.AddMinutes(-1));
                var bundle = new Bundle(runId, node, Encode(ca), Convert.ToBase64String(localCrl),
                    Encode(server), Pin(server), Encode(client), Pin(client));
                string published = Path.Combine(this.root, "local-public.json");
                string pending = published + ".pending";
                try
                {
                    File.WriteAllText(pending, JsonSerializer.Serialize(bundle, JsonOptions));
                    File.Move(pending, published);
                }
                finally
                {
                    File.Delete(pending);
                }
            }
            catch { client.Dispose(); server.Dispose(); throw; }
        }
        catch { ca.Dispose(); throw; }
    }

    internal async Task WaitForPeerAsync(CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct, stop.Token);
        deadline.CancelAfter(TimeSpan.FromMinutes(2));
        await peerGate.WaitAsync(deadline.Token).ConfigureAwait(false);
        try
        {
            if (peer is not null) return;
            var path = Path.Combine(root, "peer-public.json");
            while (!File.Exists(path)) await Task.Delay(200, deadline.Token).ConfigureAwait(false);
            byte[] data;
            await using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, true))
            {
                if (file.Length is <= 0 or > MaxBundle) throw new InvalidDataException("Invalid peer bundle size.");
                data = new byte[checked((int)file.Length)];
                await file.ReadExactlyAsync(data, deadline.Token).ConfigureAwait(false);
                if (file.ReadByte() != -1) throw new InvalidDataException("Peer bundle grew while reading.");
            }
            Bundle b;
            try
            {
                using var document = JsonDocument.Parse(data, new JsonDocumentOptions { MaxDepth = 4 });
                if (document.RootElement.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Peer bundle must be an object.");
                var names = document.RootElement.EnumerateObject().Select(p => p.Name).ToArray();
                if (names.Length != 8 || names.Distinct(StringComparer.Ordinal).Count() != names.Length)
                    throw new InvalidDataException("Peer bundle fields are missing or duplicated.");
                b = JsonSerializer.Deserialize<Bundle>(data, JsonOptions) ?? throw new InvalidDataException("Empty peer bundle.");
            }
            catch (JsonException e) { throw new InvalidDataException("Malformed peer bundle.", e); }
            if (b.RunId != runId || b.Node != peerNode) throw new InvalidDataException("Peer run or node mismatch.");
            using var candidateCa = Load(b.CaDer);
            using var peerServer = Load(b.ServerDer);
            using var peerClient = Load(b.ClientDer);
            var crl = Decode(b.CrlDer, 16384);
            if (candidateCa.HasPrivateKey || SameKey(candidateCa, ca) ||
                !candidateCa.Extensions.OfType<X509BasicConstraintsExtension>().Any(x => x.CertificateAuthority) ||
                candidateCa.Subject != candidateCa.Issuer)
                throw new InvalidDataException("Invalid or non-distinct peer CA.");
            if (Pin(peerServer) != b.ServerPin || Pin(peerClient) != b.ClientPin ||
                SameKey(peerServer, peerClient) || SameKey(peerServer, candidateCa) || SameKey(peerClient, candidateCa))
                throw new InvalidDataException("Peer leaf pins or identities are invalid.");
            CheckLeaf(peerServer, peerNode, ServerEku);
            CheckLeaf(peerClient, peerNode, ClientEku);
            CheckCrl(crl, candidateCa);
            var candidateListener = new TcpListener(IPAddress.Loopback, 49476);
            candidateListener.Start(16);
            listener = candidateListener;
            service = ServeAsync(candidateListener, CrlPath(node), localCrl, CrlPath(peerNode), crl, stop.Token);
            try
            {
                ValidateChain(peerServer, candidateCa, true);
                ValidateChain(peerClient, candidateCa, false);
                peerCa = X509CertificateLoader.LoadCertificate(candidateCa.RawData);
                peer = b;
            }
            catch
            {
                candidateListener.Stop();
                try { await service.ConfigureAwait(false); } catch (SocketException) { }
                listener = null; service = null;
                throw;
            }
        }
        finally { peerGate.Release(); }
    }

    internal RemoteRoleEvidenceClient Client(IPEndPoint endpoint)
    {
        var (b, authority) = Peer();
        return Construct<RemoteRoleEvidenceClient>([typeof(IPEndPoint), typeof(string), typeof(string), typeof(X509Certificate2), typeof(TimeSpan), typeof(X509ChainPolicy)],
            [endpoint, $"node-{peerNode}.example.test", b.ServerPin, client, TransportTimeout, Trust(authority, true)]);
    }

    internal RemoteRoleEvidencePublisher Publisher(IPEndPoint endpoint, Func<byte[], CancellationToken, Task<byte[]?>> produce)
    {
        ArgumentNullException.ThrowIfNull(produce);
        var (b, authority) = Peer();
        return Construct<RemoteRoleEvidencePublisher>([typeof(IPEndPoint), typeof(X509Certificate2), typeof(string), typeof(int), typeof(TimeSpan), typeof(Func<byte[], CancellationToken, Task<byte[]?>>), typeof(X509ChainPolicy)],
            [endpoint, server, b.ClientPin, 4, TransportTimeout, produce, Trust(authority, false)]);
    }

    internal static async Task SelfTestAsync(string root)
    {
        if (!OperatingSystem.IsWindows() || Directory.Exists(root) || File.Exists(root))
            throw new InvalidOperationException("A new local Windows fixture directory is required.");
        Guid run = Guid.NewGuid();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using var a = new LabPki(Path.Combine(root, "a"), "a", run);
        await using var b = new LabPki(Path.Combine(root, "b"), "b", run);
        File.Copy(Path.Combine(root, "b", "local-public.json"), Path.Combine(root, "a", "peer-public.json"));
        // A's local HTTP fixture serves both unique CRL paths on this single machine.
        await a.WaitForPeerAsync(deadline.Token);
        Func<byte[], CancellationToken, Task<byte[]?>> reply = (frame, _) =>
            Task.FromResult<byte[]?>(frame is [0x80] ? [0x41] : null);
        var publisher = Construct<RemoteRoleEvidencePublisher>(
            [typeof(IPEndPoint), typeof(X509Certificate2), typeof(string), typeof(int), typeof(TimeSpan),
                typeof(Func<byte[], CancellationToken, Task<byte[]?>>), typeof(X509ChainPolicy)],
            [new IPEndPoint(IPAddress.Loopback, 0), b.server, Pin(a.client), 2, TransportTimeout, reply, Trust(a.ca, false)]);
        var ready = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var task = publisher.RunAsync(endpoint => ready.SetResult(endpoint), deadline.Token);
        try
        {
            var peer = a.Client(await ready.Task.WaitAsync(deadline.Token));
            if (await peer.QueryAsync([0x80], deadline.Token) is not [0x41])
                throw new InvalidOperationException("Unexpected result from the fixture peer.");
            Console.WriteLine("PASS Windows mTLS with distinct per-node CAs, online CRLs and the actual role transport.");
        }
        finally { deadline.Cancel(); await task; }
    }

    private (Bundle, X509Certificate2) Peer()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        return (peer ?? throw new InvalidOperationException("Wait for the peer first."), peerCa!);
    }

    private static T Construct<T>(Type[] types, object[] args) => (T)(typeof(T).GetConstructor(
        BindingFlags.Instance | BindingFlags.NonPublic, null, types, null)
        ?? throw new MissingMethodException(typeof(T).FullName, ".ctor")).Invoke(args);

    private static X509ChainPolicy Trust(X509Certificate2 authority, bool serverRole)
    {
        var p = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online, RevocationFlag = X509RevocationFlag.ExcludeRoot,
            VerificationFlags = X509VerificationFlags.NoFlag, UrlRetrievalTimeout = TimeSpan.FromSeconds(2),
            DisableCertificateDownloads = true };
        p.CustomTrustStore.Add(authority);
        p.ApplicationPolicy.Add(new Oid(serverRole ? ServerEku : ClientEku));
        return p;
    }

    private static void ValidateChain(X509Certificate2 leaf, X509Certificate2 authority, bool serverRole)
    {
        using var chain = new X509Chain { ChainPolicy = Trust(authority, serverRole) };
        if (!chain.Build(leaf)) throw new InvalidDataException("Peer certificate chain or online revocation check failed: " +
            string.Join(", ", chain.ChainStatus.Select(x => x.Status.ToString())));
    }

    private X509Certificate2 Issue(X509Certificate2 issuer, string name, bool serverRole, DateTimeOffset now, string crlUrl)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest($"CN=node-{name}.example.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(serverRole ? ServerEku : ClientEku) }, true));
        var san = new SubjectAlternativeNameBuilder(); san.AddDnsName($"node-{name}.example.test");
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([crlUrl]));
        using var leaf = req.Create(issuer, now.AddMinutes(-1), now.AddDays(1), RandomNumberGenerator.GetBytes(16));
        if (!OperatingSystem.IsWindows()) return leaf.CopyWithPrivateKey(key);
        // Give Schannel a Windows-backed key for the lifetime of the returned certificate.
        using var keyed = leaf.CopyWithPrivateKey(key);
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        byte[] pfx = keyed.Export(X509ContentType.Pkcs12, password);
        try { return X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.UserKeySet); }
        finally { CryptographicOperations.ZeroMemory(pfx); }
    }

    private void CheckLeaf(X509Certificate2 leaf, string name, string eku)
    {
        var usages = leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToArray();
        var san = leaf.Extensions.OfType<X509SubjectAlternativeNameExtension>().ToArray();
        var dist = leaf.Extensions.Cast<X509Extension>().Where(x => x.Oid?.Value == "2.5.29.31").ToArray();
        byte[] expected = CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([CrlUrl(name)]).RawData;
        if (leaf.HasPrivateKey || usages.Length != 1 || usages[0].EnhancedKeyUsages.Count != 1 ||
            usages[0].EnhancedKeyUsages[0].Value != eku || san.Length != 1 ||
            !san[0].EnumerateDnsNames().SequenceEqual([$"node-{name}.example.test"]) ||
            dist.Length != 1 || !dist[0].RawData.AsSpan().SequenceEqual(expected))
            throw new InvalidDataException("Peer leaf role, name or CRL endpoint is invalid.");
    }

    private static void CheckCrl(byte[] crl, X509Certificate2 authority)
    {
        try
        {
            var reader = new AsnReader(crl, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            var signed = sequence.ReadEncodedValue();
            var algorithm = sequence.ReadSequence();
            if (algorithm.ReadObjectIdentifier() != "1.2.840.113549.1.1.11") throw new InvalidDataException("Unexpected CRL signature algorithm.");
            if (algorithm.HasData) algorithm.ReadNull();
            algorithm.ThrowIfNotEmpty();
            byte[] signature = sequence.ReadBitString(out int unused);
            sequence.ThrowIfNotEmpty(); reader.ThrowIfNotEmpty();
            using var rsa = authority.GetRSAPublicKey() ?? throw new InvalidDataException("Peer CA must use RSA.");
            if (unused != 0 || !rsa.VerifyData(signed.Span, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                throw new InvalidDataException("Invalid CRL signature.");
        }
        catch (AsnContentException e) { throw new InvalidDataException("Malformed CRL.", e); }
    }

    private static byte[] Decode(string text, int limit)
    {
        if (string.IsNullOrEmpty(text) || text.Length > limit * 2) throw new InvalidDataException("Invalid public data size.");
        try { var b = Convert.FromBase64String(text); if (b.Length is 0 || b.Length > limit) throw new InvalidDataException("Invalid public data size."); return b; }
        catch (FormatException e) { throw new InvalidDataException("Invalid public data encoding.", e); }
    }
    private static X509Certificate2 Load(string text) => X509CertificateLoader.LoadCertificate(Decode(text, 16384));
    private static string Encode(X509Certificate2 cert) => Convert.ToBase64String(cert.RawData);
    private static string Pin(X509Certificate2 cert) => Convert.ToHexString(SHA256.HashData(cert.RawData));
    private static bool SameKey(X509Certificate2 first, X509Certificate2 second) =>
        first.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(second.PublicKey.ExportSubjectPublicKeyInfo());
    private string CrlPath(string name) => $"/{runId:N}-ca-{name}.crl";
    // CryptoAPI may resolve "localhost" to IPv6 while the service listens on IPv4 loopback.
    private string CrlUrl(string name) => $"http://127.0.0.1:49476{CrlPath(name)}";

    private static async Task ServeAsync(TcpListener listener, string ownPath, byte[] ownCrl, string peerPath, byte[] peerCrl, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient connection;
            try { connection = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (SocketException) when (ct.IsCancellationRequested) { break; }
            using (connection)
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeout.CancelAfter(TimeSpan.FromSeconds(3));
                try
                {
                    using var stream = connection.GetStream();
                    byte[] input = new byte[4096]; int count = 0;
                    while (count < input.Length && !Encoding.ASCII.GetString(input, 0, count).Contains("\r\n\r\n", StringComparison.Ordinal))
                    { int n = await stream.ReadAsync(input.AsMemory(count, input.Length - count), timeout.Token).ConfigureAwait(false); if (n == 0) break; count += n; }
                    var first = Encoding.ASCII.GetString(input, 0, count).Split("\r\n", 2)[0];
                    byte[]? body = first == $"GET {ownPath} HTTP/1.1" || first == $"GET {ownPath} HTTP/1.0" ? ownCrl :
                        first == $"GET {peerPath} HTTP/1.1" || first == $"GET {peerPath} HTTP/1.0" ? peerCrl : null;
                    byte[] header = Encoding.ASCII.GetBytes(body is null ? "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" :
                        $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(header, timeout.Token).ConfigureAwait(false);
                    if (body is not null) await stream.WriteAsync(body, timeout.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is IOException or SocketException or OperationCanceledException) { }
            }
        }
    }

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();
    public async ValueTask DisposeAsync()
    {
        if (disposed) return;
        disposed = true; stop.Cancel(); listener?.Stop();
        if (service is not null) try { await service.ConfigureAwait(false); } catch (SocketException) { }
        peerCa?.Dispose(); client.Dispose(); server.Dispose(); ca.Dispose();
        stop.Dispose();
    }
}
