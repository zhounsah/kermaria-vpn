using System.Buffers.Binary;
using System.Linq.Expressions;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

internal static class RadSecClientTests
{
    private static readonly SslApplicationProtocol Protocol = new("radius/1.1");
    private enum TestReply { Accept, Reject, Challenge, WrongToken, BadAttribute }

    internal static async Task RunAsync(string? brokerScratch = null)
    {
        using var server = Certificate("localhost", "1.3.6.1.5.5.7.3.1", dns: "localhost");
        using var client = Certificate("fixture-client", "1.3.6.1.5.5.7.3.2");
        using var unrelated = Certificate("fixture-unrelated", "1.3.6.1.5.5.7.3.1");
        string password = "É" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        await VerifyProbe(server, client);
        await Exchange(server, client, server, password, TestReply.Accept, expected: "Accepted");
        await Exchange(server, client, server, password, TestReply.Reject, expected: "Rejected");
        await Exchange(server, client, server, password, TestReply.Challenge, expected: "ChallengeRequired");
        await Exchange(server, client, server, password, TestReply.WrongToken, expected: null);
        await Exchange(server, client, server, password, TestReply.BadAttribute, expected: null);
        await Exchange(server, client, server, password, TestReply.Accept, expected: null, negotiate: false);
        await Exchange(server, client, unrelated, password, TestReply.Accept, expected: null);
        await Exchange(server, client, server, password, TestReply.Accept, expected: null, host: "127.0.0.1");
        await Exchange(server, client, server, password, TestReply.Accept, expected: null, requireClient: false);
        Console.WriteLine("PASS loopback TLS 1.3 RadSec transport, credential framing, accepted/rejected/challenge replies, and fail-closed negotiation");
        if (brokerScratch is not null)
        {
            await VerifyBroker(server, client, brokerScratch, password, removeBeforeReply: false);
            await VerifyBroker(server, client, brokerScratch, password, removeBeforeReply: true);
            Console.WriteLine("PASS real RadSec broker exchange, configured hub identity, provider revision revocation and removal during authentication");
        }
    }

    private static X509Certificate2 Certificate(string name, string eku, string? dns = null)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        // The isolated fixture trusts each peer's own certificate. Production uses the machine trust store.
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(eku) }, true));
        if (dns is not null)
        {
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName(dns);
            request.CertificateExtensions.Add(names.Build());
        }
        using var withKey = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        if (!OperatingSystem.IsWindows()) return new X509Certificate2(withKey);
        byte[] package = withKey.Export(X509ContentType.Pkcs12);
        // Schannel needs a key container for the handshake. UserKeySet without
        // PersistKeySet keeps it temporary and tied to this imported certificate.
        try { return X509CertificateLoader.LoadPkcs12(package, null, X509KeyStorageFlags.UserKeySet); }
        finally { CryptographicOperations.ZeroMemory(package); }
    }

    private static SslServerAuthenticationOptions ServerOptions(X509Certificate2 server, X509Certificate2 client,
        bool negotiate = true, bool requireClient = true)
    {
        var chain = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.Online, RevocationFlag = X509RevocationFlag.ExcludeRoot };
        chain.CustomTrustStore.Add(client);
        chain.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
        return new SslServerAuthenticationOptions
        {
            ServerCertificate = server, EnabledSslProtocols = SslProtocols.Tls13,
            ApplicationProtocols = negotiate ? [Protocol] : null, ClientCertificateRequired = requireClient,
            CertificateChainPolicy = chain, AllowTlsResume = false
        };
    }

    private static object Client(string host, int port, X509Certificate2 identity, X509Certificate2 trust)
    {
        var assembly = typeof(CommercialControl).Assembly;
        var endpoint = Activator.CreateInstance(assembly.GetType("RadSecEndpoint", throwOnError: true)!,
            host, port, "fixture-hub")!;
        return Activator.CreateInstance(assembly.GetType("CommercialRadSecClient", throwOnError: true)!, endpoint, identity, trust)!;
    }

    private static Task Invoke(object instance, string method, params object[] args) =>
        (Task)instance.GetType().GetMethod(method, BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(instance, args)!;

    private static void RequireScopedProvider(RadiusHubProvider actual, RadiusHubProvider expected)
    {
        if (actual != expected) throw new InvalidOperationException("The broker selected the wrong hub provider");
    }

    private static async Task VerifyProbe(X509Certificate2 server, X509Certificate2 client)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var actual = Client("localhost", ((IPEndPoint)listener.LocalEndpoint).Port, client, server);
        var probe = Invoke(actual, "VerifyTransportAsync", deadline.Token);
        using var accepted = await listener.AcceptTcpClientAsync(deadline.Token);
        using var tls = new SslStream(accepted.GetStream());
        await tls.AuthenticateAsServerAsync(ServerOptions(server, client), deadline.Token);
        await probe;
        if (!tls.IsMutuallyAuthenticated || tls.NegotiatedApplicationProtocol != Protocol ||
            await tls.ReadAsync(new byte[1], deadline.Token) != 0)
            throw new InvalidOperationException("The RADIUS probe did not prove the configured transport independently of credentials");
    }

    private static async Task Exchange(X509Certificate2 server, X509Certificate2 client, X509Certificate2 trust,
        string password, TestReply reply, string? expected, bool negotiate = true, string host = "localhost", bool requireClient = true,
        Func<int, CancellationToken, Task<string?>>? broker = null, Action? beforeReply = null)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        const string username = "fixture-account";
        bool expectsRequest = negotiate && requireClient && host == "localhost" && ReferenceEquals(trust, server);
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var peer = Respond();
        try
        {
            string? outcome;
            try
            {
                if (broker is null)
                {
                    var authentication = Invoke(Client(host, port, client, trust), "AuthenticateAsync", username, password, deadline.Token);
                    await authentication;
                    outcome = authentication.GetType().GetProperty("Result")!.GetValue(authentication)?.ToString();
                }
                else outcome = await broker(port, deadline.Token);
            }
            catch (Exception error) when (expected is null && error is AuthenticationException or InvalidDataException or IOException)
            {
                await peer;
                return;
            }
            if (expected is null || outcome != expected)
                throw new InvalidOperationException("Unexpected RADIUS client outcome");
            await peer;
        }
        finally { deadline.Cancel(); }

        async Task Respond()
        {
            using var accepted = await listener.AcceptTcpClientAsync(deadline.Token);
            using var tls = new SslStream(accepted.GetStream());
            try { await tls.AuthenticateAsServerAsync(ServerOptions(server, client, negotiate, requireClient), deadline.Token); }
            catch (Exception error) when (!expectsRequest && error is AuthenticationException or IOException) { return; }
            if (!expectsRequest)
            {
                try
                {
                    if (await tls.ReadAsync(new byte[1], deadline.Token) != 0)
                        throw new InvalidOperationException("A request reached a channel without the expected trust, mutual TLS and profile");
                }
                catch (IOException) { }
                return;
            }
            byte[] header = new byte[20];
            await tls.ReadExactlyAsync(header, deadline.Token);
            int length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(2, 2));
            if (header[0] != 1 || header[1] != 0 || header.AsSpan(8).ContainsAnyExcept((byte)0) ||
                length is < 26 or > 4096 || !tls.IsMutuallyAuthenticated || tls.NegotiatedApplicationProtocol != Protocol)
                throw new InvalidOperationException("Invalid RADIUS/1.1 request header");
            byte[] body = new byte[length - header.Length];
            try
            {
                await tls.ReadExactlyAsync(body, deadline.Token);
                int offset = 0;
                Match(1, username);
                Match(2, password);
                Match(32, "fixture-hub");
                if (offset != body.Length) throw new InvalidOperationException("Unexpected RADIUS request attribute");
                void Match(byte attribute, string value)
                {
                    int count = Encoding.UTF8.GetByteCount(value);
                    if (body.Length - offset < count + 2 || body[offset] != attribute || body[offset + 1] != count + 2)
                        throw new InvalidOperationException("Unexpected RADIUS attribute framing");
                    byte[] expectedBytes = Encoding.UTF8.GetBytes(value);
                    try
                    {
                        if (!body.AsSpan(offset + 2, count).SequenceEqual(expectedBytes))
                            throw new InvalidOperationException("Unexpected RADIUS attribute contents");
                    }
                    finally { CryptographicOperations.ZeroMemory(expectedBytes); }
                    offset += count + 2;
                }
            }
            finally { CryptographicOperations.ZeroMemory(body); }

            beforeReply?.Invoke();
            byte[] response = new byte[reply == TestReply.BadAttribute ? 22 : 20];
            response[0] = reply switch { TestReply.Reject => (byte)3, TestReply.Challenge => (byte)11, _ => (byte)2 };
            BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2, 2), (ushort)response.Length);
            header.AsSpan(4, 4).CopyTo(response.AsSpan(4, 4));
            if (reply == TestReply.WrongToken) response[4] ^= 1;
            if (reply == TestReply.BadAttribute) { response[20] = 1; response[21] = 9; }
            // A TLS read need not correspond to a single record or application write.
            await tls.WriteAsync(response.AsMemory(0, 6), deadline.Token);
            await tls.WriteAsync(response.AsMemory(6), deadline.Token);
        }
    }

    private static async Task VerifyBroker(X509Certificate2 server, X509Certificate2 client, string scratch,
        string password, bool removeBeforeReply)
    {
        string organization = "org-" + Guid.NewGuid().ToString("N");
        const string hub = "fixture-hub", user = "fixture-alias", remote = "fixture-account";
        string root = Path.Combine(scratch, "kvp-radsec-broker-" + Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(root);
        try
        {
            var product = new ConfigurationStore(root);
            var configuration = product.Commit(ProductConfiguration.Empty with
            {
                Organizations = [new(organization, "RADIUS fixture")], Hubs = [new(hub, organization), new("other-hub", organization)]
            }, 0, "fixture", "Create RADIUS fixture hubs");
            var accounts = new LocalHubAccounts(root);
            var providers = new RadiusHubSettingsStore(root);
            string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            using (var credential = DirectoryAuthenticationStore.PrivateFile(Path.Combine(root, "engine-authentication.token")))
                credential.Write(Encoding.ASCII.GetBytes(token));
            var check = typeof(CommercialDirectoryAuthenticationApi).GetMethod("VerifyPipeRequestCore", BindingFlags.Static | BindingFlags.NonPublic)!;
            void Remove() => providers.Commit(product, organization, hub, 1, null, "fixture", "Remove the fixture provider");
            await Exchange(server, client, server, password, TestReply.Accept,
                expected: removeBeforeReply ? "Rejected" : "Accepted",
                broker: Authenticate, beforeReply: removeBeforeReply ? Remove : null);

            async Task<string?> Authenticate(int port, CancellationToken stop)
            {
                var provider = new RadiusHubProvider("localhost", port, hub,
                    client.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant());
                providers.Commit(product, organization, hub, 0, provider, "fixture", "Save fixture RADIUS provider");
                var saved = accounts.Commit(organization, hub,
                    new([], [new(user, true, [], ["l2"], [], AuthenticationType: "radius",
                        RadiusUsername: JsonSerializer.SerializeToElement(remote))]),
                    0, product, "fixture", "Authorize one scoped account");
                var subject = saved.Accounts.Single().SubjectId;
                if (accounts.Verify(organization, hub, user, password, "l2") is not null ||
                    accounts.PrepareRadiusAuthentication(organization, "other-hub", user, "l2") is not null ||
                    accounts.PrepareRadiusAuthentication(organization, hub, user, "l3") is not null)
                    throw new InvalidOperationException("RADIUS account fell through to local password or escaped its scoped rights");
                var actual = Client("localhost", port, client, server);
                var authenticate = actual.GetType().GetMethod("AuthenticateAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
                var providerParameter = Expression.Parameter(typeof(RadiusHubProvider));
                var username = Expression.Parameter(typeof(string));
                var secret = Expression.Parameter(typeof(string));
                var requireScope = typeof(RadSecClientTests).GetMethod(nameof(RequireScopedProvider), BindingFlags.Static | BindingFlags.NonPublic)!;
                var adapter = Expression.Lambda(check.GetParameters()[4].ParameterType,
                    Expression.Block(Expression.Call(requireScope, providerParameter, Expression.Constant(provider)),
                        Expression.Call(Expression.Constant(actual), authenticate, username, secret, Expression.Constant(stop))),
                    providerParameter, username, secret).Compile();
                byte[] request = JsonSerializer.SerializeToUtf8Bytes(new
                {
                    token, organizationId = organization, hubId = hub, username = "local\\" + user, password, layer = 2
                });
                byte[] response;
                try { response = await (Task<byte[]>)check.Invoke(null, [request, product, root, null, adapter])!; }
                finally { CryptographicOperations.ZeroMemory(request); }
                using var result = JsonDocument.Parse(response);
                if (!result.RootElement.GetProperty("authenticated").GetBoolean()) return "Rejected";
                if (removeBeforeReply || result.RootElement.GetProperty("subjectId").GetString() != subject)
                    throw new InvalidOperationException("The broker authenticated a stale configuration or a different account");
                string epoch = result.RootElement.GetProperty("sessionEpoch").GetString()!;
                bool Allowed(string generation) => product.CheckLocalAuthorizations(organization,
                    [new(hub, subject, 2, generation)], null, () => true)[0];
                if (!Allowed(epoch)) throw new InvalidOperationException("RADIUS session cannot be confirmed");
                var replacement = provider with { NasIdentifier = "updated-fixture-hub" };
                providers.Commit(product, organization, hub, 1, replacement, "fixture", "Change fixture provider revision");
                string replacementEpoch = accounts.PrepareRadiusAuthentication(organization, hub, user, "l2")!.Account.SessionEpoch;
                if (Allowed(epoch) || !Allowed(replacementEpoch))
                    throw new InvalidOperationException("RADIUS provider change did not revoke the old session generation");
                providers.Commit(product, organization, hub, 2, null, "fixture", "Remove fixture provider");
                if (Allowed(replacementEpoch) || accounts.PrepareRadiusAuthentication(organization, hub, user, "l2") is not null)
                    throw new InvalidOperationException("Provider removal left access authorized");
                // The product prevents a configured provider from being inherited by a recreated technical hub ID.
                providers.Commit(product, organization, hub, 3, provider, "fixture", "Restore fixture provider");
                string beforeDisable = accounts.PrepareRadiusAuthentication(organization, hub, user, "l2")!.Account.SessionEpoch;
                var disabled = accounts.Commit(organization, hub, new([], [new(user, false, [], ["l2"], [])]), 1,
                    product, "fixture", "Disable the RADIUS account");
                if (Allowed(beforeDisable) || accounts.PrepareRadiusAuthentication(organization, hub, user, "l2") is not null ||
                    disabled.Accounts.Single().AuthenticationType != "radius")
                    throw new InvalidOperationException("Disabling the RADIUS account left access or reset its authentication type");
                accounts.Commit(organization, hub, new([], [new(user, true, [], ["l2"], [])]), 2,
                    product, "fixture", "Reenable the RADIUS account");
                if (Allowed(beforeDisable))
                    throw new InvalidOperationException("Reenabling a RADIUS account revived a revoked session");
                providers.Commit(product, organization, "other-hub", 0, provider, "fixture", "Configure a hub without accounts");
                try
                {
                    product.Commit(configuration with { Hubs = [new(hub, organization)] }, configuration.Revision,
                        "fixture", "Try to orphan a configured provider");
                    throw new InvalidOperationException("Removed hub retained a RADIUS provider");
                }
                catch (InvalidDataException error) when (error.Message.Contains("RADIUS provider", StringComparison.Ordinal)) { }
                return "Accepted";
            }
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}
