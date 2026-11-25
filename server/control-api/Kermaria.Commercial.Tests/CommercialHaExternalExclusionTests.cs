using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

// Message fixtures and local TLS only: no provider or identity store.
internal static class CommercialHaExternalExclusionTests
{
    private const BindingFlags InstancePrivate = BindingFlags.Instance | BindingFlags.NonPublic;

    internal static async Task RunAsync()
    {
        var assembly = typeof(CommercialControl).Assembly;
        var settingsType = assembly.GetType("CommercialHaExternalExclusionSettings", true)!;
        var clientType = assembly.GetType("CommercialHaExternalExclusionClient", true)!;
        using var rsa = RSA.Create(3072);
        string key = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        object Settings(string url = "https://127.0.0.1/exclusion", int timeout = 1000, string? pin = null) =>
            Activator.CreateInstance(settingsType, [url, pin ?? new string('a', 64), new string('b', 64), key, timeout])!;
        object NewClient(object settings, HttpMessageHandler handler) =>
            Activator.CreateInstance(clientType, InstancePrivate, null, [settings, handler], null)!;
        var query = clientType.GetMethod("QueryAsync", InstancePrivate)!;
        var challenge = new HaExternalExclusionChallenge("fixture", 1, HaExclusiveRole.Configuration,
            "candidate", "previous", "previous", 1, Guid.NewGuid(), 2, new string('A', 64), new string('b', 64));
        int checks = 0;
        void Check(bool value, string name)
        {
            if (!value) throw new InvalidOperationException("FAIL " + name);
            checks++;
            Console.WriteLine("PASS " + name);
        }
        async Task<HaExternalExclusionEnvelope?> Query(HttpMessageHandler handler, HaExternalExclusionChallenge input, int timeout = 1000)
        {
            var client = NewClient(Settings(timeout: timeout), handler);
            try { return await (Task<HaExternalExclusionEnvelope?>)query.Invoke(client, [input, CancellationToken.None])!; }
            finally { ((IDisposable)client).Dispose(); }
        }
        async Task Reject(string name, Func<Task> action)
        {
            try { await action(); }
            catch (InvalidDataException) { Check(true, name); return; }
            catch (TargetInvocationException e) when (e.InnerException is InvalidDataException) { Check(true, name); return; }
            throw new InvalidOperationException("FAIL " + name);
        }
        var expected = new HaExternalExclusionEnvelope("payload-fixture", "signature-fixture");
        var handler = new FixtureHandler((request, body, _) =>
        {
            using var json = JsonDocument.Parse(body);
            Check(request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath == "/exclusion" &&
                request.Headers.CacheControl is { NoCache: true, NoStore: true } &&
                request.Content!.Headers.ContentType?.MediaType == "application/json" && body.Length <= 65536 &&
                JsonSerializer.Deserialize<HaExternalExclusionChallenge>(body, new JsonSerializerOptions(JsonSerializerDefaults.Web)) == challenge &&
                json.RootElement.EnumerateObject().Count() == 11, "bounded read-only challenge POST");
            return Task.FromResult(Response("{\"payload\":\"payload-fixture\",\"signature\":\"signature-fixture\"}"));
        });
        Check(await Query(handler, challenge) == expected, "envelope delivered intact");
        foreach (var status in new[] { HttpStatusCode.NotFound, HttpStatusCode.Conflict })
            Check(await Query(new FixtureHandler((_, _, _) => Task.FromResult(new HttpResponseMessage(status))), challenge) is null,
                $"HTTP {(int)status} returns null");
        foreach (string body in new[] { "{", "[]", "{}", "{\"payload\":\"x\",\"signature\":\"y\",\"payload\":\"z\"}",
            "{\"payload\":\"x\",\"signature\":\"y\",\"extra\":1}", "{\"payload\":\"\",\"signature\":\"y\"}" })
            await Reject("reject malformed or duplicate envelope: " + body, async () =>
                _ = await Query(new FixtureHandler((_, _, _) => Task.FromResult(Response(body))), challenge));
        await Reject("reject incorrect content type", async () => _ = await Query(
            new FixtureHandler((_, _, _) => Task.FromResult(Response("{}", "text/plain"))), challenge));
        await Reject("reject oversized declared response", async () => _ = await Query(
            new FixtureHandler((_, _, _) => Task.FromResult(Response(new string('x', 65537)))), challenge));
        await Reject("reject oversized streamed response without content length", async () => _ = await Query(
            new FixtureHandler((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StreamContent(new NonSeekableStream(new byte[65537])) { Headers = { ContentType = new("application/json") } } })), challenge));
        bool sent = false;
        await Reject("reject oversized challenge before sending", async () => _ = await Query(
            new FixtureHandler((_, _, _) => { sent = true; return Task.FromResult(Response("{}")); }),
            challenge with { ClusterId = new string('x', 65) }));
        Check(!sent, "oversized challenge sends no request");
        try
        {
            await Query(new FixtureHandler(async (_, _, stop) => { await Task.Delay(Timeout.Infinite, stop); return Response("{}"); }), challenge, 100);
            throw new InvalidOperationException("FAIL bounded deadline");
        }
        catch (OperationCanceledException) { Check(true, "bounded deadline cancels stalled handler"); }
        foreach (var settings in new[] { Settings("http://127.0.0.1/exclusion"), Settings(timeout: 0), Settings(pin: "invalid") })
            await Reject("reject invalid endpoint, timeout or pin", () => { using var client = (IDisposable)NewClient(settings, new FixtureHandler((_, _, _) => Task.FromResult(Response("{}")))); return Task.CompletedTask; });

        byte[] Configuration(string externalUrl, string externalPin) => JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = "kermaria-configuration-ha-v1",
            topology = new { clusterId = "fixture", generation = 1, localNode = "a", peerNode = "b", configurationOwner = "a", ingressOwner = "b" },
            listenAddress = "127.0.0.1", listenPort = 19443, peerAddress = "127.0.0.2", peerPort = 19443,
            peerServerName = "node.example.test", serverCertificateSha256 = new string('a', 64),
            clientCertificateSha256 = new string('b', 64), peerServerSha256 = new string('c', 64),
            peerClientSha256 = new string('d', 64), maxConcurrentClients = 4, timeoutMs = 3000,
            coordination = new { profile = "ADAPTIVE", preferredNode = "a", autoResumeLocalAuthorities = true },
            zabbix = new { apiUrl = "https://monitor.example.test/api_jsonrpc.php", certificateSha256 = new string('e', 64), triggerId = "112" },
            externalExclusion = new { apiUrl = externalUrl, serverCertificateSha256 = externalPin,
                clientCertificateSha256 = new string('1', 64), signingKeySpki = key }
        });
        var parse = assembly.GetType("CommercialHaConfiguration", true)!.GetMethod("Parse", BindingFlags.Static | BindingFlags.NonPublic)!;
        _ = parse.Invoke(null, [Configuration("https://exclusion.example.test/receipt", new string('f', 64))]);
        Check(true, "independent exclusion configuration accepted");
        await Reject("reject same Zabbix host", () => { parse.Invoke(null, [Configuration("https://MONITOR.example.test/receipt", new string('f', 64))]); return Task.CompletedTask; });
        await Reject("reject same Zabbix server pin", () => { parse.Invoke(null, [Configuration("https://exclusion.example.test/receipt", new string('e', 64))]); return Task.CompletedTask; });

        using RSA serverKey = RSA.Create(2048);
        var certRequest = new CertificateRequest("CN=localhost", serverKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder(); san.AddDnsName("localhost"); certRequest.CertificateExtensions.Add(san.Build());
        using var cert = certRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
        using RSA identityKey = RSA.Create(2048);
        var identityRequest = new CertificateRequest("CN=exclusion-client", identityKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var identity = identityRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
        using var publicOnlyIdentity = X509CertificateLoader.LoadCertificate(identity.RawData);
        string clientPin = Convert.ToHexString(SHA256.HashData(identity.RawData));
        object ProductionSettings(string url, string serverPin, string identityPin) =>
            Activator.CreateInstance(settingsType, [url, serverPin, identityPin, key, 4000])!;
        var productionConstructor = clientType.GetConstructor(InstancePrivate, null, [settingsType, typeof(X509Certificate2)], null)!;
        object ProductionClient(object settings, X509Certificate2? clientIdentity) =>
            productionConstructor.Invoke([settings, clientIdentity]);
        string serverPin = Convert.ToHexString(SHA256.HashData(cert.RawData));
        var identitySettings = ProductionSettings("https://localhost/exclusion", serverPin, clientPin);
        await Reject("reject client identity without private key", () => { using var unused = (IDisposable)ProductionClient(identitySettings, publicOnlyIdentity); return Task.CompletedTask; });
        await Reject("reject client identity with different pin", () => { using var unused = (IDisposable)ProductionClient(ProductionSettings("https://localhost/exclusion", serverPin, new string('b', 64)), identity); return Task.CompletedTask; });
        try { using var unused = (IDisposable)ProductionClient(identitySettings, null); throw new InvalidOperationException("FAIL missing client identity"); }
        catch (TargetInvocationException e) when (e.InnerException is ArgumentNullException) { Check(true, "reject missing client identity"); }

        using var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var serverStop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var server = Task.Run(async () =>
        {
            using var socket = await listener.AcceptTcpClientAsync(serverStop.Token);
            using var tls = new SslStream(socket.GetStream());
            try { await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, serverStop.Token); }
            catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException) { }
        });
        using var real = (IDisposable)ProductionClient(ProductionSettings($"https://localhost:{port}/exclusion", serverPin, clientPin), identity);
        try
        {
            await (Task<HaExternalExclusionEnvelope?>)query.Invoke(real, [challenge, CancellationToken.None])!;
            throw new InvalidOperationException("FAIL untrusted pinned TLS server");
        }
        catch (HttpRequestException e) when (e.HttpRequestError == HttpRequestError.SecureConnectionError)
        { Check(true, "production transport rejects pinned untrusted TLS server"); }
        await server;
        Console.WriteLine($"External exclusion fixtures: {checks} checks passed (message and loopback TLS)");
    }

    private static HttpResponseMessage Response(string body, string contentType = "application/json") =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, contentType) };

    private sealed class FixtureHandler(Func<HttpRequestMessage, byte[], CancellationToken, Task<HttpResponseMessage>> reply) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken stop) =>
            await reply(request, await request.Content!.ReadAsByteArrayAsync(stop), stop);
    }

    private sealed class NonSeekableStream(byte[] bytes) : MemoryStream(bytes)
    {
        public override bool CanSeek => false;
    }
}
