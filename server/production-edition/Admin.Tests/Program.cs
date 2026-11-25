using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Kermaria.Server.Admin;

static class Program
{
    static void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
    static async Task Throws(Func<Task> f) { try { await f(); } catch (Exception e) when (e is InvalidOperationException or ArgumentException or HttpRequestException or System.Text.Json.JsonException) { return; } throw new Exception("Expected rejection"); }
    static async Task Main()
    {
        foreach (string bad in new[] { "http://localhost:1234", "http://127.1:1234", "http://127.0.0.1", "https://example.org:0", "https://user@example.org:443", "https://example.org:443/path", "https://example.org:443/?q=x", "https://example.org:443/#x" })
        { try { ConfigurationHaClient.ParseEndpoint(bad); throw new Exception("accepted " + bad); } catch (ArgumentException) { } }
        Check(ConfigurationHaClient.ParseEndpoint("https://example.org:443/").Port == 443, "endpoint");
        Check(ConfigurationHaClient.ParseEndpoint("https://example.org").Port == 443, "HTTPS default port");
        using var socket = new TcpListener(IPAddress.Loopback, 0); socket.Start(); int port = ((IPEndPoint)socket.LocalEndpoint).Port; socket.Stop();
        string origin = $"http://127.0.0.1:{port}";
        string reviewDigest = new('a', 64);
        var reviewWire = new
        {
            clusterId = "c", generation = 1, epoch = 2, holder = "a", peer = "b",
            plan = new { configurationRevision = 10, configurationSha256 = reviewDigest, accountRevision = 1, accountSha256 = reviewDigest }
        };
        using var listener = new HttpListener(); listener.Prefixes.Add(origin + "/"); listener.Start();
        var server = Task.Run(async () =>
        {
            for (int i = 0; i < 11; i++)
            {
                var c = await listener.GetContextAsync(); var req = c.Request; string response = "{}";
                Console.WriteLine($"fixture {i}: {req.HttpMethod} {req.Url!.AbsolutePath}");
                try
                {
                if (req.HttpMethod == "POST") Check(req.Headers["Origin"] == origin, "origin");
                if (req.Url!.AbsolutePath == "/api/v1/admin/login") { c.Response.Headers.Add("Set-Cookie", "admin=one; Path=/; HttpOnly"); response = "{\"authenticated\":true}"; }
                else if (req.Url.AbsolutePath == "/api/v1/admin/session")
                {
                    bool bearer = req.Headers["Authorization"] == "Bearer fixture-token";
                    Check(bearer || req.Cookies["admin"]?.Value == "one", "authentication container");
                    if (bearer) Check(req.Cookies["admin"] == null, "cookies isolated between clients");
                    response = "{\"authenticated\":true,\"administratorId\":\"admin\",\"role\":\"admin\",\"authenticationMode\":\"" + (bearer ? "legacy_token" : "password") + "\",\"haAdministrationMode\":\"configuration-history\"}";
                }
                else if (req.Url.AbsolutePath == "/api/v1/admin/logout") { Check(req.Cookies["admin"]?.Value == "one", "logout cookie"); response = "{\"authenticated\":false}"; }
                else if (req.Url.AbsolutePath == "/api/v1/ha/configuration" && req.HttpMethod == "GET")
                {
                    Check(req.Cookies["admin"]?.Value == "one" || req.Headers["Authorization"] == "Bearer fixture-token", "status authorization");
                    if (i == 5) { c.Response.StatusCode = 302; c.Response.RedirectLocation = "/unexpected-redirect"; c.Response.Close(); continue; }
                    response = i == 4 ? "{\"scope\":\"wrong\",\"scope\":\"configuration-history\"}" : "{\"scope\":\"configuration-history\",\"peerListenerRunning\":true,\"journalInitialized\":false,\"state\":null,\"localPermit\":false,\"forwardPeerMutations\":false,\"replicateLocalHubAccounts\":false,\"replicationIntervalMs\":null,\"localRevision\":null,\"periodicReplication\":null}";
                    if (i == 8) response = JsonSerializer.Serialize(new
                    {
                        scope = "configuration-history", peerListenerRunning = true, journalInitialized = true,
                        state = new { clusterId = "c", generation = 1, localNode = "a", peerNode = "b", role = 1,
                            epoch = 2, holder = "a", phase = 2, transfer = "11111111-1111-1111-1111-111111111111" },
                        localPermit = false, forwardPeerMutations = false, replicateLocalHubAccounts = true,
                        replicationIntervalMs = 250, localRevision = 11, periodicReplication = (object?)null
                    });
                }
                else if (req.Url.AbsolutePath.EndsWith("/initialize"))
                {
                    Check(req.Headers["X-Change-Reason"] == "R%C3%A9paration%20!%20'" && req.Headers["X-Change-Reason-Encoding"] == "uri-component", "unicode reason");
                    response = "{\"operationId\":\"11111111-1111-1111-1111-111111111111\",\"state\":{\"clusterId\":\"c\",\"generation\":1,\"localNode\":\"a\",\"peerNode\":\"b\",\"role\":1,\"epoch\":1,\"holder\":\"a\",\"phase\":1,\"transfer\":\"00000000-0000-0000-0000-000000000000\"}}";
                }
                else if (req.Url.AbsolutePath == "/api/v1/ha/configuration/local-accounts-migration")
                {
                    Check(req.Headers["Authorization"] == "Bearer fixture-token", "migration authorization");
                    if (req.HttpMethod == "GET") response = JsonSerializer.Serialize(reviewWire);
                    else
                    {
                        using var supplied = await JsonDocument.ParseAsync(req.InputStream);
                        using var expected = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(reviewWire));
                        Check(JsonElement.DeepEquals(supplied.RootElement, expected.RootElement), "migration uses the exact original review");
                        Check(req.Headers["X-Change-Reason"] == "archive%20review", "migration audit reason");
                        response = "{\"operationId\":\"11111111-1111-1111-1111-111111111111\",\"configurationRevision\":11,\"accountRevision\":1,\"alreadyCommitted\":true,\"archiveRetained\":true}";
                    }
                }
                else throw new Exception("unexpected route " + req.Url);
                byte[] data = Encoding.UTF8.GetBytes(response); c.Response.ContentType = "application/json"; c.Response.ContentLength64 = data.Length; await c.Response.OutputStream.WriteAsync(data); c.Response.Close();
                }
                catch { c.Response.Abort(); throw; }
            }
        });
        using (var client = new ConfigurationHaClient(new Uri(origin)))
        {
            var session = await client.SignInAsync("admin", "test-password-123", default); Check(session.AdministratorId == "admin", "actor");
            var status = await client.ReadStatusAsync(default);
            var result = await client.ExecuteAsync(ConfigurationHaOperation.Initialize, status, "Réparation ! '", null, default);
            Check(result.State?.Phase == 1, "initialize result");
            await Throws(() => client.ReadStatusAsync(default));
            await Throws(() => client.ReadStatusAsync(default));
            await client.SignOutAsync(default);
        }
        using (var client = new ConfigurationHaClient(new Uri(origin)))
        {
            await client.SignInWithTokenAsync("fixture-token", default);
            var observed = await client.ReadStatusAsync(default);
            var migration = await client.ReadMigrationReviewAsync(default);
            var resumed = await client.ExecuteAsync(ConfigurationHaOperation.MigrateAccounts, observed, "archive review", migration, default);
            Check(resumed is { AlreadyCommitted: true, ConfigurationRevision: 11, ArchiveRetained: true }, "exact migration recovery receipt");
            await client.SignOutAsync(default);
        }
        var state = new ConfigurationHaState("c", 1, "a", "b", 1, 2, "a", 2, Guid.Empty);
        var cold = new ConfigurationHaStatus("configuration-history", true, true, state, false, false, true, 250, 11, null);
        var review = new HaMigrationReview("c", 1, 2, "a", "b", new(10, new string('a', 64), 1, new string('b', 64)));
        Check(ConfigurationHaClient.MatchesMigrationReview(cold, review), "cold held N+1");
        Check(!ConfigurationHaClient.MatchesMigrationReview(cold with { LocalRevision = 12 }, review), "stale review");
        listener.Stop(); await server;
        await CoordinationTests.Run();
        await VipTests.Run();
        await EngineAdmissionMaintenanceTests.Run();
        await IngressPreferenceTests.Run();
        await IngressRuntimeTests.Run();
        Console.WriteLine("PASS: endpoint, cookie/token sessions, origin, Unicode reason, duplicate JSON and redirect refusals, migration recovery");
    }
}
