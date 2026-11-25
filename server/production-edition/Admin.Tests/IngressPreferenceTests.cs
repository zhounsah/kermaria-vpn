using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Kermaria.Server.Admin;

static class IngressPreferenceTests
{
    static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    static async Task Reject(Func<Task> action) { try { await action(); } catch (Exception e) when (e is InvalidOperationException or HttpRequestException or JsonException or ArgumentException) { return; } throw new Exception("expected rejection"); }
    public static async Task Run()
    {
        string scope = new('a', 64);
        string Status(ulong rev = 0, string? preferred = null, string[]? ids = null, string? digest = null) => JsonSerializer.Serialize(new { scope = digest ?? scope, allowedBackendIds = ids ?? new[] { "one", "two" }, revision = rev, preferredBackendId = preferred });
        string Session(string mode, string capability) => "{\"authenticated\":true,\"administratorId\":\"admin\",\"role\":\"admin\",\"authenticationMode\":\"legacy_token\",\"haAdministrationMode\":\"" + mode + "\"" + capability + "}";
        using var socket = new TcpListener(IPAddress.Loopback, 0); socket.Start(); int port = ((IPEndPoint)socket.LocalEndpoint).Port; socket.Stop();
        string origin = $"http://127.0.0.1:{port}";
        var queue = new Queue<(string Method, string Body, int Code)>();
        void Add(string method, string body, int code = 200) => queue.Enqueue((method, body, code));
        Add("GET", Session("configuration-history", ""));
        Add("GET", Session("windows-engine", ",\"ingressPreferenceAdministrationEnabled\":\"true\""));
        Add("GET", Session("unsupported", ",\"ingressPreferenceAdministrationEnabled\":true"));
        Add("GET", Session("configuration-history", ",\"ingressPreferenceAdministrationEnabled\":true"));
        Add("GET", Status()); Add("PUT", Status(1, "two"));
        var badSnapshots = new[] { Status(digest: new string('A', 64)), Status(ids: Array.Empty<string>()), Status(ids: new[] { "one", "one" }), Status(ids: new[] { " " }), Status(ids: new[] { "a\nb" }), Status(ids: new[] { new string('x', 129) }), Status(preferred: "one"), Status(1), Status(1, "missing"), Status()[..^1] + ",\"extra\":1}", Status()[..^1] + ",\"revision\":0}" };
        foreach (var bad in badSnapshots) Add("GET", bad);
        foreach (var bad in new[] { Status(1, "two", digest: new string('b', 64)), Status(1, "two", new[] { "two", "one" }), Status(2, "two"), Status(1, "one") }) { Add("GET", Status()); Add("PUT", bad); }
        Add("GET", Status()); Add("PUT", "{\"error\":\"conflict\"}", 409);
        Add("GET", Status()); Add("PUT", "", 0);
        Add("GET", "{\"error\":\"dynamic_preference_not_configured\"}", 404);
        Add("GET", "{\"error\":\"ingress_ownership_missing\"}", 409);
        Add("GET", Session("windows-engine", ",\"ingressPreferenceAdministrationEnabled\":true")); Add("GET", Status()); Add("PUT", Status(1, "two"));
        using var listener = new HttpListener(); listener.Prefixes.Add(origin + "/"); listener.Start();
        var server = Task.Run(async () =>
        {
            while (queue.Count > 0)
            {
                var expected = queue.Dequeue(); var c = await listener.GetContextAsync();
                try
                {
                    Check(c.Request.HttpMethod == expected.Method && c.Request.Headers["Authorization"] == "Bearer fixture-token", "method/authentication");
                    Check(c.Request.Url!.AbsolutePath == (expected.Body.Contains("administratorId") ? "/api/v1/admin/session" : "/api/v1/engine-setup/ingress/relay/preference"), "route");
                    if (expected.Method == "PUT")
                    {
                        Check(c.Request.Headers["Origin"] == origin && c.Request.Headers["X-Change-Reason"] == "R%C3%A9paration" && c.Request.Headers["X-Change-Reason-Encoding"] == "uri-component", "audit headers");
                        using var body = await JsonDocument.ParseAsync(c.Request.InputStream); var x = body.RootElement;
                        Check(x.EnumerateObject().Count() == 4 && x.GetProperty("expectedScope").GetString() == scope && x.GetProperty("baseRevision").GetUInt64() == 0 && x.GetProperty("preferredBackendId").GetString() == "two", "reviewed request");
                        string key = x.GetProperty("key").GetString()!; Check(Guid.TryParseExact(key, "D", out var id) && id.ToString("D") == key, "canonical key");
                    }
                    if (expected.Code == 0) { c.Response.Abort(); continue; }
                    byte[] data = Encoding.UTF8.GetBytes(expected.Body); c.Response.StatusCode = expected.Code; c.Response.ContentType = "application/json"; c.Response.ContentLength64 = data.Length; await c.Response.OutputStream.WriteAsync(data); c.Response.Close();
                }
                catch { c.Response.Abort(); throw; }
            }
        });
        foreach (int i in Enumerable.Range(0, 3))
        {
            using var gated = new ConfigurationHaClient(new Uri(origin)); var s = await gated.SignInWithTokenAsync("fixture-token", default);
            if (i < 2) Check(!s.IngressPreferenceAdministrationEnabled, "strict capability");
            await Reject(() => gated.ReadIngressPreferenceAsync(default));
        }
        using (var client = new ConfigurationHaClient(new Uri(origin)))
        {
            await client.SignInWithTokenAsync("fixture-token", default);
            var a = await client.ReadIngressPreferenceAsync(default); var b = await client.SaveIngressPreferenceAsync(a, "two", "Réparation", default); Check(b.Revision == 1 && b.PreferredBackendId == "two", "initial save");
            await Reject(() => client.SaveIngressPreferenceAsync(a, "two", "Réparation", default));
            foreach (var _ in badSnapshots) await Reject(() => client.ReadIngressPreferenceAsync(default));
            foreach (int _ in Enumerable.Range(0, 6)) { a = await client.ReadIngressPreferenceAsync(default); await Reject(() => client.SaveIngressPreferenceAsync(a, "two", "Réparation", default)); await Reject(() => client.SaveIngressPreferenceAsync(a, "two", "Réparation", default)); }
            foreach (string code in new[] { "dynamic_preference_not_configured", "ingress_ownership_missing" })
            {
                try { await client.ReadIngressPreferenceAsync(default); throw new Exception("expected fault"); }
                catch (HttpRequestException e) { Check(e.Message == code, "fault code"); }
            }
        }
        using (var windows = new ConfigurationHaClient(new Uri(origin))) { await windows.SignInWithTokenAsync("fixture-token", default); var a = await windows.ReadIngressPreferenceAsync(default); await windows.SaveIngressPreferenceAsync(a, "two", "Réparation", default); }
        await server; listener.Stop();
        Console.WriteLine("PASS: ingress preference capability, initial save, failures and strict response checks");
    }
}
