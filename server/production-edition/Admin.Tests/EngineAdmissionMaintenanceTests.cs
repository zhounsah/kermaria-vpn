using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Kermaria.Server.Admin;

static class EngineAdmissionMaintenanceTests
{
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Reject(Func<Task> action) { try { await action(); } catch (Exception e) when (e is InvalidOperationException or HttpRequestException or JsonException or ArgumentException) { return; } throw new Exception("expected rejection"); }
    public static async Task Run()
    {
        string scope = new('a', 64);
        string Status(ulong revision = 7, string admission = "open", string? organization = "org", string? digest = null) => JsonSerializer.Serialize(new { version = 1, mode = "COMMERCIAL", organization, revision, admission, activeSessions = 3, pendingSessions = 2, scope = digest ?? scope });
        string Session(string mode, string capability) => "{\"authenticated\":true,\"administratorId\":\"admin\",\"role\":\"admin\",\"authenticationMode\":\"legacy_token\",\"haAdministrationMode\":\"" + mode + "\"" + capability + "}";
        using var socket = new TcpListener(IPAddress.Loopback, 0); socket.Start(); int port = ((IPEndPoint)socket.LocalEndpoint).Port; socket.Stop();
        string origin = $"http://127.0.0.1:{port}";
        var queue = new Queue<(string Method, string Body, int Code)>();
        void Add(string method, string body, int code = 200) => queue.Enqueue((method, body, code));
        Add("GET", Session("configuration-history", ""));
        Add("GET", Session("windows-engine", ",\"engineAdmissionMaintenanceEnabled\":\"true\""));
        Add("GET", Session("unsupported", ",\"engineAdmissionMaintenanceEnabled\":true"));
        Add("GET", Session("configuration-history", ",\"engineAdmissionMaintenanceEnabled\":true"));
        Add("GET", Status()); Add("PUT", Status(8, "draining"));
        Add("GET", Status(8, "draining")); Add("PUT", Status(9, "open"));
        var badSnapshots = new[]
        {
            Status().Replace("\"version\":1", "\"version\":2"), Status().Replace("COMMERCIAL", "LAB"),
            Status().Replace("\"revision\":7", "\"revision\":-1"), Status().Replace("\"activeSessions\":3", "\"activeSessions\":null"),
            Status(admission: "unknown"), Status(digest: new string('A', 64)), Status(organization: null),
            Status(organization: "invalid/org"), Status()[..^1] + ",\"extra\":1}", Status()[..^1] + ",\"revision\":7}"
        };
        foreach (var bad in badSnapshots) Add("GET", bad);
        foreach (var bad in new[] { Status(8, "draining", "other"), Status(8, "draining", digest: new string('b', 64)), Status(9, "draining"), Status(8, "open") }) { Add("GET", Status()); Add("PUT", bad); }
        Add("GET", Status()); Add("PUT", "{}", 409);
        Add("GET", Session("windows-engine", ",\"engineAdmissionMaintenanceEnabled\":true")); Add("GET", Status()); Add("PUT", Status(8, "draining"));
        using var listener = new HttpListener(); listener.Prefixes.Add(origin + "/"); listener.Start();
        var server = Task.Run(async () =>
        {
            while (queue.Count > 0)
            {
                var expected = queue.Dequeue(); var c = await listener.GetContextAsync();
                try
                {
                    Check(c.Request.HttpMethod == expected.Method, "method");
                    Check(c.Request.Headers["Authorization"] == "Bearer fixture-token", "session transport");
                    if (c.Request.HttpMethod == "PUT")
                    {
                        Check(c.Request.Url!.AbsolutePath == "/api/v1/engine-setup/admission-maintenance", "put route");
                        Check(c.Request.Headers["Origin"] == origin && c.Request.Headers["X-Change-Reason"] == "R%C3%A9paration" && c.Request.Headers["X-Change-Reason-Encoding"] == "uri-component", "audit headers");
                        using var body = await JsonDocument.ParseAsync(c.Request.InputStream); var x = body.RootElement;
                        Check(x.EnumerateObject().Count() == 4 && x.GetProperty("expectedScope").GetString() == scope, "put shape and scope");
                        string key = x.GetProperty("key").GetString()!; Check(Guid.TryParseExact(key, "D", out var id) && id.ToString("D") == key, "canonical key");
                        ulong rev = x.GetProperty("baseRevision").GetUInt64(); Check((rev == 7 && x.GetProperty("admission").GetString() == "draining") || (rev == 8 && x.GetProperty("admission").GetString() == "open"), "reviewed transition");
                    }
                    else Check(c.Request.Url!.AbsolutePath is "/api/v1/admin/session" or "/api/v1/engine-setup/admission-maintenance", "get route");
                    byte[] data = Encoding.UTF8.GetBytes(expected.Body); c.Response.StatusCode = expected.Code; c.Response.ContentType = "application/json"; c.Response.ContentLength64 = data.Length; await c.Response.OutputStream.WriteAsync(data); c.Response.Close();
                }
                catch { c.Response.Abort(); throw; }
            }
        });
        foreach (int i in Enumerable.Range(0, 3))
        {
            using var gated = new ConfigurationHaClient(new Uri(origin)); var s = await gated.SignInWithTokenAsync("fixture-token", default);
            if (i < 2) Check(!s.EngineAdmissionMaintenanceEnabled, "capability strict boolean");
            await Reject(() => gated.ReadEngineAdmissionMaintenanceAsync(default));
        }
        using (var client = new ConfigurationHaClient(new Uri(origin)))
        {
            var s = await client.SignInWithTokenAsync("fixture-token", default); Check(s.EngineAdmissionMaintenanceEnabled, "capability enabled");
            var a = await client.ReadEngineAdmissionMaintenanceAsync(default); Check(a.ActiveSessions == 3 && a.PendingSessions == 2, "observed counts");
            var b = await client.ExecuteEngineAdmissionMaintenanceAsync(a, "Réparation", default); Check(b.Admission == "draining" && b.Revision == 8, "drain result");
            await Reject(() => client.ExecuteEngineAdmissionMaintenanceAsync(a, "Réparation", default));
            b = await client.ReadEngineAdmissionMaintenanceAsync(default); var c = await client.ExecuteEngineAdmissionMaintenanceAsync(b, "Réparation", default); Check(c.Admission == "open" && c.Revision == 9, "open result");
            foreach (var _ in badSnapshots) await Reject(() => client.ReadEngineAdmissionMaintenanceAsync(default));
            foreach (int i in Enumerable.Range(0, 4)) { a = await client.ReadEngineAdmissionMaintenanceAsync(default); await Reject(() => client.ExecuteEngineAdmissionMaintenanceAsync(a, "Réparation", default)); await Reject(() => client.ExecuteEngineAdmissionMaintenanceAsync(a, "Réparation", default)); }
            a = await client.ReadEngineAdmissionMaintenanceAsync(default); await Reject(() => client.ExecuteEngineAdmissionMaintenanceAsync(a, "Réparation", default)); await Reject(() => client.ExecuteEngineAdmissionMaintenanceAsync(a, "Réparation", default));
        }
        using (var windows = new ConfigurationHaClient(new Uri(origin))) { await windows.SignInWithTokenAsync("fixture-token", default); var a = await windows.ReadEngineAdmissionMaintenanceAsync(default); await windows.ExecuteEngineAdmissionMaintenanceAsync(a, "Réparation", default); }
        await server; listener.Stop();
        Console.WriteLine("PASS: admission maintenance session gate, HTTP transitions and mismatch refusals");
    }
}
