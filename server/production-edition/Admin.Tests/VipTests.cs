using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Kermaria.Server.Admin;

static class VipTests
{
    static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    static async Task Reject(Func<Task> action) { try { await action(); } catch (Exception e) when (e is InvalidOperationException or ArgumentException or JsonException) { return; } throw new Exception("VIP request accepted unexpectedly"); }
    static object State(int role = 2, int phase = 1, string holder = "a", ulong epoch = 1, string cluster = "c", string? transfer = null) =>
        new { clusterId = cluster, generation = 1, localNode = "a", peerNode = "b", role, epoch, holder, phase, transfer };
    static string Status(object? state = null, object? presence = null, bool permit = false, bool admission = false, string scope = "ingress-vip", string address = "192.0.2.10", int prefix = 24) =>
        JsonSerializer.Serialize(new { scope, peerListenerRunning = true, journalInitialized = state != null, state, presence, localPermit = permit, relayAdmissionPublished = admission, serviceAddress = address, prefixLength = prefix });
    static string Result(object state) => JsonSerializer.Serialize(new { operationId = "11111111-1111-1111-1111-111111111111", state });
    public static async Task Run()
    {
        using var socket = new TcpListener(IPAddress.Loopback, 0); socket.Start(); int port = ((IPEndPoint)socket.LocalEndpoint).Port; socket.Stop();
        string origin = $"http://127.0.0.1:{port}";
        using var listener = new HttpListener(); listener.Prefixes.Add(origin + "/"); listener.Start();
        var replies = new Queue<(string Method, string Path, string Response)>();
        void Add(string method, string path, string response) => replies.Enqueue((method, path, response));
        string basePath = "/api/v1/ha/ingress-vip";
        string session(bool enabled) => JsonSerializer.Serialize(new { authenticated = true, administratorId = "admin", role = "admin", authenticationMode = "legacy_token", haAdministrationMode = "configuration-history", ingressVipAdministrationEnabled = enabled });
        Add("GET", "/api/v1/admin/session", session(false));
        Add("GET", "/api/v1/admin/session", "{\"authenticated\":true,\"administratorId\":\"admin\",\"role\":\"admin\",\"authenticationMode\":\"legacy_token\",\"haAdministrationMode\":\"configuration-history\"}");
        Add("GET", "/api/v1/admin/session", session(true).Replace("configuration-history", "windows-engine"));
        Add("GET", "/api/v1/admin/session", session(true));
        Add("GET", basePath, Status());
        Add("POST", basePath + "/initialize", Result(State()));
        Add("GET", basePath, Status(State(), "absent"));
        Add("POST", basePath + "/acquire", Result(State(phase: 2, transfer: "00000000-0000-0000-0000-000000000000")));
        Add("GET", basePath, Status(State(phase: 2), "present", true, true));
        Add("POST", basePath + "/release", Result(State(phase: 4, holder: "b", epoch: 2, transfer: "22222222-2222-2222-2222-222222222222")));
        Add("GET", basePath, Status(State(phase: 3, transfer: "22222222-2222-2222-2222-222222222222"), "present"));
        Add("POST", basePath + "/finish-release/22222222-2222-2222-2222-222222222222", Result(State(phase: 4, holder: "b", epoch: 2, transfer: "22222222-2222-2222-2222-222222222222")));
        foreach (var bad in new[] { Status(scope: "configuration-history"), Status(State(role: 1), "absent"), Status(State(), "other"), Status(address: "::1"), Status(prefix: 33), Status().Replace("\"localPermit\":false", "\"localPermit\":null"), "{\"scope\":\"ingress-vip\",\"scope\":\"ingress-vip\"}" }) Add("GET", basePath, bad);
        Add("POST", basePath + "/acquire", Result(State(phase: 2, cluster: "other", transfer: "00000000-0000-0000-0000-000000000000")));
        Add("POST", basePath + "/acquire", Result(State(role: 1, phase: 2, transfer: "00000000-0000-0000-0000-000000000000")));
        Add("POST", basePath + "/acquire", Result(State(phase: 2, transfer: "22222222-2222-2222-2222-222222222222")));
        Add("POST", basePath + "/acquire", "{\"error\":\"ingress_vip_transition_refused\"}");
        Add("GET", basePath, "{\"error\":\"ingress_vip_observation_unavailable\"}");
        int count = replies.Count;
        var server = Task.Run(async () =>
        {
            for (int i = 0; i < count; i++)
            {
                var c = await listener.GetContextAsync(); var expected = replies.Dequeue();
                try
                {
                    Check(c.Request.HttpMethod == expected.Method && c.Request.Url!.AbsolutePath == expected.Path, "VIP unexpected request");
                    Check(c.Request.Headers["Authorization"] == "Bearer fixture-token", "VIP auth");
                    if (expected.Method == "POST") { Check(c.Request.Headers["Origin"] == origin, "VIP origin"); Check(c.Request.Headers["X-Change-Reason"] == "R%C3%A9paration" && c.Request.Headers["X-Change-Reason-Encoding"] == "uri-component", "VIP reason"); }
                    if (expected.Response.Contains("ingress_vip_transition_refused")) c.Response.StatusCode = 409;
                    if (expected.Response.Contains("ingress_vip_observation_unavailable")) c.Response.StatusCode = 503;
                    var bytes = Encoding.UTF8.GetBytes(expected.Response); c.Response.ContentType = "application/json"; c.Response.ContentLength64 = bytes.Length; await c.Response.OutputStream.WriteAsync(bytes); c.Response.Close();
                }
                catch { c.Response.Abort(); throw; }
            }
        });
        using (var no = new ConfigurationHaClient(new Uri(origin))) { var s = await no.SignInWithTokenAsync("fixture-token", default); Check(!s.IngressVipAdministrationEnabled, "disabled session"); await Reject(() => no.ReadIngressVipStatusAsync(default)); }
        using (var missing = new ConfigurationHaClient(new Uri(origin))) { var s = await missing.SignInWithTokenAsync("fixture-token", default); Check(!s.IngressVipAdministrationEnabled, "optional capability absent"); await Reject(() => missing.ReadIngressVipStatusAsync(default)); }
        using (var wrongMode = new ConfigurationHaClient(new Uri(origin))) { await wrongMode.SignInWithTokenAsync("fixture-token", default); await Reject(() => wrongMode.ReadIngressVipStatusAsync(default)); }
        using var client = new ConfigurationHaClient(new Uri(origin));
        Check((await client.SignInWithTokenAsync("fixture-token", default)).IngressVipAdministrationEnabled, "enabled session");
        var initial = await client.ReadIngressVipStatusAsync(default);
        Check(ConfigurationHaClient.AvailableIngressVipOperations(initial).SequenceEqual(new[] { IngressVipOperation.Initialize }), "initialize availability");
        await Reject(() => client.ExecuteIngressVipAsync(IngressVipOperation.Initialize, initial, " ", default));
        Check((await client.ExecuteIngressVipAsync(IngressVipOperation.Initialize, initial, "Réparation", default)).State.Role == 2, "initialize");
        var available = await client.ReadIngressVipStatusAsync(default);
        Check(ConfigurationHaClient.AvailableIngressVipOperations(available).Contains(IngressVipOperation.Acquire), "acquire availability");
        Check(!ConfigurationHaClient.AvailableIngressVipOperations(available with { Presence = "conflict" }).Any(), "conflict must block");
        Check(!ConfigurationHaClient.AvailableIngressVipOperations(available with { Presence = null }).Any(), "unknown must block");
        Check(!ConfigurationHaClient.AvailableIngressVipOperations(available with { Presence = "present" }).Any(), "initial journal must not acquire a present alias");
        await Reject(() => client.ExecuteIngressVipAsync(IngressVipOperation.Release, available, "Réparation", default));
        await client.ExecuteIngressVipAsync(IngressVipOperation.Acquire, available, "Réparation", default);
        var held = await client.ReadIngressVipStatusAsync(default);
        Check(held.State!.Transfer == null, "null held transfer");
        Check(ConfigurationHaClient.AvailableIngressVipOperations(held with { Presence = "absent", RelayAdmissionPublished = true }).Contains(IngressVipOperation.Release), "independent observations");
        Check(ConfigurationHaClient.AvailableIngressVipOperations(held).SequenceEqual(new[] { IngressVipOperation.Release }), "release availability");
        Check(!ConfigurationHaClient.AvailableIngressVipOperations(held with { PeerListenerRunning = false }).Any(), "release requires local listener");
        Check(ConfigurationHaClient.AvailableIngressVipOperations(held with { LocalPermit = false, RelayAdmissionPublished = false }).Contains(IngressVipOperation.Acquire), "resume present");
        await client.ExecuteIngressVipAsync(IngressVipOperation.Release, held, "Réparation", default);
        var fencing = await client.ReadIngressVipStatusAsync(default);
        Check(ConfigurationHaClient.AvailableIngressVipOperations(fencing).SequenceEqual(new[] { IngressVipOperation.FinishRelease }), "fencing availability");
        Check(!ConfigurationHaClient.AvailableIngressVipOperations(fencing with { PeerListenerRunning = false }).Any(), "finish release requires local listener");
        await client.ExecuteIngressVipAsync(IngressVipOperation.FinishRelease, fencing, "Réparation", default);
        for (int i = 0; i < 7; i++) await Reject(() => client.ReadIngressVipStatusAsync(default));
        await Reject(() => client.ExecuteIngressVipAsync(IngressVipOperation.Acquire, available, "Réparation", default));
        await Reject(() => client.ExecuteIngressVipAsync(IngressVipOperation.Acquire, available, "Réparation", default));
        await Reject(() => client.ExecuteIngressVipAsync(IngressVipOperation.Acquire, available, "Réparation", default));
        try { await client.ExecuteIngressVipAsync(IngressVipOperation.Acquire, available, "Réparation", default); throw new Exception("409 accepted"); }
        catch (HttpRequestException e) { Check(e.StatusCode == HttpStatusCode.Conflict && e.Message == "ingress_vip_transition_refused", "409 contract"); }
        try { await client.ReadIngressVipStatusAsync(default); throw new Exception("503 accepted"); }
        catch (HttpRequestException e) { Check(e.StatusCode == HttpStatusCode.ServiceUnavailable && e.Message == "ingress_vip_observation_unavailable", "503 contract"); }
        await server; listener.Stop();
        Console.WriteLine("PASS: VIP HTTP contract, session gate, transitions and invalid responses");
    }
}
