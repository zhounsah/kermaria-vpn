using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using Kermaria.Server.Admin;

static class CoordinationTests
{
    static void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
    public static async Task Run()
    {
        const string good = """
        {"scope":"authority-coordination","enabled":true,"profile":"ADAPTIVE","preferredNode":"a","clusterId":"c","generation":1,"localNode":"a","peerNode":"b","autoResumeLocalAuthorities":true,"acceptAvailabilityTradeoff":false,"localProofListenerRunning":true,"peer":{"status":"reachable","source":"authenticated-role-heartbeat","observedAt":"2026-11-25T05:31:45.7567816+00:00","ageMs":392,"consecutiveSuccesses":2,"consecutiveFailures":0},"configuration":{"state":{"clusterId":"c","generation":1,"localNode":"a","peerNode":"b","role":1,"epoch":1,"holder":"a","phase":2,"transfer":"00000000-0000-0000-0000-000000000000"},"localPermit":true,"decision":{"action":"retain","reason":"live-local-permit"}},"ingressVip":{"state":null,"localPermit":null,"decision":{"action":"wait","reason":"role-not-configured"}},"auditStatus":"recorded","lastAutomaticResume":{"operationId":"10929f8f-59df-47d6-9d22-399a67ffcae0","role":2,"at":"2026-11-25T05:33:15.9245991+00:00","outcome":"reauthorized","epoch":1}}
        """;
        string Mutate(Action<JsonObject> change) { var n = JsonNode.Parse(good)!.AsObject(); change(n); return n.ToJsonString(); }
        var cases = new List<(int code, string body, bool valid)> {
            (200, good, true), (200, "{\"scope\":\"authority-coordination\",\"enabled\":false,\"profile\":\"STRICT\"}", true),
            (200, Mutate(x => x["ingressVip"]!["localPermit"] = false), true),
            (200, Mutate(x => x.Remove("peer")), false), (200, Mutate(x => x["peer"]!["status"] = "healthy"), false),
            (200, Mutate(x => x["peer"]!["consecutiveSuccesses"] = 0), false),
            (200, Mutate(x => x["peer"]!["status"] = "indeterminate"), false),
            (200, Mutate(x => x["configuration"]!["localPermit"] = false), false),
            (200, Mutate(x => x["peer"]!["observedAt"] = "bad"), false), (200, Mutate(x => x["configuration"]!["state"]!["role"] = 2), false),
            (200, Mutate(x => x["configuration"]!["state"]!["peerNode"] = "other"), false),
            (200, Mutate(x => x["configuration"]!["state"] = null), false),
            (200, Mutate(x => x["lastAutomaticResume"]!["outcome"] = "success"), false),
            (200, "{\"scope\":\"authority-coordination\",\"enabled\":false,\"profile\":\"ADAPTIVE\"}", false),
            (200, "{", false), (404, "{}", true), (405, "{}", true), (503, "{}", false)
        };
        JsonObject Supervision(string status, string assessment) => new() {
            ["source"] = "zabbix-trigger", ["status"] = status, ["observedAt"] = "2026-11-25T05:31:45Z",
            ["ageMs"] = 392, ["advisoryOnly"] = true, ["assessment"] = assessment
        };
        cases.Add((200, Mutate(x => x["supervision"] = null), true));
        foreach (var (status, assessment) in new[] {
            ("waiting", "waiting"), ("unavailable", "monitoring-unavailable"), ("stale", "monitoring-unavailable"),
            ("problem", "alert-with-fresh-heartbeat"), ("problem", "alert-without-fresh-heartbeat"),
            ("ok", "trigger-ok-with-fresh-heartbeat"), ("ok", "trigger-ok-without-fresh-heartbeat") })
        {
            cases.Add((200, Mutate(x => x["supervision"] = Supervision(status, assessment)), true));
            cases.Add((200, Mutate(x => { var s = Supervision(status, assessment); s["observedAt"] = null; s["ageMs"] = null; x["supervision"] = s; }), true));
        }
        cases.Add((200, Mutate(x => { var s = Supervision("ok", "trigger-ok-with-fresh-heartbeat"); s["ageMs"] = 9007199254740991L; x["supervision"] = s; }), true));
        cases.Add((200, Mutate(x => { var s = Supervision("waiting", "waiting"); s["observedAt"] = null; s["ageMs"] = null; x["supervision"] = s; }), true));
        foreach (Action<JsonObject> change in new Action<JsonObject>[] {
            s => s["source"] = "other", s => s["status"] = "other", s => s["advisoryOnly"] = false,
            s => s.Remove("advisoryOnly"), s => s["assessment"] = "trigger-ok-with-fresh-heartbeat",
            s => s["observedAt"] = "invalid", s => s["observedAt"] = null, s => s["ageMs"] = null,
            s => s["ageMs"] = -1, s => s["ageMs"] = 1.5, s => s["ageMs"] = 9007199254740992L,
            s => s.Remove("observedAt"), s => s.Remove("ageMs") })
            cases.Add((200, Mutate(x => { var s = Supervision("problem", "alert-without-fresh-heartbeat"); change(s); x["supervision"] = s; }), false));
        cases.Add((200, Mutate(x => x["supervision"] = "invalid"), false));
        using var socket = new TcpListener(IPAddress.Loopback, 0); socket.Start(); int port = ((IPEndPoint)socket.LocalEndpoint).Port; socket.Stop();
        string origin = $"http://127.0.0.1:{port}";
        using var listener = new HttpListener(); listener.Prefixes.Add(origin + "/"); listener.Start();
        var server = Task.Run(async () => {
            for (int i = -1; i < cases.Count; i++)
            {
                var c = await listener.GetContextAsync();
                Check(c.Request.Headers["Authorization"] == "Bearer fixture-token", "coordination auth");
                string body;
                if (i == -1) { Check(c.Request.Url!.AbsolutePath == "/api/v1/admin/session", "session route"); body = "{\"authenticated\":true,\"administratorId\":\"admin\",\"role\":\"admin\",\"authenticationMode\":\"legacy_token\",\"haAdministrationMode\":\"configuration-history\"}"; }
                else { Check(c.Request.HttpMethod == "GET" && c.Request.Url!.AbsolutePath == "/api/v1/ha/coordination", "coordination route"); c.Response.StatusCode = cases[i].code; body = cases[i].body; }
                byte[] bytes = Encoding.UTF8.GetBytes(body); c.Response.ContentType = "application/json"; c.Response.ContentLength64 = bytes.Length; await c.Response.OutputStream.WriteAsync(bytes); c.Response.Close();
            }
        });
        using var client = new ConfigurationHaClient(new Uri(origin)); await client.SignInWithTokenAsync("fixture-token", default);
        for (int i = 0; i < cases.Count; i++)
        {
            try
            {
                var result = await client.ReadCoordinationAsync(default); Check(cases[i].valid, $"accepted invalid case {i}");
                if (i == 0)
                {
                    Check(result!.Configuration!.LocalPermit == true && result.IngressVip!.LocalPermit == null && result.Attempt!.Role == 2, "real contract");
                    Check(result.Supervision == null, "legacy supervision absent");
                    var current = new ConfigurationHaStatus("configuration-history", true, true,
                        new("c", 1, "a", "b", 1, 1, "a", 2, Guid.Empty), true, false, false, null, 0, null);
                    Check(ConfigurationHaClient.CoordinationConflict(result, current) == null, "same scope and permit");
                    Check(ConfigurationHaClient.CoordinationConflict(result, current with { State = current.State! with { Generation = 2 } }) == "scope_mismatch", "cross-scope rejected");
                    Check(ConfigurationHaClient.CoordinationConflict(result, current with { LocalPermit = false }) == "observation_mismatch", "contradictory permit rejected");
                    Check(ConfigurationHaClient.CoordinationConflict(result, current with { State = current.State! with { Epoch = 2 } }) == "observation_mismatch", "different epochs rejected");
                }
                if (i == 2) Check(result!.IngressVip!.LocalPermit == false, "false differs from null");
                if (cases[i].body.Contains("zabbix-trigger") && cases[i].valid)
                    Check(result!.Supervision is not null && result.Configuration!.LocalPermit == true, "advisory parsed without changing permit");
                if (cases[i].code is 404 or 405) Check(result == null, "legacy");
            }
            catch (Exception e) when (e is InvalidOperationException or HttpRequestException or System.Text.Json.JsonException) { Check(!cases[i].valid, $"rejected valid case {i}: {e.Message}"); }
        }
        await server;
        var delayed = client.ReadCoordinationAsync(default);
        var delayedRequest = await listener.GetContextAsync().WaitAsync(TimeSpan.FromSeconds(2));
        try
        {
            Check(delayedRequest.Request.Url!.AbsolutePath == "/api/v1/ha/coordination", "delayed coordination route");
            try { _ = await delayed; Check(false, "optional read should time out"); }
            catch (TimeoutException error) { Check(error.Message == "coordination_read_timeout", "coordination timeout classified"); }
        }
        finally { delayedRequest.Response.Abort(); }
        listener.Stop();
        Console.WriteLine("PASS: coordination HTTP contract, snapshot reconciliation and bounded optional read");
    }
}
