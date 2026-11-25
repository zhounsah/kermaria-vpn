using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Kermaria.Server.Admin;

// Local HTTP fixtures exercise the client contract, not a live ingress service.
static class IngressRuntimeTests
{
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static async Task Reject(Func<Task> action, string message)
    {
        try { await action(); }
        catch (Exception e) when (e is InvalidOperationException or HttpRequestException or JsonException or ArgumentException) { return; }
        throw new Exception(message);
    }

    public static async Task Run()
    {
        string scope = new('a', 64), digest = new('b', 64);
        string Session(string mode, string capability, bool editable = false) =>
            "{\"authenticated\":true,\"administratorId\":\"admin\",\"role\":\"admin\",\"authenticationMode\":\"legacy_token\",\"haAdministrationMode\":\"" + mode + "\",\"ingressPreferenceAdministrationEnabled\":" + (editable ? "true" : "false") + capability + "}";
        string Runtime() => JsonSerializer.Serialize(new
        {
            schema = "kermaria-ingress-runtime-v1", scope, configSha256 = digest,
            observedAtUtc = DateTimeOffset.UtcNow, listenerBound = true, selectionReady = true,
            preferredBackendId = "one", preferenceRevision = 1,
            backends = new[] { new { backendId = "one", ready = true, activeRelays = 2, observationAgeMs = (long?)10 },
                               new { backendId = "two", ready = false, activeRelays = 0, observationAgeMs = (long?)25 } }
        });
        string Preference(ulong revision = 1, string? preferred = "one", string? otherScope = null) =>
            JsonSerializer.Serialize(new { scope = otherScope ?? scope, allowedBackendIds = new[] { "one", "two" }, revision, preferredBackendId = preferred });

        using var socket = new TcpListener(IPAddress.Loopback, 0); socket.Start(); int port = ((IPEndPoint)socket.LocalEndpoint).Port; socket.Stop();
        string origin = $"http://127.0.0.1:{port}";
        using var listener = new HttpListener(); listener.Prefixes.Add(origin + "/"); listener.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var queue = new Queue<(string Path, string Method, string Body, int Code)>();
        void Add(string path, string body, int code = 200, string method = "GET") => queue.Enqueue((path, method, body, code));
        const string sessionPath = "/api/v1/admin/session", runtimePath = "/api/v1/engine-setup/ingress/relay/runtime", preferencePath = "/api/v1/engine-setup/ingress/relay/preference";
        foreach (string mode in new[] { "configuration-history", "windows-engine" })
            foreach (string capability in new[] { "", ",\"ingressRuntimeObservationEnabled\":false", ",\"ingressRuntimeObservationEnabled\":\"true\"" })
                Add(sessionPath, Session(mode, capability));
        Add(sessionPath, Session("unsupported", ",\"ingressRuntimeObservationEnabled\":true"));
        foreach (string mode in new[] { "configuration-history", "windows-engine" })
        {
            Add(sessionPath, Session(mode, ",\"ingressRuntimeObservationEnabled\":true"));
            Add(runtimePath, Runtime());
        }
        Add(sessionPath, Session("windows-engine", ",\"ingressRuntimeObservationEnabled\":true", true));
        Add(preferencePath, Preference()); // editable review
        Add(preferencePath, Preference()); // independent comparison read
        Add(runtimePath, Runtime());
        Add(preferencePath, Preference(2, "two"), method: "PUT");
        Add(preferencePath, Preference(2, "two"));
        Add(preferencePath, Preference(1, "one", new string('c', 64)));
        Add(preferencePath, Preference(0, null));
        string valid = Runtime();
        var invalid = new[]
        {
            valid[..^1] + ",\"extra\":true}", valid[..^1] + ",\"schema\":\"kermaria-ingress-runtime-v1\"}",
            valid.Replace("\"schema\":\"kermaria-ingress-runtime-v1\",", ""),
            valid.Replace("kermaria-ingress-runtime-v1", "unknown"),
            valid.Replace(scope, scope.ToUpperInvariant()), valid.Replace(digest, "invalid"),
            valid.Replace("\"listenerBound\":true", "\"listenerBound\":\"true\""),
            valid.Replace("\"listenerBound\":true", "\"listenerBound\":false"),
            valid.Replace("\"preferenceRevision\":1", "\"preferenceRevision\":0"),
            valid.Replace("\"preferredBackendId\":\"one\"", "\"preferredBackendId\":\"missing\""),
            valid.Replace("\"backendId\":\"two\"", "\"backendId\":\"one\""),
            valid.Replace("\"activeRelays\":2", "\"activeRelays\":-1"),
            valid.Replace("\"observationAgeMs\":10", "\"observationAgeMs\":null"),
            valid.Replace("\"observationAgeMs\":25", "\"observationAgeMs\":-1"),
            valid.Replace("\"ready\":true", "\"ready\":1"),
            valid.Replace("\"activeRelays\":2", "\"activeRelays\":10001"),
            valid.Replace("\"backendId\":\"one\"", "\"backendId\":\"one\",\"extra\":1")
        };
        string Change(Action<System.Text.Json.Nodes.JsonObject> change)
        {
            var obj = System.Text.Json.Nodes.JsonNode.Parse(valid)!.AsObject();
            change(obj); return obj.ToJsonString();
        }
        var moreInvalid = new[]
        {
            Change(o => o["observedAtUtc"] = "2026-11-25T12:00:00+01:00"),
            Change(o => o["observedAtUtc"] = "not-a-date"),
            Change(o => o["backends"] = new System.Text.Json.Nodes.JsonArray()),
            Change(o => o["backends"]!.AsArray()[0]!["backendId"] = " "),
            Change(o => { o["backends"]!.AsArray()[0]!["activeRelays"] = 6000; o["backends"]!.AsArray()[1]!["activeRelays"] = 4001; }),
            Change(o => o["preferredBackendId"] = null),
            Change(o => o["backends"]!.AsArray()[0]!["ready"] = false),
            Change(o => o["preferenceRevision"] = -1),
        };
        foreach (string body in invalid.Concat(moreInvalid)) Add(runtimePath, body);
        Add(runtimePath, "{\"available\":false}", 503);

        var server = Task.Run(async () =>
        {
            while (queue.Count > 0)
            {
                var expected = queue.Dequeue();
                var context = await listener.GetContextAsync().WaitAsync(deadline.Token);
                try
                {
                    Check(context.Request.HttpMethod == expected.Method && context.Request.Url!.AbsolutePath == expected.Path, "unexpected ingress request");
                    Check(context.Request.Headers["Authorization"] == "Bearer fixture-token", "ingress authentication");
                    if (expected.Method == "PUT")
                    {
                        Check(context.Request.Headers["Origin"] == origin, "save origin");
                        using var body = await JsonDocument.ParseAsync(context.Request.InputStream, cancellationToken: deadline.Token);
                        Check(body.RootElement.GetProperty("baseRevision").GetUInt64() == 1 && body.RootElement.GetProperty("preferredBackendId").GetString() == "two" && body.RootElement.GetProperty("expectedScope").GetString() == scope, "editable review preserved");
                    }
                    byte[] bytes = Encoding.UTF8.GetBytes(expected.Body); context.Response.StatusCode = expected.Code;
                    context.Response.ContentType = "application/json"; context.Response.ContentLength64 = bytes.Length;
                    await context.Response.OutputStream.WriteAsync(bytes, deadline.Token); context.Response.Close();
                }
                catch { context.Response.Abort(); throw; }
            }
        });
        try
        {
            foreach (string mode in new[] { "configuration-history", "windows-engine" })
                foreach (int _ in Enumerable.Range(0, 3))
                {
                    using var client = new ConfigurationHaClient(new Uri(origin));
                    var s = await client.SignInWithTokenAsync("fixture-token", deadline.Token);
                    Check(!s.IngressRuntimeObservationEnabled, "capability requires explicit boolean true");
                    await Reject(() => client.ReadIngressRuntimeAsync(deadline.Token), "runtime gate bypassed");
                    await Reject(() => client.ReadIngressPreferenceForComparisonAsync(deadline.Token), "comparison gate bypassed");
                }
            using (var unsupported = new ConfigurationHaClient(new Uri(origin)))
            {
                await unsupported.SignInWithTokenAsync("fixture-token", deadline.Token);
                await Reject(() => unsupported.ReadIngressRuntimeAsync(deadline.Token), "unsupported mode accepted");
                await Reject(() => unsupported.ReadIngressPreferenceForComparisonAsync(deadline.Token), "unsupported comparison mode accepted");
            }
            foreach (string mode in new[] { "configuration-history", "windows-engine" })
            {
                using var client = new ConfigurationHaClient(new Uri(origin));
                var session = await client.SignInWithTokenAsync("fixture-token", deadline.Token);
                Check(session.IngressRuntimeObservationEnabled, "explicit runtime capability");
                var observed = await client.ReadIngressRuntimeAsync(deadline.Token);
                Check(observed is not null, "valid observation including unready backend with age");
            }
            using var active = new ConfigurationHaClient(new Uri(origin));
            await active.SignInWithTokenAsync("fixture-token", deadline.Token);
            var editable = await active.ReadIngressPreferenceAsync(deadline.Token);
            var saved = await active.ReadIngressPreferenceForComparisonAsync(deadline.Token);
            var runtime = await active.ReadIngressRuntimeAsync(deadline.Token);
            Check(ConfigurationHaClient.CompareIngressRuntimePreference(runtime, saved) == true, "matching preference");
            Check(ConfigurationHaClient.CompareIngressRuntimePreference(runtime, saved with { Revision = 2 }) == false, "revision divergence");
            Check(ConfigurationHaClient.CompareIngressRuntimePreference(runtime, saved with { PreferredBackendId = "two" }) == false, "backend divergence");
            Check(ConfigurationHaClient.CompareIngressRuntimePreference(runtime with { PreferenceRevision = null }, saved) is null, "runtime without dynamic revision cannot be compared");
            Check(ConfigurationHaClient.CompareIngressRuntimePreference(runtime, saved with { AllowedBackendIds = new[] { "two", "one" } }) is null, "different backend scope cannot be compared");
            await active.SaveIngressPreferenceAsync(editable, "two", "fixture review", deadline.Token);
            var changed = await active.ReadIngressPreferenceForComparisonAsync(deadline.Token);
            Check(ConfigurationHaClient.CompareIngressRuntimePreference(runtime, changed) == false, "different revision and preferred backend");
            var foreign = await active.ReadIngressPreferenceForComparisonAsync(deadline.Token);
            Check(ConfigurationHaClient.CompareIngressRuntimePreference(runtime, foreign) is null, "different scopes cannot be compared");
            var unset = await active.ReadIngressPreferenceForComparisonAsync(deadline.Token);
            Check(ConfigurationHaClient.CompareIngressRuntimePreference(runtime, unset) is null, "unset saved preference cannot be compared");
            foreach (string _ in invalid.Concat(moreInvalid)) await Reject(() => active.ReadIngressRuntimeAsync(deadline.Token), "invalid runtime response accepted");
            try { await active.ReadIngressRuntimeAsync(deadline.Token); throw new Exception("503 accepted as observation"); }
            catch (HttpRequestException e) { Check(e.StatusCode == HttpStatusCode.ServiceUnavailable, "503 status preserved"); }
            await server.WaitAsync(deadline.Token);
            Check(queue.Count == 0, "all fixture requests consumed");
        }
        finally { listener.Stop(); }
        Console.WriteLine("PASS: ingress runtime HTTP contract, capability, comparison and independent review");
    }
}
