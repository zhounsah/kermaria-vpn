using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

public static class SiteToSiteApiTests
{
    public static async Task Run()
    {
        string root = Path.Combine(Environment.CurrentDirectory, "kvp-site-fixture-" + Guid.NewGuid().ToString("N"));
        try
        {
            var product = new ConfigurationStore(root);
            product.Commit(ProductConfiguration.Empty with { Organizations = [new("fixture", "Fixture")] }, 0, "fixture-admin", "fixture setup");
            var builder = WebApplication.CreateBuilder(); var app = builder.Build();
            string? observed = null; int calls = 0;
            string? helper = Environment.GetEnvironmentVariable("KVP_IPSEC_TEST_AUTHORITY");
            CommercialSiteToSiteApi.Map(app, product, root, () => "fixture-admin", async (bytes, stop) =>
            {
                calls++; using var command = JsonDocument.Parse(bytes); if (command.RootElement.GetProperty("action").GetString() != "validate_ipsec") throw new Exception("action");
                observed = command.RootElement.GetProperty("configuration_json").GetString();
                if (helper is null) return JsonSerializer.SerializeToUtf8Bytes(new { tunnel_id = "site1", configuration_sha256 = Fingerprint(observed!) });
                using var process = Process.Start(new ProcessStartInfo(helper) { UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, CreateNoWindow = true })!;
                var output = process.StandardOutput.ReadToEndAsync(stop);
                await process.StandardInput.BaseStream.WriteAsync(bytes, stop);
                process.StandardInput.Close();
                await process.WaitForExitAsync(stop);
                if (process.ExitCode != 0) throw new Exception("fixture authority failed");
                return Encoding.UTF8.GetBytes(await output);
            });
            var endpoints = ((IEndpointRouteBuilder)app).DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().ToArray();
            async Task<(int, string)> Send(string method, string query = "", string? body = null, string path = "/api/v1/site-to-site")
            {
                var endpoint = endpoints.Single(x => x.RoutePattern.RawText == path && x.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods.Contains(method));
                var ctx = new DefaultHttpContext { RequestServices = app.Services }; ctx.Request.Method = method; ctx.Request.Path = path; ctx.Request.QueryString = new QueryString(query); ctx.Response.Body = new MemoryStream();
                if (body is not null) { var bytes = Encoding.UTF8.GetBytes(body); ctx.Request.Body = new MemoryStream(bytes); ctx.Request.ContentLength = bytes.Length; ctx.Request.ContentType = "application/json"; }
                ctx.Request.Headers["X-Change-Reason"] = "fixture change";
                try { await endpoint.RequestDelegate!(ctx); } catch (InvalidOperationException) { return (409, ""); }
                ctx.Response.Body.Position = 0; return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
            }
            void Check(bool value, string message) { if (!value) throw new Exception(message); }
            const string raw = """
                { "tunnel_id":"site1", "local_address":"192.0.2.10", "wan_interface":"wan0", "remote_endpoint":"peer.example.net", "request_id_base":5000,
                  "ike_version":"ikev1", "authentication": {"type":"pre_shared_key", "credential":"ref1"},
                  "network":{"mode":"policy_based"}, "local_subnets":["10.1.0.0/24"], "remote_subnets":["10.2.0.0/24"], "profile":{"mode":"auto"} }
                """;
            string put = "{\"organizationId\":\"fixture\",\"revision\":0,\"label\":\"Site\",\"configuration\":" + raw + "}";
            foreach (string invalidRevision in new[] { "\"0\"", "null", "true", "{}", "[]", "-1", "1.5" })
            {
                var invalidResult = await Send("PUT", body: put.Replace("\"revision\":0", "\"revision\":" + invalidRevision));
                Check(invalidResult.Item1 == 400, "invalid revision must be rejected as bad request: " + invalidRevision);
            }
            var result = await Send("PUT", body: put); Check(result.Item1 == 200, "put"); Check(observed == raw, "exact input to authority");
            using (var json = JsonDocument.Parse(result.Item2)) { Check(json.RootElement.GetProperty("revision").GetInt32() == 1, "revision"); var draft = json.RootElement.GetProperty("tunnels")[0]; Check(draft.GetProperty("configuration").GetRawText() == raw, "exact returned configuration"); Check(!draft.GetProperty("hasPreSharedKey").GetBoolean(), "external reference"); }
            result = await Send("PUT", body: put); Check(result.Item1 == 409, "stale revision");
            result = await Send("PUT", body: put.Replace("\"revision\":0", "\"revision\":1")); Check(result.Item1 == 409, "cannot overwrite as new");
            result = await Send("GET", $"?organizationId=fixture&tunnelId=site1&configurationSha256={Fingerprint(raw)}", path: "/api/v1/site-to-site/document");
            Check(result == (200, raw), "exact export");
            result = await Send("GET", "?organizationId=fixture"); Check(result.Item1 == 200 && result.Item2.Contains(raw), "persisted snapshot");
            result = await Send("DELETE", "?organizationId=fixture&tunnelId=site1&revision=1"); Check(result.Item1 == 200 && result.Item2.Contains("\"revision\":2"), "delete");
            result = await Send("GET", "?organizationId=missing"); Check(result.Item1 == 404, "unknown organization");
            result = await Send("GET", "?organizationId=fixture", path: "/api/v1/site-to-site/runtime");
            Check(result.Item1 == 200 && result.Item2.Contains("appliance_unconfigured") && result.Item2.Contains("\"available\":false"), "missing appliance has no runtime observations");
            Check(calls == 3, "authority count");
            using var stored = JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "site-to-site.json"))); Check(stored.RootElement.GetProperty("audit").GetArrayLength() == 2, "durable audit");
            if (OperatingSystem.IsWindows())
            {
                const string secret = "fixture-private-psk-value";
                string withSecret = put.Replace("\"revision\":0", "\"revision\":2").Replace("ref1", "ref2").Replace("\"label\":\"Site\"", "\"preSharedKey\":\"" + secret + "\",\"label\":\"Site\"");
                result = await Send("PUT", body: withSecret); Check(result.Item1 == 200 && result.Item2.Contains("\"hasPreSharedKey\":true") && !result.Item2.Contains(secret), "protected secret");
                Check(!File.ReadAllText(Path.Combine(root, "site-to-site.json")).Contains(secret), "plaintext on disk");
                string update = withSecret.Replace("\"revision\":2", $"\"revision\":3,\"expectedTunnelSha256\":\"{Fingerprint(raw.Replace("ref1", "ref2"))}\"");
                result = await Send("PUT", body: update); Check(result.Item1 == 409, "same reference rotation");
                result = await Send("PUT", body: update.Replace("ref2", "ref3")); Check(result.Item1 == 200, "new reference rotation");
                string certificate = withSecret.Replace("\"revision\":2", "\"revision\":4").Replace("\"pre_shared_key\", \"credential\":\"ref2\"", "\"certificate\", \"certificate\":\"cert\", \"remote_ca\":\"ca\"");
                result = await Send("PUT", body: certificate); Check(result.Item1 == 400, "certificate with secret");
            }
            Console.WriteLine($"Site-to-site API fixtures passed ({(helper is null ? "injected validator" : "real Rust validator")})"); await app.DisposeAsync();
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }
    private static string Fingerprint(string document) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(document)));
}
