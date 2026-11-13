using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

// LAB_ONLY: talks to the real separately started Rust engine and live QUIC probe.
internal static class RealEnginePlanTests
{
    private static void Check(bool value, string message) { if (!value) throw new InvalidOperationException(message); }
    public static async Task RunAsync()
    {
        var enginePort = int.Parse(Environment.GetEnvironmentVariable("KVP_REAL_ENGINE_PORT")!);
        var readToken = Environment.GetEnvironmentVariable("KVP_REAL_ENGINE_TOKEN")!;
        var controlToken = Environment.GetEnvironmentVariable("KVP_REAL_CONTROL_TOKEN")!;
        var admin = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var auditor = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var auditPath = Path.Combine(Path.GetTempPath(), "kvp-real-plan-" + Guid.NewGuid().ToString("N"));
        const string origin = "http://127.0.0.1:5173";
        var settings = new LabSettings(admin, auditor, "org-a", auditPath, 0, enginePort, readToken, controlToken, origin);
        using var engine = new EngineStatusClient(settings);
        var sessions = await engine.ReadEffectiveSessions("org-a", default);
        Check(sessions is not null && sessions.Sessions.Length == 1, "session moteur réelle requise");
        var observed = sessions!.Sessions.Single();
        Check(observed.HubId == "hub-a" && observed.PortId == 1 && observed.State == "connected", "identité de session réelle");
        var (grantStatus, grant) = await engine.ReadEffectiveL3("org-a", observed.HubId, observed.PortId, observed.CertificateThumbprint!, sessions.Revision, observed.Generation, default);
        Check(grantStatus == 200 && grant is not null, $"droits L3 réels indisponibles : {grantStatus}");
        var contract = ProviderPlanContract.Prepare(new Principal("test", "admin", "org-a"), new ProviderPlanInput("quic-lab", "quic", "L3", ["10.2.0.0/24"], ["internal.example"]), new SessionTarget(observed.HubId, observed.PortId, observed.Generation), sessions, grant, Guid.NewGuid(), new string('a', 64), Guid.NewGuid().ToString("N"));
        Check(contract is not null, "contrat de plan réel incompatible");
        var target = new { hubId = observed.HubId, portId = observed.PortId, generation = observed.Generation };
        var input = new { providerId = "quic-lab", protocol = "quic", layer = "L3", routes = new[] { "10.2.0.0/24" }, dnsSuffixes = new[] { "internal.example" }, target };
        var app = ControlApi.Build([], settings);
        try {
            await app.StartAsync();
            using var client = new HttpClient(new HttpClientHandler { UseCookies = false }) { BaseAddress = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()) };
            async Task<(string Cookie,string Csrf)> Login(string token) {
                using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/admin-session/login");
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token); req.Headers.Add("Origin", origin); req.Headers.Add("X-KVPN-Login", "1");
                using var res = await client.SendAsync(req); Check(res.StatusCode == HttpStatusCode.OK, "session API");
                using var json = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
                return (res.Headers.GetValues("Set-Cookie").Single().Split(';')[0], json.RootElement.GetProperty("csrf").GetString()!);
            }
            var a = await Login(admin); var b = await Login(auditor);
            using (var runtimeRequest = new HttpRequestMessage(HttpMethod.Get, "/api/v1/engine/provider-runtime")) {
                runtimeRequest.Headers.Add("Cookie", a.Cookie);
                using var response = await client.SendAsync(runtimeRequest);
                Check(response.StatusCode == HttpStatusCode.OK, "endpoint runtime réel indisponible");
                var runtime = await response.Content.ReadFromJsonAsync<ProviderRuntimeEvidence>();
                Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true &&
                    ProviderPlanContract.ValidCorrelationId(response.Headers.GetValues("X-Correlation-ID").Single()) &&
                    runtime?.Runs.Length == 0 && runtime.Activation == "unavailable", "aucun runtime inventé dans moteur frais");
                Console.WriteLine("LAB_ONLY supervision API .NET → Rust réelle : capture vide, corrélation et no-store ; aucun cycle HOLD inventé");
            }
            using (var authorityRequest = new HttpRequestMessage(HttpMethod.Get, "/api/v1/engine/provider-authority")) {
                authorityRequest.Headers.Add("Cookie", a.Cookie);
                using var response = await client.SendAsync(authorityRequest);
                Check(response.StatusCode == HttpStatusCode.OK, "endpoint autorité réel indisponible");
                var evidence = await response.Content.ReadFromJsonAsync<ProviderAuthorityEvidence>();
                Check(response.StatusCode == HttpStatusCode.OK && response.Headers.CacheControl?.NoStore == true && evidence is not null,
                    "inventaire d'autorité réel indisponible via API");
                var admitted = evidence!.Inventory.Ports.Single(p => p.Session == "admitted");
                Check(evidence.Inventory.SessionsObserved == 1 && admitted.HubId == observed.HubId && admitted.PortId == observed.PortId &&
                    admitted.Generation == observed.Generation && evidence.Inventory.PolicyRevision.ToString() == sessions.Revision &&
                    evidence.Inventory.PolicySha256 == grant!.PolicySha256 && evidence.MachineOwnership == "unavailable" && evidence.Activation == "unavailable",
                    "corrélation exacte API/autorité/mTLS/politique requise sans admission provider");
                Console.WriteLine("LAB_ONLY autorité moteur réelle → API : génération mTLS et politique exactes, activation indisponible");
            }
            async Task<HttpStatusCode> Send(object payload, string? cookie, string? csrf, string? requestOrigin, string key) {
                using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/engine/providers/plan") { Content = JsonContent.Create(payload) };
                if (cookie is not null) req.Headers.Add("Cookie", cookie);
                if (csrf is not null) req.Headers.Add("X-KVPN-CSRF", csrf);
                if (requestOrigin is not null) req.Headers.Add("Origin", requestOrigin);
                req.Headers.Add("Idempotency-Key", key); req.Headers.Add("X-Action-Reason", "test local consultatif");
                using var res = await client.SendAsync(req);
                if (res.StatusCode == HttpStatusCode.ServiceUnavailable) {
                    using var json = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
                    Check(json.RootElement.GetProperty("result").GetString() == "unavailable" && !json.RootElement.GetProperty("fallback").GetBoolean(), "refus honnête sans fallback");
                    Check(!json.RootElement.ToString().Contains("connected", StringComparison.OrdinalIgnoreCase), "aucune prétention Connected");
                }
                return res.StatusCode;
            }
            var key = Guid.NewGuid().ToString("D");
            Check(await Send(input, null, null, origin, key) == HttpStatusCode.Unauthorized, "authentification requise");
            Check(await Send(input, b.Cookie, b.Csrf, origin, key) == HttpStatusCode.Forbidden, "RBAC auditeur");
            Check(await Send(input, a.Cookie, null, origin, key) == HttpStatusCode.Forbidden, "CSRF requis");
            Check(await Send(input, a.Cookie, a.Csrf, "http://attacker.invalid", key) == HttpStatusCode.Forbidden, "origine refusée");
            Check(await Send(new { input.providerId, input.protocol, input.layer, input.routes, input.dnsSuffixes, input.target, organization = "org-b" }, a.Cookie, a.Csrf, origin, key) == HttpStatusCode.BadRequest, "organisation injectée");
            Check(await Send(input, a.Cookie, a.Csrf, origin, key) == HttpStatusCode.ServiceUnavailable, "refus réel du moteur");
            Check(await Send(input, a.Cookie, a.Csrf, origin, key) == HttpStatusCode.ServiceUnavailable, "reprise identique indisponible");
            Check(await Send(new { input.providerId, input.protocol, input.layer, routes = new[] { "10.3.0.0/24" }, input.dnsSuffixes, input.target }, a.Cookie, a.Csrf, origin, key) == HttpStatusCode.Conflict, "rejeu divergent");
            using var auditReader = new StreamReader(new FileStream(auditPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
            var audit = await auditReader.ReadToEndAsync();
            Check(audit.Contains("engine_refused_unavailable") && audit.Contains("replay_conflict") && audit.Contains("forbidden"), $"audit : moteur={audit.Contains("engine_refused_unavailable")}, rejeu={audit.Contains("replay_conflict")}, refus={audit.Contains("forbidden")}, inattendu={audit.Contains("engine_response_untrusted")}, transport={audit.Contains("engine_unavailable")}");
            Check(!audit.Contains(controlToken) && !audit.Contains("10.2.0.0/24") && !audit.Contains("test local consultatif"), "audit sans secrets ou droits bruts");
            Console.WriteLine("LAB_ONLY API réelle → moteur Rust réel : POST observé 503, contrôles négatifs OK");
        } finally { await app.StopAsync(); await app.DisposeAsync(); if (File.Exists(auditPath)) File.Delete(auditPath); }
    }
}
