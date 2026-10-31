using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

static void Check(bool value, string message)
{
    if (!value) throw new InvalidOperationException(message);
}
static HttpRequestMessage Create(string token, string key, object body, bool reason = true)
{
    var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/hubs") { Content = JsonContent.Create(body) };
    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
    request.Headers.Add("Idempotency-Key", key);
    if (reason) request.Headers.Add("X-Action-Reason", "test de laboratoire");
    return request;
}

var admin = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
var auditor = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
var path = Path.Combine(Path.GetTempPath(), "kvp-audit-" + Guid.NewGuid().ToString("N") + ".jsonl");
try
{
    new LabSettings("", "", "", "", 0).Validate();
    throw new InvalidOperationException("configuration vide acceptée");
}
catch (InvalidOperationException e) when (e.Message.StartsWith("LAB_ONLY", StringComparison.Ordinal)) { }
var app = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", path, 0));
var disposed = false;
try
{
    await app.StartAsync();
    var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!;
    using var client = new HttpClient { BaseAddress = new Uri(addresses.Addresses.Single()) };
    Check((await client.GetAsync("/api/v1/health")).StatusCode == HttpStatusCode.Unauthorized, "accès anonyme");
    client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", admin);
    var health = await (await client.GetAsync("/api/v1/health")).Content.ReadAsStringAsync();
    Check(health.Contains("LAB_ONLY") && health.Contains("unavailable"), "état moteur");
    var key = Guid.NewGuid().ToString();
    Check((await client.SendAsync(Create(auditor, key, new { id = "hub-a", name = "Hub A" }))).StatusCode == HttpStatusCode.Forbidden, "rôle auditeur");
    Check((await client.SendAsync(Create(admin, key, new { id = "hub-a", name = "Hub A" }, false))).StatusCode == HttpStatusCode.BadRequest, "motif obligatoire");
    Check((await client.SendAsync(Create(admin, key, new { id = "hub-a", name = "Hub A", organization = "autre" }))).StatusCode == HttpStatusCode.BadRequest, "injection organisation");
    using (var nullBody = new HttpRequestMessage(HttpMethod.Post, "/api/v1/hubs")
    {
        Content = new StringContent("null", System.Text.Encoding.UTF8, "application/json")
    })
    {
        nullBody.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
        nullBody.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString());
        nullBody.Headers.Add("X-Action-Reason", "test de laboratoire");
        Check((await client.SendAsync(nullBody)).StatusCode == HttpStatusCode.BadRequest, "corps nul refusé");
    }
    using (var textBody = new HttpRequestMessage(HttpMethod.Post, "/api/v1/hubs")
    {
        Content = new StringContent("id=hub-a", System.Text.Encoding.UTF8, "text/plain")
    })
    {
        textBody.Headers.Authorization = new AuthenticationHeaderValue("Bearer", admin);
        Check((await client.SendAsync(textBody)).StatusCode == HttpStatusCode.UnsupportedMediaType, "contenu non JSON refusé");
    }
    Check((await client.SendAsync(Create(admin, key, new { id = "hub-a", name = "Hub A" }))).StatusCode == HttpStatusCode.Created, "création");
    Check((await client.GetAsync("/api/v1/hubs/hub-a")).StatusCode == HttpStatusCode.OK, "détail du hub");
    Check((await client.GetAsync("/api/v1/hubs/other")).StatusCode == HttpStatusCode.NotFound, "hub absent");
    Check((await client.SendAsync(Create(admin, key, new { id = "hub-a", name = "Hub A" }))).StatusCode == HttpStatusCode.OK, "idempotence");
    Check((await client.SendAsync(Create(admin, key, new { id = "hub-b", name = "Hub B" }))).StatusCode == HttpStatusCode.Conflict, "anti-rejeu");
    var hubs = await (await client.GetAsync("/api/v1/hubs")).Content.ReadAsStringAsync();
    Check(hubs.Contains("hub-a") && !hubs.Contains("hub-b") && hubs.Contains("org-lab"), "isolation des données");
    var audit = await client.GetStringAsync("/api/v1/audit");
    Check(audit.Contains("forbidden") && audit.Contains("invalid_json") && audit.Contains("invalid_request") &&
        audit.Contains("invalid_content_type") &&
        audit.Contains("accepted") && audit.Contains("idempotent_replay") && audit.Contains("replay_conflict"), "audit");
    Check(!audit.Contains(admin) && !audit.Contains(auditor), "secret dans audit");
    await app.StopAsync();
    await app.DisposeAsync();
    disposed = true;
    app = ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", path, 0));
    disposed = false;
    await app.StartAsync();
    var afterRestart = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
    using var client2 = new HttpClient { BaseAddress = new Uri(afterRestart) };
    Check((await client2.SendAsync(Create(admin, key, new { id = "hub-a", name = "Hub A" }))).StatusCode == HttpStatusCode.OK, "idempotence après redémarrage");
    Check((await client2.SendAsync(Create(admin, key, new { id = "hub-b", name = "Hub B" }))).StatusCode == HttpStatusCode.Conflict, "anti-rejeu après redémarrage");
    await app.StopAsync();
    await app.DisposeAsync();
    disposed = true;
    await File.AppendAllTextAsync(path, "{invalid json" + Environment.NewLine);
    try
    {
        ControlApi.Build([], new LabSettings(admin, auditor, "org-lab", path, 0));
        throw new InvalidOperationException("journal corrompu accepté");
    }
    catch (System.Text.Json.JsonException) { }
    Console.WriteLine("LAB_ONLY : tests HTTP authentification, rôle, organisation, idempotence persistante et audit réussis.");
}
finally
{
    if (!disposed)
    {
        await app.StopAsync();
        await app.DisposeAsync();
    }
    if (File.Exists(path)) File.Delete(path);
}
