using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

internal static class PortChangeApiTests
{
    public static async Task Run()
    {
        static void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
        var builder = WebApplication.CreateBuilder(); builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        await using var engine = builder.Build(); int calls = 0; string captured = "";
        engine.MapPost("/internal/v1/port-changes", async (HttpContext c) => {
            calls++; captured = await new StreamReader(c.Request.Body).ReadToEndAsync();
            using var doc = JsonDocument.Parse(captured); var root = doc.RootElement;
            var body = JsonSerializer.SerializeToUtf8Bytes(new { mode="LAB_ONLY", organization=root.GetProperty("organization").GetString(), idempotencyKey=root.GetProperty("idempotencyKey").GetString(), state="requested", revision=1 });
            c.Response.StatusCode = 201; c.Response.ContentType = "application/json"; c.Response.ContentLength = body.Length;
            await c.Response.Body.WriteAsync(body);
        });
        await engine.StartAsync();
        var enginePort = new Uri(engine.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port;
        var admin = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)); var auditor = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var audit = Path.Combine(Path.GetTempPath(), "port-change-test-" + Guid.NewGuid().ToString("N"));
        await using var api = ControlApi.Build([], new LabSettings(admin, auditor, "org-a", audit, 0, enginePort, new string('a',32), new string('b',32)));
        await api.StartAsync();
        try {
            using var client = new HttpClient { BaseAddress = new Uri(api.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()) };
            var payload = new { hubId="hub",portId=1,certificateThumbprint=new string('c',64),baseRevision=1,baseSha256=new string('d',64),change=new { operation="revoke_certificate" } };
            async Task<HttpResponseMessage> Send(string token, object data) {
                using var request = new HttpRequestMessage(HttpMethod.Post,"/api/v1/engine/port-changes") { Content=JsonContent.Create(data) };
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer",token); request.Headers.Add("Idempotency-Key","391a568f-bec0-4924-badd-94c5fa0b8caa"); request.Headers.Add("X-Action-Reason","test local"); return await client.SendAsync(request);
            }
            Check((await Send(auditor,payload)).StatusCode == HttpStatusCode.Forbidden && calls == 0,"auditeur refusé avant moteur");
            Check((await Send(admin,new { payload.hubId,payload.portId,payload.certificateThumbprint,payload.baseRevision,payload.baseSha256,payload.change,organization="org-b" })).StatusCode == HttpStatusCode.BadRequest && calls == 0,"organisation injectée refusée");
            using var accepted = await Send(admin,payload);
            Check(accepted.StatusCode == HttpStatusCode.Created && calls == 1 && captured.Contains("\"organization\":\"org-a\"") && captured.Contains("\"operation\":\"revoke_certificate\"") && !captured.Contains("test local"),"demande administrateur transmise et motif haché");
            Check((await Send(admin,new { payload.hubId,portId=2,payload.certificateThumbprint,payload.baseRevision,payload.baseSha256,payload.change })).StatusCode == HttpStatusCode.Conflict && calls == 1,"rejeu modifié refusé avant moteur");
            using var reader = new StreamReader(new FileStream(audit, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
            Check((await reader.ReadToEndAsync()).Contains("engine.port.change"),"audit");
        } finally { await api.StopAsync(); await engine.StopAsync(); }
        Console.WriteLine("PASS changement de port API : RBAC, portée, transfert et audit sur moteur double.");
    }
}
