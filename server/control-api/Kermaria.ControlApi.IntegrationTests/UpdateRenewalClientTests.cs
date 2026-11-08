using System.Net;
using System.Text;
using System.Text.Json;
using Kermaria.Update;

internal static class UpdateRenewalClientTests
{
    private sealed class Item : IDisposable { public void Dispose() { } }
    private sealed class Handler(DateTimeOffset now) : HttpMessageHandler
    {
        public int Calls; public string? FirstBody; public bool BreakChallenge;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Calls++; string body = await request.Content!.ReadAsStringAsync(token);
            if (FirstBody is null) FirstBody = body; else if (FirstBody != body) throw new Exception("Requête en reprise modifiée");
            using var json = JsonDocument.Parse(body);
            if (Calls == 1) return new(HttpStatusCode.ServiceUnavailable);
            return new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(new {
                requestId = json.RootElement.GetProperty("requestId").GetGuid(),
                challenge = BreakChallenge ? "incorrect" : json.RootElement.GetProperty("challenge").GetString(), expiresAt = now.AddMinutes(10)
            }), Encoding.UTF8, "application/json") };
        }
    }
    internal static async Task RunAsync()
    {
        static void Check(bool ok, string message) { if (!ok) throw new Exception(message); }
        string dir = Path.Combine(Path.GetTempPath(), "kvp-renew-client-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
        var now = DateTimeOffset.UtcNow;
        var config = new UpdateServiceConfiguration("kermaria-update-config-v1", "c1", "https://example.invalid/", "https://example.invalid/machine/v1/updates/poll", new string('a',64), new string('b',64), "metadata-fixture", "package-fixture", 60);
        try {
            File.WriteAllText(Path.Combine(dir, "renewal-config.v1.json"), "{\"schema\":\"kermaria-update-renewal-v1\",\"mode\":\"PREPRODUCTION_CANDIDATE\",\"organization\":\"org1\"}");
            using var handler = new Handler(now); using var http = new HttpClient(handler);
            var client = UpdateRenewal.Load(dir, config, "org1", "PREPRODUCTION_CANDIDATE", _ => { }, _ => { })!;
            try { await client.EnsureAsync(http, now, CancellationToken.None); throw new Exception("Erreur réseau acceptée"); } catch (HttpRequestException) { }
            Check(handler.Calls == 1 && File.Exists(Path.Combine(dir, "update-renewal.v1.json")), "Requête non persistée");
            client = UpdateRenewal.Load(dir, config, "org1", "PREPRODUCTION_CANDIDATE", _ => { }, _ => { })!;
            try { await client.EnsureAsync(http, now.AddSeconds(5), CancellationToken.None); throw new Exception("Backoff ignoré"); } catch (InvalidDataException) { }
            Check(handler.Calls == 1, "Appel avant fin du backoff");
            handler.BreakChallenge = true;
            try { await client.EnsureAsync(http, now.AddSeconds(16), CancellationToken.None); throw new Exception("Défi incorrect accepté"); } catch (InvalidDataException) { }
            Check(handler.Calls == 2, "Reprise absente");
            handler.BreakChallenge = false;
            client = UpdateRenewal.Load(dir, config, "org1", "PREPRODUCTION_CANDIDATE", _ => { }, _ => { })!;
            await client.EnsureAsync(http, now.AddSeconds(47), CancellationToken.None);
            Check(handler.Calls == 3, "Reprise après réponse incohérente absente");
            client = UpdateRenewal.Load(dir, config, "org1", "PREPRODUCTION_CANDIDATE", _ => { }, _ => { })!;
            await client.EnsureAsync(http, now.AddSeconds(48), CancellationToken.None);
            Check(handler.Calls == 3, "Grant frais ignoré");
            try { _ = UpdateRenewal.Load(dir, config, "other", "PREPRODUCTION_CANDIDATE", _ => { }, _ => { }); throw new Exception("Organisation étrangère acceptée"); } catch (InvalidDataException) { }
            File.WriteAllText(Path.Combine(dir, "update-renewal.v1.json"), "{}");
            try { _ = UpdateRenewal.Load(dir, config, "org1", "PREPRODUCTION_CANDIDATE", _ => { }, _ => { }); throw new Exception("État altéré accepté"); } catch (Exception e) when (e is InvalidDataException or JsonException) { }
            using var stop = new CancellationTokenSource(); bool polled = false;
            await UpdateWorker.RunAutomaticAsync<Item>(() => false, _ => Task.FromResult("unused"),
                _ => { polled = true; return Task.FromResult(new Item()); }, _ => { }, TimeSpan.FromMinutes(1), _ => { },
                (_, _) => { stop.Cancel(); return Task.CompletedTask; }, stop.Token,
                renew: _ => throw new InvalidDataException("renouvellement indisponible"));
            Check(!polled, "Poll autorisé après échec du renouvellement");
        } finally { Directory.Delete(dir, true); }
        Console.WriteLine("Client renouvellement : reprise, backoff, portée et état protégé simulés.");
    }
}
