using System.Net;
using System.Security.Cryptography;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

public static class MachineInventoryTests
{
    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
    private static void Reject<T>(Action action) where T : Exception { try { action(); } catch (T) { return; } throw new Exception("Refus attendu : " + typeof(T).Name); }
    public static async Task RunAsync()
    {
        var dir = Path.Combine(Path.GetTempPath(), "kvpn-inventory-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var noCheck = (string _) => { };
        var admin = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)); var auditor = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var certA = new string('a', 64); var certB = new string('b', 64);
        var key = Guid.NewGuid().ToString("D"); var now = DateTimeOffset.UtcNow;
        var product = "{D155A59C-A11A-4DEE-8956-18239F84808D}";
        var valid = Encoding.UTF8.GetBytes($"{{\"productVersion\":\"0.1.3\",\"productCode\":\"{product}\",\"sequence\":1}}");
        var report = MachineInventoryStore.Parse(valid, key);
        Reject<InvalidDataException>(() => MachineInventoryStore.Parse(Encoding.UTF8.GetBytes($"{{\"productVersion\":\"0.01.3\",\"productCode\":\"{product}\",\"sequence\":1}}"), key));
        Reject<InvalidDataException>(() => MachineInventoryStore.Parse(Encoding.UTF8.GetBytes($"{{\"productVersion\":\"0.1.3\",\"productCode\":\"{product.ToLowerInvariant()}\",\"sequence\":1}}"), key));
        Reject<InvalidDataException>(() => MachineInventoryStore.Parse(Encoding.UTF8.GetBytes($"{{\"productVersion\":\"0.1.3\",\"productVersion\":\"0.1.2\",\"productCode\":\"{product}\",\"sequence\":1}}"), key));
        Reject<InvalidDataException>(() => MachineInventoryStore.Parse(Encoding.UTF8.GetBytes($"{{\"productVersion\":\"0.1.3\",\"productCode\":\"{product}\",\"sequence\":1,\"extra\":true}}"), key));
        Reject<InvalidDataException>(() => MachineInventoryStore.Parse(new byte[2049], key));
        Reject<InvalidDataException>(() => MachineInventoryStore.Parse(valid, key.ToUpperInvariant()));
        try {
            using (var store = new MachineInventoryStore(dir, true, noCheck, noCheck)) {
                Check(store.Read("org-a").Length == 0, "Inventaire initial non vide");
                Check(store.Record("org-a", "client-a", certA, key, report, now), "Premier relevé refusé");
                Check(!store.Record("org-a", "client-a", certA, key, report, now.AddSeconds(1)), "Rejeu non idempotent");
                Reject<MachineInventoryConflictException>(() => store.Record("org-a", "client-a", certA, key, report with { ProductVersion = "0.1.2" }, now));
                Reject<MachineInventoryConflictException>(() => store.Record("org-a", "client-a", certA, Guid.NewGuid().ToString("D"), report, now));
                Reject<MachineInventoryConflictException>(() => store.Record("org-a", "client-a", certB, Guid.NewGuid().ToString("D"), report with { Sequence = 2 }, now));
                Reject<MachineInventoryConflictException>(() => store.Record("org-b", "client-b", certA, Guid.NewGuid().ToString("D"), report, now));
                Check(store.Record("org-b", "client-b", certB, Guid.NewGuid().ToString("D"), report, now), "Autre organisation refusée");
                Check(store.Record("org-a", "client-a", certA, Guid.NewGuid().ToString("D"), report with { Sequence = 2, ProductVersion = "0.1.4" }, now.AddSeconds(1)), "Nouvelle séquence refusée");
                var concurrentKey = Guid.NewGuid().ToString("D");
                var concurrent = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
                    store.Record("org-a", "client-a", certA, concurrentKey, report with { Sequence = 3, ProductVersion = "0.1.5" }, now.AddSeconds(2)))));
                Check(concurrent.Count(x => x) == 1, "Concurrence non idempotente");
                Check(store.Read("org-a").Single().Report.ProductVersion == "0.1.5" && store.Read("org-b").Single().Report.ProductVersion == "0.1.3", "Filtrage ou version erronés");
                using (var saved = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "machine-inventory.v1.json"))))
                    Check(saved.RootElement.GetProperty("entries").GetArrayLength() == 2, "Anciens relevés conservés jusqu'à saturation");
                var app = ControlApi.Build([], new LabSettings(admin, auditor, "org-a", Path.Combine(dir, "audit.jsonl"), 0), inventory: store);
                try {
                    await app.StartAsync();
                    var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
                    using var http = new HttpClient { BaseAddress = new Uri(address) };
                    using (var anonymous = await http.GetAsync("/api/v1/updates/inventory")) Check(anonymous.StatusCode == HttpStatusCode.Unauthorized, "Lecture anonyme");
                    http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", auditor);
                    using (var response = await http.GetAsync("/api/v1/updates/inventory")) {
                        Check(response.StatusCode == HttpStatusCode.OK, "Lecture observateur refusée");
                        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                        var rows = json.RootElement.GetProperty("reports");
                        Check(rows.GetArrayLength() == 1 && rows[0].GetProperty("clientId").GetString() == "client-a" &&
                            rows[0].GetProperty("productVersion").GetString() == "0.1.5" && rows[0].GetProperty("receivedAt").GetDateTimeOffset() == now.AddSeconds(2), "Données HTTP incorrectes");
                    }
                    using (var wrongListener = await http.PostAsync("/machine/v1/updates/inventory", new StringContent("{}", Encoding.UTF8, "application/json")))
                        Check(wrongListener.StatusCode == HttpStatusCode.NotFound, "Endpoint machine accessible sur le listener administratif");
                } finally { await app.StopAsync(); await app.DisposeAsync(); }
            }
            using (var reopened = new MachineInventoryStore(dir, false, noCheck, noCheck)) {
                Check(reopened.Read("org-a").Single().Report.ProductVersion == "0.1.5", "Reprise perdue");
                Reject<MachineInventoryConflictException>(() => reopened.Record("org-a", "client-a", certA, Guid.NewGuid().ToString("D"), report, now.AddSeconds(2)));
                File.AppendAllText(Path.Combine(dir, "machine-inventory.v1.json"), " ");
                Reject<InvalidDataException>(() => reopened.Read("org-a"));
            }
        } finally { Directory.Delete(dir, true); }
        Console.WriteLine("Inventaire : validation, idempotence, séquence, reprise, isolation et HTTP local vérifiés.");
    }
}
