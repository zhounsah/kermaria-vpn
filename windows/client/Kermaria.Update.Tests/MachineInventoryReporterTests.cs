using System.Net;
using System.Text;
using Kermaria.Update;

internal static class MachineInventoryReporterTests
{
    internal static async Task RunAsync()
    {
        string root = Path.Combine(Path.GetTempPath(), "kvp-inventory-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var origin = new Uri("https://updates.example/");
        string binding = MachineInventoryReporter.Binding("client-a", origin, new string('a', 64));
        try {
            using (var initialized = new MachineInventoryReporter(root, binding, _ => { }, _ => { }, true)) { }
            var requests = new List<(string Key, string Body)>();
            HttpClient Client(HttpStatusCode status) => new(new CaptureHandler(status, requests));
            var first = ("{D155A59C-A11A-4DEE-8956-18239F84808D}", new Version(0, 1, 3));
            using (var reporter = new MachineInventoryReporter(root, binding, _ => { }, _ => { })) {
                using var unavailable = Client(HttpStatusCode.ServiceUnavailable);
                Check(await reporter.ReportAsync(unavailable, origin, first, CancellationToken.None) == "inventory_unavailable", "503 reconnu comme reçu");
            }
            using (var reporter = new MachineInventoryReporter(root, binding, _ => { }, _ => { })) {
                using var available = Client(HttpStatusCode.OK);
                Check(await reporter.ReportAsync(available, origin, first, CancellationToken.None) == "inventory_reported", "Reprise non acquittée");
                Check(requests[0] == requests[1], "Reprise non idempotente");
                Check(await reporter.ReportAsync(available, origin, first, CancellationToken.None) == "inventory_reported", "Heartbeat non acquitté");
                Check(requests[2].Key != requests[1].Key && requests[2].Body.Contains("\"sequence\":2", StringComparison.Ordinal), "Séquence de heartbeat absente");
                using var retry = Client(HttpStatusCode.ServiceUnavailable);
                Check(await reporter.ReportAsync(retry, origin, first, CancellationToken.None) == "inventory_unavailable", "Échec non reconnu");
                var upgraded = ("{F8D30CC2-1D0E-4C89-8E8D-33659A5CB23D}", new Version(0, 1, 4));
                Check(await reporter.ReportAsync(available, origin, upgraded, CancellationToken.None) == "inventory_reported", "Version changée non déclarée");
                Check(requests[^1].Body.Contains("\"productVersion\":\"0.1.4\"", StringComparison.Ordinal) &&
                    requests[^1].Body.Contains("\"sequence\":4", StringComparison.Ordinal), "Ancienne version renvoyée après changement");
            }
            try { using var mismatch = new MachineInventoryReporter(root, new string('B', 64), _ => { }, _ => { }); throw new Exception("Autre identité acceptée"); }
            catch (InvalidDataException) { }
            File.WriteAllText(Path.Combine(root, "machine-inventory.v1.json"),
                System.Text.Json.JsonSerializer.Serialize(new { format = 1, binding, sequence = 5,
                    eventId = Guid.NewGuid().ToString("D"), productVersion = (string?)null,
                    productCode = first.Item1, acknowledged = false }));
            try { using var malformed = new MachineInventoryReporter(root, binding, _ => { }, _ => { }); throw new Exception("Version nulle acceptée"); }
            catch (InvalidDataException) { }
        } finally { Directory.Delete(root, true); }
    }

    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
    private sealed class CaptureHandler(HttpStatusCode status, List<(string Key, string Body)> requests) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Check(request.Method == HttpMethod.Post && request.RequestUri?.AbsolutePath == "/machine/v1/updates/inventory", "Endpoint invalide");
            var body = await request.Content!.ReadAsStringAsync(cancellationToken);
            requests.Add((request.Headers.GetValues("Idempotency-Key").Single(), body));
            return new HttpResponseMessage(status);
        }
    }
}
