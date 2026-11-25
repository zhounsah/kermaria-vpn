using System.Net;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Kermaria.Configuration;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

internal static class HaConfigurationReadRegression
{
    internal static async Task RunAsync()
    {
        string root = Path.Combine(Directory.GetCurrentDirectory(), ".kermaria-ha-read-" + Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(root);
        string[] fixtures = ["missing", "empty", "untrusted", "file-at-directory", "missing-data-root"];
        try
        {
            var assembly = typeof(CommercialControl).Assembly;
            var settingsType = assembly.GetType("CommercialHaConfiguration", true)!;
            using var testSigner = RSA.Create(3072);
            byte[] settingsJson = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = "kermaria-configuration-ha-v1",
                topology = new { clusterId = "fixture", generation = 1, localNode = "a", peerNode = "b", configurationOwner = "a", ingressOwner = "b" },
                listenAddress = "127.0.0.1", listenPort = 19443, peerAddress = "127.0.0.2", peerPort = 19443,
                peerServerName = "node.example.test", serverCertificateSha256 = new string('a', 64),
                clientCertificateSha256 = new string('b', 64), peerServerSha256 = new string('c', 64),
                peerClientSha256 = new string('d', 64), maxConcurrentClients = 4, timeoutMs = 3000,
                coordination = new { profile = "ADAPTIVE", preferredNode = "a", autoResumeLocalAuthorities = true },
                zabbix = new { apiUrl = "https://monitor.example.test/api_jsonrpc.php", certificateSha256 = new string('e', 64), triggerId = "112" },
                ingressVip = new { serviceAddress = "192.0.2.23", prefixLength = 24, interfaceId = Guid.NewGuid() },
                externalExclusion = new { apiUrl = "https://exclusion.example.test/receipt",
                    serverCertificateSha256 = new string('f', 64), clientCertificateSha256 = new string('1', 64),
                    signingKeySpki = Convert.ToBase64String(testSigner.ExportSubjectPublicKeyInfo()) }
            });
            var settings = settingsType.GetMethod("Parse", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [settingsJson])!;
            var authorityType = assembly.GetType("CommercialConfigurationAuthority", true)!;
            var failures = new List<string>();
            var resumeDelay = authorityType.GetMethod("ResumeDelay", BindingFlags.NonPublic | BindingFlags.Static)!;
            int[] delays = [5, 10, 20, 40, 80, 160, 320, 640, 900, 900];
            if (!delays.Select((seconds, index) => (TimeSpan)resumeDelay.Invoke(null, [index + 1])! == TimeSpan.FromSeconds(seconds)).All(match => match))
                failures.Add("automatic resume backoff");
            var readAudit = authorityType.GetMethod("ReadAuditDecision", BindingFlags.NonPublic | BindingFlags.Static)!;
            string auditPath = Path.Combine(root, "audit-shape.json");
            var operationId = Guid.NewGuid();
            try
            {
                File.WriteAllText(auditPath, JsonSerializer.Serialize(new { operationId, phase = "outcome", decision = new { outcome = "reauthorized" } }));
                var outcome = (JsonElement)readAudit.Invoke(null, [auditPath, operationId, "outcome"])!;
                if (outcome.GetProperty("outcome").GetString() != "reauthorized") failures.Add("audit outcome parsing");
                File.WriteAllText(auditPath, "{\"operationId\":");
                try { _ = readAudit.Invoke(null, [auditPath, operationId, "outcome"]); failures.Add("truncated audit was accepted"); }
                catch (TargetInvocationException error) when (error.InnerException is JsonException) { }
            }
            finally { File.Delete(auditPath); }
            foreach (string fixture in fixtures)
            {
                string data = Path.Combine(root, fixture);
                var store = new ConfigurationStore(data);
                string journalDirectory = ConfigurationStore.AuthorityDirectory(data);
                if (fixture is "empty" or "untrusted")
                {
                    StorageSecurity.EnsurePrivateDirectory(journalDirectory);
                    if (fixture == "untrusted")
                        File.WriteAllText(Path.Combine(journalDirectory, "ha-v1-configuration.journal"), "invalid journal\n");
                }
                else if (fixture == "file-at-directory") File.WriteAllText(journalDirectory, "invalid authority path\n");
                else if (fixture == "missing-data-root") Directory.Delete(data);
                bool emptyWithUntrustedOwner = false;
                if (fixture == "empty" && OperatingSystem.IsWindows())
                {
                    var owner = new DirectoryInfo(journalDirectory).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
                    emptyWithUntrustedOwner = owner is not SecurityIdentifier sid ||
                        (!sid.IsWellKnown(WellKnownSidType.LocalSystemSid) && !sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
                }
                var authority = Activator.CreateInstance(authorityType, BindingFlags.Instance | BindingFlags.NonPublic,
                    null, [data, settings, store], null)!;
                var builder = WebApplication.CreateBuilder();
                builder.WebHost.UseUrls("http://127.0.0.1:0");
                await using var app = builder.Build();
                authorityType.GetMethod("Map", BindingFlags.Instance | BindingFlags.NonPublic)!
                    .Invoke(authority, [app, (Func<string>)(() => "fixture")]);
                await app.StartAsync();
                try
                {
                    string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
                    using var http = new HttpClient { BaseAddress = new Uri(address) };
                    using var response = await http.GetAsync("/api/v1/ha/configuration");
                    using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
                    bool valid = fixture is "untrusted" or "file-at-directory" or "missing-data-root" || emptyWithUntrustedOwner
                        ? response.StatusCode == HttpStatusCode.ServiceUnavailable && body.RootElement.GetProperty("error").GetString() == "configuration_authority_unverifiable" && !body.RootElement.GetProperty("localPermit").GetBoolean()
                        : response.StatusCode == HttpStatusCode.OK && !body.RootElement.GetProperty("journalInitialized").GetBoolean() && !body.RootElement.GetProperty("localPermit").GetBoolean();
                    Console.WriteLine($"{(valid ? "PASS" : "FAIL")} {fixture}: HTTP {(int)response.StatusCode}, {body.RootElement}");
                    if (!valid) failures.Add(fixture);
                    if (fixture == "missing" && Path.Exists(journalDirectory)) failures.Add("GET created journal directory");
                    if (fixture == "empty" && Directory.EnumerateFileSystemEntries(journalDirectory).Any())
                        failures.Add("GET created or changed journal contents");
                    if (fixture == "missing")
                    {
                        using var coordinationResponse = await http.GetAsync("/api/v1/ha/coordination");
                        using var coordination = JsonDocument.Parse(await coordinationResponse.Content.ReadAsStringAsync());
                        var view = coordination.RootElement;
                        bool validCoordination = coordinationResponse.IsSuccessStatusCode &&
                            view.GetProperty("profile").GetString() == "ADAPTIVE" && view.GetProperty("autoResumeLocalAuthorities").GetBoolean() &&
                            !view.GetProperty("localProofListenerRunning").GetBoolean() &&
                            view.GetProperty("peer").GetProperty("status").GetString() == "waiting" &&
                            view.GetProperty("configuration").GetProperty("decision").GetProperty("action").GetString() == "wait" &&
                            view.GetProperty("supervision").GetProperty("status").GetString() == "waiting";
                        Console.WriteLine($"{(validCoordination ? "PASS" : "FAIL")} coordination view with local listener stopped");
                        if (!validCoordination) failures.Add("coordination view");
                        var source = (HaSupervisionMonitor)authorityType.GetField("supervision", BindingFlags.Instance | BindingFlags.NonPublic)!
                            .GetValue(authority)!;
                        source.Record(true);
                        using var monitorResponse = await http.GetAsync("/api/v1/ha/coordination");
                        using var monitorBody = JsonDocument.Parse(await monitorResponse.Content.ReadAsStringAsync());
                        var observation = monitorBody.RootElement.GetProperty("supervision");
                        var role = monitorBody.RootElement.GetProperty("configuration");
                        bool advisoryOnly = monitorResponse.IsSuccessStatusCode && observation.GetProperty("advisoryOnly").GetBoolean() &&
                            observation.GetProperty("assessment").GetString() == "alert-without-fresh-heartbeat" &&
                            !role.GetProperty("localPermit").GetBoolean() && role.GetProperty("decision").GetProperty("action").GetString() == "wait";
                        Console.WriteLine($"{(advisoryOnly ? "PASS" : "FAIL")} Zabbix alert is visible without changing the role decision");
                        if (!advisoryOnly) failures.Add("Zabbix advisory view");
                        foreach (string path in new[] { "/api/v1/ha/configuration/acquire-after-exclusion", "/api/v1/ha/ingress-vip/acquire-after-exclusion" })
                        {
                            using var denied = await http.PostAsync(path, null);
                            using var denial = JsonDocument.Parse(await denied.Content.ReadAsStringAsync());
                            bool unavailable = denied.StatusCode == HttpStatusCode.ServiceUnavailable &&
                                denial.RootElement.GetProperty("error").GetString() == "configuration_peer_listener_unavailable";
                            Console.WriteLine($"{(unavailable ? "PASS" : "FAIL")} configured external route requires a local authority listener");
                            if (!unavailable) failures.Add("external exclusion route");
                        }
                    }
                }
                finally { await app.StopAsync(); }
            }
            if (failures.Count != 0) throw new InvalidOperationException("HA configuration read regression: " + string.Join(", ", failures));
        }
        finally
        {
            foreach (string fixture in fixtures)
            {
                string data = Path.Combine(root, fixture);
                if (!Directory.Exists(data)) continue;
                string directory = ConfigurationStore.AuthorityDirectory(data);
                if (Directory.Exists(directory))
                {
                    File.Delete(Path.Combine(directory, "ha-v1-configuration.journal"));
                    Directory.Delete(directory);
                }
                else File.Delete(directory);
                Directory.Delete(data);
            }
            Directory.Delete(root);
        }
    }
}
