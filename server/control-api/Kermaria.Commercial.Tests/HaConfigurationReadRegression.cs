using System.Net;
using System.Reflection;
using System.Security.AccessControl;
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
            byte[] settingsJson = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schema = "kermaria-configuration-ha-v1",
                topology = new { clusterId = "fixture", generation = 1, localNode = "a", peerNode = "b", configurationOwner = "a", ingressOwner = "b" },
                listenAddress = "127.0.0.1", listenPort = 19443, peerAddress = "127.0.0.2", peerPort = 19443,
                peerServerName = "node.example.test", serverCertificateSha256 = new string('a', 64),
                clientCertificateSha256 = new string('b', 64), peerServerSha256 = new string('c', 64),
                peerClientSha256 = new string('d', 64), maxConcurrentClients = 4, timeoutMs = 3000
            });
            var settings = settingsType.GetMethod("Parse", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, [settingsJson])!;
            var authorityType = assembly.GetType("CommercialConfigurationAuthority", true)!;
            var failures = new List<string>();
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
