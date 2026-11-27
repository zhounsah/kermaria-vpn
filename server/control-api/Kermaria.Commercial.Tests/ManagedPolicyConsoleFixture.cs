using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using PolicyAuthoring = CommercialPolicyAuthoringApi;

internal static class ManagedPolicyConsoleFixture
{
    internal static async Task Export(string baselinePath, string outputDirectory)
    {
        var wire = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
            UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow };
        var previous = JsonSerializer.Deserialize<PolicyAuthoring.Policy>(File.ReadAllBytes(baselinePath), wire)
            ?? throw new InvalidDataException("LAB policy fixture required");
        if (!previous.LabOnly || previous.Bindings.Length < 2 || Directory.Exists(outputDirectory))
            throw new InvalidDataException("A signed-policy lab fixture and a new output directory are required");
        string hub = previous.Bindings[0].HubId, organization = previous.OrganizationId;
        var configured = previous.Bindings.Where(binding => binding.HubId != hub).Take(1).ToArray();
        if (configured.Length != 1) throw new InvalidDataException("A certificate in another fixture hub is required");

        string data = Path.Combine(outputDirectory, "console-data");
        StorageSecurity.EnsurePrivateDirectory(data);
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        string tokenFile = Path.Combine(data, "admin-fixture.token");
        using (var output = DirectoryAuthenticationStore.PrivateFile(tokenFile))
            output.Write(Encoding.ASCII.GetBytes(token));
        await using var app = CommercialControl.Build(["--data-dir", data, "--management-url", "http://127.0.0.1:0",
            "--admin-token-file", tokenFile, "--administrator-id", "fixture-owner"]);
        await app.StartAsync();
        try
        {
            string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
            using var http = new HttpClient { BaseAddress = new Uri(address) };
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            http.DefaultRequestHeaders.Add("X-Change-Reason", "Independent managed policy integration fixture");
            var web = new JsonSerializerOptions(JsonSerializerDefaults.Web);
            async Task Put(string route, object value, bool versionHeader)
            {
                using var request = new HttpRequestMessage(HttpMethod.Put, route);
                if (versionHeader) request.Headers.TryAddWithoutValidation("If-Match", "0");
                request.Content = new StringContent(JsonSerializer.Serialize(value, web), Encoding.UTF8, "application/json");
                using var result = await http.SendAsync(request);
                result.EnsureSuccessStatusCode();
            }
            var desired = ProductConfiguration.Empty with
            {
                Organizations = [new(organization, "Managed policy fixture")],
                Hubs = [new(hub, organization)],
                Acl = [new("allow-fixture-udp", organization, hub, "allow", "udp", "192.0.2.10/32", "192.0.2.20/32", 5300)]
            };
            await Put("/api/v1/configuration", desired, true);
            var identityUsers = configured.Select((port, index) => new HubIdentityUser("fixture-certificate-" + index, organization, hub,
                "Fixture certificate " + index, Convert.ToHexStringLower(SHA256.HashData(port.CertificateDer.Select(octet => (byte)octet).ToArray())), [], true)).ToArray();
            await Put("/api/v1/identities", new HubIdentitySnapshot(1, 0, [], identityUsers), true);
            string attachmentRoute = "/api/v1/policy-authoring/managed-attachments/" + organization + "/" + hub;
            var placements = configured.Select((port, index) => new PolicyAuthoring.ManagedAttachment("certificate", identityUsers[index].Id, 55,
                string.Join(":", port.SourceMac.Select(octet => octet.ToString("x2", System.Globalization.CultureInfo.InvariantCulture))), ["l2"],
                CertificateDerBase64: Convert.ToBase64String(port.CertificateDer.Select(octet => (byte)octet).ToArray()), JoinedEthernet: false)).ToArray();
            await Put(attachmentRoute, new { expectedRevision = "0", attachments = placements }, false);
            using var stored = JsonDocument.Parse(await http.GetByteArrayAsync(attachmentRoute));
            var storedAttachments = stored.RootElement.GetProperty("attachments").Deserialize<PolicyAuthoring.ManagedAttachment[]>(web)
                ?? throw new InvalidDataException("Console attachments not available");
            string storedRevision = stored.RootElement.GetProperty("revision").GetString() ?? "";
            if (storedRevision != "1" || storedAttachments.Length != configured.Length)
                throw new InvalidDataException("Console attachments did not round trip");

            var config = new ConfigurationStore(data).Read();
            if (config.Revision != 1 || config.Acl.Single() != desired.Acl.Single())
                throw new InvalidDataException("Console configuration did not round trip");
            var plan = PolicyAuthoring.CompileManagedPolicy(previous, hub, new(storedRevision, storedAttachments, []),
                new LocalHubAccounts(data).Read(organization, hub), new HubIdentityDirectory(data).Read(), config,
                new HashSet<(string User, string? Group)>());
            if (!plan.Changes.IpAclChanged || plan.Policy.IpAccessRules?.Single().Port != 5300 ||
                plan.Changes.BindingsChanged != 1 || !plan.Policy.Bindings.Any(attachment => attachment.HubId == hub && attachment.VlanId == 55))
                throw new InvalidDataException("The compiler did not use the ACL, certificates and VLAN saved by the console API");
            var policy = plan.Policy with { Revision = checked(previous.Revision + 1) };
            byte[] document = JsonSerializer.SerializeToUtf8Bytes(policy, wire);
            string path = Path.Combine(outputDirectory, "managed-policy.json");
            using (var artifact = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) artifact.Write(document);
            Console.WriteLine("LAB managed-policy.json SHA-256 " + Convert.ToHexStringLower(SHA256.HashData(document)));
        }
        finally
        {
            await app.StopAsync();
            File.Delete(tokenFile);
        }
    }
}
