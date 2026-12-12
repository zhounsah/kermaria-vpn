using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Policy = CommercialPolicyAuthoringApi;

internal static class TwoHubAuthoringFixture
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    internal static async Task Run(string executable)
    {
        var repository = new DirectoryInfo(Environment.CurrentDirectory);
        while (repository is not null && !File.Exists(Path.Combine(repository.FullName, "AGENTS.md")))
            repository = repository.Parent;
        string worktree = repository?.FullName.TrimEnd(Path.DirectorySeparatorChar) ??
            throw new InvalidDataException("A verified worktree is required.");
        executable = Path.GetFullPath(executable);
        if (!File.Exists(executable) ||
            !executable.StartsWith(worktree + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(executable) != "kvp-commercial-authority.exe")
            throw new InvalidDataException("A locally built authority in this checkout is required.");
        string data = Path.Combine(worktree, ".codex", "frank-authoring-verify", Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(data);
        string tokenFile = Path.Combine(data, "admin.token");
        byte[] tokenBytes = Encoding.ASCII.GetBytes(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        string token;
        try
        {
            token = Encoding.ASCII.GetString(tokenBytes);
            using var output = DirectoryAuthenticationStore.PrivateFile(tokenFile);
            output.Write(tokenBytes);
            output.Flush(true);
        }
        finally { CryptographicOperations.ZeroMemory(tokenBytes); }

        const string org = "fixture-org", ingress = "ingress", tap = "tap", administrator = "fixture-admin";
        string[] organizations = [org, "fixture-ad-two", "fixture-ad-three"];
        string l3Subject, tapSubject;
        await using var control = CommercialControl.Build(["--data-dir", data, "--admin-token-file", tokenFile,
            "--administrator-id", administrator, "--management-url", "http://127.0.0.1:0"]);
        await control.StartAsync();
        using (var client = Client(control, token))
        {
            var first = ProductConfiguration.Empty with
            {
                Organizations = organizations.Select(id => new Organization(id, id)).ToArray(),
                Hubs = [new Kermaria.Configuration.Hub(ingress, org)],
            };
            byte[] baseline = await PutConfiguration(client, first, 0);
            var stored = JsonSerializer.Deserialize<ProductConfiguration>(baseline, Json) ?? throw new InvalidDataException();
            if (stored.Revision != 1 || stored.Hubs.Length != 1 || stored.Hubs[0].Id != ingress)
                throw new InvalidDataException("The first hub was not observed.");
            var two = stored with { Hubs = [.. stored.Hubs, new Kermaria.Configuration.Hub(tap, org)] };
            byte[] second = await PutConfiguration(client, two, 1);
            var observed = JsonSerializer.Deserialize<ProductConfiguration>(second, Json) ?? throw new InvalidDataException();
            if (observed.Revision != 2 || !observed.Hubs.Select(hub => hub.Id).Order().SequenceEqual(new[] { ingress, tap }) ||
                observed.Hubs.Any(hub => hub.OrganizationId != org))
                throw new InvalidDataException("Adding the second hub did not preserve the first hub and organization.");
            await VerifyDirectorySources(client, organizations);
            (l3Subject, tapSubject) = await VerifyAccountRevision(client, org, ingress, tap);
            await VerifyStaticTapCertificateSource(client, org, tap);
        }
        await control.StopAsync();

        // Use the production HTTP adapter and the locally built Rust hash command.
        // This fixture does not install authority custody or activate a policy.
        var builder = WebApplication.CreateBuilder([]);
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var author = builder.Build();
        int cliCalls = 0;
        Policy.Map(author, new ConfigurationStore(data), Path.Combine(data, "policy-authority"), () => administrator,
            async (request, stop) =>
            {
                using var incoming = JsonDocument.Parse(request);
                var root = incoming.RootElement;
                var router = root.GetProperty("policy").GetProperty("router");
                if (root.GetProperty("action").GetString() != "hash_policy" ||
                    router.GetProperty("interfaces").GetArrayLength() != 2 || router.GetProperty("permits").GetArrayLength() != 2 ||
                    router.GetProperty("subject_networks")[0].GetProperty("dns").GetArrayLength() != 1)
                    throw new InvalidDataException("The HTTP authoring adapter lost part of the routing scope.");
                cliCalls++;
                return await RunAuthority(executable, data, request, stop);
            });
        await author.StartAsync();
        using var authorClient = Client(author, token);
        int[] m1 = [2,0,0,0,0,1], m2 = [2,0,0,0,0,2];
        ulong now = checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var network = new Policy.SubjectNetwork(ingress, 1, l3Subject,
            [new("10.72.1.2/32", "10.72.0.1")], [new("fixture.test", ["10.72.1.2"])]);
        var policy = new Policy.Policy(2, false, org, 1, now, now + 600, 4, 8, [],
            [new(org, ingress, 1, 100), new(org, ingress, 100, 1), new(org, tap, 2, 200), new(org, tap, 200, 2)], [],
            new Policy.Router([
                new("a", ingress, 100, 10, "10.72.0.1", "10.72.0.0", 30, [2,0,0,0,1,1], 1500, [new("10.72.0.2", m1)]),
                new("b", tap, 200, 10, "10.72.1.1", "10.72.1.0", 29, [2,0,0,0,1,2], 1500, [new("10.72.1.2", m2)])
            ], [new("a", "b"), new("b", "a")], SubjectNetworks: [network]),
            [new(org, l3Subject, ingress, 1, 10, m1, ["l3"]),
             new(org, tapSubject, tap, 2, 10, m2, ["l2"])],
            EthernetSegments: [new(tap, 10, null)]);
        string firstHash = await HashPolicy(authorClient, policy);
        string secondHash = await HashPolicy(authorClient, policy with
        {
            Router = policy.Router! with { SubjectNetworks = [network with { Dns = [new("changed.fixture.test", ["10.72.1.2"])] }] }
        });
        if (firstHash == secondHash || cliCalls != 2)
            throw new InvalidDataException("Changing the DNS suffix did not change the Rust policy digest.");
        await author.StopAsync();
        Console.WriteLine("PASS configuration and authoring APIs: two hubs, shared account CAS, three AD sources, static TAP public DER review, and Rust routing/DNS digest.");
    }

    private static HttpClient Client(WebApplication app, string token)
    {
        string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        var client = new HttpClient { BaseAddress = new Uri(address) };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        client.DefaultRequestHeaders.Add("Origin", address);
        return client;
    }

    private static ByteArrayContent Body<T>(T value)
    {
        var content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(value, Json));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        return content;
    }

    private static async Task<byte[]> PutConfiguration(HttpClient client, ProductConfiguration configuration, ulong revision)
    {
        using var request = new HttpRequestMessage(HttpMethod.Put, "/api/v1/configuration") { Content = Body(configuration) };
        request.Headers.TryAddWithoutValidation("If-Match", revision.ToString(System.Globalization.CultureInfo.InvariantCulture));
        request.Headers.Add("X-Change-Reason", "Isolated fixture hub creation");
        using var response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsByteArrayAsync();
    }

    private static async Task VerifyDirectorySources(HttpClient client, string[] organizations)
    {
        var sources = organizations.Select((organization, index) => new DirectoryAuthentication(0, organization,
            true, $"dc{index}.fixture.test", 636, $"domain{index}.fixture.test", $"DC=domain{index},DC=fixture,DC=test")).ToArray();
        foreach (var source in sources)
        {
            using var request = new HttpRequestMessage(HttpMethod.Put, "/api/v1/directory-authentication/" + source.OrganizationId)
                { Content = Body(source) };
            request.Headers.TryAddWithoutValidation("If-Match", "0");
            request.Headers.Add("X-Change-Reason", "Isolated fixture directory source");
            using var response = await client.SendAsync(request);
            response.EnsureSuccessStatusCode();
        }
        foreach (var source in sources)
        {
            byte[] result = await client.GetByteArrayAsync("/api/v1/directory-authentication/" + source.OrganizationId);
            if (JsonSerializer.Deserialize<DirectoryAuthentication>(result, Json) != (source with { Revision = 1 }))
                throw new InvalidDataException("A directory source was returned outside its own organization scope.");
        }
    }

    private static async Task<(string L3, string Tap)> VerifyAccountRevision(HttpClient client, string organization, string ingress, string tap)
    {
        string Route(string hub) => $"/api/v1/local-hub-accounts/{organization}/{hub}";

        async Task<LocalHubAccountsView> Read(string hub) =>
            JsonSerializer.Deserialize<LocalHubAccountsView>(await client.GetByteArrayAsync(Route(hub)), Json) ??
                throw new InvalidDataException("Account view missing.");

        async Task<HttpResponseMessage> Add(string hub, string revision, string mode)
        {
            using var request = new HttpRequestMessage(HttpMethod.Put, Route(hub))
            {
                Content = Body(new
                {
                    groups = Array.Empty<object>(),
                    accounts = new[] { new
                    {
                        username = "fixture-" + mode, enabled = true, groupIds = Array.Empty<string>(), allowModes = new[] { mode },
                        denyModes = Array.Empty<string>(), password = Guid.NewGuid().ToString("N")
                    } }
                })
            };
            request.Headers.TryAddWithoutValidation("If-Match", revision);
            request.Headers.Add("X-Change-Reason", "Isolated fixture subject");
            return await client.SendAsync(request);
        }

        var first = await Read(ingress);
        using (var response = await Add(ingress, first.Revision, "l3")) response.EnsureSuccessStatusCode();
        var untouched = await Read(tap);
        if (first.Revision != "0" || untouched.Revision != "1" || untouched.Accounts.Length != 0 || untouched.Groups.Length != 0)
            throw new InvalidDataException("An empty hub must expose the current shared revision, not the initial revision.");
        using (var stale = await Add(tap, "0", "l2"))
            if (stale.StatusCode != HttpStatusCode.Conflict)
                throw new InvalidDataException("An account write accepted the obsolete revision of an empty hub.");
        using (var response = await Add(tap, untouched.Revision, "l2")) response.EnsureSuccessStatusCode();
        var l3 = await Read(ingress);
        var l2 = await Read(tap);
        var firstSubject = l3.Accounts.Single();
        var secondSubject = l2.Accounts.Single();
        if (l3.Revision != "2" || l2.Revision != "2" ||
            firstSubject.SubjectId == secondSubject.SubjectId ||
            firstSubject.AllowModes is not ["l3"] || secondSubject.AllowModes is not ["l2"])
            throw new InvalidDataException("The shared revision leaked one hub's account into the other.");
        return (firstSubject.SubjectId, secondSubject.SubjectId);
    }

    private static async Task VerifyStaticTapCertificateSource(HttpClient client, string organization, string tap)
    {
        using var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=Isolated TAP fixture root", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using var root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using var leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest("CN=vpn.fixture.test", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var leaf = leafRequest.Create(root, now.AddHours(-1), now.AddHours(1), [1, 2, 3]);
        var profile = new Policy.ProfileInput("Fixture TAP", organization, tap, organization, "020000000002", "020000000102",
            "10.72.1.2", "10.72.1.1", 2, 10, 9, "Fixture TAP", "192.0.2.3", "192.0.2.1", 443,
            "vpn.fixture.test", null, null, null, false, "DirectoryPassword",
            RootCertificateDerBase64: Convert.ToBase64String(root.RawData),
            ServerCertificateDerBase64: Convert.ToBase64String(leaf.RawData), EmbedRoot: true, EthernetDhcp: false);
        const string endpoint = "/api/v1/policy-authoring/profile/prepare";
        var missingPaths = JsonSerializer.SerializeToNode(profile, Json)!.AsObject();
        foreach (string field in new[] { "rootCertificatePath", "serverCertificatePath", "clientCertificatePath" })
            missingPaths.Remove(field);
        using (var request = Body(missingPaths))
        using (var refused = await client.PostAsync(endpoint, request))
            if (refused.StatusCode != HttpStatusCode.BadRequest)
                throw new InvalidDataException("A legacy required field was accepted when omitted.");
        using var acceptedBody = Body(profile);
        using var accepted = await client.PostAsync(endpoint, acceptedBody);
        accepted.EnsureSuccessStatusCode();
        using var review = JsonDocument.Parse(await accepted.Content.ReadAsByteArrayAsync());
        if (review.RootElement.GetProperty("confirmationSha256").GetString() is not { Length: 64 })
            throw new InvalidDataException("The explicit null paths did not reach a real TAP profile review.");
    }

    private static async Task<string> HashPolicy(HttpClient client, Policy.Policy policy)
    {
        using var body = Body(policy);
        using var response = await client.PostAsync("/api/v1/policy-authoring/hash", body);
        response.EnsureSuccessStatusCode();
        using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync());
        string? digest = document.RootElement.GetProperty("policySha256").GetString();
        return digest is { Length: 64 } && digest.All(Uri.IsHexDigit) ? digest : throw new InvalidDataException("Invalid Rust policy digest.");
    }

    private static async Task<byte[]> RunAuthority(string executable, string directory, byte[] request, CancellationToken stop)
    {
        var start = new ProcessStartInfo(executable)
        {
            WorkingDirectory = directory, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
        };
        using var process = Process.Start(start) ?? throw new IOException("Unable to start the local authoring fixture.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        var output = process.StandardOutput.ReadToEndAsync(deadline.Token);
        var diagnostic = process.StandardError.ReadToEndAsync(deadline.Token);
        try
        {
            await process.StandardInput.BaseStream.WriteAsync(request, deadline.Token);
            process.StandardInput.Close();
            await process.WaitForExitAsync(deadline.Token);
            await Task.WhenAll(output, diagnostic);
            if (process.ExitCode != 0) throw new InvalidDataException("The local Rust authority refused the fixture document.");
            return Encoding.UTF8.GetBytes(await output);
        }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
    }
}
