using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

internal static class DirectoryLoginSourceFixture
{
    internal static async Task Run(string parent)
    {
        BrokerScopeIntegration.RequireFixtureParent(parent);
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        string root = Path.Combine(parent, "ad-login-" + Guid.NewGuid().ToString("N"));
        var product = new ConfigurationStore(root);
        string[] organizations = ["fixture-one", "fixture-two", "fixture-three"];
        product.Commit(ProductConfiguration.Empty with
        {
            Organizations = organizations.Select(org => new Organization(org, org)).ToArray(),
            Hubs = organizations.Select((org, index) => new Kermaria.Configuration.Hub($"hub-{index}", org)).ToArray()
        }, 0, "fixture", "three separate directory sources");
        var directory = new DirectoryAuthenticationStore(root);
        var sources = organizations.Select((org, index) => directory.Commit(new(0, org, true,
            $"dc{index}.fixture.test", 636, $"domain{index}.fixture.test", $"DC=domain{index},DC=fixture,DC=test"),
            0, "fixture", "install isolated directory source")).ToArray();

        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        string tokenPath = Path.Combine(root, "engine-authentication.token");
        void WriteToken(string path, string value)
        {
            byte[] sensitive = Encoding.ASCII.GetBytes(value);
            try { using var file = DirectoryAuthenticationStore.PrivateFile(path); file.Write(sensitive); file.Flush(true); }
            finally { CryptographicOperations.ZeroMemory(sensitive); }
        }
        WriteToken(tokenPath, token);

        async Task<(bool Allowed, string? Subject)> Login(int index, string name, Action? whileAuthenticating = null)
        {
            var source = sources[index];
            string principal = name + "@" + source.Domain;
            string sid = $"S-1-5-21-{index + 1}-2-3-1001";
            string password = Guid.NewGuid().ToString("N");
            byte[] request = JsonSerializer.SerializeToUtf8Bytes(new
            {
                token, organizationId = source.OrganizationId, hubId = $"hub-{index}", layer = 2,
                username = principal, password
            });
            try
            {
                byte[] result = await CommercialDirectoryAuthenticationApi.VerifyPipeRequestCore(request, product, root, null,
                    (_, _, _) => throw new InvalidOperationException("Unexpected RADIUS request"),
                    (configuration, user, value) =>
                    {
                        if (configuration != source || user != principal || value != password)
                            throw new Exception("Wrong source supplied to isolated AD query");
                        whileAuthenticating?.Invoke();
                        return (principal, sid);
                    });
                using var decision = JsonDocument.Parse(result);
                bool allowed = decision.RootElement.GetProperty("authenticated").GetBoolean();
                return (allowed, allowed ? decision.RootElement.GetProperty("subjectId").GetString() : null);
            }
            finally { CryptographicOperations.ZeroMemory(request); }
        }

        for (int i = 0; i < sources.Length; i++)
            if (await Login(i, "present") != (true, $"S-1-5-21-{i + 1}-2-3-1001"))
                throw new InvalidOperationException("A configured organization did not resolve its own directory subject.");

        // Exercise the real broker boundary with distinct fixture identities so
        // the per-identity budget does not disguise a refusal as rate limiting.
        async Task<byte[]> Refused(string name, string suppliedToken, string hub,
            Func<DirectoryAuthentication, string, string, (string Principal, string Sid)?> resolve)
        {
            byte[] request = JsonSerializer.SerializeToUtf8Bytes(new
            {
                token = suppliedToken, organizationId = sources[0].OrganizationId, hubId = hub, layer = 2,
                username = name + "@" + sources[0].Domain, password = "fixture-secret-never-returned"
            });
            try
            {
                return await CommercialDirectoryAuthenticationApi.VerifyPipeRequestCore(request, product, root, null,
                    (_, _, _) => throw new InvalidOperationException("Unexpected RADIUS request"), resolve);
            }
            finally { CryptographicOperations.ZeroMemory(request); }
        }
        byte[] wrongPassword = await Refused("wrong-password", token, "hub-0", (_, _, _) => null);
        byte[] unavailable = await Refused("directory-unavailable", token, "hub-0", (_, _, _) => throw new InvalidOperationException("fixture-secret-never-returned"));
        byte[] wrongHub = await Refused("wrong-hub", token, "hub-1", (_, _, _) => throw new InvalidOperationException("unexpected directory call"));
        byte[] wrongToken = await Refused("wrong-token", new string('0', 64), "hub-0", (_, _, _) => throw new InvalidOperationException("unexpected directory call"));
        byte[] expected = "{\"authenticated\":false}"u8.ToArray();
        if (!new[] { wrongPassword, unavailable, wrongHub, wrongToken }.All(reply => reply.AsSpan().SequenceEqual(expected)))
            throw new InvalidOperationException("AD broker refusal was not uniform and redacted");
        Console.WriteLine("PASS AD broker uniform refusals: credentials, unavailable source, wrong hub and broker proof (injected fixtures)");

        var sourceChange = await Login(0, "updated", () =>
            directory.Commit(sources[0] with { Host = "replacement.fixture.test" }, sources[0].Revision, "fixture", "replace source during login"));
        if (sourceChange.Allowed) throw new InvalidOperationException("AD login returned the old source identity after source replacement.");

        if (!(await Login(1, "otherorg", () =>
        {
            var changed = directory.Read(sources[0].OrganizationId);
            directory.Commit(changed with { Enabled = false }, changed.Revision, "fixture", "disable unrelated source during login");
        })).Allowed) throw new InvalidOperationException("An unrelated organization's source change denied login.");

        var brokerReplaced = await Login(2, "token-replaced", () =>
        {
            string replacement = tokenPath + ".next";
            WriteToken(replacement, Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
            File.Move(replacement, tokenPath, overwrite: true);
        });
        if (brokerReplaced.Allowed) throw new InvalidOperationException("AD login survived replacement of the authenticating broker token.");
        Console.WriteLine("PASS isolated AD login: three distinct organization sources, stale source and broker proofs refused.");
    }
}
