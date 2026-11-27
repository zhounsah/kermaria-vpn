using System.Diagnostics;
using System.Reflection;
using System.Text.Json;
using PolicyAuthoring = CommercialPolicyAuthoringApi;

internal static class InitialProtectionSignerFixture
{
    internal static async Task RunAsync(string signer)
    {
        const BindingFlags methods = BindingFlags.Static | BindingFlags.NonPublic;
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
        var now = checked((ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var policy = (PolicyAuthoring.Policy)typeof(PolicyAuthoring).GetMethod("CreateInitialDenyPolicy", methods)!
            .Invoke(null, ["fixture-org", now, now + 7 * 24 * 60 * 60])!;
        if (policy is not
            {
                Version: 2, Revision: 1, LabOnly: false, Router: null,
                Bindings: [], SubjectBindings: [], Rules: [], RevokedSubjects: [],
                CertificateModeGrants: null, EthernetSegments: null, IpsecTunnels: null,
                LocalAccountFreshness: null, IpAccessRules: null
            })
            throw new InvalidOperationException("The first policy contains unexpected VPN configuration");
        var hashed = await Run(new { action = "hash_policy", policy });
        string digest = hashed.GetProperty("policySha256").GetString()!;
        var approval = (PolicyAuthoring.Approval)typeof(PolicyAuthoring).GetMethod("CreateInitialProtectionApproval", methods)!
            .Invoke(null, [policy, "fixture-authority", "fixture-admin", "fixture-custodian", digest, new string('a', 64)])!;
        string basename = Path.Combine(Path.GetTempPath(), "kvp-issuer-review-" + Guid.NewGuid().ToString("N"));
        var request = new PolicyAuthoring.IssuerRequest(policy, approval, basename + ".dpapi", basename + ".pub");
        var review = await Run(new { action = "prepare_create_issuer", request });
        if (review.GetProperty("policySha256").GetString() != digest ||
            review.GetProperty("confirmationSha256").GetString()?.Length != 64 ||
            File.Exists(request.IssuerPath) || File.Exists(request.PublicKeyPath))
            throw new InvalidOperationException("The Rust signer did not confirm the exact deny policy as a read-only proposal");
        Console.WriteLine("PASS the Rust authority preflight accepted the exact .NET deny-all proposal without generating an issuer");

        async Task<JsonElement> Run(object payload)
        {
            using var process = Process.Start(new ProcessStartInfo(signer)
            {
                UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            }) ?? throw new InvalidOperationException("Rust authority process did not start");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var errors = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.StandardInput.WriteAsync(JsonSerializer.Serialize(payload, options));
            process.StandardInput.Close();
            await process.WaitForExitAsync(timeout.Token);
            if (process.ExitCode != 0) throw new InvalidOperationException(await errors);
            using var result = JsonDocument.Parse(await output);
            return result.RootElement.Clone();
        }
    }
}
