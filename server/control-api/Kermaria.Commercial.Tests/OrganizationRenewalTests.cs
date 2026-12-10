using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Kermaria.Configuration;
using PolicyAuthoring = CommercialPolicyAuthoringApi;

internal static class OrganizationRenewalTests
{
    static void CheckScheduler()
    {
        var assembly = typeof(CommercialControl).Assembly;
        Type Type(string name) => assembly.GetType(name, true)!;
        object Value(string name, params object?[] values) => Activator.CreateInstance(Type(name), values)!;
        var decide = Type("CommercialAutomaticRenewalService").GetMethod("Decide", BindingFlags.Static | BindingFlags.NonPublic)!;
        string prior = new('a', 64), next = new('b', 64), pin = new('c', 64);
        object settings = Value("AutomaticRenewalSettings", "kermaria-automatic-renewal-v1", true,
            "fixture-org", "fixture-authority", "fixture-owner", "fixture-custodian", pin, prior, 600U, false, false);
        object Delegation(string? serverPin, bool restart, bool recover = false) => Value("AutomaticRenewalSettings", "kermaria-automatic-renewal-v1", true,
            "fixture-org", "fixture-authority", "fixture-owner", "fixture-custodian", pin, serverPin, 600U, restart, recover);
        bool Valid(object value) => (bool)value.GetType().GetProperty("Valid", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(value)!;
        var local = Delegation(null, true);
        if (!Valid(settings) || !Valid(local) || Valid(Delegation(null, false)) || Valid(Delegation(pin, true)))
            throw new InvalidOperationException("Renewal custody and restart consent do not agree");
        if (!Valid(Delegation(null, true, recover: true)) || Valid(Delegation(pin, false, recover: true)))
            throw new InvalidOperationException("Expiry recovery requires local custody and restart consent");
        var wire = (JsonSerializerOptions)Type("CommercialCheckpointClient")
            .GetField("Json", BindingFlags.Static | BindingFlags.NonPublic)!.GetValue(null)!;
        var recovery = Delegation(null, true, recover: true);
        Type settingsType = recovery.GetType();
        byte[] storedRecovery = JsonSerializer.SerializeToUtf8Bytes(recovery, settingsType, wire);
        if (!recovery.Equals(JsonSerializer.Deserialize(storedRecovery, settingsType, wire)))
            throw new InvalidOperationException("The renewal store must round-trip a local-custody delegation");
        byte[] storedRemote = JsonSerializer.SerializeToUtf8Bytes(settings, settingsType, wire);
        if (!settings.Equals(JsonSerializer.Deserialize(storedRemote, settingsType, wire)))
            throw new InvalidOperationException("A remote-custody delegation must preserve its certificate pin");

        JsonObject incomplete = JsonNode.Parse(storedRecovery)!.AsObject();
        if (!incomplete.Remove("renewBeforeSeconds"))
            throw new InvalidOperationException("The fixture must include the renewal margin");
        try
        {
            _ = JsonSerializer.Deserialize(incomplete.ToJsonString(), settingsType, wire);
            throw new InvalidOperationException("The wire model accepted a missing required renewal margin");
        }
        catch (JsonException) { }
        Console.WriteLine("PASS renewal settings round-trip local and remote custody; missing required margin refused.");

        object target = Value("AutomaticRenewalTarget", 1UL, prior, 2UL, next, pin);
        object pending = Value("AutomaticRenewalIntent", settings, target, DateTimeOffset.UtcNow, false, null);
        object observed = Value("AutomaticRenewalIntent", settings, target, DateTimeOffset.UtcNow, true, DateTimeOffset.UtcNow);
        if (Valid(Value("AutomaticRenewalIntent", local, target, DateTimeOffset.UtcNow, false, null)) ||
            !Valid(Value("AutomaticRenewalIntent", local, target, DateTimeOffset.UtcNow, true, DateTimeOffset.UtcNow)))
            throw new InvalidOperationException("Local renewal must use the protected application intent until observed");

        void Check(ulong revision, string hash, ulong expiry, object? intent, string expected)
        {
            object head = Value("AutomaticRenewalHead", revision, hash, expiry);
            if (decide.Invoke(null, [head, intent, 1000UL, 600U])?.ToString() != expected)
                throw new InvalidOperationException("Unexpected automatic renewal plan " + expected);
        }
        Check(1, prior, 2000, null, "Wait");
        Check(1, prior, 1600, null, "Sign");
        Check(1, prior, 1000, null, "Expired");
        Check(1, prior, 1600, pending, "Sign");
        Check(2, next, 5000, pending, "Resume");
        Check(2, prior, 5000, pending, "Conflict");
        Check(3, next, 5000, pending, "Conflict");
        Check(2, next, 5000, observed, "Wait");
    }

    static void CheckLocalRenewalPolicy()
    {
        ulong now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var policy = new PolicyAuthoring.Policy(2, false, "fixture-org", 4, now - 100, now - 10, 4, 4,
            [], [], [], null, [], IpAccessRules: [new("fixture-hub", "deny", "any", "192.0.2.0/24", "198.51.100.0/24", null)]);
        var next = policy with { Revision = 5, IssuedAt = now - 20, ExpiresAt = now + 600 };
        var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
        byte[] Document(PolicyAuthoring.Policy input) => JsonSerializer.SerializeToUtf8Bytes(input, options);
        static string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        static object Entry(byte[] document) => new
        {
            document = JsonSerializer.SerializeToUtf8Bytes(new { policy_document = document.Select(item => (int)item).ToArray() })
                .Select(item => (int)item).ToArray()
        };
        byte[] original = Document(policy), renewed = Document(next);
        var targetType = typeof(EngineProvisionApi).Assembly.GetType("AutomaticRenewalTarget", throwOnError: true)!;
        object Target(byte[] document) => Activator.CreateInstance(targetType, 4UL, Digest(original), 5UL, Digest(document), new string('a', 64))!;
        var verify = typeof(EngineProvisionApi).GetMethod("RequireTimeOnlyRenewal", BindingFlags.Static | BindingFlags.NonPublic)!;
        void Check(byte[] candidate, object target, bool accepted, bool recover = false)
        {
            byte[] history = JsonSerializer.SerializeToUtf8Bytes(new[] { Entry(original), Entry(candidate) });
            try { verify.Invoke(null, [history, target, recover]); }
            catch (TargetInvocationException error) when (!accepted && error.InnerException is InvalidDataException) { return; }
            if (!accepted) throw new InvalidOperationException("Local renewal accepted different rights or a different policy digest");
        }
        Check(renewed, Target(renewed), accepted: true);
        byte[] altered = Document(next with { IpAccessRules = [policy.IpAccessRules![0] with { Action = "allow" }] });
        Check(altered, Target(renewed), accepted: false);
        Check(altered, Target(altered), accepted: false);
        byte[] late = Document(next with { IssuedAt = now - 5 });
        Check(late, Target(late), accepted: false);
        Check(late, Target(late), accepted: true, recover: true);
        var lateWithChangedRights = Document(next with
        {
            IssuedAt = now - 5, IpAccessRules = [policy.IpAccessRules![0] with { Action = "allow" }]
        });
        Check(lateWithChangedRights, Target(lateWithChangedRights), accepted: false, recover: true);
    }

    internal static async Task RunAsync(string fixtureDirectory)
    {
        CheckScheduler();
        CheckLocalRenewalPolicy();
        const string org = "fixture-org", selected = "primary-hub", secondary = "secondary-hub";
        string root = Path.Combine(Path.GetFullPath(fixtureDirectory), "organization-renewal-" + Guid.NewGuid().ToString("N"));
        StorageSecurity.EnsurePrivateDirectory(root);
        try
        {
            var store = new ConfigurationStore(root);
            var accounts = new LocalHubAccounts(root);
            var config = store.Commit(ProductConfiguration.Empty with
            {
                Organizations = [new(org, "Renewal fixture")],
                Hubs = [new(selected, org), new(secondary, org)]
            }, 0, "fixture", "Create two hubs");
            var checkpointPolicy = new PolicyAuthoring.Policy(2, false, org, 5, 100, 200, 8, 8,
                [], [], [], null, []);
            var capture = typeof(PolicyAuthoring).GetMethod("CaptureRenewalInputs", BindingFlags.Static | BindingFlags.NonPublic)!;
            var same = typeof(PolicyAuthoring).GetMethod("SameRenewalInputs", BindingFlags.Static | BindingFlags.NonPublic)!;

            async Task<object> Snapshot(PolicyAuthoring.Policy policy)
            {
                var task = (Task)capture.Invoke(null, [root, selected, "0", policy, store, accounts, CancellationToken.None])!;
                await task;
                var result = task.GetType().GetProperty("Result")!.GetValue(task)!;
                return result.GetType().GetField("Item1")!.GetValue(result)!;
            }

            async Task Reject(PolicyAuthoring.Policy policy, string reason)
            {
                try { _ = await Snapshot(policy); }
                catch (Exception error) when (error.Message == reason) { return; }
                throw new InvalidOperationException("The renewal accepted " + reason);
            }

            var first = await Snapshot(checkpointPolicy);
            var repeated = await Snapshot(checkpointPolicy);
            if (same.Invoke(null, [first, repeated]) is not true)
                throw new InvalidOperationException("Unchanged organization was not renewable");
            config = store.Commit(config with { Hubs = [new(selected, org), new(secondary, org, Name: "Renamed")] },
                config.Revision, "fixture", "Rename second hub");
            var renamed = await Snapshot(checkpointPolicy);
            if (same.Invoke(null, [first, renamed]) is not false)
                throw new InvalidOperationException("Configuration changed after the review");

            var orphan = checkpointPolicy with { IpAccessRules = [new("deleted-hub", "deny", "any", "0.0.0.0/0", "0.0.0.0/0", null)] };
            await Reject(orphan, "policy_renewal_requires_all_hubs_reviewed");

            store.Commit(config with
            {
                Acl = [new("secondary-filter", org, secondary, "deny", "any", "192.0.2.0/24", "198.51.100.0/24", null)]
            }, config.Revision, "fixture", "Change an ACL outside the selected hub");
            await Reject(checkpointPolicy, "policy_renewal_pending_access_changes");
            Console.WriteLine("PASS renewal selects signing or exact resume and refuses a pending ACL change outside the selected hub");
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}
