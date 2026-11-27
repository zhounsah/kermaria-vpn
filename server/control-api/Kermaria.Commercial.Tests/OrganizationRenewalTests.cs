using System.Reflection;
using Kermaria.Configuration;
using PolicyAuthoring = CommercialPolicyAuthoringApi;

internal static class OrganizationRenewalTests
{
    internal static async Task RunAsync(string fixtureDirectory)
    {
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
            Console.WriteLine("PASS renewal snapshots both configured hubs and refuses a pending change outside the selected hub");
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}
