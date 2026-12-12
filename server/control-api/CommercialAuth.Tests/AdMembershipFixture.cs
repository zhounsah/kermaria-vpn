using System;
using System.Threading;
using System.Threading.Tasks;
using Kermaria.Configuration;

// Invoked separately by the local fixture runner; it never creates an LDAP connection.
public static class AdMembershipFixture
{
    public static async Task Run()
    {
        const string user = "S-1-5-21-1-2-3-1001", group = "S-1-5-21-1-2-3-1002";
        var config = new DirectoryAuthentication(7, "org", true, "dc.example.test", 636, "example.test", "DC=example,DC=test");
        int calls = 0;
        CommercialAdPolicyMembershipCore.DirectoryQuery answer = (c, u, g, ct) =>
        {
            calls++;
            if (c != config || u != user || g != group) throw new Exception("input changed");
            return Task.FromResult(CommercialAdPolicyMembershipCore.Decision.Allowed);
        };
        async Task<CommercialAdPolicyMembershipCore.Decision> Resolve(string org, string u, string? g,
            Func<string, bool> exists, Func<string, DirectoryAuthentication> read,
            CommercialAdPolicyMembershipCore.DirectoryQuery query, CancellationToken stop = default) =>
            await CommercialAdPolicyMembershipCore.ResolveAsync(org, u, g, exists, read, query, stop);
        void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
        Check(await Resolve("org", user, group, _ => true, _ => config, answer) == CommercialAdPolicyMembershipCore.Decision.Allowed, "allow");
        Check(await Resolve("other", user, group, _ => true, _ => config, answer) == CommercialAdPolicyMembershipCore.Decision.Denied, "organization mismatch");
        Check(await Resolve("org", user, "S-1-5-21-4-5-6-1002", _ => true, _ => config, answer) == CommercialAdPolicyMembershipCore.Decision.Denied, "cross-domain SID");
        Check(await Resolve("org", "bad", group, _ => true, _ => config, answer) == CommercialAdPolicyMembershipCore.Decision.Denied, "invalid SID");
        Check(await Resolve("org", user, group, _ => false, _ => config, answer) == CommercialAdPolicyMembershipCore.Decision.Denied, "unknown org");
        Check(calls == 1, "query called for invalid scope");
        Check(await Resolve("org", user, null, _ => true, _ => config, (c, u, g, _) =>
            Task.FromResult(c == config && u == user && g is null ? CommercialAdPolicyMembershipCore.Decision.Allowed :
                CommercialAdPolicyMembershipCore.Decision.Denied)) == CommercialAdPolicyMembershipCore.Decision.Allowed, "direct account");
        Check(await Resolve("org", user, null, _ => true, _ => config, (_, _, _, _) =>
            Task.FromResult(CommercialAdPolicyMembershipCore.Decision.Denied)) == CommercialAdPolicyMembershipCore.Decision.Denied, "direct account disabled");
        Check(await Resolve("org", user, "", _ => true, _ => config, answer) == CommercialAdPolicyMembershipCore.Decision.Denied, "empty group is not absent");
        Check(await Resolve("org", user, group, _ => true, _ => config, (_, _, _, _) => throw new InvalidOperationException()) == CommercialAdPolicyMembershipCore.Decision.Unavailable, "directory error");
        Check(await Resolve("org", user, group, _ => true, _ => config, (_, _, _, _) => Task.FromResult(CommercialAdPolicyMembershipCore.Decision.Denied)) == CommercialAdPolicyMembershipCore.Decision.Denied, "membership removed");
        int reads = 0;
        Check(await Resolve("org", user, group, _ => true, _ => ++reads == 1 ? config : config with { Revision = 8 }, answer) == CommercialAdPolicyMembershipCore.Decision.Unavailable, "configuration changed");
        // Three independent organization sources model the supported topology,
        // without contacting any directory or assuming a shared forest.
        for (int domain = 1; domain <= 3; domain++)
        {
            string orgId = "fixture-org-" + domain;
            string domainName = $"domain{domain}.example.test";
            var source = new DirectoryAuthentication(1, orgId, true, $"dc.{domainName}", 636,
                domainName, $"DC=domain{domain},DC=example,DC=test");
            string member = $"S-1-5-21-{domain}-2-3-1001";
            string domainGroup = $"S-1-5-21-{domain}-2-3-1201";
            bool present = true;
            CommercialAdPolicyMembershipCore.DirectoryQuery lookup = (seen, u, g, _) =>
                Task.FromResult(seen == source && u == member && g == domainGroup && present
                    ? CommercialAdPolicyMembershipCore.Decision.Allowed : CommercialAdPolicyMembershipCore.Decision.Denied);
            Check(await Resolve(orgId, member, domainGroup, x => x == orgId, _ => source, lookup) == CommercialAdPolicyMembershipCore.Decision.Allowed, "three-source grant");
            present = false;
            Check(await Resolve(orgId, member, domainGroup, x => x == orgId, _ => source, lookup) == CommercialAdPolicyMembershipCore.Decision.Denied, "three-source withdrawal");
            Check(await Resolve(orgId, member, "S-1-5-21-99-2-3-1201", x => x == orgId, _ => source, lookup) == CommercialAdPolicyMembershipCore.Decision.Denied, "three-source foreign group");
        }
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        try { await Resolve("org", user, group, _ => true, _ => config, answer, cancelled.Token); throw new Exception("cancellation ignored"); }
        catch (OperationCanceledException) { }
    }
}
