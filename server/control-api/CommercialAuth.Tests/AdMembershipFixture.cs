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
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        try { await Resolve("org", user, group, _ => true, _ => config, answer, cancelled.Token); throw new Exception("cancellation ignored"); }
        catch (OperationCanceledException) { }
    }
}
