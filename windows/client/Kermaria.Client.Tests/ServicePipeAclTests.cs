using System.IO.Pipes;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using Kermaria.Client;

internal static class ServicePipeAclTests
{
    internal static async Task RunAsync()
    {
        using var stop = new CancellationTokenSource();
        var server = Agent.RunAsync(stop.Token, service: true);
        try
        {
            const PipeAccessRights rights = PipeAccessRights.ReadData | PipeAccessRights.WriteData |
                PipeAccessRights.ReadAttributes | PipeAccessRights.ReadExtendedAttributes |
                PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;
            await using var client = new NamedPipeClientStream(".", "KermariaVpnLabServiceReadOnlyV1",
                rights, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            await client.ConnectAsync(deadline.Token);
            var acl = client.GetAccessControl();
            if (!acl.AreAccessRulesProtected) throw new Exception("Service pipe DACL unexpectedly inherits rules");
            var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier))
                .Cast<PipeAccessRule>().ToArray();
            bool HasRule(string sid, AccessControlType type, PipeAccessRights required) =>
                rules.Any(rule => rule.IdentityReference.Value == sid && rule.AccessControlType == type &&
                    (rule.PipeAccessRights & required) == required);
            if (!HasRule("S-1-5-18", AccessControlType.Allow, PipeAccessRights.FullControl) ||
                !HasRule("S-1-5-2", AccessControlType.Deny, PipeAccessRights.FullControl) ||
                !HasRule("S-1-5-4", AccessControlType.Allow, rights))
                throw new Exception("Service pipe expected ACL rules absent");
            if (rules.Any(rule => rule.IdentityReference.Value == "S-1-5-4" &&
                rule.AccessControlType == AccessControlType.Allow &&
                (rule.PipeAccessRights & PipeAccessRights.CreateNewInstance) != 0))
                throw new Exception("Interactive client may create a pipe instance");
        }
        finally
        {
            stop.Cancel();
            try { await server; } catch (OperationCanceledException) { }
        }
        Console.WriteLine("OK: actual service pipe DACL is protected and has expected individual rights (same process)");
    }
}
