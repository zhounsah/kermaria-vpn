using System.IO.Pipes;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Reflection;
using Kermaria.Client;

internal static class ServicePipeAclTests
{
    internal static Task RunAsync()
    {
        // Remote test tokens need not carry INTERACTIVE SID and must not
        // gain extra ACL rights. Inspect the production server handle directly.
        var factory = typeof(Agent).GetMethod("CreateServicePipe", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new Exception("Production service pipe factory not found");
        using var server = factory.Invoke(null, null) as NamedPipeServerStream
            ?? throw new Exception("Production service pipe not created");
        {
            const PipeAccessRights rights = PipeAccessRights.ReadData | PipeAccessRights.WriteData |
                PipeAccessRights.ReadAttributes | PipeAccessRights.ReadExtendedAttributes |
                PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;
            var acl = server.GetAccessControl();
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

        Console.WriteLine("OK: actual service pipe DACL verified through server handle (no client rights weakened)");
        return Task.CompletedTask;
    }
}
