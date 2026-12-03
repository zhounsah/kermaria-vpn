using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Reflection;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

internal static class BrokerScopeIntegration
{
    internal static void CheckUntrustedAclRefusal()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var identity = WindowsIdentity.GetCurrent();
        var current = identity.User ?? throw new InvalidDataException("Fixture identity unavailable.");
        var acl = new DirectorySecurity(); acl.SetOwner(current); acl.SetAccessRuleProtection(true, false);
        acl.AddAccessRule(new FileSystemAccessRule(current, FileSystemRights.FullControl, AccessControlType.Allow));
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.Modify, AccessControlType.Allow));
        var check = typeof(StorageSecurity).GetMethod("VerifyWindowsAcl", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException("Storage ACL guard unavailable.");
        try { check.Invoke(null, [acl, current.Value, true, false]); }
        catch (TargetInvocationException error) when (error.InnerException is InvalidDataException { Message: "Untrusted access to storage/credential" })
        { Console.WriteLine("PASS StorageSecurity rejects an untrusted writable fixture ACL (descriptor only)"); return; }
        throw new InvalidOperationException("Writable untrusted ACL was accepted by StorageSecurity.");
    }

    internal static void RequireFixtureParent(string fixtureParent)
    {
        if (string.IsNullOrWhiteSpace(fixtureParent) || !Path.IsPathFullyQualified(fixtureParent) ||
            fixtureParent.StartsWith(@"\\", StringComparison.Ordinal) || !Directory.Exists(fixtureParent))
            throw new InvalidDataException("Existing absolute local broker fixture parent required.");
        string parent = Path.GetFullPath(fixtureParent);
        if (OperatingSystem.IsWindows() && new DriveInfo(Path.GetPathRoot(parent)!).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Broker fixture parent must be on a local fixed drive.");
        // Check the requested parent and every ancestor before creating any
        // fixture. Do not alter ACLs or switch location after a refusal.
        StorageSecurity.Verify(parent, confidential: false);
    }

    internal static async Task RunAsync(string fixtureParent)
    {
        RequireFixtureParent(fixtureParent);
        string root = Path.Combine(Path.GetFullPath(fixtureParent), "broker-scope-" + Guid.NewGuid().ToString("N"));
        if (Directory.Exists(root) || File.Exists(root)) throw new IOException("Fresh broker fixture path required.");
        var product = new ConfigurationStore(root);
        Console.WriteLine("BROKER_FIXTURE_ROOT=" + root);
        product.Commit(ProductConfiguration.Empty with
        {
            Organizations = [new("tenant-a", "A"), new("tenant-b", "B")],
            Hubs = [new("hub-a", "tenant-a"), new("hub-b", "tenant-b")]
        }, 0, "fixture", "test scoped broker budget");
        new LocalHubAccounts(root).Commit("tenant-a", "hub-a", new([], [
            new("alice", true, [], ["l2"], [], "fixture-alice-password"),
            new("bob", true, [], ["l2"], [], "fixture-bob-password")
        ]), 0, product, "fixture", "test broker accounts");
        byte[] tokenBytes = Encoding.ASCII.GetBytes(new string('F', 64));
        using (var file = DirectoryAuthenticationStore.PrivateFile(Path.Combine(root, "engine-authentication.token")))
        { file.Write(tokenBytes); file.Flush(true); }
        string token = Encoding.ASCII.GetString(tokenBytes);
        CryptographicOperations.ZeroMemory(tokenBytes);
        async Task<byte[]> Request(string org, string hub, string username, string password, string suppliedToken) =>
            await CommercialDirectoryAuthenticationApi.VerifyPipeRequest(JsonSerializer.SerializeToUtf8Bytes(new
            { token = suppliedToken, organizationId = org, hubId = hub, layer = 2, username, password }), product, root);
        byte[] denied = await Request("tenant-a", "hub-a", "local\\alice", "fixture-alice-password", new string('0', 64));
        using (var document = JsonDocument.Parse(denied))
            if (document.RootElement.GetProperty("authenticated").GetBoolean()) throw new Exception("invalid token accepted");
        for (int i = 0; i < 60; i++)
        {
            byte[] unknownOrganization = await Request("missing-" + i, "hub-a", "local\\alice", "fixture-alice-password", token);
            byte[] unknownHub = await Request("tenant-a", "missing-" + i, "local\\alice", "fixture-alice-password", token);
            byte[] unknownDirectoryHub = await Request("tenant-a", "missing-" + i, "directory-user", "fixture-password", token);
            if (!denied.AsSpan().SequenceEqual(unknownOrganization) || !denied.AsSpan().SequenceEqual(unknownHub) ||
                !denied.AsSpan().SequenceEqual(unknownDirectoryHub))
                throw new Exception("scope refusal response disclosed different details");
        }
        byte[] accepted = await Request("tenant-a", "hub-a", "local\\alice", "fixture-alice-password", token);
        using (var document = JsonDocument.Parse(accepted))
            if (!document.RootElement.GetProperty("authenticated").GetBoolean())
                throw new Exception("invalid organizations or hubs exhausted actual broker quota");
        byte[] cooldown = await Request("tenant-a", "hub-a", "local\\alice", "fixture-alice-password", token);
        if (!denied.AsSpan().SequenceEqual(cooldown)) throw new Exception("cooldown disclosed scope or account details");
        byte[] other = await Request("tenant-a", "hub-a", "local\\bob", "fixture-bob-password", token);
        using (var document = JsonDocument.Parse(other))
            if (!document.RootElement.GetProperty("authenticated").GetBoolean()) throw new Exception("repeated account blocked a different account");
        Console.WriteLine("PASS actual broker: 60 invalid organizations and hubs, uniform denials, valid accounts and cooldown");
    }
}
